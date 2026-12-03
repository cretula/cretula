// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal 1.1 frame: hand-built bytes, length equations, and buried faults.
//!
//! The shipping formal write takes no caller-built ticket and stays closed.
//! These tests build bytes themselves. SLCW and REQM stay opaque. SRCS
//! timing, an empty level, witness bytes, and a file name for a re-signed
//! body are not decided here.

use cretula::build::{DumpSource, FreezeProfile, build_pack, write_formal_frame};
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck, ValueRef};
use cretula::hash::sha256::sha256;
use cretula::record::{self, Field};
use cretula::vtx::{self, Dump};
use cretula::{Error, Hash};

const SEAL_KEYS: [&str; 11] = [
    "scope", "root", "state", "chain", "prev", "seq", "actor", "time_ms", "alg", "public_key", "signature",
];

#[test]
fn hand_pack_matches_the_layout() {
    let (ticket, sections, release, snapshot) = db_pack();
    let file = hand_file(&ticket, &sections, &release, &snapshot);
    assert_layout(&file, &sections, &release, &snapshot);
    assert_eq!(file[6], 1);
    assert_eq!(file[8], 3);
    assert_eq!(u64_at(&file, 96 + 8), 416);
    assert_eq!(file[416], b'N');
    let body_len = u32_at(&file, 92) as usize;
    assert_eq!(sha256(&file[..body_len]), file[body_len..body_len + 32]);
    let got = Candidate::open(&file).expect("candidate");
    assert_eq!(Frozen::open_candidate(&file).expect("entry").pack_hash(), got.pack_hash());
    assert_eq!(got.minor(), 1);
    assert_eq!(got.flags(), 3);
    assert_eq!(got.generation(), 7);
    assert_eq!(got.root().0, [0; 32]);
    assert_eq!(got.profile_hash().0, [0x51; 32]);
    assert_eq!(got.pack_hash().0, sha256(&file[..body_len]));
    assert_ne!(got.pack_hash().0, sha256(&file[..body_len + 32]));
    assert_eq!(got.body_len() as usize, body_len);
    assert_eq!(got.release_scope(), "release");
    assert_eq!(got.snapshot_scope(), "snapshot");
    assert_eq!(
        got.sections().iter().map(|section| section.kind).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 7, 12, 13, 14, 15]
    );
    assert!(got.sections().iter().all(|section| section.required));
    let err = match Frozen::from_bytes(&file, OpenCheck::Full) {
        Ok(_) => panic!("1.0 entry opened a formal pack"),
        Err(err) => err,
    };
    assert_eq!(unsupported(err), ((1, 1), (1, 0)));
}

#[test]
fn level_scope_matches_that_level_root() {
    let db = [0x33; 32];
    let level_root = [0x44; 32];
    let srcs = srcs_bytes(level_tree(2), state_map(db, &[(0, [0x10; 32]), (2, level_root)]), 32);
    let ticket = HandTicket {
        generation: 8,
        root: Hash(level_root),
        profile_hash: Hash([0x52; 32]),
    };
    let sections = required_sections(srcs);
    let release = seal("release", 0x09);
    let snapshot = seal("snapshot", 0x0a);
    let file = hand_file(&ticket, &sections, &release, &snapshot);
    let got = Candidate::open(&file).expect("open level");
    assert_eq!(got.root().0, level_root);
    assert_eq!(got.release_scope(), "release");
    assert_eq!(got.snapshot_scope(), "snapshot");

    let mut wrong = ticket;
    wrong.root = Hash([0x55; 32]);
    let forged = hand_file(&wrong, &sections, &release, &snapshot);
    assert_eq!(tampered(Candidate::open(&forged).expect_err("reader root")), "header root");
}

#[test]
fn same_body_new_trailer_keeps_pack_hash() {
    let file = written_db();
    let mut again = file.clone();
    let flipped = again.len() - 5;
    again[flipped] ^= 0x5a;
    fix_trailer_crc(&mut again);
    let body_len = u32_at(&file, 92) as usize;
    assert_eq!(&file[..body_len + 32], &again[..body_len + 32]);
    assert_ne!(file, again);
    let left = Candidate::open(&file).expect("left");
    let right = Candidate::open(&again).expect("right");
    assert_eq!(left.pack_hash(), right.pack_hash());
    assert_eq!(left.pack_hash().0, sha256(&file[..body_len]));
}

#[test]
fn buried_hash_excludes_the_copy() {
    let file = written_db();
    let body_len = u32_at(&file, 92) as usize;
    let got = Candidate::open(&file).expect("hash copy must not be hashed");
    assert_eq!(got.pack_hash().0, sha256(&file[..body_len]));
    assert_ne!(got.pack_hash().0, sha256(&file[..body_len + 32]));
    assert_eq!(&file[body_len..body_len + 32], &got.pack_hash().0);
}

#[test]
fn buried_flags_must_be_three() {
    let mut file = written_db();
    file[8..12].copy_from_slice(&1u32.to_le_bytes());
    fix_header_crc(&mut file);
    rehash(&mut file);
    let err = Candidate::open(&file).expect_err("flags");
    assert_eq!(unsupported(err), ((1, 1), (3, 1)));
}

#[test]
fn buried_section_gap() {
    let file = written_db();
    let gapped = with_middle_gap(&file);
    assert_eq!(corrupt(Candidate::open(&gapped).expect_err("gap")), "section gap");
}

#[test]
fn buried_trailer_trailing_byte() {
    let mut file = written_db();
    file.push(0xee);
    assert_eq!(tampered(Candidate::open(&file).expect_err("tail")), "trailer trailing bytes");
}

#[test]
fn buried_duplicate_kind() {
    let mut file = written_db();
    let kind = file[96..98].to_vec();
    file[96 + 32..96 + 34].copy_from_slice(&kind);
    file[96 + 32 + 24..96 + 32 + 28].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    rehash(&mut file);
    assert_eq!(corrupt(Candidate::open(&file).expect_err("dup")), "section order");
}

#[test]
fn buried_stored_record_seal() {
    let file = written_db();
    let (_, _, _, snapshot) = db_pack();
    let stored = record::Record {
        table: "_seals".to_owned(),
        id: "s1".to_owned(),
        fields: vec![Field {
            name: "scope".to_owned(),
            nonce: [1; 16],
            value: Value::Str("release".to_owned()),
        }],
    }
    .encode()
    .expect("record");
    assert!(stored.windows(16).any(|window| window == [1; 16]));
    let forged = replace_trailer(&file, &stored, &snapshot);
    assert_eq!(tampered(Candidate::open(&forged).expect_err("nonce")), "seal encoding");
}

#[test]
fn truncation_is_corrupt() {
    let file = written_db();
    let mut short = file.clone();
    short.pop();
    let err = Candidate::open(&short).expect_err("pop");
    assert_ne!(err.code(), "Truncated");
    assert_eq!(corrupt(err), "pack is truncated");
    let err = Candidate::open(&[0; 10]).expect_err("tiny");
    assert_ne!(err.code(), "Truncated");
    assert_eq!(corrupt(err), "pack is truncated");
}

#[test]
fn limits_are_not_truncation() {
    let (_, _, _release, snapshot) = db_pack();
    let mut file = written_db();
    file[92..96].copy_from_slice(&((1u32 << 30) + 1).to_le_bytes());
    let err = Candidate::open(&file).expect_err("body cap");
    assert_eq!(limit(err), ("pack body", 1 << 30));

    let mut file = written_db();
    let body_len = u32_at(&file, 92) as usize;
    file[body_len + 32 + 8..body_len + 32 + 12].copy_from_slice(&8193u32.to_le_bytes());
    let err = Candidate::open(&file).expect_err("trailer cap");
    assert_eq!(limit(err), ("pack trailer", 8192));

    let file = written_db();
    let forged = replace_trailer(&file, &vec![0; 4097], &snapshot);
    let err = Candidate::open(&forged).expect_err("seal cap");
    assert_eq!(limit(err), ("seal", 4096));
}

#[test]
fn body_length_equation() {
    let file = written_db();
    let forged = with_end_gap(&file);
    assert_eq!(corrupt(Candidate::open(&forged).expect_err("end")), "body length");
}

#[test]
fn unknown_required_and_optional() {
    let (ticket, mut sections, release, snapshot) = db_pack();
    sections.push(HandSection {
        kind: 16,
        required: false,
        bytes: vec![0xee],
    });
    let file = hand_file(&ticket, &sections, &release, &snapshot);
    let got = Candidate::open(&file).expect("optional open");
    let extra = got.sections().iter().find(|section| section.kind == 16).expect("kind 16");
    assert!(!extra.required);
    assert_eq!(extra.length, 1);

    let mut required_flag = file.clone();
    let at = 96 + (sections.len() - 1) * 32 + 2;
    required_flag[at..at + 2].copy_from_slice(&1u16.to_le_bytes());
    rehash(&mut required_flag);
    let err = Candidate::open(&required_flag).expect_err("unknown required");
    assert_eq!(unsupported(err), ((16, 0), (1, 1)));
}

#[test]
fn missing_proof_shadow_and_bad_seals() {
    let (ticket, mut sections, release, snapshot) = db_pack();
    sections.retain(|section| section.kind != 7);
    let forged = hand_file(&ticket, &sections, &release, &snapshot);
    let err = Candidate::open(&forged).expect_err("reader missing");
    assert_eq!(unsupported(err), ((0, 7), (1, 1)));

    let (mut shadow, sections, release, snapshot) = db_pack();
    shadow.generation = 0x5348_4144_4f57;
    let forged = hand_file(&shadow, &sections, &release, &snapshot);
    let err = Candidate::open(&forged).expect_err("shadow read");
    assert_eq!(unsupported(err), ((0x5348, 0x4f57), (1, 1)));

    let file = written_db();
    let forged = replace_trailer(&file, &seal("batch", 0x09), &snapshot);
    assert_eq!(tampered(Candidate::open(&forged).expect_err("scope read")), "seal scope");

    let mut pairs = seal_pairs("release", 0x09);
    pairs.sort_by(|left, right| left.0.cmp(&right.0));
    let sorted = ce::encode(&Value::Map(pairs)).expect("sorted");
    let forged = replace_trailer(&file, &sorted, &snapshot);
    assert_eq!(tampered(Candidate::open(&forged).expect_err("order read")), "seal encoding");
}

/// an integer SRCS `version` other than 1 is `Unsupported` where the
/// frame is opened; a version that is no integer is still a bad section.
#[test]
fn srcs_version_other_than_one_is_unsupported() {
    let (ticket, _, release, snapshot) = db_pack();
    let open = |version: Value| {
        let mut pairs = srcs_pairs(db_tree(), state_map([0; 32], &[]), 20);
        pairs[0].1 = version;
        let sections = required_sections(ce::encode(&Value::Map(pairs)).expect("srcs"));
        Candidate::open(&hand_file(&ticket, &sections, &release, &snapshot))
    };
    for other in [0, 2, 3, -1, 1 << 40] {
        let err = open(Value::Int(other)).expect_err("another version");
        assert_eq!(unsupported(err), ((0, 0), (1, 0)), "{other}");
    }
    assert_eq!(tampered(open(Value::Str("1".into())).expect_err("text")), "source section");
    assert_eq!(tampered(open(Value::Bool(true)).expect_err("bool")), "source section");
    open(Value::Int(1)).expect("version 1 opens");
}

/// a seal of a scope outside the table is `Unsupported`, in either
/// slot; a known scope in the wrong slot stays a tampered seal.
#[test]
fn a_seal_scope_outside_the_table_is_unsupported() {
    let (_, _, release, snapshot) = db_pack();
    let file = written_db();
    let err = Candidate::open(&replace_trailer(&file, &seal("other", 0x09), &snapshot)).expect_err("release slot");
    assert_eq!(unsupported(err), ((0, 0), (1, 0)));
    let err = Candidate::open(&replace_trailer(&file, &release, &seal("", 0x0a))).expect_err("snapshot slot");
    assert_eq!(unsupported(err), ((0, 0), (1, 0)));
    for known in ["batch", "carry", "snapshot"] {
        let err = Candidate::open(&replace_trailer(&file, &seal(known, 0x09), &snapshot)).expect_err("known scope, wrong slot");
        assert_eq!(tampered(err), "seal scope", "{known}");
    }
    let err = Candidate::open(&replace_trailer(&file, &release, &seal("release", 0x0a))).expect_err("release in the snapshot slot");
    assert_eq!(tampered(err), "seal scope");
}

#[test]
fn srcs_rejects_a_timing_field() {
    let (ticket, _, release, snapshot) = db_pack();
    let mut pairs = srcs_pairs(db_tree(), state_map([0; 32], &[]), 20);
    pairs.push(("as_of_ms".to_owned(), Value::Int(1)));
    let srcs = ce::encode(&Value::Map(pairs)).expect("extra");
    let sections = required_sections(srcs);
    let forged = hand_file(&ticket, &sections, &release, &snapshot);
    assert_eq!(tampered(Candidate::open(&forged).expect_err("reader")), "source section");
}

#[test]
fn e6a_round_trip_still_opens() {
    let bytes = build_pack(&tiny_source(), &FreezeProfile::default()).expect("e6a");
    let pack = Frozen::from_bytes(&bytes, OpenCheck::Full).expect("open 1.0");
    let row = pack.get("cards", "a1").expect("get").expect("row");
    match row.field("title").expect("field").expect("title") {
        ValueRef::Str(text) => assert_eq!(text, "hello"),
        _ => panic!("title was not text"),
    }
    let err = Candidate::open(&bytes).expect_err("formal entry");
    assert_eq!(unsupported(err), ((1, 0), (1, 1)));

    let mut flags = bytes.clone();
    flags[8..12].copy_from_slice(&3u32.to_le_bytes());
    let crc = crc32c(&flags[..88]);
    flags[88..92].copy_from_slice(&crc.to_le_bytes());
    let body = flags.len() - 32;
    let digest = sha256(&flags[..body]);
    flags[body..].copy_from_slice(&digest);
    let err = match Frozen::from_bytes(&flags, OpenCheck::Full) {
        Ok(_) => panic!("1.0 entry accepted formal flags"),
        Err(err) => err,
    };
    assert_eq!(unsupported(err), ((3, 0), (1, 0)));

    let mut profile = FreezeProfile::default();
    profile.generation = 0x5348_4144_4f57;
    let shadow = build_pack(&tiny_source(), &profile).expect("shadow 1.0");
    let opened = Frozen::from_bytes(&shadow, OpenCheck::Full).expect("e6a shadow");
    assert_eq!(opened.generation(), 0x5348_4144_4f57);
}

#[test]
fn buried_formal_write_is_closed() {
    let err = write_formal_frame().expect_err("closed");
    assert_eq!(invalid(err), "formal write is closed until a publish ticket is issued");
}

#[test]
fn buried_srcs_budget_before_decode() {
    let (ticket, _, release, snapshot) = db_pack();
    let fat = hand_file(&ticket, &required_sections(vec![0; 12_289]), &release, &snapshot);
    assert_eq!(limit(Candidate::open(&fat).expect_err("srcs len")), ("source section", 12_288));
    let counted = hand_file(&ticket, &required_sections(vec![0x08, 0x81, 0x02]), &release, &snapshot);
    assert_eq!(limit(Candidate::open(&counted).expect_err("srcs count")), ("source section", 256));
    let nested = hand_file(&ticket, &required_sections(vec![0x08, 0x01, 0x01, b'k', 0x08, 0x81, 0x02]), &release, &snapshot);
    assert_eq!(limit(Candidate::open(&nested).expect_err("nested count")), ("source section", 256));
}

#[test]
fn buried_required_section_flag() {
    let mut file = written_db();
    file[98..100].copy_from_slice(&0u16.to_le_bytes());
    rehash(&mut file);
    assert_eq!(corrupt(Candidate::open(&file).expect_err("name flag")), "section flag");

    let (ticket, mut sections, release, snapshot) = db_pack();
    sections.insert(
        5,
        HandSection {
            kind: 6,
            required: false,
            bytes: vec![0x11],
        },
    );
    let bundled = hand_file(&ticket, &sections, &release, &snapshot);
    assert_eq!(corrupt(Candidate::open(&bundled).expect_err("bundle flag")), "section flag");
}

#[test]
fn buried_directory_flag_bits_and_reserved_words() {
    for flags in [3u16, 0x8001, 0x0101] {
        let mut file = written_db();
        file[98..100].copy_from_slice(&flags.to_le_bytes());
        rehash(&mut file);
        assert_eq!(corrupt(Candidate::open(&file).expect_err("flag bits")), "section flag");
    }
    for at in [100usize, 124] {
        let mut file = written_db();
        file[at] = 1;
        rehash(&mut file);
        assert_eq!(corrupt(Candidate::open(&file).expect_err("reserved")), "section reserved");
    }
    let file = written_db();
    Candidate::open(&file).expect("untouched file still opens");
}

fn written_db() -> Vec<u8> {
    let (ticket, sections, release, snapshot) = db_pack();
    hand_file(&ticket, &sections, &release, &snapshot)
}

#[derive(Clone, Copy)]
struct HandTicket {
    generation: u64,
    root: Hash,
    profile_hash: Hash,
}

struct HandSection {
    kind: u16,
    required: bool,
    bytes: Vec<u8>,
}

fn db_pack() -> (HandTicket, Vec<HandSection>, Vec<u8>, Vec<u8>) {
    let ticket = HandTicket {
        generation: 7,
        root: Hash([0; 32]),
        profile_hash: Hash([0x51; 32]),
    };
    (ticket, required_sections(srcs_of_db()), seal("release", 0x09), seal("snapshot", 0x0a))
}

fn srcs_of_db() -> Vec<u8> {
    srcs_bytes(db_tree(), state_map([0; 32], &[]), 20)
}

fn required_sections(srcs: Vec<u8>) -> Vec<HandSection> {
    let specs = [
        (1u16, b"N".to_vec()),
        (2, b"P".to_vec()),
        (3, b"S".to_vec()),
        (4, b"R".to_vec()),
        (5, b"H".to_vec()),
        (7, b"F".to_vec()),
        (12, b"T".to_vec()),
        (13, srcs),
        (14, vec![0xff]),
        (15, vec![0xff]),
    ];
    specs
        .into_iter()
        .map(|(kind, bytes)| HandSection {
            kind,
            required: true,
            bytes,
        })
        .collect()
}

fn seal(scope: &str, sig: u8) -> Vec<u8> {
    ce::encode(&Value::Map(seal_pairs(scope, sig))).expect("seal")
}

fn seal_pairs(scope: &str, sig: u8) -> Vec<(String, Value)> {
    vec![
        ("scope".to_owned(), Value::Str(scope.to_owned())),
        ("root".to_owned(), Value::Bytes(vec![0x11; 32])),
        ("state".to_owned(), Value::Null),
        ("chain".to_owned(), Value::Str("cretula/v1/seal".to_owned())),
        ("prev".to_owned(), Value::Null),
        ("seq".to_owned(), Value::Int(1)),
        ("actor".to_owned(), Value::Str("owner".to_owned())),
        ("time_ms".to_owned(), Value::Int(1)),
        ("alg".to_owned(), Value::Str("ed25519".to_owned())),
        ("public_key".to_owned(), Value::Bytes(vec![0x22; 32])),
        ("signature".to_owned(), Value::Bytes(vec![sig; 64])),
    ]
}

fn srcs_bytes(tree: Value, state: Value, git_len: usize) -> Vec<u8> {
    ce::encode(&Value::Map(srcs_pairs(tree, state, git_len))).expect("srcs")
}

fn srcs_pairs(tree: Value, state: Value, git_len: usize) -> Vec<(String, Value)> {
    vec![
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), tree),
        ("state".to_owned(), state),
        ("git".to_owned(), Value::Bytes(vec![0x33; git_len])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]
}

fn db_tree() -> Value {
    Value::List(vec![Value::Str("db".to_owned())])
}

fn level_tree(level: i64) -> Value {
    Value::List(vec![Value::Str("level".to_owned()), Value::Int(level)])
}

fn state_map(db: [u8; 32], levels: &[(i64, [u8; 32])]) -> Value {
    Value::Map(vec![
        ("db_root".to_owned(), Value::Bytes(db.to_vec())),
        (
            "level_roots".to_owned(),
            Value::List(
                levels
                    .iter()
                    .map(|(level, hash)| Value::List(vec![Value::Int(*level), Value::Bytes(hash.to_vec())]))
                    .collect(),
            ),
        ),
    ])
}

fn hand_file(ticket: &HandTicket, sections: &[HandSection], release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let dir_len = sections.len() * 32;
    let mut body = vec![0u8; 96 + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, if section.required { 1 } else { 0 });
        put_u32(&mut body, at + 4, 0);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, section.bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(&section.bytes));
        put_u32(&mut body, at + 28, 0);
        cursor += section.bytes.len();
    }
    for section in sections {
        body.extend_from_slice(&section.bytes);
    }
    assert_eq!(cursor, body.len());
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, ticket.generation);
    body[20..52].copy_from_slice(&ticket.root.0);
    body[52..84].copy_from_slice(&ticket.profile_hash.0);
    put_u32(&mut body, 84, sections.len() as u32);
    let crc = crc32c(&body[..88]);
    put_u32(&mut body, 88, crc);
    let body_len = u32::try_from(body.len()).expect("body");
    put_u32(&mut body, 92, body_len);
    let digest = sha256(&body);
    let mut file = body;
    file.extend_from_slice(&digest);
    file.extend_from_slice(&hand_trailer(release, snapshot));
    file
}

fn hand_trailer(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&(u32::try_from(total).expect("trailer") ).to_le_bytes());
    push_item(&mut out, 1, release);
    push_item(&mut out, 2, snapshot);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn push_item(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(u32::try_from(bytes.len()).expect("item")).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn assert_layout(file: &[u8], sections: &[HandSection], release: &[u8], snapshot: &[u8]) {
    assert_eq!(&file[..4], b"VPK1");
    assert_eq!(u16_at(file, 4), 1);
    assert_eq!(u16_at(file, 6), 1);
    assert_eq!(u32_at(file, 8), 3);
    assert_eq!(u32_at(file, 88), crc32c(&file[..88]));
    let count = u32_at(file, 84) as usize;
    assert_eq!(count, sections.len());
    let expect_body = 96 + count * 32 + sections.iter().map(|section| section.bytes.len()).sum::<usize>();
    let body_len = u32_at(file, 92) as usize;
    assert_eq!(body_len, expect_body);
    let mut cursor = 96 + count * 32;
    for (index, section) in sections.iter().enumerate() {
        let at = 96 + index * 32;
        assert_eq!(u16_at(file, at), section.kind);
        assert_eq!(u16_at(file, at + 2), if section.required { 1 } else { 0 });
        assert_eq!(u64_at(file, at + 8), cursor as u64);
        assert_eq!(u64_at(file, at + 16), section.bytes.len() as u64);
        assert_eq!(u32_at(file, at + 24), crc32c(&section.bytes));
        let end = cursor + section.bytes.len();
        assert_eq!(&file[cursor..end], section.bytes.as_slice());
        cursor = end;
    }
    assert_eq!(cursor, body_len);
    let digest = sha256(&file[..body_len]);
    assert_eq!(&file[body_len..body_len + 32], &digest);
    assert_ne!(sha256(&file[..body_len + 32]), digest);
    let trailer = &file[body_len + 32..];
    assert_eq!(&trailer[..4], b"VTRL");
    assert_eq!(u16_at(trailer, 4), 1);
    assert_eq!(u16_at(trailer, 6), 2);
    let total = u32_at(trailer, 8) as usize;
    assert_eq!(trailer.len(), total);
    assert_eq!(file.len(), body_len + 32 + total);
    assert!(total <= 8192);
    assert_eq!(u32_at(trailer, total - 4), crc32c(&trailer[..total - 4]));
    let mut at = 12;
    let kind = u16_at(trailer, at);
    let len = u32_at(trailer, at + 2) as usize;
    assert_eq!(kind, 1);
    assert_eq!(&trailer[at + 6..at + 6 + len], release);
    assert_seal(release, "release");
    at += 6 + len;
    let kind = u16_at(trailer, at);
    let len = u32_at(trailer, at + 2) as usize;
    assert_eq!(kind, 2);
    assert_eq!(&trailer[at + 6..at + 6 + len], snapshot);
    assert_seal(snapshot, "snapshot");
    assert_eq!(at + 6 + len + 4, total);
}

fn assert_seal(bytes: &[u8], scope: &str) {
    let Value::Map(pairs) = ce::decode(bytes).expect("ce") else {
        panic!("seal map");
    };
    let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(keys, SEAL_KEYS);
    assert_eq!(pairs[0].1, Value::Str(scope.to_owned()));
}

fn replace_trailer(file: &[u8], release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let body_len = u32_at(file, 92) as usize;
    let mut out = file[..body_len + 32].to_vec();
    out.extend_from_slice(&hand_trailer(release, snapshot));
    out
}

fn with_middle_gap(file: &[u8]) -> Vec<u8> {
    let body_len = u32_at(file, 92) as usize;
    let trailer = file[body_len + 32..].to_vec();
    let mut body = file[..body_len].to_vec();
    let insert_at = u64_at(&body, 96 + 8) as usize + u64_at(&body, 96 + 16) as usize;
    body.insert(insert_at, 0xab);
    let count = u32_at(&body, 84) as usize;
    for index in 1..count {
        let at = 96 + index * 32 + 8;
        let off = u64_at(&body, at) + 1;
        body[at..at + 8].copy_from_slice(&off.to_le_bytes());
    }
    body[92..96].copy_from_slice(&u32::try_from(body_len + 1).expect("len").to_le_bytes());
    let mut out = body;
    out.extend_from_slice(&sha256(&out));
    out.extend_from_slice(&trailer);
    out
}

fn with_end_gap(file: &[u8]) -> Vec<u8> {
    let body_len = u32_at(file, 92) as usize;
    let trailer = file[body_len + 32..].to_vec();
    let mut body = file[..body_len].to_vec();
    body.push(0xcd);
    body[92..96].copy_from_slice(&u32::try_from(body_len + 1).expect("len").to_le_bytes());
    let mut out = body;
    out.extend_from_slice(&sha256(&out));
    out.extend_from_slice(&trailer);
    out
}

fn fix_header_crc(file: &mut [u8]) {
    let crc = crc32c(&file[..88]);
    file[88..92].copy_from_slice(&crc.to_le_bytes());
}

fn fix_trailer_crc(file: &mut [u8]) {
    let body_len = u32_at(file, 92) as usize;
    let at = body_len + 32;
    let total = u32_at(file, at + 8) as usize;
    let crc_at = at + total - 4;
    let crc = crc32c(&file[at..crc_at]);
    file[crc_at..crc_at + 4].copy_from_slice(&crc.to_le_bytes());
}

fn rehash(file: &mut [u8]) {
    let body_len = u32_at(file, 92) as usize;
    let digest = sha256(&file[..body_len]);
    file[body_len..body_len + 32].copy_from_slice(&digest);
}

fn tiny_source() -> DumpSource {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "a1".to_owned(),
            fields: vec![Field {
                name: "title".to_owned(),
                nonce: [1; 16],
                value: Value::Str("hello".to_owned()),
            }],
        }],
    })
    .expect("dump");
    src
}

fn u16_at(file: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(file[at..at + 2].try_into().expect("u16"))
}

fn u32_at(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().expect("u32"))
}

fn u64_at(file: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(file[at..at + 8].try_into().expect("u64"))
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

fn corrupt(err: Error) -> &'static str {
    match err {
        Error::Corrupt { what, .. } => what,
        other => panic!("expected Corrupt, got {other} ({})", other.code()),
    }
}

fn tampered(err: Error) -> &'static str {
    match err {
        Error::Tampered { what } => what,
        other => panic!("expected Tampered, got {other} ({})", other.code()),
    }
}

fn limit(err: Error) -> (&'static str, u64) {
    match err {
        Error::Limit { what, max } => (what, max),
        other => panic!("expected Limit, got {other} ({})", other.code()),
    }
}

fn unsupported(err: Error) -> ((u16, u16), (u16, u16)) {
    match err {
        Error::Unsupported { found, supported } => (found, supported),
        other => panic!("expected Unsupported, got {other} ({})", other.code()),
    }
}

fn invalid(err: Error) -> String {
    match err {
        Error::Invalid { what } => what,
        other => panic!("expected Invalid, got {other} ({})", other.code()),
    }
}
