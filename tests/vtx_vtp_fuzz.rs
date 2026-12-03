// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of `.vtx` and `.vtp` text.
//!
//! Seeds are fixed [`SplitMix64`] streams. A clean sample is text this crate
//! writes. Each mutated buffer is one variant: truncate, flip bits, change a
//! length-bearing token, insert, duplicate, step past a cap, or feed a
//! non-canonical byte. The parser must return. Faults decided before the
//! grammar (UTF-8, the file cap, a BOM, CR, a tab, a control, trailing
//! space, a conflict marker, and for `.vtp` a missing final newline) must
//! use that class. An accepted value stays inside the module caps. Strict
//! `.vtx` text that is accepted is byte-identical to [`vtx::write`].

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::panic::catch_unwind;

use cretula::ce::Value;
use cretula::rand::SplitMix64;
use cretula::record::{self, Field};
use cretula::{vtx, vtp};

const VTX_RANDOM: u64 = 60_000;
const VTP_RANDOM: u64 = 50_000;
const SEED_VTX: u64 = 0x5654_585F_0001;
const SEED_VTP: u64 = 0x5654_505F_0001;
const MUT_CAP: usize = 8 * 1024;
const NONCE_HEX: &str = "0000000000000000000000000000005a";

struct Class {
    line: u32,
    message: &'static str,
}

#[test]
fn legal_vtx_text_round_trips_byte_for_byte() {
    assert_eq!(NONCE_HEX.len(), 32);
    let samples = vtx_samples();
    assert!(samples.len() >= 4, "corpus {}", samples.len());
    for text in &samples {
        let parsed = vtx::parse(text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        assert_eq!(vtx::write(&parsed).unwrap_or_else(|err| panic!("{err}")), *text);
        let from_bytes = vtx::parse_bytes(text.as_bytes()).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(vtx::write(&from_bytes).unwrap(), *text);
        assert_eq!(vtx::fmt(text).unwrap_or_else(|err| panic!("{err}")), *text);
        assert_dump(&parsed);
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(
            vtx::parse(&crlf).unwrap_err().message,
            "carriage return is not allowed; check git autocrlf"
        );
        assert_eq!(vtx::fmt(&crlf).unwrap(), *text);
        let spaced = text.replace('\n', " \n");
        assert_eq!(vtx::parse(&spaced).unwrap_err().message, "trailing whitespace");
        assert_eq!(vtx::fmt(&spaced).unwrap(), *text);
    }
}

#[test]
fn legal_vtp_text_round_trips_byte_for_byte() {
    let samples = vtp_samples();
    assert!(samples.len() >= 3, "corpus {}", samples.len());
    for text in &samples {
        assert!(text.ends_with('\n'));
        let parsed = vtp::parse(text).unwrap_or_else(|err| panic!("{err}\n{text}"));
        assert_eq!(vtp::write(&parsed).unwrap_or_else(|err| panic!("{err}")), *text);
        let from_bytes = vtp::parse_bytes(text.as_bytes()).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(vtp::write(&from_bytes).unwrap(), *text);
        assert_proposal(&parsed);
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(
            vtp::parse(&crlf).unwrap_err().message,
            "carriage return is not allowed; check git autocrlf"
        );
    }
}

#[test]
fn vtx_directed_corruption_matches_the_module_classes() {
    let samples = vtx_samples();
    let mut variants = 0u64;
    for (index, text) in samples.iter().enumerate() {
        let bytes = text.as_bytes();
        for cut in [0, 1, 3, bytes.len() / 2, bytes.len().saturating_sub(1)] {
            let mut prefix = bytes.to_vec();
            prefix.truncate(cut);
            check_vtx(&prefix, index as u64);
            variants += 1;
        }
        let mut flipped = bytes.to_vec();
        flipped[0] = 0xff;
        check_vtx(&flipped, index as u64);
        variants += 1;
    }
    let ordered = two_record_text();
    let (header, first, second) = two_blocks(&ordered);
    let swapped = format!("{header}\n\n{}\n\n{first}\n", second.trim_end_matches('\n'));
    assert_eq!(vtx::parse(&swapped).unwrap_err().message, "record id out of order");
    assert_eq!(vtx::parse_loose(&swapped).unwrap().records.len(), 2);
    assert_eq!(vtx::fmt(&swapped).unwrap(), ordered);
    variants += 1;
    let duplicated = format!("{header}\n\n{first}\n\n{first}\n");
    assert_eq!(vtx::parse(&duplicated).unwrap_err().message, "duplicate record id");
    variants += 1;
    let short_nonce = edit_nonce(&ordered, true);
    assert_eq!(
        vtx::parse(&short_nonce).unwrap_err().message,
        "nonce must be 32 lowercase hex digits"
    );
    variants += 1;
    let leading_zero = ordered.replacen("= 1\n", "= 01\n", 1);
    assert_eq!(vtx::parse(&leading_zero).unwrap_err().message, "invalid value");
    variants += 1;
    let huge_int = ordered.replacen("= 1\n", "= 9223372036854775808\n", 1);
    assert_eq!(vtx::parse(&huge_int).unwrap_err().message, "integer is outside i64");
    variants += 1;
    let interleaved = "\
cretula-text 1 table=item scope=demo\n\
\n\
record a\n\
@ a.b\n\
~ 0000000000000000000000000000005a\n\
= \"1\"\n\
/ a.b\n\
@ c\n\
~ 00000000000000000000000000000001\n\
= \"2\"\n\
/ c\n\
@ a.d\n\
= \"3\"\n\
/ a.d\n\
end\n\
";
    assert_eq!(vtx::parse(interleaved).unwrap_err().message, "input is not canonical");
    let grouped = vtx::fmt(interleaved).unwrap();
    assert!(grouped.find("@ a.b").unwrap() < grouped.find("@ a.d").unwrap());
    assert!(grouped.find("@ a.d").unwrap() < grouped.find("@ c\n").unwrap());
    variants += 1;
    let upper = edit_nonce(&ordered, false);
    assert_eq!(
        vtx::parse(&upper).unwrap_err().message,
        "nonce must be 32 lowercase hex digits"
    );
    variants += 1;
    let tab = ordered.replacen("table=", "table=\t", 1);
    assert_eq!(
        vtx::parse(&tab).unwrap_err().message,
        "tab indentation is not allowed; check git autocrlf"
    );
    variants += 1;
    let bom = format!("\u{feff}{ordered}");
    assert_eq!(
        vtx::parse(&bom).unwrap_err().message,
        "byte order mark is not allowed; check git autocrlf"
    );
    variants += 1;
    let conflict = ordered.replacen("cretula-text 1", "<<<<<<<", 1);
    assert_eq!(vtx::parse(&conflict).unwrap_err().message, "conflict marker");
    variants += 1;
    let control = ordered.replacen("table=", "table=\u{0001}", 1);
    assert_eq!(vtx::parse(&control).unwrap_err().message, "control character is not allowed");
    variants += 1;
    if let Some(start) = ordered.find("\n\n") {
        let mut extra = ordered.clone();
        extra.insert(start + 1, '\n');
        assert_eq!(vtx::parse(&extra).unwrap_err().message, "extra blank line");
        assert_eq!(vtx::fmt(&extra).unwrap(), ordered);
        variants += 1;
    }
    let short_hash = ordered.replacen("v1:", "v1:0", 1);
    assert_eq!(vtx::parse(&short_hash).unwrap_err().message, "record hash must be 64 hex digits");
    variants += 1;
    let mut leaf_twice = ordered.clone();
    let leaf_at = leaf_twice.find("\nleaf ").expect("leaf");
    let leaf_end = leaf_twice[leaf_at + 1..].find('\n').expect("leaf end") + leaf_at + 2;
    let leaf_line = leaf_twice[leaf_at + 1..leaf_end].to_owned();
    leaf_twice.insert_str(leaf_end, &leaf_line);
    assert_eq!(vtx::parse(&leaf_twice).unwrap_err().message, "duplicate leaf name");
    variants += 1;
    assert!(variants >= 20, "directed {variants}");
    eprintln!("vtx directed variants {variants}");
}

#[test]
fn vtp_directed_corruption_matches_the_module_classes() {
    let samples = vtp_samples();
    let mut variants = 0u64;
    for (index, text) in samples.iter().enumerate() {
        let bytes = text.as_bytes();
        for cut in [0, 1, bytes.len() / 2, bytes.len().saturating_sub(1)] {
            let mut prefix = bytes.to_vec();
            prefix.truncate(cut);
            check_vtp(&prefix, index as u64);
            variants += 1;
        }
        let mut flipped = bytes.to_vec();
        flipped[0] = 0xff;
        check_vtp(&flipped, index as u64);
        variants += 1;
        let cut = text.trim_end_matches('\n');
        check_vtp(cut.as_bytes(), index as u64);
        variants += 1;
    }
    let dup = "\
cretula-proposal 1 base=main instruction=note grant=g\n\
\n\
patch id-1\n\
@ a[k=new-1]\n\
= {}\n\
/ a[k=new-1]\n\
@ b[k=new-1]\n\
= {}\n\
/ b[k=new-1]\n\
end\n\
";
    let err = vtp::parse(dup).unwrap_err();
    assert_eq!(err.section, 1);
    assert_eq!(err.message, "duplicate placeholder key");
    variants += 1;
    let serial = dup.replace("new-1]", "new-01]");
    assert_eq!(vtp::parse(&serial).unwrap_err().message, "invalid element key");
    variants += 1;
    let deleted = "\
cretula-proposal 1 base=main instruction=note grant=g\n\
\n\
insert id-1\n\
- kind\n\
end\n\
";
    assert_eq!(vtp::parse(deleted).unwrap_err().message, "only a patch may delete a field");
    variants += 1;
    let mut reason = String::from("\
cretula-proposal 1 base=main instruction=note grant=g\n\
\n\
delete id-1 reason=");
    reason.extend(std::iter::repeat_n('a', cretula::systables::MAX_REASON_CODE_LEN + 1));
    reason.push_str("\nend\n");
    assert_eq!(vtp::parse(&reason).unwrap_err().message, "reason is not a reason code");
    variants += 1;
    assert!(variants >= 16, "directed {variants}");
    eprintln!("vtp directed variants {variants}");
}

#[test]
fn file_cap_is_the_size_class() {
    {
        let at_cap = vec![b'x'; vtx::MAX_INPUT_BYTES];
        let err = parse_vtx(&at_cap, 0).unwrap_err();
        assert_eq!(err.message, "header must be cretula-text 1");
        assert_ne!(err.message, "file exceeds size limit");
    }
    let over = vec![b'x'; vtx::MAX_INPUT_BYTES + 1];
    check_vtx(&over, 1);
    let err = parse_vtx(&over, 1).unwrap_err();
    assert_eq!(err.line, 1);
    assert_eq!(err.message, "file exceeds size limit");
}

#[test]
fn record_id_cap_is_the_id_class() {
    let exact = record_text(vtx::MAX_ID_BYTES);
    let parsed = vtx::parse(&exact).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(vtx::write(&parsed).unwrap(), exact);
    assert_eq!(parsed.records[0].id().len(), vtx::MAX_ID_BYTES);
    let over = record_text(vtx::MAX_ID_BYTES + 1);
    let err = vtx::parse(&over).unwrap_err();
    assert_eq!(err.message, "record id is longer than 512 bytes");
}

#[test]
fn ref_cap_is_the_ref_class() {
    let exact = ref_text(vtx::MAX_ID_BYTES);
    let parsed = vtx::parse(&exact).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(vtx::write(&parsed).unwrap(), exact);
    let over = ref_text(vtx::MAX_ID_BYTES + 1);
    let err = vtx::parse(&over).unwrap_err();
    assert_eq!(err.message, "ref is longer than 512 bytes");
}

#[test]
fn string_cap_is_the_string_class() {
    let exact = string_text(vtx::MAX_STRING_BYTES);
    let parsed = vtx::parse(&exact).unwrap_or_else(|err| panic!("exact string: {err}"));
    assert_eq!(vtx::write(&parsed).unwrap(), exact);
    let over = string_text(vtx::MAX_STRING_BYTES + 1);
    let err = vtx::parse(&over).unwrap_err();
    assert_eq!(err.message, "string is longer than 4 MiB");
    let loose = vtx::parse_loose(&over).unwrap_err();
    assert_eq!(loose.message, "string is longer than 4 MiB");
}

#[test]
fn depth_cap_is_the_depth_class() {
    // `{}` adds one container past the path. 63 names stay at the cap.
    // 64 names are past it, and only the insert walk rejects that shape:
    // the path walk allows a path of length 64.
    let kept = nested_text(63);
    let parsed = vtx::parse_loose(&kept).unwrap_or_else(|err| panic!("depth 63: {err}"));
    assert_eq!(vtx::write(&parsed).unwrap(), kept);
    assert_dump(&parsed);
    let over = nested_text(64);
    let err = vtx::parse_loose(&over).unwrap_err();
    assert_eq!(err.message, "value is nested deeper than 64");
}

#[test]
fn vtp_id_cap_is_the_id_class() {
    let exact = vtp_id_text(vtx::MAX_ID_BYTES);
    let parsed = vtp::parse(&exact).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(vtp::write(&parsed).unwrap(), exact);
    let over = vtp_id_text(vtx::MAX_ID_BYTES + 1);
    let err = vtp::parse(&over).unwrap_err();
    assert_eq!(err.section, 1);
    assert_eq!(err.message, "record id is longer than 512 bytes");
}

#[test]
fn vtx_splitmix_corruption_is_bounded() {
    let samples = vtx_samples();
    let mut rng = SplitMix64::new(SEED_VTX);
    for round in 0..VTX_RANDOM {
        let pick = rng.next_below(samples.len() as u64) as usize;
        let mut buf = samples[pick].as_bytes().to_vec();
        mutate(&mut buf, round % 7, &mut rng, true);
        check_vtx(&buf, round);
        if round.is_multiple_of(10) {
            let loose = parse_vtx_loose(&buf, round);
            if let Ok(dump) = loose {
                assert_dump(&dump);
                if let Ok(written) = vtx::write(&dump) {
                    let again = vtx::parse(&written).unwrap_or_else(|err| panic!("round {round} {err}"));
                    assert_eq!(vtx::write(&again).unwrap(), written);
                }
            }
        }
    }
    eprintln!("vtx random variants {VTX_RANDOM}");
}

#[test]
fn vtp_splitmix_corruption_is_bounded() {
    let samples = vtp_samples();
    let mut rng = SplitMix64::new(SEED_VTP);
    for round in 0..VTP_RANDOM {
        let pick = rng.next_below(samples.len() as u64) as usize;
        let mut buf = samples[pick].as_bytes().to_vec();
        mutate(&mut buf, round % 7, &mut rng, false);
        check_vtp(&buf, round);
    }
    eprintln!("vtp random variants {VTP_RANDOM}");
}

fn vtx_samples() -> Vec<String> {
    vec![
        write_dump(vec![]),
        write_dump(vec![live(
            "scalars",
            vec![
                fld("title", 1, Value::Null),
                fld("on", 2, Value::Bool(true)),
                fld("off", 3, Value::Bool(false)),
                fld("n", 4, Value::Int(0)),
                fld("neg", 5, Value::Int(-1)),
                fld("wide", 6, Value::Int(i64::MIN)),
                fld("ratio", 7, Value::Num("1.50".to_owned())),
                fld("name", 8, Value::Str("來源".to_owned())),
                fld("blob", 9, Value::Bytes(vec![0, 1, 255])),
                fld("see", 10, Value::Ref("other".to_owned())),
                fld("tags", 11, Value::List(vec![])),
                fld("meta", 12, Value::Map(vec![])),
                fld("a.b", 13, Value::Str("x".to_owned())),
                fld("body", 14, Value::Str("one\ntwo".to_owned())),
            ],
        )]),
        write_dump(vec![live(
            "listed",
            vec![
                fld("kind", 1, Value::Str("note".to_owned())),
                fld(
                    "sources",
                    2,
                    Value::List(vec![
                        Value::Str("ie".to_owned()),
                        Value::Map(vec![
                            ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
                            ("url".to_owned(), Value::Str("https://example.org/a".to_owned())),
                        ]),
                    ]),
                ),
            ],
        )]),
        two_record_text(),
    ]
}

fn two_record_text() -> String {
    write_dump(vec![
        live("a", vec![fld("n", 1, Value::Int(1))]),
        masked_of("b", vec![fld("n", 2, Value::Int(2)), fld("kind", 3, Value::Str("note".to_owned()))]),
    ])
}

fn vtp_samples() -> Vec<String> {
    let insert = vtp::Section {
        line: 1,
        action: vtp::Action::Insert {
            id: "rec-a".to_owned(),
            value: Value::Map(vec![
                ("kind".to_owned(), Value::Str("note".to_owned())),
                ("n".to_owned(), Value::Int(1)),
                ("body".to_owned(), Value::Map(vec![("text".to_owned(), Value::Str("來源".to_owned()))])),
            ]),
        },
    };
    let patch = vtp::Section {
        line: 1,
        action: vtp::Action::Patch {
            id: "rec-b".to_owned(),
            ops: vec![
                vtp::PatchOp::Delete { path: "note".to_owned() },
                vtp::PatchOp::Assign {
                    path: "src[k=new-1]".to_owned(),
                    value: Value::Map(vec![]),
                },
                vtp::PatchOp::Assign {
                    path: "src[k=new-1].url".to_owned(),
                    value: Value::Str("https://example.org/a".to_owned()),
                },
            ],
        },
    };
    let replace = vtp::Section {
        line: 1,
        action: vtp::Action::Replace {
            id: "rec-c".to_owned(),
            why: "rewritten".to_owned(),
            value: Value::Map(vec![("kind".to_owned(), Value::Str("note".to_owned()))]),
        },
    };
    let delete = vtp::Section {
        line: 1,
        action: vtp::Action::Delete {
            id: "rec-d".to_owned(),
            reason: "duplicate".to_owned(),
        },
    };
    let claim = vtp::Section {
        line: 1,
        action: vtp::Action::Claim {
            kind: "audit".to_owned(),
            id: "rec-e".to_owned(),
            result: "pass".to_owned(),
        },
    };
    vec![
        write_proposal("main", "note", "g", vec![]),
        write_proposal("main", "note", "", vec![]),
        write_proposal("main", "b-20261127-03", "g-20261127-03", vec![insert, patch, replace, delete, claim]),
    ]
}

fn write_dump(records: Vec<vtx::Record>) -> String {
    vtx::write(&vtx::Dump {
        table: "item".to_owned(),
        scope: "demo".to_owned(),
        records,
    })
    .unwrap_or_else(|err| panic!("corpus: {err}"))
}

fn write_proposal(base: &str, instruction: &str, grant: &str, sections: Vec<vtp::Section>) -> String {
    vtp::write(&vtp::Proposal {
        base: base.to_owned(),
        instruction: instruction.to_owned(),
        grant: grant.to_owned(),
        sections,
    })
    .unwrap_or_else(|err| panic!("corpus: {err}"))
}

fn live(id: &str, fields: Vec<Field>) -> vtx::Record {
    vtx::Record::Live { id: id.to_owned(), fields }
}

fn masked_of(id: &str, fields: Vec<Field>) -> vtx::Record {
    let rec = record::Record {
        table: "item".to_owned(),
        id: id.to_owned(),
        fields,
    };
    let masked = rec.mask().unwrap_or_else(|err| panic!("mask: {err}"));
    vtx::Record::Masked {
        id: id.to_owned(),
        record_hash: masked.hash().to_hex(),
        leaves: masked
            .fields
            .into_iter()
            .map(|(name, hash)| vtx::Leaf { name, hash: hash.to_hex() })
            .collect(),
    }
}

fn fld(name: &str, n: u8, value: Value) -> Field {
    let mut nonce = [0u8; 16];
    nonce[15] = n;
    Field { name: name.to_owned(), nonce, value }
}

fn record_text(id_len: usize) -> String {
    let mut text = String::from("cretula-text 1 table=item scope=demo\n\nrecord ");
    text.extend(std::iter::repeat_n('a', id_len));
    text.push_str("\n@ n\n~ ");
    text.push_str(NONCE_HEX);
    text.push_str("\n= 1\n/ n\nend\n");
    text
}

fn ref_text(id_len: usize) -> String {
    let mut text = String::from("cretula-text 1 table=item scope=demo\n\nrecord a\n@ see\n~ ");
    text.push_str(NONCE_HEX);
    text.push_str("\n= &");
    text.extend(std::iter::repeat_n('a', id_len));
    text.push_str("\n/ see\nend\n");
    text
}

fn string_text(len: usize) -> String {
    let mut text = String::from("cretula-text 1 table=item scope=demo\n\nrecord a\n@ name\n~ ");
    text.push_str(NONCE_HEX);
    text.push_str("\n= \"");
    text.extend(std::iter::repeat_n('a', len));
    text.push_str("\"\n/ name\nend\n");
    text
}

fn nested_text(names: usize) -> String {
    let mut path = String::from("a");
    for _ in 1..names {
        path.push_str(".a");
    }
    let mut text = String::from("cretula-text 1 table=item scope=demo\n\nrecord a\n@ ");
    text.push_str(&path);
    text.push_str("\n~ ");
    text.push_str(NONCE_HEX);
    text.push_str("\n= {}\n/ ");
    text.push_str(&path);
    text.push_str("\nend\n");
    text
}

fn vtp_id_text(id_len: usize) -> String {
    let mut text = String::from("cretula-proposal 1 base=main instruction=note grant=g\n\ninsert ");
    text.extend(std::iter::repeat_n('a', id_len));
    text.push_str("\nend\n");
    text
}

fn edit_nonce(text: &str, shorten: bool) -> String {
    let mark = text.find("\n~ ").expect("nonce");
    let start = mark + 3;
    let end = text[start..].find('\n').expect("nonce end") + start;
    let mut out = text.to_owned();
    if shorten {
        out.remove(end - 1);
    } else {
        out.replace_range(end - 1..end, "A");
    }
    out
}

fn two_blocks(text: &str) -> (String, String, String) {
    let mut parts = text.split("\n\n");
    let header = parts.next().expect("header").to_owned();
    let first = parts.next().expect("first").to_owned();
    let second = parts.next().expect("second").to_owned();
    assert!(parts.next().is_none(), "expected two records");
    (header, first, second)
}

fn mutate(buf: &mut Vec<u8>, kind: u64, rng: &mut SplitMix64, vtx_shape: bool) {
    match kind {
        0 => truncate_buf(buf, rng),
        1 => flip_bits(buf, rng),
        2 => change_length_token(buf, rng),
        3 => insert_bytes(buf, rng),
        4 => duplicate_span(buf, rng),
        5 => {
            if vtx_shape {
                vtx_over(buf, rng);
            } else {
                vtp_over(buf, rng);
            }
        }
        _ => noncanonical(buf, rng),
    }
    if buf.len() > MUT_CAP {
        buf.truncate(MUT_CAP);
    }
}

fn truncate_buf(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    if buf.is_empty() {
        return;
    }
    buf.truncate(rng.next_below(buf.len() as u64) as usize);
}

fn flip_bits(buf: &mut [u8], rng: &mut SplitMix64) {
    if buf.is_empty() {
        return;
    }
    let flips = 1 + rng.next_below(3);
    for _ in 0..flips {
        let at = rng.next_below(buf.len() as u64) as usize;
        let bit = rng.next_below(8);
        buf[at] ^= 1 << bit;
    }
}

fn change_length_token(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    let mut runs = Vec::new();
    let mut index = 0;
    while index < buf.len() {
        if buf[index].is_ascii_digit() {
            let start = index;
            while index < buf.len() && buf[index].is_ascii_digit() {
                index += 1;
            }
            runs.push(start..index);
        } else {
            index += 1;
        }
    }
    if runs.is_empty() {
        insert_bytes(buf, rng);
        return;
    }
    let run = runs[rng.next_below(runs.len() as u64) as usize].clone();
    if rng.next_below(2) == 0 || run.len() == 1 {
        buf.insert(run.end, b'9');
    } else {
        buf.remove(run.start);
    }
}

fn insert_bytes(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    let count = 1 + rng.next_below(4);
    let at = if buf.is_empty() {
        0
    } else {
        rng.next_below(buf.len() as u64 + 1) as usize
    };
    for offset in 0..count {
        buf.insert(at + offset as usize, rng.next_u64() as u8);
    }
}

fn duplicate_span(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    let breaks: Vec<usize> = buf
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\n')
        .map(|(index, _)| index)
        .collect();
    if breaks.is_empty() {
        let extra = buf.clone();
        buf.extend(extra);
        return;
    }
    let end = breaks[rng.next_below(breaks.len() as u64) as usize] + 1;
    let start = breaks.iter().rev().find(|index| **index + 1 < end).map(|index| *index + 1).unwrap_or(0);
    let line = buf[start..end].to_vec();
    buf.splice(end..end, line);
}

fn noncanonical(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    match rng.next_below(4) {
        0 => {
            if let Some(at) = buf.iter().position(|byte| *byte == b'\n') {
                buf.insert(at, b'\r');
            } else {
                buf.extend_from_slice(b"\r\n");
            }
        }
        1 => {
            if let Some(at) = buf.iter().position(|byte| *byte == b'\n') {
                buf.insert(at, b' ');
            } else {
                buf.push(b' ');
            }
        }
        2 => {
            if let Some(at) = buf.iter().position(|byte| *byte == b'\n') {
                buf.insert(at + 1, b'\n');
            } else {
                buf.extend_from_slice(b"\n\n");
            }
        }
        _ => {
            if let Some(at) = buf.iter().position(|byte| *byte == b'a') {
                buf[at] = b'A';
            } else {
                buf.splice(0..0, *b"<<<<<<<\n");
            }
        }
    }
}

fn vtx_over(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    buf.clear();
    match rng.next_below(3) {
        0 => buf.extend(record_text(vtx::MAX_ID_BYTES + 1).into_bytes()),
        1 => buf.extend(ref_text(vtx::MAX_ID_BYTES + 1).into_bytes()),
        _ => buf.extend(nested_text(vtx::MAX_DEPTH + 1).into_bytes()),
    }
}

fn vtp_over(buf: &mut Vec<u8>, rng: &mut SplitMix64) {
    buf.clear();
    match rng.next_below(3) {
        0 => buf.extend(vtp_id_text(vtx::MAX_ID_BYTES + 1).into_bytes()),
        1 => {
            let mut text = String::from("cretula-proposal 1 base=main instruction=note grant=g\n\ndelete id-1 reason=");
            text.extend(std::iter::repeat_n('a', cretula::systables::MAX_REASON_CODE_LEN + 1));
            text.push_str("\nend\n");
            buf.extend(text.into_bytes());
        }
        _ => {
            let mut text = String::from("cretula-proposal 1 base=main instruction=note grant=g\n\ninsert id-1\n@ ");
            text.push_str(&nested_path(vtx::MAX_DEPTH + 1));
            text.push_str("\n= {}\n/ ");
            text.push_str(&nested_path(vtx::MAX_DEPTH + 1));
            text.push_str("\nend\n");
            buf.extend(text.into_bytes());
        }
    }
}

fn nested_path(names: usize) -> String {
    let mut path = String::from("a");
    for _ in 1..names {
        path.push_str(".a");
    }
    path
}

fn check_vtx(bytes: &[u8], round: u64) {
    let parsed = parse_vtx(bytes, round);
    if let Some(class) = vtx_early(bytes) {
        let Err(err) = parsed else {
            panic!("round {round} accepted an early fault");
        };
        assert_eq!(err.message, class.message, "round {round}");
        assert_eq!(err.line, class.line, "round {round} {}", err.message);
        return;
    }
    match parsed {
        Ok(dump) => {
            assert_dump(&dump);
            let written = vtx::write(&dump).unwrap_or_else(|err| panic!("round {round} write {err}"));
            assert_eq!(written.as_bytes(), bytes, "round {round}");
        }
        Err(err) => {
            assert!(err.line >= 1, "round {round}");
            assert!(vtx_message_ok(&err.message), "round {round} {err}");
        }
    }
}

fn check_vtp(bytes: &[u8], round: u64) {
    let parsed = parse_vtp(bytes, round);
    if let Some(class) = vtp_early(bytes) {
        let Err(err) = parsed else {
            panic!("round {round} accepted an early fault");
        };
        assert_eq!(err.message, class.message, "round {round}");
        assert_eq!(err.line, class.line, "round {round} {}", err.message);
        assert_eq!(err.section, 0, "round {round} {}", err.message);
        return;
    }
    match parsed {
        Ok(proposal) => {
            assert_proposal(&proposal);
            match vtp::write(&proposal) {
                Ok(written) => {
                    let again = vtp::parse(&written).unwrap_or_else(|err| panic!("round {round} {err}"));
                    assert_eq!(vtp::write(&again).unwrap_or_else(|err| panic!("round {round} {err}")), written);
                }
                Err(err) => assert!(vtp_message_ok(&err.message), "round {round} {err}"),
            }
        }
        Err(err) => {
            assert!(err.line >= 1, "round {round}");
            assert!(vtp_message_ok(&err.message), "round {round} section {} {err}", err.section);
        }
    }
}

fn parse_vtx(bytes: &[u8], round: u64) -> Result<vtx::Dump, vtx::Error> {
    match catch_unwind(|| black_box(vtx::parse_bytes(black_box(bytes)))) {
        Ok(result) => result,
        Err(payload) => panic!("vtx parse panicked at round {round}: {}", panic_text(&payload)),
    }
}

fn parse_vtx_loose(bytes: &[u8], round: u64) -> Result<vtx::Dump, vtx::Error> {
    match catch_unwind(|| black_box(vtx::parse_loose_bytes(black_box(bytes)))) {
        Ok(result) => result,
        Err(payload) => panic!("vtx loose parse panicked at round {round}: {}", panic_text(&payload)),
    }
}

fn parse_vtp(bytes: &[u8], round: u64) -> Result<vtp::Proposal, vtp::Error> {
    match catch_unwind(|| black_box(vtp::parse_bytes(black_box(bytes)))) {
        Ok(result) => result,
        Err(payload) => panic!("vtp parse panicked at round {round}: {}", panic_text(&payload)),
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<String>() {
        return text.clone();
    }
    if let Some(text) = payload.downcast_ref::<&str>() {
        return (*text).to_owned();
    }
    "non-string panic".to_owned()
}

fn vtx_early(bytes: &[u8]) -> Option<Class> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            return Some(Class { line: 1, message: "input is not utf-8" });
        }
    };
    prepare_early(text)
}

fn vtp_early(bytes: &[u8]) -> Option<Class> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            return Some(Class { line: 1, message: "input is not utf-8" });
        }
    };
    if !text.ends_with('\n') {
        let line = u32::try_from(text.bytes().filter(|byte| *byte == b'\n').count())
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        return Some(Class { line, message: "missing trailing newline" });
    }
    prepare_early(text)
}

fn prepare_early(text: &str) -> Option<Class> {
    if text.len() > vtx::MAX_INPUT_BYTES {
        return Some(Class { line: 1, message: "file exceeds size limit" });
    }
    if text.starts_with('\u{feff}') {
        return Some(Class {
            line: 1,
            message: "byte order mark is not allowed; check git autocrlf",
        });
    }
    for (index, raw) in text.split('\n').enumerate() {
        let line = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if raw.ends_with('\r') || raw.chars().any(|ch| ch == '\r') {
            return Some(Class {
                line,
                message: "carriage return is not allowed; check git autocrlf",
            });
        }
        if raw.chars().any(|ch| ch == '\t') {
            return Some(Class {
                line,
                message: "tab indentation is not allowed; check git autocrlf",
            });
        }
        if raw.chars().any(|ch| ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}') {
            return Some(Class { line, message: "control character is not allowed" });
        }
        if raw.ends_with(' ') {
            return Some(Class { line, message: "trailing whitespace" });
        }
        if raw.starts_with("<<<<<<<") || raw.starts_with(">>>>>>>") || raw.starts_with("=======") {
            return Some(Class { line, message: "conflict marker" });
        }
    }
    None
}

fn assert_dump(dump: &vtx::Dump) {
    assert!(name_ok(&dump.table), "table {}", dump.table);
    assert!(name_ok(&dump.scope), "scope {}", dump.scope);
    for record in &dump.records {
        assert_id(record.id());
        match record {
            vtx::Record::Live { fields, .. } => {
                for field in fields {
                    assert!(!field.name.is_empty());
                    walk_value(&field.value, 0);
                }
            }
            vtx::Record::Masked { record_hash, leaves, .. } => {
                assert_eq!(record_hash.len(), 64);
                assert!(record_hash.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
                for leaf in leaves {
                    assert!(!leaf.name.is_empty());
                    assert_eq!(leaf.hash.len(), 64);
                }
            }
        }
    }
}

fn assert_proposal(proposal: &vtp::Proposal) {
    assert!(branch_ok(&proposal.base), "base {}", proposal.base);
    assert!(name_ok(&proposal.instruction), "instruction {}", proposal.instruction);
    assert!(proposal.grant.is_empty() || name_ok(&proposal.grant));
    for section in &proposal.sections {
        assert!(section.line >= 1);
        match &section.action {
            vtp::Action::Insert { id, value } | vtp::Action::Replace { id, value, .. } => {
                assert_id(id);
                walk_value(value, 0);
            }
            vtp::Action::Patch { id, ops } => {
                assert_id(id);
                for op in ops {
                    match op {
                        vtp::PatchOp::Assign { path, value } => {
                            assert!(!path.is_empty());
                            walk_value(value, 0);
                        }
                        vtp::PatchOp::Delete { path } => assert!(!path.is_empty()),
                    }
                }
            }
            vtp::Action::Delete { id, reason } => {
                assert_id(id);
                assert!(reason_ok(reason), "reason {reason}");
            }
            vtp::Action::Claim { kind, id, result } => {
                assert!(name_ok(kind));
                assert_id(id);
                assert!(name_ok(result));
            }
        }
    }
}

fn walk_value(value: &Value, depth: usize) {
    match value {
        Value::Str(text) => assert!(text.len() <= vtx::MAX_STRING_BYTES, "string {}", text.len()),
        Value::Ref(id) => {
            assert!(id.len() <= vtx::MAX_ID_BYTES, "ref {}", id.len());
            assert!(!id.chars().any(|ch| ch.is_whitespace() || ch.is_control()));
        }
        Value::List(items) => {
            let next = depth + 1;
            assert!(next <= vtx::MAX_DEPTH, "depth {next}");
            for item in items {
                walk_value(item, next);
            }
        }
        Value::Map(pairs) => {
            let next = depth + 1;
            assert!(next <= vtx::MAX_DEPTH, "depth {next}");
            for (_, child) in pairs {
                walk_value(child, next);
            }
        }
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::Num(_) | Value::Bytes(_) => {}
    }
}

fn assert_id(id: &str) {
    assert!(!id.is_empty());
    assert!(id.len() <= vtx::MAX_ID_BYTES, "id {}", id.len());
    assert!(!id.chars().any(|ch| ch.is_whitespace() || ch.is_control()));
}

fn name_ok(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn branch_ok(text: &str) -> bool {
    if text.is_empty() || text.starts_with('/') || text.starts_with('.') {
        return false;
    }
    if text.ends_with('/') || text.ends_with(".lock") {
        return false;
    }
    if text.contains("..") || text.contains("//") {
        return false;
    }
    text.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-'))
}

fn reason_ok(text: &str) -> bool {
    text.len() <= cretula::systables::MAX_REASON_CODE_LEN
        && text.split('-').all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
}

fn vtx_message_ok(message: &str) -> bool {
    matches!(
        message,
        "input is not canonical"
            | "input is not utf-8"
            | "table or scope is not a name"
            | "duplicate record id"
            | "record hash must be 64 hex digits"
            | "leaf hash must be 64 hex digits"
            | "duplicate leaf name"
            | "file exceeds size limit"
            | "byte order mark is not allowed; check git autocrlf"
            | "carriage return is not allowed; check git autocrlf"
            | "tab indentation is not allowed; check git autocrlf"
            | "control character is not allowed"
            | "trailing whitespace"
            | "conflict marker"
            | "missing header"
            | "extra blank line"
            | "missing blank line"
            | "record id out of order"
            | "header must be cretula-text 1"
            | "header is missing scope"
            | "expected record or masked"
            | "record is missing end"
            | "nonce is not on the first block"
            | "expected field or end"
            | "field path is empty"
            | "field path must start with a name"
            | "missing nonce"
            | "a field has two nonce lines"
            | "field is missing its end line"
            | "expected field end"
            | "field end path does not match"
            | "masked record is missing a hash"
            | "record hash must start with v1:"
            | "masked record is missing end"
            | "expected leaf or end"
            | "leaf is missing a hash"
            | "unexpected blank line"
            | "expected value"
            | "malformed multiline line"
            | "multiline value is not closed"
            | "string is longer than 4 MiB"
            | "num is not a json number"
            | "invalid base64"
            | "integer is outside i64"
            | "invalid value"
            | "expected a quoted string"
            | "trailing junk after string"
            | "unterminated string"
            | "unknown escape"
            | "escape is not a unicode scalar"
            | "value is nested deeper than 64"
            | "invalid field path"
            | "invalid element key"
            | "nonce must be 32 lowercase hex digits"
            | "leaf name must be a top-level field"
            | "record hash does not match"
            | "record id is empty"
            | "record id is longer than 512 bytes"
            | "record id contains whitespace"
            | "ref is longer than 512 bytes"
            | "ref contains whitespace"
            | "nested list cannot be anchored"
            | "element field has no start"
            | "duplicate field"
            | "map element is missing an element key"
            | "element start must be {}"
            | "duplicate element key"
            | "path conflicts with an existing value"
            | "element body is not a list"
            | "element body is not a map"
            | "element key is not a field"
            | "record value must be a map"
            | "element key must be a string"
            | "multiline string has no path"
            | "value is not a scalar"
    ) || record_layer_message(message)
}

fn vtp_message_ok(message: &str) -> bool {
    vtx_message_ok(message)
        || matches!(
            message,
            "missing trailing newline"
                | "header name is invalid"
                | "insert: the base already has this record"
                | "replace needs the base version of the record"
                | "patch needs the base version of the record"
                | "base version is another record"
                | "header must be cretula-proposal 1"
                | "header is missing instruction"
                | "base is invalid"
                | "replace is missing why"
                | "delete is missing reason"
                | "reason is not a reason code"
                | "claim is missing a record id"
                | "claim kind is not a name"
                | "claim is missing result"
                | "result is not a name"
                | "expected an action"
                | "section is missing end"
                | "only a patch may delete a field"
                | "duplicate placeholder key"
                | "expected end"
        )
}

fn record_layer_message(message: &str) -> bool {
    message.starts_with("invalid:")
        || message.starts_with("corrupt")
        || message.starts_with("i/o error:")
        || message.contains("exceeds")
}
