// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of proof bytes, slice bytes, and the text form.
//!
//! Seeds are fixed [`SplitMix64`] streams. A legal proof or slice encodes,
//! decodes, and (for a proof) renders text to the same bytes it started
//! from. Hostile inputs are truncated, bit-flipped, given a different
//! length field, inserted into, duplicated, pushed over a limit, or made
//! non-canonical. Each one must return, stay inside the error class the
//! decoder already uses, and respect the published caps. The fuzzer's own
//! samples stay under those caps; only the limit tests cross one.

#![cfg(feature = "build")]
#![forbid(unsafe_code)]

use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::error::Error;
use cretula::hashing::{self, node_hash};
use cretula::prolly::{self, Node};
use cretula::proof::{
    self, Anchor, FieldPart, FieldPath, Proof, RecordPart, Slice, SliceChild, SliceNode, SliceTable, Tree,
    verify_proof, verify_proof_bytes, verify_proof_text, verify_slice,
};
use cretula::rand::SplitMix64;
use cretula::varint;
use cretula::Hash;

/// Bytes the random loops are allowed to build. Below [`proof::MAX_PROOF_LEN`].
const SAMPLE_CAP: usize = 4 * 1024;
/// Text the random loops are allowed to build. Below the text cap.
const TEXT_CAP: usize = 8 * 1024;
/// Fields a generated record may have. Below [`proof::MAX_FIELDS`].
const FIELD_BUDGET: u64 = 8;
const BYTE_VARIANTS: u64 = 100_000;
const TEXT_VARIANTS: u64 = 20_000;
const SEED_CORPUS: u64 = 0xF220_C0A1;
const SEED_BYTES: u64 = 0xF220_7E51;
const SEED_TEXT: u64 = 0xF220_7E71;

const _: () = assert!(SAMPLE_CAP < proof::MAX_PROOF_LEN);
const _: () = assert!(TEXT_CAP < proof::MAX_PROOF_LEN * 2);
const _: () = assert!(FIELD_BUDGET <= proof::MAX_FIELDS);
const _: () = assert!(proof::MAX_SLICE_LEN >= proof::MAX_PROOF_LEN);
const _: () = assert!(BYTE_VARIANTS + TEXT_VARIANTS >= 100_000);

struct Corpus {
    proof_bytes: Vec<Vec<u8>>,
    proof_text: Vec<String>,
    slice_bytes: Vec<Vec<u8>>,
}

fn corpus() -> &'static Corpus {
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(build_corpus)
}

fn split_point(n: u64) -> u64 {
    if n <= 2 {
        return 1;
    }
    1u64 << (63 - (n - 1).leading_zeros())
}

/// Sibling hashes from the leaf up, for an RFC 6962 audit path.
fn siblings_of(leaves: &[Hash], index: usize) -> Vec<Hash> {
    fn walk(leaves: &[Hash], index: usize, out: &mut Vec<Hash>) {
        let n = leaves.len();
        if n <= 1 {
            return;
        }
        let k = split_point(n as u64) as usize;
        if index < k {
            walk(&leaves[..k], index, out);
            out.push(hashing::merkle_root(&leaves[k..]));
        } else {
            walk(&leaves[k..], index - k, out);
            out.push(hashing::merkle_root(&leaves[..k]));
        }
    }
    let mut out = Vec::new();
    walk(leaves, index, &mut out);
    out
}

fn node_bytes(height: u8, entries: &[(&[u8], Hash)]) -> Vec<u8> {
    Node {
        height,
        entries: entries.iter().map(|(k, h)| (k.to_vec(), *h)).collect(),
    }
    .encode()
    .expect("node")
}

fn rand_hash(rng: &mut SplitMix64) -> Hash {
    let mut raw = [0u8; 32];
    for byte in &mut raw {
        *byte = rng.next_u64() as u8;
    }
    raw[0] |= 1;
    let hash = Hash(raw);
    if hash == prolly::empty_root() { Hash([1; 32]) } else { hash }
}

fn rand_nonce(rng: &mut SplitMix64) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    for byte in &mut nonce {
        *byte = rng.next_u64() as u8;
    }
    nonce
}

fn rand_label(rng: &mut SplitMix64, min: usize, max: usize) -> String {
    let n = min + rng.next_below((max - min + 1) as u64) as usize;
    (0..n).map(|_| char::from(b'a' + rng.next_below(26) as u8)).collect()
}

fn open_part(name: &str, nonce: [u8; 16], value: &Value) -> FieldPart {
    FieldPart::Open {
        name: name.to_owned(),
        nonce,
        ce: ce::encode(value).expect("ce"),
    }
}

fn sealed_part(name: &str, nonce: &[u8; 16], value: &Value) -> FieldPart {
    let ce = ce::encode(value).expect("ce");
    FieldPart::Sealed {
        name: name.to_owned(),
        commit: hashing::vcommit(nonce, &ce),
    }
}

fn prove(table: &str, id: &str, record: Hash, record_part: RecordPart, others: &[(String, Hash)], deep: bool) -> Proof {
    assert!(id.len() <= 512 && table.len() <= 128);
    assert!(!deep || id.as_bytes() > b"0");
    let (nodes, table_root) = if deep {
        let leaf = node_bytes(0, &[(id.as_bytes(), record)]);
        let leaf_hash = node_hash(&leaf);
        let root = node_bytes(1, &[(b"0", Hash([7; 32])), (id.as_bytes(), leaf_hash)]);
        let root_hash = node_hash(&root);
        (vec![root, leaf], root_hash)
    } else {
        let leaf = node_bytes(0, &[(id.as_bytes(), record)]);
        let root_hash = node_hash(&leaf);
        (vec![leaf], root_hash)
    };
    let mut others = others.to_vec();
    others.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    others.retain(|pair| pair.0 != table && pair.1 != prolly::empty_root());
    let mut pairs: Vec<(&str, Hash)> = others.iter().map(|(name, hash)| (name.as_str(), *hash)).collect();
    pairs.push((table, table_root));
    let root = hashing::db_root(&pairs).expect("db root");
    Proof {
        root,
        anchor: Anchor::Db,
        table: table.to_owned(),
        id: id.to_owned(),
        tables: others,
        nodes,
        record: record_part,
    }
}

fn anchor_state_db(mut proof: Proof, levels: Vec<(u8, Hash)>) -> Proof {
    let db = proof.root;
    proof.root = State { db_root: db, level_roots: levels.clone() }.hash().expect("state");
    proof.anchor = Anchor::State { tree: Tree::Db, db_root: None, levels };
    proof
}

fn anchor_state_level(mut proof: Proof, level: u8, db_root: Hash, extra: Vec<(u8, Hash)>) -> Proof {
    let rebuilt = proof.root;
    let mut all = extra.clone();
    all.push((level, rebuilt));
    all.sort_by_key(|(value, _)| *value);
    proof.root = State { db_root, level_roots: all }.hash().expect("state");
    proof.anchor = Anchor::State {
        tree: Tree::Level(level),
        db_root: Some(db_root),
        levels: extra,
    };
    proof
}

fn paths_of(table: &str, id: &str, parts: Vec<FieldPart>, open: &[usize], others: &[(String, Hash)], deep: bool) -> Proof {
    let leaves: Vec<Hash> = parts.iter().map(|part| hashing::field_leaf(part.name(), &part.commit())).collect();
    let record = proof::record_hash_of(table, id, &parts).expect("record");
    let mut fields = Vec::new();
    for &index in open {
        let FieldPart::Open { name, nonce, ce } = &parts[index] else {
            panic!("a path opens a sealed field");
        };
        fields.push(FieldPath {
            index: index as u64,
            name: name.clone(),
            nonce: *nonce,
            ce: ce.clone(),
            siblings: siblings_of(&leaves, index),
        });
    }
    prove(
        table,
        id,
        record,
        RecordPart::Paths { count: parts.len() as u64, fields },
        others,
        deep,
    )
}

fn assert_tampered(err: &Error) {
    match err {
        Error::Tampered { what } => assert!(!what.is_empty(), "empty tamper reason"),
        other => panic!("expected Tampered, got {} ({other})", other.code()),
    }
}

fn assert_tampered_what(err: &Error, what: &str) {
    match err {
        Error::Tampered { what: got } => assert_eq!(*got, what, "{err}"),
        other => panic!("expected Tampered {what}, got {} ({other})", other.code()),
    }
}

fn assert_parse(err: &Error) {
    match err {
        Error::Parse { file: None, line, msg } => {
            assert!(*line >= 1, "parse line is 0");
            assert!(!msg.is_empty(), "empty parse message");
        }
        other => panic!("expected Parse, got {} ({other})", other.code()),
    }
}

fn assert_limit(err: &Error, what: &str, max: u64) {
    match err {
        Error::Limit { what: got, max: found } => {
            assert_eq!(*got, what);
            assert_eq!(*found, max);
        }
        other => panic!("expected Limit {what}, got {} ({other})", other.code()),
    }
}

fn anchor_tree(anchor: &Anchor) -> Tree {
    match anchor {
        Anchor::Db => Tree::Db,
        Anchor::State { tree, .. } => *tree,
    }
}

fn assert_legal_proof(proof: &Proof) {
    assert!(proof.nodes.len() <= usize::from(prolly::MAX_HEIGHT) + 1);
    let bytes = proof.encode().expect("encode");
    assert!(bytes.len() <= SAMPLE_CAP, "legal proof is {} bytes", bytes.len());
    assert!(bytes.len() <= proof::MAX_PROOF_LEN);
    let back = Proof::decode(&bytes).expect("decode");
    assert_eq!(back, *proof);
    assert_eq!(back.encode().expect("re-encode"), bytes);
    let text = proof.to_text().expect("text");
    assert!(text.ends_with("end\n"));
    assert!(text.len() <= TEXT_CAP, "legal text is {} bytes", text.len());
    assert!(text.len() <= proof::MAX_PROOF_LEN * 2);
    assert_eq!(Proof::from_text(&text).expect("from_text").to_text().expect("to_text"), text);
    assert_eq!(Proof::from_text(&text).expect("from_text").encode().expect("encode"), bytes);
    let verified = verify_proof(proof, &proof.root).expect("verify");
    verified.check(anchor_tree(&proof.anchor), &proof.table, &proof.id, Some(&verified.record_hash)).expect("check");
    assert_eq!(verify_proof_bytes(&bytes, &proof.root).expect("bytes"), verified);
    assert_eq!(verify_proof_text(&text, &proof.root).expect("text verify"), verified);
    match &proof.record {
        RecordPart::Hash(hash) => {
            assert_eq!(verified.record_hash, *hash);
            assert_eq!(verified.count, None);
            assert!(verified.fields.is_empty());
        }
        RecordPart::Fields(parts) => {
            assert!(parts.len() as u64 <= FIELD_BUDGET || parts.len() as u64 <= proof::MAX_FIELDS);
            assert_eq!(verified.count, Some(parts.len() as u64));
            assert_eq!(verified.fields, *parts);
        }
        RecordPart::Paths { count, fields } => {
            assert!(*count <= proof::MAX_FIELDS);
            assert_eq!(verified.count, Some(*count));
            assert_eq!(verified.fields.len(), fields.len());
            for (got, field) in verified.fields.iter().zip(fields) {
                assert_eq!(got.name(), field.name);
                match got {
                    FieldPart::Open { nonce, ce, .. } => {
                        assert_eq!(nonce, &field.nonce);
                        assert_eq!(ce, &field.ce);
                    }
                    FieldPart::Sealed { .. } => panic!("opened path came back sealed"),
                }
            }
        }
    }
    let wrong = Hash(proof.root.0.map(|byte| byte ^ 0xff));
    assert_ne!(wrong, proof.root);
    assert_tampered_what(&verify_proof(proof, &wrong).expect_err("wrong root"), "proof is for another root");
}

fn assert_legal_slice(slice: &Slice) {
    let bytes = slice.encode().expect("encode");
    assert!(bytes.len() <= SAMPLE_CAP);
    assert!(bytes.len() <= proof::MAX_SLICE_LEN);
    let back = Slice::decode(&bytes).expect("decode");
    assert_eq!(back, *slice);
    assert_eq!(back.encode().expect("re-encode"), bytes);
    let contents = verify_slice(slice, &slice.root).expect("verify");
    assert_eq!(contents.root, slice.root);
    assert_eq!(contents.tree, anchor_tree(&slice.anchor));
    let wrong = Hash(slice.root.0.map(|byte| byte ^ 0xff));
    assert_tampered_what(&verify_slice(slice, &wrong).expect_err("wrong root"), "slice is for another root");
}

fn fixed_proofs() -> Vec<Proof> {
    let none: &[(String, Hash)] = &[];
    let alpha = Hash([8; 32]);
    let omega = Hash([9; 32]);
    assert_ne!(alpha, prolly::empty_root());
    let hash = Hash([11; 32]);
    let one = open_part("body", [1; 16], &Value::Str("hi".into()));
    let two_open = open_part("body", [1; 16], &Value::Int(7));
    let two_seal = sealed_part("title", &[2; 16], &Value::Bool(true));
    let three: Vec<FieldPart> = (0..3)
        .map(|i| open_part(&format!("f{i}"), [i as u8; 16], &Value::Int(i as i64)))
        .collect();
    let spaced = open_part("n\n", [3; 16], &Value::Null);
    let mut proofs = vec![
        prove("notes", "m1", hash, RecordPart::Hash(hash), none, false),
        prove("a b", "x\\y", hash, RecordPart::Hash(hash), none, false),
        prove("notes", "m1", proof::record_hash_of("notes", "m1", &[]).unwrap(), RecordPart::Fields(vec![]), none, false),
        {
            let parts = vec![one.clone()];
            let record = proof::record_hash_of("notes", "m1", &parts).unwrap();
            prove("notes", "m1", record, RecordPart::Fields(parts), none, false)
        },
        {
            let parts = vec![two_open.clone(), two_seal.clone()];
            let record = proof::record_hash_of("notes", "m2", &parts).unwrap();
            prove("notes", "m2", record, RecordPart::Fields(parts), none, false)
        },
        {
            let record = proof::record_hash_of("notes", "m3", &three).unwrap();
            prove("notes", "m3", record, RecordPart::Fields(three.clone()), none, false)
        },
        paths_of("notes", "m1", vec![one], &[0], none, false),
        paths_of("notes", "m3", three.clone(), &[0, 1, 2], none, false),
        paths_of("notes", "m3", three, &[1], none, false),
        prove(
            "notes",
            "m1",
            hash,
            RecordPart::Hash(hash),
            &[("aaa".into(), alpha), ("zzz".into(), omega)],
            false,
        ),
        prove("notes", "m9", hash, RecordPart::Hash(hash), none, true),
        {
            let parts = vec![spaced];
            let record = proof::record_hash_of("notes", "資料", &parts).unwrap();
            prove("notes", "資料", record, RecordPart::Fields(parts), none, false)
        },
    ];
    let db = proofs[0].clone();
    proofs.push(anchor_state_db(db, vec![(1, Hash([2; 32])), (4, Hash([3; 32]))]));
    let level = proofs[1].clone();
    proofs.push(anchor_state_level(level, 2, Hash([4; 32]), vec![(0, Hash([5; 32])), (6, Hash([6; 32]))]));
    proofs
}

fn random_parts(rng: &mut SplitMix64, n: usize, allow_sealed: bool) -> Vec<FieldPart> {
    (0..n)
        .map(|i| {
            let name = format!("f{i}");
            let nonce = rand_nonce(rng);
            let value = match rng.next_below(4) {
                0 => Value::Null,
                1 => Value::Bool(rng.next_below(2) == 0),
                2 => Value::Int(rng.next_u64() as i64),
                _ => Value::Str(rand_label(rng, 0, 6)),
            };
            if allow_sealed && i > 0 && rng.next_below(3) == 0 {
                sealed_part(&name, &nonce, &value)
            } else {
                open_part(&name, nonce, &value)
            }
        })
        .collect()
}

fn random_proof(rng: &mut SplitMix64) -> Proof {
    let table = rand_label(rng, 1, 8);
    let id = format!("m{}", rand_label(rng, 1, 4));
    let others = if rng.next_below(2) == 0 {
        vec![]
    } else {
        let mut name = rand_label(rng, 1, 6);
        if name == table {
            name.push('x');
        }
        vec![(name, rand_hash(rng))]
    };
    let deep = rng.next_below(4) == 0;
    let proof = match rng.next_below(3) {
        0 => {
            let hash = rand_hash(rng);
            prove(&table, &id, hash, RecordPart::Hash(hash), &others, deep)
        }
        1 => {
            let count = 1 + rng.next_below(FIELD_BUDGET) as usize;
            let parts = random_parts(rng, count, true);
            let record = proof::record_hash_of(&table, &id, &parts).expect("record");
            prove(&table, &id, record, RecordPart::Fields(parts), &others, deep)
        }
        _ => {
            let n = 1 + rng.next_below(3) as usize;
            let parts = random_parts(rng, n, false);
            let open: Vec<usize> = if rng.next_below(2) == 0 { (0..n).collect() } else { vec![n - 1] };
            paths_of(&table, &id, parts, &open, &others, deep)
        }
    };
    match rng.next_below(3) {
        0 => proof,
        1 => anchor_state_db(proof, vec![(1, rand_hash(rng)), (4, rand_hash(rng))]),
        _ => anchor_state_level(proof, 2, rand_hash(rng), vec![(0, rand_hash(rng)), (6, rand_hash(rng))]),
    }
}

fn kept_slice(parts: Vec<FieldPart>, cut_fields: Vec<String>) -> Slice {
    let table = "notes";
    let id = "m1";
    let record = proof::record_hash_of(table, id, &parts).expect("record");
    let bytes = node_bytes(0, &[(id.as_bytes(), record)]);
    let table_root = node_hash(&bytes);
    let root = hashing::db_root(&[(table, table_root)]).expect("db");
    Slice {
        root,
        anchor: Anchor::Db,
        tables: vec![SliceTable::Kept {
            name: table.into(),
            cut_prefixes: vec![],
            cut_fields,
            tree: SliceNode { bytes, children: vec![SliceChild::Record(parts)] },
        }],
    }
}

fn fixed_slices() -> Vec<Slice> {
    let open = open_part("body", [1; 16], &Value::Str("hi".into()));
    let sealed = sealed_part("secret", &[9; 16], &Value::Str("no".into()));
    let cut_record = {
        let bytes = node_bytes(0, &[(b"m1", Hash([5; 32]))]);
        let table_root = node_hash(&bytes);
        let root = hashing::db_root(&[("notes", table_root)]).expect("db");
        Slice {
            root,
            anchor: Anchor::Db,
            tables: vec![SliceTable::Kept {
                name: "notes".into(),
                cut_prefixes: vec!["m".into()],
                cut_fields: vec![],
                tree: SliceNode { bytes, children: vec![SliceChild::Cut] },
            }],
        }
    };
    let whole = {
        let alpha = Hash([8; 32]);
        let omega = Hash([9; 32]);
        let root = hashing::db_root(&[("aaa", alpha), ("zzz", omega)]).expect("db");
        Slice {
            root,
            anchor: Anchor::Db,
            tables: vec![
                SliceTable::Cut { name: "aaa".into(), root: alpha },
                SliceTable::Cut { name: "zzz".into(), root: omega },
            ],
        }
    };
    let mut slices = vec![
        kept_slice(vec![open.clone()], vec![]),
        kept_slice(vec![open, sealed], vec!["secret".into()]),
        cut_record,
        whole,
    ];
    let anchored = anchor_slice(slices[0].clone());
    slices.push(anchored);
    slices
}

fn anchor_slice(mut slice: Slice) -> Slice {
    let db = slice.root;
    let levels = vec![(1, Hash([2; 32])), (4, Hash([3; 32]))];
    slice.root = State { db_root: db, level_roots: levels.clone() }.hash().expect("state");
    slice.anchor = Anchor::State { tree: Tree::Db, db_root: None, levels };
    slice
}

fn build_corpus() -> Corpus {
    let mut proofs = fixed_proofs();
    let mut rng = SplitMix64::new(SEED_CORPUS);
    for _ in 0..32 {
        proofs.push(random_proof(&mut rng));
    }
    for proof in &proofs {
        assert_legal_proof(proof);
    }
    let slices = fixed_slices();
    for slice in &slices {
        assert_legal_slice(slice);
    }
    Corpus {
        proof_bytes: proofs.iter().map(|proof| proof.encode().expect("encode")).collect(),
        proof_text: proofs.iter().map(|proof| proof.to_text().expect("text")).collect(),
        slice_bytes: slices.iter().map(|slice| slice.encode().expect("encode")).collect(),
    }
}

fn class_bytes(err: &Error) {
    match err {
        Error::Tampered { what } => assert!(!what.is_empty()),
        Error::Unsupported { .. } => {}
        Error::Limit { .. } => panic!("limit fired on a sample inside the cap ({err})"),
        other => panic!("byte error class {} ({other})", other.code()),
    }
}

fn exercise_bytes(sample: &[u8]) {
    assert!(sample.len() <= SAMPLE_CAP);
    assert!(sample.len() <= proof::MAX_PROOF_LEN);
    assert!(sample.len() <= proof::MAX_SLICE_LEN);
    let sample = black_box(sample);
    match Proof::decode(sample) {
        Ok(proof) => {
            let again = proof.encode().unwrap_or_else(|err| panic!("encode after decode: {err}"));
            assert_eq!(again, sample, "proof decode/encode changed bytes");
            match verify_proof(&proof, &proof.root) {
                Ok(verified) => {
                    assert_eq!(verified.root, proof.root);
                    assert_eq!(verify_proof_bytes(sample, &proof.root).expect("verify bytes"), verified);
                }
                Err(err) => {
                    assert_tampered(&err);
                    assert_tampered(&verify_proof_bytes(sample, &proof.root).expect_err("verify bytes"));
                }
            }
            if proof.root != Hash::ZERO {
                assert_tampered_what(
                    &verify_proof(&proof, &Hash::ZERO).expect_err("zero root"),
                    "proof is for another root",
                );
            }
        }
        Err(err) => {
            class_bytes(&err);
            class_bytes(&verify_proof_bytes(sample, &Hash::ZERO).expect_err("verify bytes"));
        }
    }
    match Slice::decode(sample) {
        Ok(slice) => {
            let again = slice.encode().unwrap_or_else(|err| panic!("slice encode after decode: {err}"));
            assert_eq!(again, sample, "slice decode/encode changed bytes");
            match verify_slice(&slice, &slice.root) {
                Ok(contents) => assert_eq!(contents.root, slice.root),
                Err(err) => assert_tampered(&err),
            }
        }
        Err(err) => class_bytes(&err),
    }
    let _ = black_box(sample.len());
}

fn exercise_text(text: &str) {
    assert!(text.len() <= TEXT_CAP);
    assert!(text.len() <= proof::MAX_PROOF_LEN * 2);
    let text = black_box(text);
    match Proof::from_text(text) {
        Ok(proof) => {
            let again = proof.to_text().unwrap_or_else(|err| panic!("to_text after from_text: {err}"));
            assert_eq!(again, text, "text round-trip changed bytes");
            let bytes = proof.encode().unwrap_or_else(|err| panic!("encode: {err}"));
            assert_eq!(Proof::decode(&bytes).expect("decode").encode().expect("encode"), bytes);
            match verify_proof(&proof, &proof.root) {
                Ok(verified) => assert_eq!(verify_proof_text(text, &proof.root).expect("verify text"), verified),
                Err(err) => {
                    assert_tampered(&err);
                    assert_tampered(&verify_proof_text(text, &proof.root).expect_err("verify text"));
                }
            }
        }
        Err(err) => {
            match &err {
                Error::Parse { msg, .. } => {
                    assert_ne!(msg, "proof text is too long", "text cap fired inside the fuzzer budget");
                }
                Error::Unsupported { .. } => {}
                other => panic!("text error class {} ({other})", other.code()),
            }
            let verify_err = verify_proof_text(text, &Hash::ZERO).expect_err("verify text");
            assert_eq!(verify_err.code(), err.code());
        }
    }
}

fn run_checked(round: u64, body: impl FnOnce()) {
    let result = catch_unwind(AssertUnwindSafe(body));
    if let Err(payload) = result {
        let msg = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("non-string panic");
        panic!("round {round} panicked: {msg}");
    }
}

fn cap_bytes(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() > SAMPLE_CAP {
        bytes.truncate(SAMPLE_CAP);
    }
    bytes
}

fn splice_varint(buf: &mut Vec<u8>, at: usize, value: u64) {
    if buf.is_empty() {
        varint::encode_u64(value, buf);
        return;
    }
    let at = at % buf.len();
    let mut end = at + 1;
    if buf[at] & 0x80 != 0 {
        while end < buf.len() && end < at + 10 && buf[end - 1] & 0x80 != 0 {
            end += 1;
        }
    }
    let mut encoded = Vec::new();
    varint::encode_u64(value, &mut encoded);
    buf.splice(at..end, encoded);
}

fn mutate_bytes(base: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = base.to_vec();
    let mode = rng.next_below(8);
    match mode {
        0 => {
            let keep = rng.next_below(buf.len() as u64 + 1) as usize;
            buf.truncate(keep);
        }
        1 => {
            if !buf.is_empty() {
                let flips = 1 + rng.next_below(3);
                for _ in 0..flips {
                    let at = rng.next_below(buf.len() as u64) as usize;
                    buf[at] ^= 1 << rng.next_below(8);
                }
            }
        }
        2 => {
            let at = rng.next_below(buf.len().max(1) as u64) as usize;
            let value = match rng.next_below(5) {
                0 => 0,
                1 => 1,
                2 => proof::MAX_FIELDS + 1,
                3 => prolly::MAX_NODE_ENTRIES as u64 + 1,
                _ => 1 << 20,
            };
            splice_varint(&mut buf, at, value);
        }
        3 => {
            let at = rng.next_below(buf.len() as u64 + 1) as usize;
            let n = 1 + rng.next_below(4) as usize;
            let extra: Vec<u8> = (0..n).map(|_| rng.next_u64() as u8).collect();
            buf.splice(at..at, extra);
        }
        4 => {
            if !buf.is_empty() {
                let (start, len) = if rng.next_below(4) == 0 {
                    (0, buf.len())
                } else {
                    let start = rng.next_below(buf.len() as u64) as usize;
                    let len = 1 + rng.next_below((buf.len() - start) as u64) as usize;
                    (start, len)
                };
                let copy = buf[start..start + len].to_vec();
                let at = rng.next_below(buf.len() as u64 + 1) as usize;
                buf.splice(at..at, copy);
            }
        }
        5 => {
            let at = rng.next_below(buf.len().max(1) as u64) as usize;
            let value = if rng.next_below(2) == 0 { proof::MAX_FIELDS + 1 } else { u64::MAX };
            splice_varint(&mut buf, at, value);
        }
        6 => {
            let at = rng.next_below(buf.len() as u64 + 1) as usize;
            buf.splice(at..at, [0x80, 0x00]);
        }
        _ => {
            let n = rng.next_below(49) as usize;
            buf = (0..n).map(|_| rng.next_u64() as u8).collect();
        }
    }
    cap_bytes(buf)
}

fn cap_text(text: String) -> String {
    if text.len() <= TEXT_CAP {
        return text;
    }
    let mut end = TEXT_CAP;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn mutate_text(base: &str, rng: &mut SplitMix64) -> String {
    let mode = rng.next_below(8);
    let text = match mode {
        0 => {
            let keep = rng.next_below(base.chars().count() as u64 + 1) as usize;
            base.chars().take(keep).collect()
        }
        1 => {
            let mut bytes = base.as_bytes().to_vec();
            if !bytes.is_empty() {
                let at = rng.next_below(bytes.len() as u64) as usize;
                let bit = 1 << rng.next_below(7);
                bytes[at] ^= bit;
                if bytes[at] == 0 {
                    bytes[at] = b'A';
                }
            }
            String::from_utf8(bytes).unwrap_or_else(|_| base.chars().take(8).collect())
        }
        2 => {
            let mut lines: Vec<String> = base.split('\n').map(str::to_owned).collect();
            if let Some(line) = lines.iter_mut().find(|line| line.starts_with("open ")) {
                let n = match rng.next_below(4) {
                    0 => 0,
                    1 => proof::MAX_FIELDS + 1,
                    2 => 1 << 20,
                    _ => rng.next_below(30),
                };
                *line = format!("open {n}");
            }
            lines.join("\n")
        }
        3 => {
            let mut lines: Vec<&str> = base.split('\n').collect();
            let at = rng.next_below(lines.len() as u64 + 1) as usize;
            lines.insert(at, "INSERTED");
            lines.join("\n")
        }
        4 => {
            let mut lines: Vec<&str> = base.split('\n').collect();
            if !lines.is_empty() {
                let from = rng.next_below(lines.len() as u64) as usize;
                let at = rng.next_below(lines.len() as u64 + 1) as usize;
                let copy = lines[from];
                lines.insert(at, copy);
            }
            lines.join("\n")
        }
        5 => match rng.next_below(4) {
            0 => base.replace('\n', "\r\n"),
            1 => {
                base.strip_suffix('\n').unwrap_or(base).to_owned()
            }
            2 => base.replace('a', "A"),
            _ => format!("{base} "),
        },
        6 => {
            let mut lines: Vec<String> = base.split('\n').map(str::to_owned).collect();
            if let Some(line) = lines.iter_mut().find(|line| line.starts_with("open ")) {
                *line = format!("open {}", proof::MAX_FIELDS + 1);
            }
            lines.join("\n")
        }
        _ => {
            let n = rng.next_below(81) as usize;
            (0..n).map(|_| char::from(b' ' + rng.next_below(90) as u8)).collect()
        }
    };
    cap_text(text)
}

fn header(kind: u8, tail: &[u8]) -> Vec<u8> {
    let mut bytes = vec![proof::FORMAT, kind];
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.push(0);
    bytes.push(1);
    bytes.push(b't');
    bytes.push(1);
    bytes.push(b'i');
    bytes.push(0);
    bytes.push(0);
    bytes.extend_from_slice(tail);
    bytes
}

fn node_entries(n: usize) -> Vec<u8> {
    let mut out = vec![0u8];
    let mut prev = String::new();
    for i in 0..n {
        let key = format!("k{i:04}");
        let shared = prev.bytes().zip(key.bytes()).take_while(|(a, b)| a == b).count();
        varint::encode_u64(shared as u64, &mut out);
        let suffix = &key.as_bytes()[shared..];
        varint::encode_u64(suffix.len() as u64, &mut out);
        out.extend_from_slice(suffix);
        out.extend_from_slice(&[9u8; 32]);
        prev = key;
    }
    out
}

fn nest_slice(depth: usize) -> Vec<u8> {
    let mut node = vec![1u8, 0, 1, b'a'];
    node.extend_from_slice(&[3u8; 32]);
    let mut bytes = vec![proof::FORMAT, 2];
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.push(0);
    bytes.push(1);
    varint::encode_u64(1, &mut bytes);
    bytes.push(b't');
    bytes.push(1);
    bytes.push(0);
    bytes.push(0);
    for level in 0..depth {
        varint::encode_u64(node.len() as u64, &mut bytes);
        bytes.extend_from_slice(&node);
        if level + 1 != depth {
            bytes.push(1);
        }
    }
    bytes
}

#[test]
fn legal_proofs_and_slices_roundtrip() {
    let corpus = corpus();
    assert!(corpus.proof_bytes.len() >= 40, "corpus {}", corpus.proof_bytes.len());
    assert!(corpus.slice_bytes.len() >= 4);
    assert_eq!(corpus.proof_text.len(), corpus.proof_bytes.len());
    for bytes in &corpus.proof_bytes {
        assert!(bytes.len() <= SAMPLE_CAP);
        assert_eq!(Proof::decode(bytes).expect("decode").encode().expect("encode"), *bytes);
    }
    for text in &corpus.proof_text {
        assert!(text.len() <= TEXT_CAP);
        assert_eq!(Proof::from_text(text).expect("text").to_text().expect("text"), *text);
    }
    for bytes in &corpus.slice_bytes {
        assert_eq!(Slice::decode(bytes).expect("decode").encode().expect("encode"), *bytes);
    }
}

#[test]
fn corrupt_proof_and_slice_bytes_100k() {
    let corpus = corpus();
    let mut rng = SplitMix64::new(SEED_BYTES);
    for round in 0..BYTE_VARIANTS {
        let base = if rng.next_below(5) == 0 {
            &corpus.slice_bytes[rng.next_below(corpus.slice_bytes.len() as u64) as usize]
        } else {
            &corpus.proof_bytes[rng.next_below(corpus.proof_bytes.len() as u64) as usize]
        };
        let sample = mutate_bytes(base, &mut rng);
        run_checked(round, || exercise_bytes(&sample));
    }
}

#[test]
fn corrupt_proof_text_20k() {
    let corpus = corpus();
    let mut rng = SplitMix64::new(SEED_TEXT);
    for round in 0..TEXT_VARIANTS {
        let base = &corpus.proof_text[rng.next_below(corpus.proof_text.len() as u64) as usize];
        let sample = mutate_text(base, &mut rng);
        run_checked(round, || exercise_text(&sample));
    }
}

#[test]
fn limit_proof_length() {
    let over = vec![0u8; proof::MAX_PROOF_LEN + 1];
    assert_limit(
        &Proof::decode(&over).expect_err("over"),
        "proof length",
        proof::MAX_PROOF_LEN as u64,
    );
    assert_limit(
        &verify_proof_bytes(&over, &Hash::ZERO).expect_err("over verify"),
        "proof length",
        proof::MAX_PROOF_LEN as u64,
    );
    let edge = vec![0u8; proof::MAX_PROOF_LEN];
    let err = Proof::decode(&edge).expect_err("edge");
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");
}

#[test]
fn limit_field_count() {
    let mut over = vec![2];
    varint::encode_u64(proof::MAX_FIELDS + 1, &mut over);
    let bytes = header(1, &over);
    assert_tampered_what(&Proof::decode(&bytes).expect_err("paths"), "field count is above the limit");

    let mut edge = vec![2];
    varint::encode_u64(proof::MAX_FIELDS, &mut edge);
    varint::encode_u64(0, &mut edge);
    let bytes = header(1, &edge);
    Proof::decode(&bytes).expect("count at the limit still decodes");

    let mut list = vec![1];
    varint::encode_u64(proof::MAX_FIELDS + 1, &mut list);
    list.extend(std::iter::repeat_n(0u8, (proof::MAX_FIELDS as usize + 1) * 2));
    let bytes = header(1, &list);
    assert_tampered_what(&Proof::decode(&bytes).expect_err("fields"), "field count is above the limit");
}

#[test]
fn limit_proof_text() {
    let over = "x".repeat(proof::MAX_PROOF_LEN * 2 + 1);
    let err = Proof::from_text(&over).expect_err("over");
    match err {
        Error::Parse { file: None, line: 1, msg } => assert_eq!(msg, "proof text is too long"),
        other => panic!("expected the text cap, got {other}"),
    }
    let edge = "x".repeat(proof::MAX_PROOF_LEN * 2);
    let err = Proof::from_text(&edge).expect_err("edge");
    match err {
        Error::Parse { msg, .. } => assert_ne!(msg, "proof text is too long"),
        other => panic!("expected Parse, got {other}"),
    }
}

#[test]
fn limit_node_entries() {
    let legal = corpus().proof_bytes[0].clone();
    let decoded = Proof::decode(&legal).expect("seed");
    let mut too_many = decoded.clone();
    too_many.nodes = vec![node_entries(prolly::MAX_NODE_ENTRIES + 1)];
    let bytes = too_many.encode().expect("encode");
    assert_eq!(Proof::decode(&bytes).expect("layout").encode().expect("encode"), bytes);
    assert_tampered_what(&verify_proof(&too_many, &too_many.root).expect_err("entries"), "node has too many entries");

    let mut at_limit = decoded;
    at_limit.nodes = vec![node_entries(prolly::MAX_NODE_ENTRIES)];
    let err = verify_proof(&at_limit, &at_limit.root).expect_err("512");
    match err {
        Error::Tampered { what } => assert_ne!(what, "node has too many entries"),
        other => panic!("expected Tampered, got {other}"),
    }
}

#[test]
fn limit_slice_depth() {
    let deep = nest_slice(usize::from(prolly::MAX_HEIGHT) + 2);
    assert!(deep.len() < SAMPLE_CAP);
    assert_tampered_what(&Slice::decode(&deep).expect_err("depth"), "slice is too deep");
    let ok_depth = nest_slice(4);
    let err = Slice::decode(&ok_depth).expect_err("short nest still fails layout or hashes");
    assert_tampered(&err);
    if let Error::Tampered { what } = err {
        assert_ne!(what, "slice is too deep");
    }
}

#[test]
fn noncanonical_proof_inputs() {
    let corpus = corpus();
    let legal = &corpus.proof_bytes[0];
    let text = &corpus.proof_text[0];

    assert_tampered_what(&Proof::decode(&[]).expect_err("empty"), "proof is truncated");
    let err = Proof::decode(&[0]).expect_err("format");
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    let err = Proof::decode(&[proof::FORMAT, 2]).expect_err("kind");
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    let err = Slice::decode(&[proof::FORMAT, 1]).expect_err("kind");
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");

    let mut trailed = legal.clone();
    trailed.push(0);
    assert_tampered_what(&Proof::decode(&trailed).expect_err("trail"), "proof has trailing bytes");

    let mut prefixes = 0u64;
    for bytes in corpus.proof_bytes.iter().chain(&corpus.slice_bytes) {
        for len in 0..bytes.len() {
            run_checked(prefixes, || exercise_bytes(&bytes[..len]));
            prefixes += 1;
        }
    }
    assert!(prefixes >= 1_000, "prefix sweep {prefixes}");

    let mut utf8 = header(1, &[0, 0]);
    // table length claims one byte, and that byte is not UTF-8.
    utf8.clear();
    utf8.push(proof::FORMAT);
    utf8.push(1);
    utf8.extend_from_slice(&[0u8; 32]);
    utf8.push(0);
    utf8.push(1);
    utf8.push(0xff);
    assert_tampered_what(&Proof::decode(&utf8).expect_err("utf8"), "proof text is not utf-8");

    let mut long_varint = legal.clone();
    let at = long_varint.windows(5).position(|w| w == b"notes").expect("table");
    assert_eq!(long_varint[at - 1], 5);
    long_varint.splice(at - 1..at, [0x85, 0x00]);
    assert_tampered_what(&Proof::decode(&long_varint).expect_err("varint"), "bad varint");

    let mut bad_ce = Proof::decode(legal).expect("proof");
    let ce_record = proof::record_hash_of("notes", "m1", &[]).unwrap_or(Hash([1; 32]));
    let _ = ce_record;
    bad_ce.table = "notes".into();
    bad_ce.id = "m1".into();
    bad_ce.record = RecordPart::Fields(vec![FieldPart::Open {
        name: "body".into(),
        nonce: [1; 16],
        ce: vec![0x03, 0x80, 0x00],
    }]);
    let bytes = bad_ce.encode().expect("encode");
    assert_eq!(Proof::decode(&bytes).expect("layout").encode().expect("encode"), bytes);
    assert_tampered_what(&verify_proof(&bad_ce, &bad_ce.root).expect_err("ce"), "field value is not canonical");

    let mut dup = bad_ce.clone();
    dup.record = RecordPart::Fields(vec![
        open_part("body", [1; 16], &Value::Null),
        open_part("body", [2; 16], &Value::Null),
    ]);
    let bytes = dup.encode().expect("encode");
    assert_eq!(Proof::decode(&bytes).expect("layout").encode().expect("encode"), bytes);
    assert_tampered_what(&verify_proof(&dup, &dup.root).expect_err("dup"), "field name appears twice");

    let mut crooked = header(1, &[]);
    crooked.clear();
    let mut node = vec![0u8];
    varint::encode_u64(0, &mut node);
    varint::encode_u64(2, &mut node);
    node.extend_from_slice(b"ab");
    node.extend_from_slice(&[1u8; 32]);
    varint::encode_u64(0, &mut node);
    varint::encode_u64(2, &mut node);
    node.extend_from_slice(b"ac");
    node.extend_from_slice(&[2u8; 32]);
    let mut proof = Proof::decode(legal).expect("proof");
    proof.nodes = vec![node];
    proof.record = RecordPart::Hash(Hash([1; 32]));
    let bytes = proof.encode().expect("encode");
    assert_eq!(Proof::decode(&bytes).expect("layout").encode().expect("encode"), bytes);
    assert_tampered_what(
        &verify_proof(&proof, &proof.root).expect_err("prefix"),
        "node key prefix is not canonical",
    );

    let mut tall = proof.clone();
    tall.nodes[0][0] = prolly::MAX_HEIGHT + 1;
    let bytes = tall.encode().expect("encode");
    assert_eq!(Proof::decode(&bytes).expect("layout").encode().expect("encode"), bytes);
    assert_tampered_what(&verify_proof(&tall, &tall.root).expect_err("height"), "node height is too large");

    let flat: String = text.lines().collect::<Vec<_>>().join("");
    assert_parse(&Proof::from_text(&flat).expect_err("one line"));
    let crlf = text.replace('\n', "\r\n");
    assert_parse(&Proof::from_text(&crlf).expect_err("crlf"));
    let mut upper = text.clone();
    if let Some(at) = upper.find("\\u{") {
        upper.replace_range(at..at + 3, "\\u{");
    }
    let bumped = text.replacen("open ", "open 9 ", 1);
    assert_parse(&Proof::from_text(&bumped).expect_err("summary"));
    if text.contains("\\u{") {
        let ugly = text.replace("\\u{", "\\u{0");
        assert_parse(&Proof::from_text(&ugly).expect_err("escape"));
    }
}
