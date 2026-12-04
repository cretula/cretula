// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Each reader named in the format inventory must reject a broken input.
//!
//! A trial is rejected when it returns an error (or, for a superblock slot,
//! anything but a valid slot) and does not panic. A still-complete layout
//! may stay accepted after one bit changes; checksummed files must not.
//! One case stays ignored: an uncapped declared length that would reserve
//! the address space. That case is not executed.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::Instant;

use cretula::build::{DumpSource, FreezeProfile, build_pack};
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{self, TrustBundle};
use cretula::evidence::{AnchorStatement, Batch, Claim, PublicKey, Scope, Seal, Sig, SignedClaim, Subject};
use cretula::frozen::member::Member;
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck};
use cretula::frozen::recomputed::{self, Input, RowIn, TableIn};
use cretula::frozen_state::{self, PackState};
use cretula::guard::emergency::{self, FREEZE_ROW};
use cretula::guard::GUARD_TABLE;
use cretula::hash::sha256::sha256;
use cretula::j1_state::{HoldLeaf, HoldState};
use cretula::proof::{Anchor, Proof, RecordPart, Slice, SliceTable};
use cretula::rand::SplitMix64;
use cretula::rebuild_authorization::{AuthRole, Authorization, Counts, Operation, Preimage, MAX_AUTHORIZATION_LEN};
use cretula::record::{self, Field, Record};
use cretula::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{BackendConfig, LogBackend};
use cretula::systables::{Grant, GrantLimits, SignedGrant, SystemRecord};
use cretula::varint;
use cretula::vtx::{self, Dump};
use cretula::Hash;

const FLIPS: usize = 10_000;
const LIMIT_MS: u128 = 60_000;
const PACK_HEADER: usize = 96;
const PACK_DIR: usize = 32;
const PACK_HASH: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Rejected,
    Accepted,
    Panicked,
}

#[derive(Clone, Copy, Debug, Default)]
struct Tally {
    rejected: usize,
    accepted: usize,
    panicked: usize,
}

impl Tally {
    fn add(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Rejected => self.rejected += 1,
            Outcome::Accepted => self.accepted += 1,
            Outcome::Panicked => self.panicked += 1,
        }
    }
}

fn call(bytes: &[u8], read: &impl Fn(&[u8]) -> bool) -> Outcome {
    let read = AssertUnwindSafe(read);
    match catch_unwind(move || black_box(read(bytes))) {
        Ok(true) => Outcome::Rejected,
        Ok(false) => Outcome::Accepted,
        Err(_) => Outcome::Panicked,
    }
}

fn seed_of(name: &str) -> u64 {
    let mut mixed = 0x9E37_79B9_7F4A_7C15u64;
    for byte in name.bytes() {
        mixed ^= u64::from(byte);
        mixed = mixed.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    mixed
}

fn below(rng: &mut SplitMix64, n: u64) -> usize {
    usize::try_from(rng.next_below(n)).unwrap_or(0)
}

fn fill(rng: &mut SplitMix64, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    for byte in &mut out {
        *byte = u8::try_from(rng.next_below(256)).unwrap_or(0);
    }
    out
}

fn max_varint() -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode_u64(u64::MAX, &mut out);
    out
}

fn put_all(buf: &mut [u8], at: usize, src: &[u8]) {
    let end = at + src.len();
    buf[at..end].copy_from_slice(src);
}

fn recrc(buf: &mut [u8]) {
    let split = buf.len() - 4;
    let crc = crc32c(&buf[..split]).to_le_bytes();
    put_all(buf, split, &crc);
}

/// `true` when `read` says the bytes were rejected.
fn sweep(
    name: &str,
    sample: &[u8],
    strict_bits: bool,
    shorter_ok: bool,
    bombs: &[Vec<u8>],
    read: impl Fn(&[u8]) -> bool,
) {
    let started = Instant::now();
    assert!(sample.len() > 8, "{name} sample is too small to be a real file");
    assert!(sample.len() < 1 << 20, "{name} sample is larger than a minimal file");
    assert_eq!(call(sample, &read), Outcome::Accepted, "{name} sample was not accepted");

    let mut trunc = Tally::default();
    for n in 0..sample.len() {
        trunc.add(call(&sample[..n], &read));
    }
    assert_eq!(trunc.panicked, 0, "{name} truncated input panicked");
    if shorter_ok {
        // A text dump's header is itself a valid empty dump, so that one prefix parses.
        assert_eq!(trunc.accepted, 1, "{name} more than the empty dump was accepted");
        assert_eq!(trunc.rejected + trunc.accepted, sample.len(), "{name} truncated input");
    } else {
        assert_eq!(trunc.accepted, 0, "{name} truncated input was accepted");
        assert_eq!(trunc.rejected, sample.len(), "{name} truncated input");
    }

    let mut rng = SplitMix64::new(seed_of(name));
    let mut flips = Tally::default();
    for _ in 0..FLIPS {
        let mut buf = sample.to_vec();
        let at = below(&mut rng, buf.len() as u64);
        let bit = u32::try_from(below(&mut rng, 8)).unwrap_or(0);
        buf[at] ^= 1u8 << bit;
        flips.add(call(&buf, &read));
    }
    assert_eq!(flips.panicked, 0, "{name} bit flip panicked");
    assert!(flips.rejected > 0, "{name} bit flip never rejected an input");
    if strict_bits {
        assert_eq!(flips.accepted, 0, "{name} checksummed bytes stayed valid after one bit");
    }

    let mut bombed = Tally::default();
    for bomb in bombs {
        bombed.add(call(bomb, &read));
    }
    assert_eq!(bombed.panicked, 0, "{name} length field panicked");
    assert_eq!(bombed.accepted, 0, "{name} length field was accepted");
    assert_eq!(bombed.rejected, bombs.len(), "{name} length field");

    let mut rng = SplitMix64::new(seed_of(name) ^ 0xA5A5_5A5A);
    let mut random = Tally::default();
    for n in 0..64 {
        let buf = fill(&mut rng, n);
        if buf.as_slice() == sample {
            continue;
        }
        random.add(call(&buf, &read));
    }
    for extra in [b"VPK1".as_slice(), b"VTB1", b"VPS1", b"VLZ1", b"CRETLOG1", b"CRETIDX1", &[0xff; 32]] {
        if extra == sample {
            continue;
        }
        random.add(call(extra, &read));
    }
    assert_eq!(random.panicked, 0, "{name} random input panicked");
    assert_eq!(random.accepted, 0, "{name} random input was accepted");

    let ms = started.elapsed().as_millis();
    println!(
        "robust {name} ms={ms} trunc={} trunc_ok={} flips_rej={} flips_ok={} bombs={} random={}",
        trunc.rejected, trunc.accepted, flips.rejected, flips.accepted, bombed.rejected, random.rejected
    );
    assert!(ms < LIMIT_MS, "{name} took {ms} ms");
}

fn fresh_nonce() -> impl FnMut() -> cretula::Result<record::Nonce> {
    let mut n = 0u8;
    move || {
        n = n.wrapping_add(1);
        Ok([n; 16])
    }
}

fn system_bytes<T: SystemRecord>(value: &T) -> Vec<u8> {
    value.to_record(&mut fresh_nonce()).expect("system record").encode().expect("record bytes")
}

fn system_rejected<T: SystemRecord>(bytes: &[u8]) -> bool {
    match Record::decode(bytes) {
        Ok(rec) => T::from_record(&rec).is_err(),
        Err(_) => true,
    }
}

fn proof_sample() -> Proof {
    Proof {
        root: Hash([1; 32]),
        anchor: Anchor::Db,
        table: "t".to_owned(),
        id: "i".to_owned(),
        tables: Vec::new(),
        nodes: Vec::new(),
        record: RecordPart::Hash(Hash([2; 32])),
    }
}

fn slice_sample() -> Slice {
    Slice {
        root: Hash([1; 32]),
        anchor: Anchor::Db,
        tables: vec![SliceTable::Cut {
            name: "t".to_owned(),
            root: Hash([2; 32]),
        }],
    }
}

fn carry_seal() -> Seal {
    Seal {
        scope: Scope::Carry,
        root: Hash([1; 32]),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "owner".to_owned(),
        time_ms: 1,
        sig: Sig::ed25519([2; 32], [3; 64]),
    }
}

fn anchor_sample() -> AnchorStatement {
    AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![PublicKey::Ed25519([1; 32])],
        maintainer_keys: Vec::new(),
        release_keys: Vec::new(),
        automation_keys: Vec::new(),
        revoked: Vec::new(),
        release_floor: 0,
        withdrawn: Vec::new(),
        sigs: Vec::new(),
    }
}

fn claim_sample() -> SignedClaim {
    SignedClaim {
        claim: Claim {
            kind: "note".to_owned(),
            subject: Subject::Key {
                ns: "src".to_owned(),
                key: "a".to_owned(),
            },
            actor: "alice".to_owned(),
            valid_ms: 1,
            body: Vec::new(),
            session: Hash([1; 32]),
            supersedes: None,
        },
        sig: None,
    }
}

fn grant_sample() -> SignedGrant {
    SignedGrant {
        grant: Grant {
            actor: "agent-a".to_owned(),
            scope: "table:note".to_owned(),
            tables: vec!["card".to_owned(), "note".to_owned()],
            limits: GrantLimits {
                insert: 50,
                modify: 20,
                delete: 3,
            },
            max_level_touched: 2,
            max_loss_weight: 50,
            expires_ms: 1_800_000_000_000,
            instruction_ref: "T-17".to_owned(),
            instruction_hash: Hash([3; 32]),
            issued_by: "maintainer-1".to_owned(),
        },
        sigs: Vec::new(),
    }
}

fn record_bomb() -> Vec<u8> {
    let mut out = vec![0x01, 0x01, b't', 0x01, b'i'];
    out.extend(max_varint());
    out.push(0);
    out
}

fn ce_bomb(tag: u8) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(max_varint());
    out.push(0);
    out
}

fn replace_from(sample: &[u8], at: usize) -> Vec<u8> {
    let mut out = sample[..at].to_vec();
    out.extend(max_varint());
    out.push(0);
    out
}

fn text_digits(prefix: &str, n: usize) -> Vec<u8> {
    let mut out = prefix.as_bytes().to_vec();
    out.extend(std::iter::repeat_n(b'9', n));
    out.push(b'\n');
    out
}

fn patch_u32(sample: &[u8], at: usize, value: u32) -> Vec<u8> {
    let mut out = sample.to_vec();
    put_all(&mut out, at, &value.to_le_bytes());
    recrc(&mut out);
    out
}

fn header_crc(file: &mut [u8]) {
    let crc = crc32c(&file[..88]).to_le_bytes();
    put_all(file, 88, &crc);
}

fn rehash_body(file: &mut [u8]) {
    let body = file.len() - PACK_HASH;
    let digest = sha256(&file[..body]);
    put_all(file, body, &digest);
}

fn plant(vfs: &MemVfs, path: &str, bytes: &[u8]) {
    let file = vfs.open(Path::new(path), OpenMode::CreateNew).expect("new file");
    file.write_at(bytes, 0).expect("write file");
    file.sync().expect("sync file");
}

fn store_cfg() -> BackendConfig {
    BackendConfig::new([1; 16], Hash([2; 32]))
}

fn vlog_bytes() -> Vec<u8> {
    let vfs = MemVfs::new();
    let backend = LogBackend::create(vfs.clone(), Path::new("/db"), "s", store_cfg()).expect("create store");
    drop(backend);
    vfs.contents(Path::new("/db/s.vlog")).expect("store bytes")
}

fn open_store(vlog: &[u8], vidx: Option<&[u8]>) -> bool {
    let vfs = MemVfs::new();
    plant(&vfs, "/db/s.vlog", vlog);
    if let Some(idx) = vidx {
        plant(&vfs, "/db/s.vidx", idx);
    }
    LogBackend::open(vfs, Path::new("/db"), "s", store_cfg()).is_err()
}

fn tiny_pack() -> Vec<u8> {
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
    build_pack(&src, &FreezeProfile::default()).expect("pack")
}

struct HandTicket {
    generation: u64,
    root: Hash,
    profile_hash: Hash,
}

struct HandSection {
    kind: u16,
    bytes: Vec<u8>,
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    put_all(buf, at, &value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    put_all(buf, at, &value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    put_all(buf, at, &value.to_le_bytes());
}

fn formal_pack() -> Vec<u8> {
    let ticket = HandTicket {
        generation: 7,
        root: Hash([0; 32]),
        profile_hash: Hash([0x51; 32]),
    };
    let srcs = ce::encode(&Value::Map(vec![
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), Value::List(vec![Value::Str("db".to_owned())])),
        (
            "state".to_owned(),
            Value::Map(vec![
                ("db_root".to_owned(), Value::Bytes(vec![0; 32])),
                ("level_roots".to_owned(), Value::List(vec![])),
            ]),
        ),
        ("git".to_owned(), Value::Bytes(vec![0x33; 20])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("source section");
    let sections = [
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
    ]
    .into_iter()
    .map(|(kind, bytes)| HandSection { kind, bytes })
    .collect::<Vec<_>>();
    let release = loose_seal("release", 0x09);
    let snapshot = loose_seal("snapshot", 0x0a);
    hand_file(&ticket, &sections, &release, &snapshot)
}

fn loose_seal(scope: &str, sig: u8) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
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
    ]))
    .expect("trailer seal")
}

fn hand_file(ticket: &HandTicket, sections: &[HandSection], release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let dir_len = sections.len() * PACK_DIR;
    let mut body = vec![0u8; PACK_HEADER + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = PACK_HEADER + index * PACK_DIR;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, 1);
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
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, ticket.generation);
    body[20..52].copy_from_slice(&ticket.root.0);
    body[52..84].copy_from_slice(&ticket.profile_hash.0);
    put_u32(&mut body, 84, u32::try_from(sections.len()).expect("section count"));
    header_crc(&mut body);
    let body_len = u32::try_from(body.len()).expect("body length");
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
    out.extend_from_slice(&u32::try_from(total).expect("trailer length").to_le_bytes());
    push_item(&mut out, 1, release);
    push_item(&mut out, 2, snapshot);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn push_item(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("item length").to_le_bytes());
    out.extend_from_slice(bytes);
}

fn trust_bundle() -> Vec<u8> {
    let anchor = anchor_sample().encode().expect("anchor");
    let mut body = Vec::new();
    body.extend_from_slice(b"VTB1");
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&u32::try_from(anchor.len()).expect("anchor length").to_le_bytes());
    body.extend_from_slice(&anchor);
    let crc = crc32c(&body);
    body.extend_from_slice(&crc.to_le_bytes());
    body
}

fn pack_state() -> Vec<u8> {
    let state = PackState {
        high_anchor: (0, Hash([1; 32])),
        trust: b"x".to_vec(),
        path: vec![carry_seal()],
        current: None,
        backup: None,
    };
    frozen_state::encode(&state).expect("pack state")
}

fn both_copies(file: &mut [u8], at: usize, src: &[u8]) {
    put_all(file, at, src);
    put_all(file, 2048 + at, src);
    let first = crc32c(&file[..252]).to_le_bytes();
    put_all(file, 252, &first);
    let second = crc32c(&file[2048..2048 + 252]).to_le_bytes();
    put_all(file, 2048 + 252, &second);
}

#[test]
fn robust_proof_text() {
    let proof = proof_sample();
    let text = proof.to_text().expect("proof text");
    let bytes = text.into_bytes();
    let mut bombs = vec![text_digits("cretula-proof ", 40)];
    let open = b"open 0";
    let at = bytes.windows(open.len()).position(|w| w == open).expect("open line");
    let mut huge = bytes[..at].to_vec();
    huge.extend_from_slice(b"open ");
    huge.extend(std::iter::repeat_n(b'9', 40));
    huge.extend_from_slice(&bytes[at + open.len()..]);
    bombs.push(huge);
    sweep("proof-text", &bytes, false, false, &bombs, |b| {
        let Ok(text) = std::str::from_utf8(b) else {
            return true;
        };
        Proof::from_text(text).is_err()
    });
}

#[test]
fn robust_proof_bin() {
    let bytes = proof_sample().encode().expect("proof");
    assert_eq!(bytes.get(39), Some(&0), "tables count");
    let bombs = [replace_from(&bytes, 39)];
    sweep("proof-bin", &bytes, false, false, &bombs, |b| Proof::decode(b).is_err());
}

#[test]
fn robust_slice() {
    let bytes = slice_sample().encode().expect("slice");
    assert_eq!(bytes.get(35), Some(&1), "tables count");
    let bombs = [replace_from(&bytes, 35)];
    sweep("slice", &bytes, false, false, &bombs, |b| Slice::decode(b).is_err());
}

#[test]
fn robust_member() {
    let member = Member::new(proof_sample()).expect("member");
    let bytes = member.encode().expect("member bytes");
    let mut bomb = b"cretula-member 1\n".to_vec();
    bomb.extend(max_varint());
    bomb.push(0);
    sweep("member", &bytes, false, false, &[bomb], |b| Member::decode(b).is_err());
}

#[test]
fn robust_recomputed() {
    let anchor = Hash([9; 32]);
    let built = recomputed::build_container(
        anchor,
        &[TableIn {
            name: "notes".to_owned(),
            rows: vec![RowIn {
                id: "a".to_owned(),
                fields: vec![("title".to_owned(), Value::Str("hi".to_owned()))],
                masked: false,
            }],
            residual: false,
        }],
    )
    .expect("container");
    assert!(built.bytes.starts_with(b"cretula/v1/recomputed\0"));
    assert!(built.bytes.len() > 55, "length field");
    let bombs = [replace_from(&built.bytes, 55)];
    let root = built.root;
    let anchor_id = built.anchor_id;
    sweep("recomputed", &built.bytes, false, false, &bombs, move |b| {
        recomputed::recompute(&Input {
            container: b,
            signed_root: &root,
            anchor_id: &anchor_id,
            table: "notes",
            id: "a",
            as_of_ms: 1,
        })
        .is_err()
    });
}

#[test]
fn robust_vpk10() {
    let bytes = tiny_pack();
    assert!(bytes.len() > PACK_HEADER + PACK_HASH, "pack");
    let mut sections = bytes.clone();
    put_all(&mut sections, 84, &u32::MAX.to_le_bytes());
    header_crc(&mut sections);
    rehash_body(&mut sections);
    sweep("vpk-1.0", &bytes, true, false, &[sections], |b| {
        Frozen::from_bytes(b, OpenCheck::Crc).is_err()
    });
}

#[test]
fn robust_vpk11() {
    let bytes = formal_pack();
    let mut body = bytes.clone();
    put_all(&mut body, 92, &u32::MAX.to_le_bytes());
    let mut sections = bytes.clone();
    put_all(&mut sections, 84, &u32::MAX.to_le_bytes());
    header_crc(&mut sections);
    sweep("vpk-1.1", &bytes, true, false, &[body, sections], |b| Candidate::open(b).is_err());
}

#[test]
fn robust_vtb1() {
    let bytes = trust_bundle();
    assert_eq!(&bytes[..4], b"VTB1");
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().expect("count")), 1);
    let bombs = [patch_u32(&bytes, 8, u32::MAX)];
    sweep("vtb1", &bytes, true, false, &bombs, |b| TrustBundle::decode(b).is_err());
}

#[test]
fn robust_vps1() {
    let bytes = pack_state();
    assert_eq!(&bytes[..4], b"VPS1");
    assert_eq!(u32::from_le_bytes(bytes[48..52].try_into().expect("trust")), 1);
    let trust_max = u32::try_from(trust_bundle::MAX_TRUST_BUNDLE_LEN).expect("cap") + 1;
    let bombs = [patch_u32(&bytes, 48, trust_max), patch_u32(&bytes, 53, u32::MAX)];
    sweep("vps1", &bytes, true, false, &bombs, |b| frozen_state::decode(b).is_err());
}

#[test]
fn robust_seal() {
    let bytes = trust_bundle::seal_bytes(&carry_seal()).expect("seal");
    let mut over = vec![0u8; 4097];
    over[0] = 0x08;
    let bombs = [ce_bomb(0x06), over];
    sweep("seal", &bytes, false, false, &bombs, |b| trust_bundle::seal_from_bytes(b).is_err());
}

#[test]
fn robust_anchor() {
    let bytes = anchor_sample().encode().expect("anchor");
    let mut over = vec![0u8; cretula::evidence::MAX_ANCHOR_LEN + 1];
    over[0] = 0x08;
    let bombs = [ce_bomb(0x06), over];
    sweep("anchor", &bytes, false, false, &bombs, |b| AnchorStatement::decode(b).is_err());
}

#[test]
fn robust_claim() {
    let bytes = system_bytes(&claim_sample());
    sweep("claim", &bytes, false, false, &[record_bomb(), ce_bomb(0x06)], system_rejected::<SignedClaim>);
}

#[test]
fn robust_batch() {
    let batch = Batch::sorted(
        "owner",
        vec![("notes".to_owned(), "a".to_owned(), Hash([1; 32]))],
        Vec::new(),
        Vec::new(),
    );
    let bytes = system_bytes(&batch);
    sweep("batch", &bytes, false, false, &[record_bomb(), ce_bomb(0x07)], system_rejected::<Batch>);
}

#[test]
fn robust_maint_auth() {
    let preimage = Preimage {
        operation: Operation::Compact,
        store_uuid: [4; 16],
        plan_hash: Hash([5; 32]),
        counts: Counts {
            refs: 0,
            commits: 0,
            versions: 0,
        },
        role: AuthRole::Owner,
        key_fingerprint: Hash([6; 32]),
        expires_ms: 1,
    };
    let raw = preimage.encode().expect("preimage");
    let bytes = Authorization::new(&raw, b"not-a-real-signature").expect("authorization").encode();
    let mut over = vec![0u8; MAX_AUTHORIZATION_LEN + 1];
    over[0] = 0x08;
    sweep("maint-auth", &bytes, false, false, &[over, ce_bomb(0x08)], |b| Authorization::parse(b).is_err());
}

#[test]
fn robust_grants() {
    let bytes = system_bytes(&grant_sample());
    sweep("grants", &bytes, false, false, &[record_bomb(), ce_bomb(0x06)], system_rejected::<SignedGrant>);
}

#[test]
fn robust_guard_freeze() {
    let rec = Record {
        table: GUARD_TABLE.to_owned(),
        id: FREEZE_ROW.to_owned(),
        fields: vec![
            Field {
                name: "frozen".to_owned(),
                nonce: [1; 16],
                value: Value::Bool(false),
            },
            Field {
                name: "freeze_epoch".to_owned(),
                nonce: [2; 16],
                value: Value::Int(1),
            },
            Field {
                name: "reason".to_owned(),
                nonce: [3; 16],
                value: Value::Null,
            },
            Field {
                name: "sig".to_owned(),
                nonce: [4; 16],
                value: Value::Null,
            },
        ],
    };
    let bytes = rec.encode().expect("freeze row");
    sweep("guard-freeze", &bytes, false, false, &[record_bomb()], |b| {
        match Record::decode(b) {
            Ok(row) => emergency::decode_freeze(&row).is_err(),
            Err(_) => true,
        }
    });
}

#[test]
fn robust_hold_leaf() {
    let leaf = HoldLeaf {
        state: HoldState::Open,
        by: Hash::ZERO,
        table: "t".to_owned(),
        id: "i".to_owned(),
        targets: Vec::new(),
        signer: None,
    };
    let bytes = leaf.encode().expect("hold");
    assert_eq!(bytes.first(), Some(&0x08));
    assert_eq!(bytes.get(39), Some(&0), "target count");
    sweep("hold-leaf", &bytes, false, false, &[replace_from(&bytes, 39)], |b| HoldLeaf::decode(b).is_err());
}

#[test]
fn robust_vlog() {
    let bytes = vlog_bytes();
    assert!(bytes.len() > 2048 + 256, "two superblock copies");
    assert_eq!(&bytes[..256], &bytes[2048..2048 + 256], "copies differ");
    let mut huge = bytes.clone();
    both_copies(&mut huge, 24, &u64::MAX.to_le_bytes());
    sweep("vlog", &bytes, false, false, &[huge], |b| open_store(b, None));
}

#[test]
fn robust_vidx_open() {
    let started = Instant::now();
    let vlog = vlog_bytes();
    assert_eq!(call(&vlog, &|b| open_store(b, None)), Outcome::Accepted, "store did not open");
    let garbage = vec![0xff; 64];
    let mut huge_base = b"CRETIDX1".to_vec();
    huge_base.extend_from_slice(&[0; 28]);
    huge_base.extend_from_slice(&u64::MAX.to_le_bytes());
    huge_base.push(0);
    for idx in [garbage.as_slice(), huge_base.as_slice()] {
        let planted = idx.to_vec();
        let opened = catch_unwind(AssertUnwindSafe(|| open_store(&vlog, Some(&planted))));
        assert!(opened.is_ok(), "damaged index panicked");
    }
    let ms = started.elapsed().as_millis();
    println!("robust vidx-open ms={ms}");
    assert!(ms < LIMIT_MS, "vidx-open took {ms} ms");
}

#[test]
fn robust_vtx() {
    let dump = Dump {
        table: "notes".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "a".to_owned(),
            fields: vec![Field {
                name: "title".to_owned(),
                nonce: [1; 16],
                value: Value::Str("hi".to_owned()),
            }],
        }],
    };
    let text = vtx::write(&dump).expect("dump text");
    let bytes = text.into_bytes();
    let bombs = [text_digits("cretula-text ", 40), text_digits("cretula-text 1 table=notes scope=main\n\nrecord a\n@ title\n= ", 40)];
    sweep("vtx", &bytes, false, true, &bombs, |b| vtx::parse_bytes(b).is_err());
}

#[test]
fn robust_vlz1() {
    let plain = b"hello robust";
    let bytes = cretula::vlz::compress(plain);
    let cap = plain.len();
    let mut declared = b"VLZ1".to_vec();
    declared.extend_from_slice(&u64::MAX.to_le_bytes());
    let saved = include_bytes!("data/robust/vlz1-raw-len-max.bin");
    assert_eq!(saved, declared.as_slice());
    assert_eq!(
        cretula::vlz::decompress(saved, 1 << 20),
        Err(cretula::vlz::Error::OutputLimit)
    );
    sweep("vlz1", &bytes, false, false, &[declared], move |b| cretula::vlz::decompress(b, cap).is_err());
}

/// Declared raw length is every address bit. With `max_output` equal to the
/// address space the reader reserves that length before it sees that the
/// body is only a header. This test does not make that call.
#[test]
#[ignore = "do not run: decompress of this header with max_output = usize::MAX reserves the declared length before the body is known to be short"]
fn vlz1_uncapped_declared_length() {
    let bytes = include_bytes!("data/robust/vlz1-raw-len-max.bin");
    assert_eq!(&bytes[..4], b"VLZ1");
    assert_eq!(bytes.len(), 12);
    panic!("not executed: uncapped decompress would reserve the declared raw length");
}
