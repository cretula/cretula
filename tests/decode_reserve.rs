// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A short block or section cannot make a reader reserve the length or
//! count it declares.
//!
//! The allocator records the largest single request and the peak of the
//! bytes live at once. Each test holds one lock for its whole run, so only
//! one test measures at a time.

#[cfg(all(feature = "raw", feature = "admin"))]
mod ci_common;
#[cfg(all(feature = "raw", feature = "admin"))]
mod e4_common;
#[cfg(all(feature = "raw", feature = "admin"))]
mod e6b_support;
#[cfg(all(feature = "raw", feature = "admin"))]
mod replay_common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use cretula::{Error, Hash};
use cretula::build::{
    BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, GroupSpec, LetterSpec, PoolSpec, TrieSpec,
    build_pack,
};
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck, PartKey, bind_release, selftest_formal};
use cretula::frozen_profile::{ProfileTree, ReleaseProfile, Skeleton};
use cretula::hash::sha256::sha256;
use cretula::proof::Anchor;
use cretula::record::Field;
use cretula::vlz;
use cretula::vtx::{Dump, Record};

struct PeakAlloc;

static LARGEST: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

fn grew(size: usize) {
    let live = LIVE.fetch_add(size, Ordering::SeqCst) + size;
    PEAK.fetch_max(live, Ordering::SeqCst);
}

unsafe impl GlobalAlloc for PeakAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::SeqCst);
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
            grew(new_size);
        }
        out
    }
}

#[global_allocator]
static GLOBAL: PeakAlloc = PeakAlloc;

/// A single request this large counts as reserving the declared length.
const LARGE: usize = 64 * 1024;
const PACK_HEADER: usize = 96;
const PACK_DIR: usize = 32;
const PACK_HASH: usize = 32;
const SEC_PART: u16 = 2;
const SEC_STRB: u16 = 3;
const SEC_RECS: u16 = 4;
const SEC_BNDL: u16 = 6;
const SEC_LTR2: u16 = 8;
const SEC_POOL: u16 = 9;
const SEC_TRIE: u16 = 10;
const SEC_GRP: u16 = 11;
const HOT_COMPRESSED: u8 = 3;
const COLD_COMPRESSED: u8 = 2;
const HOT_RAW_RATIO: u64 = 64;
const COLD_RAW_RATIO: u64 = 64;
/// A count far past a small section that a lazy allocator still grants.
const BIG_COUNT: u32 = 1 << 24;
/// `MAX_ROWS`, the most tables a pack may declare.
const MAX_ROWS: u32 = 1_000_000;

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn largest_during<T>(run: impl FnOnce() -> T) -> (T, usize) {
    LARGEST.store(0, Ordering::SeqCst);
    let out = run();
    (out, LARGEST.load(Ordering::SeqCst))
}

/// The most bytes live at once during `run`, above what was live before.
fn peak_during<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let out = run();
    (out, PEAK.load(Ordering::SeqCst).saturating_sub(base))
}

fn read_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().expect("u32"))
}

fn read_u64(buf: &[u8], at: usize) -> usize {
    usize::try_from(u64::from_le_bytes(buf[at..at + 8].try_into().expect("u64"))).expect("usize")
}

fn field(name: &str, byte: u8, value: Value) -> Field {
    Field {
        name: name.to_owned(),
        nonce: [byte; 16],
        value,
    }
}

fn card(id: &str, byte: u8, cc: &str, digits: &str, bucket: &str, weight: i64) -> Record {
    Record::Live {
        id: id.to_owned(),
        fields: vec![
            field("title", byte, Value::Str(format!("card {id}"))),
            field("cc", byte + 1, Value::Str(cc.to_owned())),
            field("digits", byte + 2, Value::Str(digits.to_owned())),
            field("bucket", byte + 3, Value::Str(bucket.to_owned())),
            field("weight", byte + 4, Value::Int(weight)),
        ],
    }
}

fn source() -> DumpSource {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![card("a1", 10, "tw", "886", "east", 3), card("a2", 20, "us", "1", "west", 1)],
    })
    .expect("dump");
    src
}

/// A pack with compressed hot blocks and every optional index section.
fn shaped_pack() -> Vec<u8> {
    let mut profile = FreezeProfile::default();
    profile.compress_hot = true;
    profile.bundles = vec![BundleSpec {
        name: "meal".to_owned(),
        keys: vec![BundleKey {
            key: "east".to_owned(),
            items: vec![BundlePick {
                table: "cards".to_owned(),
                id: "a1".to_owned(),
                field: "title".to_owned(),
            }],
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
    build_pack(&source(), &profile).expect("pack")
}

/// Directory entry, offset, and length of the section of `kind`.
fn section(file: &[u8], kind: u16) -> (usize, usize, usize) {
    let sections = read_u32(file, 84) as usize;
    let dir = (0..sections)
        .map(|index| PACK_HEADER + index * PACK_DIR)
        .find(|&at| u16::from_le_bytes([file[at], file[at + 1]]) == kind)
        .unwrap_or_else(|| panic!("no section {kind}"));
    (dir, read_u64(file, dir + 8), read_u64(file, dir + 16))
}

/// Repairs the section CRC at `dir` and the pack hash.
fn reseal(file: &mut [u8], dir: usize) {
    let off = read_u64(file, dir + 8);
    let len = read_u64(file, dir + 16);
    let crc = crc32c(&file[off..off + len]);
    file[dir + 24..dir + 28].copy_from_slice(&crc.to_le_bytes());
    let body = file.len() - PACK_HASH;
    let digest = sha256(&file[..body]);
    file[body..].copy_from_slice(&digest);
}

/// Writes `value` at `rel` inside the section of `kind`, then reseals.
fn with_u32(pack: &[u8], kind: u16, rel: usize, value: u32) -> Vec<u8> {
    let mut file = pack.to_vec();
    let (dir, off, len) = section(&file, kind);
    assert!(rel + 4 <= len, "section {kind} is shorter than {rel} + 4");
    file[off + rel..off + rel + 4].copy_from_slice(&value.to_le_bytes());
    reseal(&mut file, dir);
    file
}

/// Opening `file` returns an error, does not panic, and makes no large request.
fn refused_small(file: &[u8], what: &str) {
    let (got, largest) = largest_during(|| catch_unwind(|| Frozen::from_bytes(file, OpenCheck::Crc).err()));
    let err = got.unwrap_or_else(|_| panic!("{what}: open panicked"));
    assert!(err.is_some(), "{what}: damaged pack opened");
    assert!(largest < LARGE, "{what}: asked for {largest} bytes");
}

/// Sets the count at `rel` in the section of `kind` to a large value and to
/// `u32::MAX`; both opens must fail without a large request.
fn count_is_checked(kind: u16, rel: usize, big: u32, what: &str) {
    let _serial = serial();
    let pack = shaped_pack();
    assert!(Frozen::from_bytes(&pack, OpenCheck::Full).is_ok(), "unpatched pack opens");
    refused_small(&with_u32(&pack, kind, rel, big), what);
    refused_small(&with_u32(&pack, kind, rel, u32::MAX), what);
}

/// Sets the stored `raw_len` and the VLZ header of the first block whose
/// flags are `want` to `raw_len`, then reseals.
fn declare_block_len(pack: &[u8], want: u8, raw_len: u32) -> Vec<u8> {
    let mut file = pack.to_vec();
    let (dir, off, _) = section(&file, SEC_STRB);
    let count = read_u32(&file, off);
    let mut at = off + 4;
    let mut patched = false;
    for _ in 0..count {
        let flags = file[at + 4];
        let stored_len = read_u32(&file, at + 12) as usize;
        let data = at + 16;
        if flags == want {
            assert_eq!(&file[data..data + 4], b"VLZ1");
            file[at + 8..at + 12].copy_from_slice(&raw_len.to_le_bytes());
            file[data + 4..data + 12].copy_from_slice(&u64::from(raw_len).to_le_bytes());
            patched = true;
            break;
        }
        at = data + stored_len;
    }
    assert!(patched, "no block with flags {want}");
    reseal(&mut file, dir);
    file
}

/// Replaces the section of `kind` with `bytes`, lays every section out again
/// in file order after the directory, and repairs the CRCs and the pack hash.
fn replace_section(pack: &[u8], kind: u16, bytes: &[u8]) -> Vec<u8> {
    let sections = read_u32(pack, 84) as usize;
    let dir_end = PACK_HEADER + sections * PACK_DIR;
    let mut order: Vec<usize> = (0..sections).map(|index| PACK_HEADER + index * PACK_DIR).collect();
    order.sort_by_key(|&dir| read_u64(pack, dir + 8));
    let mut file = pack[..dir_end].to_vec();
    for dir in order {
        let off = read_u64(pack, dir + 8);
        let len = read_u64(pack, dir + 16);
        let body = if u16::from_le_bytes([pack[dir], pack[dir + 1]]) == kind { bytes } else { &pack[off..off + len] };
        let at = file.len() as u64;
        file.extend_from_slice(body);
        file[dir + 8..dir + 16].copy_from_slice(&at.to_le_bytes());
        file[dir + 16..dir + 24].copy_from_slice(&(body.len() as u64).to_le_bytes());
        file[dir + 24..dir + 28].copy_from_slice(&crc32c(body).to_le_bytes());
    }
    let digest = sha256(&file);
    file.extend_from_slice(&digest);
    file
}

/// A VLZ block of `raw` bytes of `a`: one literal, then one match at offset
/// 1 whose length runs through extension bytes. About `raw / 255` bytes.
fn run_block(raw: u32) -> Vec<u8> {
    let mut block = b"VLZ1".to_vec();
    block.extend_from_slice(&u64::from(raw).to_le_bytes());
    block.extend_from_slice(&[0x1F, b'a', 1, 0]);
    let mut rest = raw as usize - 20;
    while rest >= 255 {
        block.push(255);
        rest -= 255;
    }
    block.push(rest as u8);
    block
}

/// The pack with `extra` hot compressed blocks of `raw` bytes each appended
/// to its string block section.
fn with_hot_runs(pack: &[u8], extra: u32, raw: u32) -> Vec<u8> {
    let (_, off, len) = section(pack, SEC_STRB);
    let mut strb = (read_u32(pack, off) + extra).to_le_bytes().to_vec();
    strb.extend_from_slice(&pack[off + 4..off + len]);
    let data = run_block(raw);
    for _ in 0..extra {
        strb.extend_from_slice(&0u32.to_le_bytes());
        strb.extend_from_slice(&[HOT_COMPRESSED, 0, 0, 0]);
        strb.extend_from_slice(&raw.to_le_bytes());
        strb.extend_from_slice(&(data.len() as u32).to_le_bytes());
        strb.extend_from_slice(&data);
    }
    replace_section(pack, SEC_STRB, &strb)
}

/// The pack with the data of every block whose flags are `want` replaced by
/// a run of `raw` bytes. String references stay inside the new text.
fn with_block_runs(pack: &[u8], want: u8, raw: u32) -> Vec<u8> {
    let (_, off, len) = section(pack, SEC_STRB);
    let count = read_u32(pack, off);
    let data = run_block(raw);
    let mut strb = count.to_le_bytes().to_vec();
    let mut at = off + 4;
    let mut hit = 0;
    for _ in 0..count {
        let flags = pack[at + 4];
        let stored_len = read_u32(pack, at + 12) as usize;
        if flags == want {
            strb.extend_from_slice(&pack[at..at + 8]);
            strb.extend_from_slice(&raw.to_le_bytes());
            strb.extend_from_slice(&(data.len() as u32).to_le_bytes());
            strb.extend_from_slice(&data);
            hit += 1;
        } else {
            strb.extend_from_slice(&pack[at..at + 16 + stored_len]);
        }
        at += 16 + stored_len;
    }
    assert!(hit > 0, "no block with flags {want}");
    assert_eq!(at, off + len, "string block section walked");
    replace_section(pack, SEC_STRB, &strb)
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

/// A trailer seal that is only well formed: `Candidate::open` checks its
/// shape, not its signature.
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

fn push_item(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// A formal 1.1 file holding the 1.0 sections of `pack`, a source section,
/// opaque `SLCW`, the given `REQM`, and loose seals.
fn formal_from(pack: &[u8], reqm: Vec<u8>) -> Vec<u8> {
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
    let mut sections: Vec<(u16, Vec<u8>)> = Vec::new();
    for kind in [1u16, 2, 3, 4, 5, 7, 12] {
        let (_, off, len) = section(pack, kind);
        sections.push((kind, pack[off..off + len].to_vec()));
    }
    sections.push((13, srcs));
    sections.push((14, vec![0xff]));
    sections.push((15, reqm));
    let mut body = vec![0u8; PACK_HEADER + sections.len() * PACK_DIR];
    let mut cursor = body.len();
    for (index, (kind, bytes)) in sections.iter().enumerate() {
        let at = PACK_HEADER + index * PACK_DIR;
        put_u16(&mut body, at, *kind);
        put_u16(&mut body, at + 2, 1);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &sections {
        body.extend_from_slice(bytes);
    }
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, 7);
    // root zero, the source's db_root
    body[52..84].copy_from_slice(&[0x51; 32]);
    put_u32(&mut body, 84, sections.len() as u32);
    let header = crc32c(&body[..88]);
    put_u32(&mut body, 88, header);
    let body_len = body.len() as u32;
    put_u32(&mut body, 92, body_len);
    let digest = sha256(&body);
    let mut file = body;
    file.extend_from_slice(&digest);
    let release = loose_seal("release", 0x09);
    let snapshot = loose_seal("snapshot", 0x0a);
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut trailer = b"VTRL".to_vec();
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&2u16.to_le_bytes());
    trailer.extend_from_slice(&(total as u32).to_le_bytes());
    push_item(&mut trailer, 1, &release);
    push_item(&mut trailer, 2, &snapshot);
    let crc = crc32c(&trailer);
    trailer.extend_from_slice(&crc.to_le_bytes());
    file.extend_from_slice(&trailer);
    file
}

fn cold_pack() -> Vec<u8> {
    let mut profile = FreezeProfile::default();
    profile.cold = vec![("cards".to_owned(), "main".to_owned())];
    build_pack(&source(), &profile).expect("cold pack")
}

/// A cold pack whose cold block decodes to 64 MiB of `a` from about 260 KiB.
fn cold_bomb() -> Vec<u8> {
    let bomb = with_block_runs(&cold_pack(), COLD_COMPRESSED, 64 << 20);
    assert!(bomb.len() < 1 << 20, "bomb is {} bytes", bomb.len());
    bomb
}

fn cold_limit(got: Option<&Error>, file_len: usize) -> bool {
    matches!(got, Some(Error::Limit { what: "cold string blocks", max }) if *max == COLD_RAW_RATIO * file_len as u64)
}

/// Mixed text and catalog records like the ones measured for the ratios,
/// every partition cold and compressed.
fn normal_cold_pack(mixed: bool) -> Vec<u8> {
    let unit = "分類 tw：您好，這是測試文字，請稍後再撥。group=tw hello=你好 ";
    let records = (0..2000usize)
        .map(|i| {
            let byte = (i % 200) as u8;
            let fields = if mixed {
                vec![
                    field("title", byte, Value::Str(format!("{unit} #{i} {}", i * 7919 % 1000))),
                    field("cc", byte, Value::Str(["tw", "us", "jp", "de"][i % 4].to_owned())),
                    field("note", byte, Value::Str(format!("note {} for record {i}", i % 37))),
                ]
            } else {
                vec![
                    field("name", byte, Value::Str(format!("Product {i} model X{}", i % 13))),
                    field("desc", byte, Value::Str(format!("A durable item, size {} cm, color {}", i % 50, ["red", "blue", "green"][i % 3]))),
                    field("price", byte, Value::Int((i * 37 % 10_000) as i64)),
                ]
            };
            Record::Live { id: format!("r{i:05}"), fields }
        })
        .collect();
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    let mut profile = FreezeProfile::default();
    profile.cold = vec![("cards".to_owned(), "main".to_owned())];
    build_pack(&src, &profile).expect("normal cold pack")
}

#[test]
fn vlz_short_body_reserves_little() {
    let _serial = serial();
    let mut block = b"VLZ1".to_vec();
    block.extend_from_slice(&(1u64 << 32).to_le_bytes());
    block.extend_from_slice(&[0x10, b'a']);
    let (got, largest) = largest_during(|| vlz::decompress(&block, usize::MAX));
    assert_eq!(got, Err(vlz::Error::Truncated));
    assert!(largest < LARGE, "a 4 GiB declared length over a two-byte body asked for {largest} bytes");
}

#[test]
fn vlz_valid_block_still_decodes() {
    let _serial = serial();
    let plain = vec![7u8; 200_000];
    let packed = vlz::compress(&plain);
    assert!(packed.len() < LARGE, "sample compresses");
    assert_eq!(vlz::decompress(&packed, usize::MAX).expect("decode"), plain);
}

#[test]
fn vpk_hot_block_over_cap_is_refused() {
    let _serial = serial();
    let pack = shaped_pack();
    assert!(Frozen::from_bytes(&pack, OpenCheck::Full).is_ok(), "unpatched pack opens");
    let bad = declare_block_len(&pack, HOT_COMPRESSED, u32::MAX);
    let (got, largest) = largest_during(|| Frozen::from_bytes(&bad, OpenCheck::Crc).err());
    assert!(matches!(got, Some(Error::Limit { what: "hot string blocks", .. })), "huge hot raw_len: {got:?}");
    assert!(largest < LARGE, "a 4 GiB hot string block asked for {largest} bytes");
}

#[test]
fn vpk_cold_block_over_cap_is_refused() {
    let _serial = serial();
    let pack = cold_pack();
    let main = [PartKey { table: "cards", partition: "main" }];
    let opened = Frozen::from_bytes(&pack, OpenCheck::Full).expect("unpatched pack opens");
    assert!(opened.call_cx(&main).is_ok(), "unpatched cold blocks load");
    let bad = declare_block_len(&pack, COLD_COMPRESSED, u32::MAX);
    let opened = Frozen::from_bytes(&bad, OpenCheck::Crc).expect("cold blocks are not decoded at open");
    let (got, largest) = largest_during(|| opened.call_cx(&main).err());
    // A small file reaches the cold total before the per-block cap.
    assert!(cold_limit(got.as_ref(), bad.len()), "huge cold raw_len: {got:?}");
    assert!(largest < LARGE, "a 4 GiB cold string block asked for {largest} bytes");
}

#[test]
fn cold_bomb_call_cx_is_refused() {
    let _serial = serial();
    let bomb = cold_bomb();
    let opened = Frozen::from_bytes(&bomb, OpenCheck::Crc).expect("cold blocks are not decoded at open");
    let main = [PartKey { table: "cards", partition: "main" }];
    let (got, largest) = largest_during(|| catch_unwind(AssertUnwindSafe(|| opened.call_cx(&main).err())));
    let got = got.unwrap_or_else(|_| panic!("call_cx panicked"));
    assert!(cold_limit(got.as_ref(), bomb.len()), "cold bomb call_cx: {got:?}");
    assert!(largest < LARGE, "cold bomb call_cx asked for {largest} bytes");
}

#[test]
fn cold_bomb_verify_is_refused() {
    let _serial = serial();
    let bomb = cold_bomb();
    let (got, largest) = largest_during(|| catch_unwind(|| Frozen::from_bytes(&bomb, OpenCheck::Full).err()));
    let got = got.unwrap_or_else(|_| panic!("full open panicked"));
    assert!(cold_limit(got.as_ref(), bomb.len()), "cold bomb full open: {got:?}");
    assert!(largest <= bomb.len() + LARGE, "cold bomb full open asked for {largest} bytes");
}

#[test]
fn cold_bomb_selftest_is_refused() {
    let _serial = serial();
    let bomb = cold_bomb();
    let opened = Frozen::from_bytes(&bomb, OpenCheck::Crc).expect("cold blocks are not decoded at open");
    let (got, largest) = largest_during(|| catch_unwind(AssertUnwindSafe(|| opened.selftest().err())));
    let got = got.unwrap_or_else(|_| panic!("selftest panicked"));
    assert!(cold_limit(got.as_ref(), bomb.len()), "cold bomb selftest: {got:?}");
    assert!(largest < LARGE, "cold bomb selftest asked for {largest} bytes");
}

const RUN: usize = 1 << 20;

/// Four cold partitions, each one record holding a 1 MiB run of one letter.
/// The builder writes consistent hashes, so proof work reaches every row;
/// each block fits the cold total alone but not all four together.
fn four_cold_runs() -> Vec<u8> {
    let mut src = DumpSource::new();
    let mut profile = FreezeProfile::default();
    for (index, scope) in ["p0", "p1", "p2", "p3"].into_iter().enumerate() {
        let letter = char::from(b'a' + index as u8);
        src.add_dump(Dump {
            table: "cards".to_owned(),
            scope: scope.to_owned(),
            records: vec![Record::Live {
                id: format!("c{index}"),
                fields: vec![field("body", 10 + index as u8, Value::Str(letter.to_string().repeat(RUN)))],
            }],
        })
        .expect("dump");
        profile.cold.push(("cards".to_owned(), scope.to_owned()));
    }
    let bomb = build_pack(&src, &profile).expect("four cold parts");
    let budget = COLD_RAW_RATIO * bomb.len() as u64;
    assert!((RUN as u64) < budget && 4 * RUN as u64 > budget, "run {RUN}, budget {budget}");
    bomb
}

/// The self-test asks for three of the four rows. Each query used to start
/// a new cache, so no single query reached the cold total.
#[test]
fn cold_blocks_add_up_across_selftest_queries() {
    let _serial = serial();
    let bomb = four_cold_runs();
    let opened = Frozen::from_bytes(&bomb, OpenCheck::Crc).expect("cold blocks are not decoded at open");
    let got = opened.selftest().err();
    assert!(cold_limit(got.as_ref(), bomb.len()), "four cold blocks, selftest: {got:?}");
}

/// The same pack as a formal 1.1 file: `selftest_formal` shares the cache.
#[test]
fn cold_blocks_add_up_in_formal_selftest() {
    let _serial = serial();
    let bomb = four_cold_runs();
    let file = formal_from(&bomb, vec![0xff]);
    let candidate = Candidate::open(&file).expect("formal frame");
    let got = selftest_formal(&file, &candidate).err();
    assert!(cold_limit(got.as_ref(), file.len()), "four cold blocks, formal selftest: {got:?}");
}

#[test]
fn cold_blocks_add_up_across_rows() {
    let _serial = serial();
    let bomb = four_cold_runs();

    let (got, largest) = largest_during(|| Frozen::from_bytes(&bomb, OpenCheck::Full).err());
    assert!(cold_limit(got.as_ref(), bomb.len()), "four cold blocks, full open: {got:?}");
    assert!(largest <= bomb.len() + 2 * RUN + LARGE, "full open asked for {largest} bytes");

    let opened = Frozen::from_bytes(&bomb, OpenCheck::Crc).expect("cold blocks are not decoded at open");
    let one = [PartKey { table: "cards", partition: "p0" }];
    assert!(opened.call_cx(&one).is_ok(), "one cold part fits");
    let all: Vec<PartKey<'_>> = ["p0", "p1", "p2", "p3"].into_iter().map(|partition| PartKey { table: "cards", partition }).collect();
    let (got, largest) = largest_during(|| opened.call_cx(&all).err());
    assert!(cold_limit(got.as_ref(), bomb.len()), "four cold parts in one call: {got:?}");
    assert!(largest < LARGE, "call_cx asked for {largest} bytes");
}

#[test]
fn normal_cold_packs_still_verify_and_load() {
    let _serial = serial();
    let main = [PartKey { table: "cards", partition: "main" }];
    for mixed in [true, false] {
        let pack = normal_cold_pack(mixed);
        let opened = Frozen::from_bytes(&pack, OpenCheck::Full).expect("full open verifies the roots");
        opened.selftest().expect("selftest");
        let rec = opened.get("cards", "r01999").expect("lookup").expect("row");
        assert!(rec.record_hash().expect("record hash").is_some(), "proof section");
        assert!(opened.call_cx(&main).is_ok(), "every cold block loads");
    }
}

/// The audit's pack: four hot blocks of 64 MiB each in about 1 MiB of file.
#[test]
fn vpk_hot_blocks_over_total_are_refused() {
    let _serial = serial();
    let bomb = with_hot_runs(&shaped_pack(), 4, 64 << 20);
    assert!(bomb.len() < 2 << 20, "bomb is {} bytes", bomb.len());
    let max = HOT_RAW_RATIO * bomb.len() as u64;
    let (got, largest) = largest_during(|| catch_unwind(|| Frozen::from_bytes(&bomb, OpenCheck::Crc).err()));
    let got = got.unwrap_or_else(|_| panic!("open panicked"));
    assert!(matches!(got, Some(Error::Limit { what: "hot string blocks", max: m }) if m == max), "bomb: {got:?}");
    assert!(largest <= bomb.len() + LARGE, "bomb asked for {largest} bytes");
    let leaked: &'static [u8] = Box::leak(bomb.clone().into_boxed_slice());
    let (got, largest) = largest_during(|| Frozen::from_static(leaked, OpenCheck::Crc).err());
    assert!(matches!(got, Some(Error::Limit { what: "hot string blocks", .. })), "static bomb: {got:?}");
    assert!(largest < LARGE, "static bomb asked for {largest} bytes");
}

#[test]
fn vpk_hot_blocks_within_total_still_open() {
    let _serial = serial();
    let base = shaped_pack();
    let raw = u32::try_from(base.len() * 32).expect("small pack");
    let pack = with_hot_runs(&base, 1, raw);
    let opened = Frozen::from_bytes(&pack, OpenCheck::Crc);
    assert!(opened.is_ok(), "{raw} bytes of hot text in a {}-byte pack: {:?}", pack.len(), opened.err());
}

#[test]
fn normal_hot_compressed_pack_opens() {
    let _serial = serial();
    let records = (0..400u16)
        .map(|i| {
            let byte = (i % 200) as u8;
            card(&format!("r{i:03}"), byte, ["tw", "us", "jp"][usize::from(i % 3)], &format!("{}", 100 + i), ["east", "west"][usize::from(i % 2)], i64::from(i % 9) + 1)
        })
        .collect();
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    let mut profile = FreezeProfile::default();
    profile.compress_hot = true;
    let pack = build_pack(&src, &profile).expect("pack");
    let opened = Frozen::from_bytes(&pack, OpenCheck::Full).expect("normal pack opens");
    assert_eq!(opened.len(), pack.len());
}

#[test]
fn parts_count_is_checked() {
    count_is_checked(SEC_PART, 0, BIG_COUNT, "parts");
}

#[test]
fn tables_count_is_checked() {
    count_is_checked(SEC_RECS, 0, MAX_ROWS, "tables");
}

#[test]
fn bundles_count_is_checked() {
    count_is_checked(SEC_BNDL, 0, BIG_COUNT, "bundles");
}

#[test]
fn letters_count_is_checked() {
    count_is_checked(SEC_LTR2, 0, BIG_COUNT, "letters");
}

#[test]
fn pools_count_is_checked() {
    count_is_checked(SEC_POOL, 0, BIG_COUNT, "pools");
}

#[test]
fn tries_count_is_checked() {
    count_is_checked(SEC_TRIE, 0, BIG_COUNT, "tries");
}

#[test]
fn trie_node_count_is_checked() {
    // count, name, then the first trie's node count
    count_is_checked(SEC_TRIE, 8, BIG_COUNT, "trie nodes");
}

#[test]
fn groups_count_is_checked() {
    count_is_checked(SEC_GRP, 0, BIG_COUNT, "groups");
}

const SEC_PROOF: u16 = 7;
const SEC_SELFTEST: u16 = 12;
const PROOF_COPY_RATIO: u64 = 256;
const REQM_MAX: u64 = 1 << 20;

fn default_pack() -> Vec<u8> {
    build_pack(&source(), &FreezeProfile::default()).expect("pack")
}

fn copy_limit(got: Option<&Error>, file_len: usize) -> bool {
    matches!(got, Some(Error::Limit { what: "proof copies", max }) if *max == PROOF_COPY_RATIO * file_len as u64)
}

/// A pack with one record `x` whose fields are `fields`, hot and uncompressed.
fn one_record_pack(fields: Vec<Field>) -> Vec<u8> {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![Record::Live { id: "x".to_owned(), fields }],
    })
    .expect("dump");
    build_pack(&src, &FreezeProfile::default()).expect("pack")
}

/// `len` bytes of text that do not repeat in short runs.
fn varied_text(len: usize) -> String {
    (0..len).map(|i| char::from(b'a' + ((i * 7 + i / 26) % 26) as u8)).collect()
}

/// Every table points at the same row entries. Each table fits the section
/// alone; together they would reserve `TABLES * ROWS` entries.
#[test]
fn tables_cannot_share_rows() {
    const TABLES: usize = 2000;
    const ROWS: usize = 2000;
    let _serial = serial();
    let header = 12 + 12 * TABLES;
    let len = header + 24 * ROWS;
    let mut recs = vec![0u8; len];
    put_u32(&mut recs, 0, TABLES as u32);
    put_u32(&mut recs, 4, len as u32);
    put_u32(&mut recs, 8, len as u32);
    for table in 0..TABLES {
        put_u32(&mut recs, 12 + 12 * table + 4, ROWS as u32);
        put_u32(&mut recs, 12 + 12 * table + 8, header as u32);
    }
    for row in 0..ROWS {
        // empty id and body at the end of the section
        put_u32(&mut recs, header + 24 * row, len as u32);
        put_u32(&mut recs, header + 24 * row + 8, len as u32);
    }
    let bad = replace_section(&default_pack(), SEC_RECS, &recs);
    let (got, peak) = peak_during(|| catch_unwind(|| Frozen::from_bytes(&bad, OpenCheck::Crc).err()));
    let got = got.unwrap_or_else(|_| panic!("open panicked"));
    assert!(got.is_some(), "shared rows opened");
    assert!(peak < bad.len() + (4 << 20), "shared rows held {peak} bytes at once");
}

/// One list of 1000 references to the same 12 KiB string: about 25 KiB of
/// file that a proof pass would copy into 12 MiB of values.
#[test]
fn aliased_strings_are_counted() {
    let _serial = serial();
    let text = varied_text(12 << 10);
    let pack = one_record_pack(vec![field("tags", 1, Value::List(vec![Value::Str(text); 1000]))]);
    let budget = PROOF_COPY_RATIO as usize * pack.len();
    assert!(budget < 1000 * (12 << 10), "pack is {} bytes", pack.len());

    let (got, peak) = peak_during(|| catch_unwind(|| Frozen::from_bytes(&pack, OpenCheck::Full).err()));
    let got = got.unwrap_or_else(|_| panic!("open panicked"));
    assert!(copy_limit(got.as_ref(), pack.len()), "aliased strings, full open: {got:?}");
    assert!(peak < pack.len() + budget + (4 << 20), "full open held {peak} bytes at once");

    let opened = Frozen::from_bytes(&pack, OpenCheck::Crc).expect("crc open");
    let got = opened.selftest().err();
    assert!(copy_limit(got.as_ref(), pack.len()), "aliased strings, selftest: {got:?}");
}

/// A self-test section asking for the same 32 KiB record 2000 times. One
/// query fits; the copies of all of them do not.
#[test]
fn repeated_selftest_queries_are_counted() {
    let _serial = serial();
    let pack = one_record_pack(vec![field("body", 1, Value::Str(varied_text(32 << 10)))]);
    let mut tests = 1u32.to_le_bytes().to_vec();
    tests.extend_from_slice(&2000u32.to_le_bytes());
    for _ in 0..2000 {
        for text in ["cards", "x"] {
            tests.extend_from_slice(&(text.len() as u32).to_le_bytes());
            tests.extend_from_slice(text.as_bytes());
        }
    }
    tests.extend_from_slice(&0u32.to_le_bytes());
    tests.extend_from_slice(&0u32.to_le_bytes());
    tests.extend_from_slice(&[0; 32]);
    let bad = replace_section(&pack, SEC_SELFTEST, &tests);
    let opened = Frozen::from_bytes(&bad, OpenCheck::Crc).expect("crc open");
    let got = opened.selftest().err();
    assert!(copy_limit(got.as_ref(), bad.len()), "repeated queries: {got:?}");
}

/// Packs whose rows share long text still verify: the copy ratio is far
/// above what shared text produces.
#[test]
fn shared_long_text_still_verifies() {
    let _serial = serial();
    let terms = varied_text(4 << 10);
    let records = (0..2000usize)
        .map(|i| Record::Live {
            id: format!("r{i:05}"),
            fields: vec![
                field("title", (i % 200) as u8, Value::Str(format!("item {i}"))),
                field("terms", (i % 200) as u8, Value::Str(terms.clone())),
            ],
        })
        .collect();
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    for cold in [false, true] {
        let mut profile = FreezeProfile::default();
        if cold {
            profile.cold = vec![("cards".to_owned(), "main".to_owned())];
        }
        let pack = build_pack(&src, &profile).expect("pack");
        let opened = Frozen::from_bytes(&pack, OpenCheck::Full).expect("full open");
        opened.selftest().expect("selftest");
    }
}

/// The first proof record claims 2^24 fields.
#[test]
fn proof_field_count_is_checked() {
    let _serial = serial();
    let pack = default_pack();
    let mut bad = pack.clone();
    let (dir, off, _) = section(&bad, SEC_PROOF);
    let first = off + read_u32(&bad, off + 4) as usize;
    put_u32(&mut bad, first + 32, BIG_COUNT);
    reseal(&mut bad, dir);
    let opened = Frozen::from_bytes(&bad, OpenCheck::Crc).expect("proof records are read on demand");
    let mut refused = 0;
    for id in ["a1", "a2"] {
        let rec = opened.get("cards", id).expect("lookup").expect("row");
        let proof = rec.proof().expect("proof").expect("proof section");
        let (got, largest) = largest_during(|| proof.fields().map(|fields| fields.len()));
        refused += usize::from(got.is_err());
        assert!(largest < LARGE, "{id}: proof fields asked for {largest} bytes");
    }
    assert_eq!(refused, 1, "one proof record was patched");
}

/// A part count one past what the section holds, in a 1 MiB section.
/// `from_static` copies nothing, so a reservation for the count stands out.
#[test]
fn parts_count_one_past_the_section() {
    const PARTS: usize = 128 << 10;
    let _serial = serial();
    let mut parts = ((PARTS + 1) as u32).to_le_bytes().to_vec();
    parts.resize(4 + 8 * PARTS, 0);
    let bad = replace_section(&default_pack(), SEC_PART, &parts);
    let leaked: &'static [u8] = Box::leak(bad.into_boxed_slice());
    let (got, largest) = largest_during(|| Frozen::from_static(leaked, OpenCheck::Crc).err());
    assert!(got.is_some(), "one part too many opened");
    assert!(largest < 4 * PARTS, "parts asked for {largest} bytes");
}

#[test]
fn reqm_over_cap_is_refused() {
    let _serial = serial();
    let file = formal_from(&default_pack(), vec![0; REQM_MAX as usize + 1]);
    let candidate = Candidate::open(&file).expect("formal frame");
    let trusted = ReleaseProfile { tree: ProfileTree::Level(1), tables: Vec::new() };
    let (got, largest) = largest_during(|| bind_release(&file, &candidate, &trusted).err());
    assert!(matches!(got, Some(Error::Limit { what: "reqm", max: REQM_MAX })), "large REQM: {got:?}");
    assert!(largest < LARGE, "REQM check asked for {largest} bytes");
}

/// The hash `HIDX` slots use for a record id.
fn id_slot_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

/// A formal 1.1 file with one table named by `name_len` bytes and `rows`
/// empty records, a release profile that matches `trusted`, and an empty
/// skeleton, so `bind_release` reaches the packed rows.
fn long_table_name_formal(name_len: usize, rows: usize, trusted: &ReleaseProfile) -> Vec<u8> {
    let table_name = format!("t{}", "a".repeat(name_len - 1));
    let mut names = 1u32.to_le_bytes().to_vec();
    names.extend_from_slice(&(table_name.len() as u32).to_le_bytes());
    names.extend_from_slice(table_name.as_bytes());

    let mut parts = 1u32.to_le_bytes().to_vec();
    parts.extend_from_slice(&[0; 8]);

    let rows_off = 24usize;
    let id_blob = rows_off + rows * 24;
    let id_of = |i: usize| format!("r{i:04}");
    let id_len = id_of(0).len();
    let body_off = id_blob + rows * id_len;
    let mut ids = Vec::new();
    let mut entries = Vec::new();
    for i in 0..rows {
        let id = id_of(i);
        entries.extend_from_slice(&((id_blob + ids.len()) as u32).to_le_bytes());
        entries.extend_from_slice(&(id.len() as u32).to_le_bytes());
        entries.extend_from_slice(&(body_off as u32).to_le_bytes());
        entries.extend_from_slice(&4u32.to_le_bytes());
        entries.extend_from_slice(&[0; 8]);
        ids.extend_from_slice(id.as_bytes());
    }
    let mut recs = 1u32.to_le_bytes().to_vec();
    recs.extend_from_slice(&(id_blob as u32).to_le_bytes());
    recs.extend_from_slice(&(body_off as u32).to_le_bytes());
    recs.extend_from_slice(&0u32.to_le_bytes());
    recs.extend_from_slice(&(rows as u32).to_le_bytes());
    recs.extend_from_slice(&(rows_off as u32).to_le_bytes());
    recs.extend_from_slice(&entries);
    recs.extend_from_slice(&ids);
    // every row shares one empty body
    recs.extend_from_slice(&0u32.to_le_bytes());

    let cap = (rows * 2).next_power_of_two();
    let mut slots = vec![u32::MAX; cap];
    for i in 0..rows {
        let mut at = id_slot_hash(id_of(i).as_bytes()) as usize & (cap - 1);
        while slots[at] != u32::MAX {
            at = (at + 1) & (cap - 1);
        }
        slots[at] = i as u32;
    }
    let mut hidx = 1u32.to_le_bytes().to_vec();
    hidx.extend_from_slice(&(cap as u32).to_le_bytes());
    for slot in slots {
        hidx.extend_from_slice(&slot.to_le_bytes());
    }

    let mut proof = ((rows + 1) as u32).to_le_bytes().to_vec();
    let first = 4 + (rows + 1) * 4;
    for i in 0..=rows {
        proof.extend_from_slice(&((first + i * 36) as u32).to_le_bytes());
    }
    proof.resize(first + rows * 36, 0);

    let mut selftest = 1u32.to_le_bytes().to_vec();
    selftest.extend_from_slice(&[0; 12 + 32]);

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
    let slcw = Skeleton { root: Hash::ZERO, anchor: Anchor::Db, tables: Vec::new() }.encode().expect("skeleton");
    let sections: Vec<(u16, Vec<u8>)> = vec![
        (1, names),
        (2, parts),
        (3, 0u32.to_le_bytes().to_vec()),
        (SEC_RECS, recs),
        (5, hidx),
        (7, proof),
        (12, selftest),
        (13, srcs),
        (14, slcw),
        (15, trusted.to_ce().expect("reqm")),
    ];
    let mut body = vec![0u8; PACK_HEADER + sections.len() * PACK_DIR];
    let mut cursor = body.len();
    for (index, (kind, bytes)) in sections.iter().enumerate() {
        let at = PACK_HEADER + index * PACK_DIR;
        put_u16(&mut body, at, *kind);
        put_u16(&mut body, at + 2, 1);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &sections {
        body.extend_from_slice(bytes);
    }
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, 7);
    body[52..84].copy_from_slice(&trusted.profile_hash().expect("profile hash").0);
    put_u32(&mut body, 84, sections.len() as u32);
    let header = crc32c(&body[..88]);
    put_u32(&mut body, 88, header);
    let body_len = body.len() as u32;
    put_u32(&mut body, 92, body_len);
    let digest = sha256(&body);
    let mut file = body;
    file.extend_from_slice(&digest);
    let release = loose_seal("release", 0x09);
    let snapshot = loose_seal("snapshot", 0x0a);
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut trailer = b"VTRL".to_vec();
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&2u16.to_le_bytes());
    trailer.extend_from_slice(&(total as u32).to_le_bytes());
    push_item(&mut trailer, 1, &release);
    push_item(&mut trailer, 2, &snapshot);
    let crc = crc32c(&trailer);
    trailer.extend_from_slice(&crc.to_le_bytes());
    file.extend_from_slice(&trailer);
    file
}

/// 1500 rows of one table with a 256 KiB name: each packed row would keep
/// its own copy of the name, 384 MiB from a file of about 380 KiB. A table
/// name is at most 255 bytes, as writers make it (Mythos F-1), so the file
/// is refused before any row is copied.
#[test]
fn packed_rows_count_the_table_name_of_every_row() {
    let _serial = serial();
    let trusted = ReleaseProfile { tree: ProfileTree::Db, tables: Vec::new() };
    let file = long_table_name_formal(256 << 10, 1500, &trusted);
    let budget = PROOF_COPY_RATIO as usize * file.len();
    assert!(budget < 1500 * (256 << 10), "file is {} bytes", file.len());
    let candidate = Candidate::open(&file).expect("formal frame");
    let (got, peak) = peak_during(|| catch_unwind(AssertUnwindSafe(|| bind_release(&file, &candidate, &trusted).err())));
    let got = got.unwrap_or_else(|_| panic!("bind_release panicked"));
    assert!(matches!(got, Some(Error::Limit { what: "table name", max: 255 })), "long table name: {got:?}");
    assert!(peak < file.len() + (8 << 20), "bind_release held {peak} bytes at once");
}

const SEC_HIDX: u16 = 5;

/// Offset, inside `RECS`, of the first row entry of table 0.
fn first_row(pack: &[u8]) -> usize {
    let (_, off, _) = section(pack, SEC_RECS);
    read_u32(pack, off + 12 + 8) as usize
}

/// Mythos F-1: rows that all name the same id bytes. Each row's id fits
/// the id region; together they do not, and every later pass would read
/// the shared bytes once per row.
#[test]
fn overlapping_record_ids_are_refused_at_open() {
    let _serial = serial();
    let pack = default_pack();
    assert!(Frozen::from_bytes(&pack, OpenCheck::Crc).is_ok());
    let row = first_row(&pack);
    let (_, off, _) = section(&pack, SEC_RECS);
    let first_id = read_u32(&pack, off + row);
    // Row 0 and row 1 both name the four id bytes "a1a2".
    let bad = with_u32(&pack, SEC_RECS, row + 4, 4);
    let bad = with_u32(&bad, SEC_RECS, row + 24, first_id);
    let bad = with_u32(&bad, SEC_RECS, row + 28, 4);
    let got = Frozen::from_bytes(&bad, OpenCheck::Crc).err();
    assert!(matches!(got, Some(Error::Corrupt { what: "record ids overlap", .. })), "{got:?}");
}

/// `count` records `r00000`.. of table `cards`, hot and uncompressed.
fn rows_pack(count: usize) -> Vec<u8> {
    let records = (0..count)
        .map(|i| Record::Live { id: format!("r{i:05}"), fields: vec![field("w", (i % 200) as u8, Value::Int(1))] })
        .collect();
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    build_pack(&src, &FreezeProfile::default()).expect("pack")
}

/// Mythos F-1: every row put in one run of hash slots from slot 0 (a
/// layout `Crc` does not walk) and a self-test of many misses. Each miss
/// that starts in the run walks it to its end; the self-test used to take
/// time that grows with rows times queries. It now stops at its work bound.
#[test]
fn a_self_test_walking_a_crowded_run_stops_at_its_work_bound() {
    const ROWS: usize = 2048;
    const MISSES: usize = 40_000;
    let _serial = serial();
    let pack = rows_pack(ROWS);
    let (_, off, _) = section(&pack, SEC_HIDX);
    let capacity = read_u32(&pack, off + 4) as usize;
    let mut slots = 1u32.to_le_bytes().to_vec();
    slots.extend_from_slice(&(capacity as u32).to_le_bytes());
    for slot in 0..capacity {
        let row = if slot < ROWS { slot as u32 } else { u32::MAX };
        slots.extend_from_slice(&row.to_le_bytes());
    }
    let crowded = replace_section(&pack, SEC_HIDX, &slots);
    let mut tests = 1u32.to_le_bytes().to_vec();
    tests.extend_from_slice(&0u32.to_le_bytes());
    tests.extend_from_slice(&(MISSES as u32).to_le_bytes());
    for i in 0..MISSES {
        for text in ["cards".to_owned(), format!("zz{i:06}")] {
            tests.extend_from_slice(&(text.len() as u32).to_le_bytes());
            tests.extend_from_slice(text.as_bytes());
        }
    }
    tests.extend_from_slice(&0u32.to_le_bytes());
    tests.extend_from_slice(&[0; 32]);
    let bad = replace_section(&crowded, SEC_SELFTEST, &tests);
    let opened = Frozen::from_bytes(&bad, OpenCheck::Crc).expect("crc open does not walk the slots");
    let got = opened.selftest().err();
    assert!(matches!(got, Some(Error::Limit { what: "pack work", .. })), "crowded self-test: {got:?}");
    // The pack as built passes its own self-test well inside the bound.
    Frozen::from_bytes(&pack, OpenCheck::Full).expect("full open").selftest().expect("selftest");
}

/// Mythos F-1: a pack built honestly from 4096 ids chosen so their hash
/// slots all start in the first eight. The writer lays them out as one run
/// of 4096 slots, a valid table: a full open's walk finds every row, but
/// each search walks the run from its start, about 8 million probes for a
/// file of about 600 KB. The walk stops at its work bound instead of taking
/// time that grows with the square of the rows.
#[test]
fn a_full_open_over_one_crowded_run_stops_at_its_work_bound() {
    const ROWS: usize = 4096;
    let _serial = serial();
    let plain = rows_pack(ROWS);
    let (_, off, _) = section(&plain, SEC_HIDX);
    let mask = read_u32(&plain, off + 4) as u64 - 1;
    let mut ids = Vec::with_capacity(ROWS);
    let mut n = 0u64;
    while ids.len() < ROWS {
        let id = format!("k{n:07}");
        if id_slot_hash(id.as_bytes()) & mask < 8 {
            ids.push(id);
        }
        n += 1;
    }
    let records = ids.iter().map(|id| Record::Live { id: id.clone(), fields: vec![field("w", 1, Value::Int(1))] }).collect();
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    let crowded = build_pack(&src, &FreezeProfile::default()).expect("pack");
    let (_, off, _) = section(&crowded, SEC_HIDX);
    assert_eq!(read_u32(&crowded, off + 4) as u64 - 1, mask, "same capacity");
    let got = Frozen::from_bytes(&crowded, OpenCheck::Full).err();
    assert!(matches!(got, Some(Error::Limit { what: "pack work", .. })), "crowded full open: {got:?}");
    // The same rows under ordinary ids walk well inside the bound.
    Frozen::from_bytes(&plain, OpenCheck::Full).expect("plain full open");
}

/// Mythos F-7: a candidate and a file it was not opened from (here, half
/// of it) are an error, not an out-of-range slice.
#[test]
fn a_candidate_with_another_file_is_an_error_not_a_panic() {
    let _serial = serial();
    let file = formal_from(&default_pack(), vec![0xff]);
    let candidate = Candidate::open(&file).expect("formal frame");
    let half = &file[..file.len() / 2];
    let got = catch_unwind(|| cretula::frozen::pack::selftest_digests(half, &candidate).err());
    let got = got.unwrap_or_else(|_| panic!("selftest_digests panicked on a short file"));
    assert!(got.is_some(), "a short file passed");
}

/// Mythos F-7: a record body too short for its field count yields an
/// error from `fields()`, as `field()` does, not an empty iterator.
#[test]
fn a_short_record_body_is_an_error_in_fields() {
    let _serial = serial();
    let pack = default_pack();
    let row = first_row(&pack);
    let bad = with_u32(&pack, SEC_RECS, row + 12, 2);
    let opened = Frozen::from_bytes(&bad, OpenCheck::Crc).expect("crc open does not walk bodies");
    let rec = opened.get("cards", "a1").expect("lookup").expect("row");
    let first = rec.fields().next();
    assert!(matches!(first, Some(Err(_))), "a two-byte body read as no fields");
}

/// Mythos F-3: a list of a million one-byte nulls becomes a million 32-byte
/// values while the full open checks the record hash. Those values now
/// count toward the same copy bound as the text a proof pass copies. Here
/// 53 records each copy one shared 8 KiB string through 1000 references
/// (about 434 MB in all, under the bound of 256 times the file) and one
/// record holds the nulls (about 35 MB more as values): under the bound when
/// only the text counted, over it with the values.
#[test]
fn values_built_from_a_record_count_toward_the_copy_bound() {
    const NULLS: usize = 1 << 20;
    const RECORDS: usize = 53;
    const REFS: usize = 1000;
    let _serial = serial();
    let text = varied_text(8 << 10);
    let mut records = vec![Record::Live { id: "n".to_owned(), fields: vec![field("nulls", 1, Value::List(vec![Value::Null; NULLS]))] }];
    for i in 0..RECORDS {
        records.push(Record::Live {
            id: format!("t{i:03}"),
            fields: vec![field("tags", (i % 200) as u8, Value::List(vec![Value::Str(text.clone()); REFS]))],
        });
    }
    let mut src = DumpSource::new();
    src.add_dump(Dump { table: "cards".to_owned(), scope: "main".to_owned(), records }).expect("dump");
    let pack = build_pack(&src, &FreezeProfile::default()).expect("pack");
    let budget = PROOF_COPY_RATIO as usize * pack.len();
    let text_copies = RECORDS * REFS * text.len();
    let values = 32 * (NULLS + RECORDS * REFS);
    assert!(text_copies + 4 * pack.len() < budget, "the text alone must fit: file {} bytes", pack.len());
    assert!(text_copies + values > budget + 4 * pack.len(), "the values must not fit: file {} bytes", pack.len());
    let (got, peak) = peak_during(|| Frozen::from_bytes(&pack, OpenCheck::Full).err());
    assert!(copy_limit(got.as_ref(), pack.len()), "values were not counted: {got:?}");
    assert!(peak < pack.len() + budget + (8 << 20), "the full open held {peak} bytes at once");
}

/// A CE value of `depth` nested lists, each declaring `count` items, then
/// `count` nulls: every level's count fits what is left of the bytes.
fn nested_lists(depth: usize, count: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..depth {
        out.push(0x07);
        cretula::varint::encode_u64(count as u64, &mut out);
    }
    out.resize(out.len() + count, 0);
    out
}

/// Mythos A-2: a CE value does not reserve its declared count at every
/// nesting level. Sixty lists of 4 Mi items each used to ask for
/// 60 × 128 MiB at once; what is left is the innermost list that does
/// decode, about 32 bytes per input byte.
#[test]
fn nested_ce_lists_do_not_reserve_their_counts() {
    let _serial = serial();
    let bomb = nested_lists(60, 4 << 20);
    let (got, peak) = peak_during(|| ce::decode(&bomb).is_err());
    assert!(got, "the nested lists decoded");
    assert!(peak < 40 * bomb.len(), "a {}-byte value held {peak} bytes at once", bomb.len());
}

/// Mythos A-6: a 16 MiB trust bundle whose anchor count fills the file
/// (four bytes per item) does not reserve that many statements.
#[test]
fn a_trust_bundle_does_not_reserve_its_declared_count() {
    use cretula::evidence::trust_bundle::{MAX_TRUST_BUNDLE_LEN, TrustBundle};

    let _serial = serial();
    let body_len = MAX_TRUST_BUNDLE_LEN - 4;
    let room = (body_len - 16) / 4;
    let mut file = b"VTB1".to_vec();
    file.extend_from_slice(&1u16.to_le_bytes());
    file.extend_from_slice(&0u16.to_le_bytes());
    file.extend_from_slice(&u32::try_from(room).expect("count").to_le_bytes());
    file.extend_from_slice(&0u32.to_le_bytes());
    file.resize(body_len, 0);
    let crc = crc32c(&file);
    file.extend_from_slice(&crc.to_le_bytes());
    let (got, largest) = largest_during(|| TrustBundle::decode(&file).is_err());
    assert!(got, "an empty statement decoded");
    assert!(largest < LARGE, "a {}-byte bundle asked for {largest} bytes", file.len());
}

/// Mythos A-2 through the whole `verify_pack` entry, on a real sealed pack
/// whose `REQM` is replaced by the report's two shapes: 8 MiB of one flat
/// list and 4 MiB of sixty nested lists.
#[cfg(all(feature = "raw", feature = "admin"))]
mod signed_pack {
    use std::sync::OnceLock;

    use cretula::evidence::Seal;
    use cretula::frozen::offline::{self, PackFault, PackInputs};
    use cretula::frozen::pack::Candidate;
    use cretula::frozen_profile::ReleaseProfile;

    use super::ci_common::{Line, insert_step};
    use super::e6b_support::*;
    use super::replay_common::T0;
    use super::{crc32c, nested_lists, peak_during, serial};

    const SEC_REQM: u16 = 15;
    /// A key that holds no role on the fixture chain.
    const STRANGER: u8 = 0x5a;
    /// Far below either bomb's reservation (the report measured 268 MiB and
    /// 8 GiB), far above what checking an honest pack takes (16 KiB).
    const PEAK_CAP: usize = 2 << 20;

    struct Sealed {
        profile: ReleaseProfile,
        rel: Seal,
        file: Vec<u8>,
    }

    fn db_pack() -> &'static Sealed {
        static FX: OnceLock<Sealed> = OnceLock::new();
        FX.get_or_init(|| {
            let profile = db_profile(&["w"], &[], &[]);
            let mut line = Line::new(&root_with(&profile));
            line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
            let repo = line.materialize();
            let dir = std::env::temp_dir().join(format!("decode-reserve-pack-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("fixture dir");
            let signed = agreed(&repo, "B", None, &dir, &spec(&profile)).expect("agreed");
            let (rel, file) = seal_pack(&signed, &device(), &inputs_of(&profile)).expect("sealed");
            let _ = std::fs::remove_dir_all(&dir);
            Sealed { profile, rel, file }
        })
    }

    /// The fixture body with its `REQM` replaced by `bytes`.
    fn body_with_reqm(bytes: &[u8]) -> Vec<u8> {
        let file = &db_pack().file;
        let body_len = u32::from_le_bytes(file[92..96].try_into().expect("body_len")) as usize;
        let body = &file[..body_len];
        let u64_at = |at: usize| u64::from_le_bytes(body[at..at + 8].try_into().expect("u64")) as usize;
        let count = u32::from_le_bytes(body[84..88].try_into().expect("count")) as usize;
        let entry = (0..count)
            .map(|i| 96 + i * 32)
            .find(|at| u16::from_le_bytes(body[*at..*at + 2].try_into().expect("kind")) == SEC_REQM)
            .expect("REQM");
        let (off, len) = (u64_at(entry + 8), u64_at(entry + 16));
        let mut out = body[..off].to_vec();
        out.extend_from_slice(bytes);
        out.extend_from_slice(&body[off + len..]);
        for at in (0..count).map(|i| 96 + i * 32) {
            let start = u64::from_le_bytes(out[at + 8..at + 16].try_into().expect("off")) as usize;
            if start > off {
                out[at + 8..at + 16].copy_from_slice(&((start - len + bytes.len()) as u64).to_le_bytes());
            }
        }
        out[entry + 16..entry + 24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        out[entry + 24..entry + 28].copy_from_slice(&crc32c(bytes).to_le_bytes());
        let total = u32::try_from(out.len()).expect("body_len");
        out[92..96].copy_from_slice(&total.to_le_bytes());
        out
    }

    /// A CE value of one flat list of `count` nulls.
    fn flat_list(count: usize) -> Vec<u8> {
        let mut out = vec![0x07];
        cretula::varint::encode_u64(count as u64, &mut out);
        out.resize(out.len() + count, 0);
        out
    }

    fn bombs() -> [(&'static str, Vec<u8>); 2] {
        [("flat 8 MiB", flat_list(8 << 20)), ("nested 4 MiB", nested_lists(60, 4 << 20))]
    }

    fn verify(file: &[u8], trust: &[u8]) -> Option<PackFault> {
        let profile = db_pack().profile.to_ce().expect("profile");
        offline::verify_pack(
            file,
            &PackInputs {
                trust_bundle: trust,
                genesis: s0().id().expect("genesis"),
                min_anchor: (1, s1().id().expect("id")),
                profile: &profile,
                manifest: b"cretula-manifest 1\n",
            },
        )
        .err()
    }

    /// Signed by a key the trust bundle does not vouch for: refused before
    /// `REQM` is decoded at all.
    #[test]
    fn an_oversized_profile_section_of_an_untrusted_pack_is_not_decoded() {
        let _serial = serial();
        let fx = db_pack();
        let snapshot = Candidate::open(&fx.file).expect("opens").snapshot_seal().to_vec();
        let trust = trust_of(&device(), &fx.rel);
        for (what, reqm) in bombs() {
            let (_, file) = reseal_by(STRANGER, &body_with_reqm(&reqm), &builtin_seal(), &snapshot);
            let (got, peak) = peak_during(|| verify(&file, &trust));
            let err = got.unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(matches!(err, PackFault::Untrusted { .. }), "{what}: {err:?}");
            assert!(peak < PEAK_CAP, "{what}: a {}-byte pack held {peak} bytes at once", file.len());
        }
    }

    /// Signed by the release key and listed: refused at the `REQM` cap,
    /// before it is decoded. The self-test before it may hold one copy of
    /// the file, not a multiple.
    #[test]
    fn an_oversized_profile_section_is_refused_at_its_cap() {
        let _serial = serial();
        let fx = db_pack();
        let snapshot = Candidate::open(&fx.file).expect("opens").snapshot_seal().to_vec();
        for (what, reqm) in bombs() {
            let (rel, file) = reseal(&body_with_reqm(&reqm), &builtin_seal(), &snapshot);
            let trust = trust_of(&device(), &rel);
            let (got, peak) = peak_during(|| verify(&file, &trust));
            let err = got.unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(matches!(&err, PackFault::Corrupt(why) if why.contains("reqm")), "{what}: {err:?}");
            assert!(peak < file.len() + PEAK_CAP, "{what}: a {}-byte pack held {peak} bytes at once", file.len());
        }
    }
}

/// A store's `.vidx`: an object location there is not trusted with a
/// reservation.
#[cfg(feature = "raw")]
mod store_index {
    use super::{largest_during, read_u32, read_u64, serial};
    use std::path::Path;

    use cretula::Hash;
    use cretula::crc32c::crc32c;
    use cretula::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
    use cretula::storage::{Backend, BackendConfig, Durability, Head, Kv, LocalChange, LogBackend, ObjKind, ReadStore, SpaceBudget, WriteClass};

    /// `IX_HEAD`, then txn, committed length, head frame, commit CRC, head.
    const LOCAL_HASH_AT: usize = 44 + 8 + 8 + 8 + 4 + 72;
    /// Hash, offset, length, kind, codec.
    const LOC_LEN: usize = 46;

    fn cfg() -> BackendConfig {
        BackendConfig::new([7; 16], Hash([9; 32]))
    }

    /// F2 of the store attack round: the base's entry for the local state
    /// object claims a 4 GiB frame (CRC recomputed: it takes no key). An
    /// open used to reserve that length before it read the frame header,
    /// and a host that refuses such a reservation aborts. Now the entry is
    /// refused against the log, the open replays the log, and serves what
    /// was committed.
    #[test]
    fn a_vidx_object_length_is_not_reserved() {
        let _serial = serial();
        let vfs = MemVfs::new();
        let dir = Path::new("/db");
        let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg()).expect("create");
        let mut x = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        let c = x.put_object(ObjKind::COMMIT, b"commit 0").expect("put");
        x.set_local(LocalChange::SetRef { name: "main".into(), target: c }).expect("ref");
        x.kv_put(Kv::Dict, b"k", b"v").expect("kv");
        x.commit(Head { txn: 0, commit: c, db_root: Hash([1; 32]), time_ms: 1 }, Durability::Full).expect("commit");
        drop(b);
        let path = dir.join("s.vidx");
        let mut v = vfs.contents(&path).expect("index");
        let base = read_u64(&v, 36);
        assert_eq!(base, v.len(), "one base, no records");
        let local_hash = v[LOCAL_HASH_AT..LOCAL_HASH_AT + 32].to_vec();
        let mut at = LOCAL_HASH_AT + 32;
        let (mut count, mut shift) = (0usize, 0);
        loop {
            let byte = v[at];
            at += 1;
            count |= usize::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let mut patched = 0;
        for _ in 0..count {
            if v[at..at + 32] == local_hash[..] {
                assert!(read_u32(&v, at + 40) < 1 << 16, "a small local state");
                v[at + 40..at + 44].copy_from_slice(&u32::MAX.to_le_bytes());
                patched += 1;
            }
            at += LOC_LEN;
        }
        assert_eq!(patched, 1, "the local state's entry");
        let crc = crc32c(&v[..base - 4]);
        v[base - 4..base].copy_from_slice(&crc.to_le_bytes());
        let f = vfs.open(&path, OpenMode::ReadWrite).expect("index");
        f.write_at(&v, 0).expect("write the forged index");
        drop(f);
        let (opened, largest) = largest_during(|| LogBackend::open(vfs.clone(), dir, "s", cfg()));
        assert!(largest < 16 << 20, "the open reserved {largest} bytes at once");
        let b = opened.expect("the open replays the log");
        let got = b.snapshot().expect("snapshot").kv_get(Kv::Dict, b"k").expect("get");
        assert_eq!(got.as_deref(), Some(b"v".as_slice()));
    }

    /// `IX_HEAD`, then txn: where the base's committed length, head frame,
    /// and commit CRC are.
    const LOG_LEN_AT: usize = 44 + 8;
    const HEAD_FRAME_AT: usize = LOG_LEN_AT + 8;
    const COMMIT_CRC_AT: usize = HEAD_FRAME_AT + 8;
    /// A frame header: CRC, kind, codec, then the content length.
    const FRAME_HDR: usize = 30;
    const FRAME_LEN_AT: usize = 6;
    /// In a commit frame's content: txn, first frame, then the frame count.
    const FRAMES_AT: usize = 16;

    /// One transaction of `objects` objects of `size` bytes each that do
    /// not compress, so `.vidx` is one base.
    fn one_txn_store(vfs: &MemVfs, dir: &Path, objects: usize, size: usize) {
        let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg()).expect("create");
        let mut x = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..objects {
            let mut bytes = Vec::with_capacity(size);
            while bytes.len() < size {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                bytes.extend_from_slice(&seed.to_le_bytes());
            }
            x.put_object(ObjKind::RECORD, &bytes).expect("put");
        }
        let c = x.put_object(ObjKind::COMMIT, b"commit 0").expect("put");
        x.set_local(LocalChange::SetRef { name: "main".into(), target: c }).expect("ref");
        x.kv_put(Kv::Dict, b"k", b"v").expect("kv");
        x.commit(Head { txn: 0, commit: c, db_root: Hash([1; 32]), time_ms: 1 }, Durability::Full).expect("commit");
        drop(b);
        let v = vfs.contents(&dir.join("s.vidx")).expect("index");
        assert_eq!(read_u64(&v, 36), v.len(), "one base, no records");
    }

    fn write_whole(vfs: &MemVfs, path: &Path, bytes: &[u8]) {
        let f = vfs.open(path, OpenMode::ReadWrite).expect("open");
        f.write_at(bytes, 0).expect("write");
    }

    fn reseal_base(v: &mut [u8]) {
        let base = read_u64(v, 36);
        let crc = crc32c(&v[..base - 4]);
        v[base - 4..base].copy_from_slice(&crc.to_le_bytes());
    }

    /// G-1 of the final review: the newest commit frame's frame count
    /// (CRC recomputed in the log and in `.vidx`: neither takes a key)
    /// sized the list of frame CRCs before one frame was walked. A count
    /// the bytes before the frame cannot hold is now damage first.
    fn forge_frame_count(vfs: &MemVfs, dir: &Path, frames: u32) {
        let (pl, pi) = (dir.join("s.vlog"), dir.join("s.vidx"));
        let mut log = vfs.contents(&pl).expect("log");
        let mut idx = vfs.contents(&pi).expect("index");
        let hf = read_u64(&idx, HEAD_FRAME_AT);
        let len = read_u32(&log, hf + FRAME_LEN_AT) as usize;
        assert!(read_u32(&log, hf + FRAME_HDR + FRAMES_AT) < 64, "a transaction of a few frames");
        log[hf + FRAME_HDR + FRAMES_AT..hf + FRAME_HDR + FRAMES_AT + 4].copy_from_slice(&frames.to_le_bytes());
        let crc = crc32c(&log[hf + 4..hf + FRAME_HDR + len]);
        log[hf..hf + 4].copy_from_slice(&crc.to_le_bytes());
        idx[COMMIT_CRC_AT..COMMIT_CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
        reseal_base(&mut idx);
        write_whole(vfs, &pl, &log);
        write_whole(vfs, &pi, &idx);
    }

    #[test]
    fn a_commit_frame_count_is_not_reserved_by_a_writable_open() {
        let _serial = serial();
        let vfs = MemVfs::new();
        let dir = Path::new("/db");
        one_txn_store(&vfs, dir, 1, 64);
        forge_frame_count(&vfs, dir, 1 << 24);
        let (opened, largest) = largest_during(|| LogBackend::open(vfs.clone(), dir, "s", cfg()));
        assert!(largest < 16 << 20, "the open reserved {largest} bytes at once");
        assert!(opened.is_err(), "the forged commit frame is damage");
    }

    #[test]
    fn a_commit_frame_count_is_not_reserved_by_a_read_only_open() {
        let _serial = serial();
        let vfs = MemVfs::new();
        let dir = Path::new("/db");
        one_txn_store(&vfs, dir, 1, 64);
        forge_frame_count(&vfs, dir, 1 << 24);
        let (opened, largest) = largest_during(|| cretula::storage::open_snapshot(vfs.clone(), dir, "s", cfg()));
        assert!(largest < 16 << 20, "the open reserved {largest} bytes at once");
        assert!(opened.is_err(), "the forged commit frame is damage");
    }

    /// G-1 of the final review: `.vidx` alone (CRC recomputed) moved its
    /// head frame back to the log's start, and the open read from there to
    /// the committed length in one buffer before it looked at the frame
    /// header. The header is now checked first: the base is refused, the
    /// open replays the log, and serves what was committed.
    #[test]
    fn a_vidx_commit_span_is_not_read_whole() {
        let _serial = serial();
        let vfs = MemVfs::new();
        let dir = Path::new("/db");
        one_txn_store(&vfs, dir, 96, 256 << 10);
        let pi = dir.join("s.vidx");
        let mut idx = vfs.contents(&pi).expect("index");
        let log_len = read_u64(&idx, LOG_LEN_AT);
        assert!(log_len > 24 << 20, "a log longer than the bound below");
        idx[HEAD_FRAME_AT..HEAD_FRAME_AT + 8].copy_from_slice(&8192u64.to_le_bytes());
        reseal_base(&mut idx);
        write_whole(&vfs, &pi, &idx);
        let (opened, largest) = largest_during(|| LogBackend::open(vfs.clone(), dir, "s", cfg()));
        assert!(largest < 16 << 20, "the open reserved {largest} bytes at once");
        let b = opened.expect("the open replays the log");
        let got = b.snapshot().expect("snapshot").kv_get(Kv::Dict, b"k").expect("get");
        assert_eq!(got.as_deref(), Some(b"v".as_slice()));
    }
}

/// A 1.0 pack laid out by hand: `empty` empty tables, then table `t` with
/// `rows` rows `r0000000`.., a proof section when `proof`, and a self-test of
/// `gets` lookups of row 0 whose digest matches. With `wide = Some((len,
/// fields))` row 0 holds `fields` fields that all name one name of `len`
/// bytes.
fn spread_pack(empty: usize, rows: usize, gets: usize, proof: bool, wide: Option<(usize, usize)>) -> Vec<u8> {
    fn u32b(out: &mut Vec<u8>, v: usize) {
        out.extend_from_slice(&u32::try_from(v).expect("u32").to_le_bytes());
    }
    fn lp(out: &mut Vec<u8>, text: &str) {
        u32b(out, text.len());
        out.extend_from_slice(text.as_bytes());
    }
    let id_of = |i: usize| format!("r{i:07}");
    let record_hash = |id: &str| {
        let mut m = b"cretula/v1/record\0t\0".to_vec();
        m.extend_from_slice(id.as_bytes());
        m.extend_from_slice(&[0, 0]);
        m.extend_from_slice(&[0u8; 32]);
        sha256(&m)
    };
    let mut names = Vec::new();
    u32b(&mut names, empty + 1 + usize::from(wide.is_some()));
    lp(&mut names, "t");
    for i in 0..empty {
        lp(&mut names, &format!("e{i:06}"));
    }
    if let Some((len, _)) = wide {
        lp(&mut names, &"a".repeat(len));
    }
    let wide_name = u32::try_from(empty + 1).expect("name id");
    let mut parts = Vec::new();
    u32b(&mut parts, 1);
    parts.extend_from_slice(&[0; 8]);
    let bodies: Vec<Vec<u8>> = (0..rows)
        .map(|i| {
            let mut body = Vec::new();
            match wide {
                Some((_, fields)) if i == 0 => {
                    u32b(&mut body, fields);
                    for _ in 0..fields {
                        body.extend_from_slice(&wide_name.to_le_bytes());
                        body.extend_from_slice(&[7u8; 16]);
                        body.push(0);
                    }
                }
                _ => u32b(&mut body, 0),
            }
            body
        })
        .collect();
    let rows_off = 12 + 12 * (empty + 1);
    let id_blob = rows_off + 24 * rows;
    let body_blob = id_blob + 8 * rows;
    let mut recs = Vec::new();
    u32b(&mut recs, empty + 1);
    u32b(&mut recs, id_blob);
    u32b(&mut recs, body_blob);
    for i in 0..empty {
        u32b(&mut recs, i + 1);
        u32b(&mut recs, 0);
        u32b(&mut recs, 0);
    }
    u32b(&mut recs, 0);
    u32b(&mut recs, rows);
    u32b(&mut recs, rows_off);
    let mut body_at = body_blob;
    for (i, body) in bodies.iter().enumerate() {
        u32b(&mut recs, id_blob + 8 * i);
        u32b(&mut recs, 8);
        u32b(&mut recs, body_at);
        u32b(&mut recs, body.len());
        u32b(&mut recs, 0);
        u32b(&mut recs, 0);
        body_at += body.len();
    }
    for i in 0..rows {
        recs.extend_from_slice(id_of(i).as_bytes());
    }
    for body in &bodies {
        recs.extend_from_slice(body);
    }
    let cap = (rows * 2).next_power_of_two();
    let mut slots = vec![u32::MAX; cap];
    for i in 0..rows {
        let mut at = (id_slot_hash(id_of(i).as_bytes()) & (cap as u64 - 1)) as usize;
        while slots[at] != u32::MAX {
            at = (at + 1) & (cap - 1);
        }
        slots[at] = u32::try_from(i).expect("row");
    }
    let mut hidx = Vec::new();
    u32b(&mut hidx, empty + 1);
    for _ in 0..empty {
        u32b(&mut hidx, 0);
    }
    u32b(&mut hidx, cap);
    for slot in slots {
        hidx.extend_from_slice(&slot.to_le_bytes());
    }
    let mut proofs = Vec::new();
    u32b(&mut proofs, rows + 1);
    let first = 4 + (rows + 1) * 4;
    for i in 0..=rows {
        u32b(&mut proofs, first + i * 36);
    }
    for i in 0..rows {
        proofs.extend_from_slice(&record_hash(&id_of(i)));
        u32b(&mut proofs, 0);
    }
    let mut selftest = Vec::new();
    u32b(&mut selftest, 1);
    u32b(&mut selftest, gets);
    let mut transcript = Vec::new();
    let id0 = id_of(0);
    for _ in 0..gets {
        lp(&mut selftest, "t");
        lp(&mut selftest, &id0);
        transcript.extend_from_slice(b"Gt\0");
        transcript.extend_from_slice(id0.as_bytes());
        transcript.push(0);
        transcript.extend_from_slice(&record_hash(&id0));
    }
    u32b(&mut selftest, 0);
    u32b(&mut selftest, 0);
    selftest.extend_from_slice(&sha256(&transcript));

    let mut sections: Vec<(u16, Vec<u8>)> = vec![(1, names), (SEC_PART, parts), (SEC_STRB, 0u32.to_le_bytes().to_vec()), (SEC_RECS, recs), (SEC_HIDX, hidx)];
    if proof {
        sections.push((SEC_PROOF, proofs));
    }
    sections.push((SEC_SELFTEST, selftest));
    let mut body = vec![0u8; PACK_HEADER + sections.len() * PACK_DIR];
    let mut cursor = body.len();
    for (index, (kind, bytes)) in sections.iter().enumerate() {
        let at = PACK_HEADER + index * PACK_DIR;
        put_u16(&mut body, at, *kind);
        put_u16(&mut body, at + 2, 1);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &sections {
        body.extend_from_slice(bytes);
    }
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u32(&mut body, 8, u32::from(proof));
    put_u64(&mut body, 12, 7);
    put_u32(&mut body, 84, u32::try_from(sections.len()).expect("sections"));
    let header = crc32c(&body[..88]);
    put_u32(&mut body, 88, header);
    let digest = sha256(&body);
    body.extend_from_slice(&digest);
    body
}

/// How long `run` takes, in seconds.
fn seconds<T>(run: impl FnOnce() -> T) -> (T, f64) {
    let start = std::time::Instant::now();
    let out = run();
    (out, start.elapsed().as_secs_f64())
}

/// Mythos final F, N-1: each row's proof entry used to be found by counting
/// the rows of every table before it, outside the work bound. Many empty
/// tables ahead of the rows (27 bytes each) made a self-test of repeated
/// lookups take time that grows with tables times lookups: 200,000 of each
/// took 17.8 s for an 8.8 MB file. The same self-test now takes about as
/// long as without the empty tables.
#[test]
fn many_empty_tables_do_not_slow_each_self_test_lookup() {
    const TABLES: usize = 100_000;
    const GETS: usize = 100_000;
    let _serial = serial();
    let plain = spread_pack(0, 1, GETS, true, None);
    let spread = spread_pack(TABLES, 1, GETS, true, None);
    let (got, base) = seconds(|| Frozen::from_bytes(&plain, OpenCheck::Crc).expect("crc open").selftest());
    assert!(got.is_ok(), "the plain self-test: {got:?}");
    let (got, took) = seconds(|| Frozen::from_bytes(&spread, OpenCheck::Crc).expect("crc open").selftest());
    assert!(got.is_ok(), "the spread self-test: {got:?}");
    assert!(took < 3.0 * base + 1.0, "{TABLES} empty tables: {took:.2} s, without them {base:.2} s");
}

/// Mythos final F, N-1: a full open checks each row against its proof
/// entry; with many empty tables ahead it used to count them once per row.
/// The walk ends where it did (the hand-made root does not match), in about
/// the time it takes without the empty tables.
#[test]
fn many_empty_tables_do_not_slow_each_full_open_row() {
    const TABLES: usize = 200_000;
    const ROWS: usize = 20_000;
    let _serial = serial();
    let plain = spread_pack(0, ROWS, 0, true, None);
    let spread = spread_pack(TABLES, ROWS, 0, true, None);
    let (got, base) = seconds(|| Frozen::from_bytes(&plain, OpenCheck::Full).err());
    assert!(matches!(got, Some(Error::Tampered { what: "database root" })), "plain: {got:?}");
    let (got, took) = seconds(|| Frozen::from_bytes(&spread, OpenCheck::Full).err());
    assert!(matches!(got, Some(Error::Tampered { what: "database root" })), "spread: {got:?}");
    assert!(took < 3.0 * base + 1.0, "{TABLES} empty tables: {took:.2} s, without them {base:.2} s");
}

/// Mythos final F, N-2: a record's fields may all name one name, and each
/// field read compared or checked that whole name again, so one `field()`
/// on a 4.1 MB file of 100,000 fields named by one 2 MB name took 3.5 s. A
/// name is now at most 1024 bytes (writers keep names to 255): a longer one
/// is refused at open, and one at the bound is found by comparing bytes.
#[test]
fn a_name_past_the_read_bound_is_refused_at_open() {
    const READ_NAME_MAX: usize = 1024;
    let _serial = serial();
    let long = spread_pack(0, 1, 0, false, Some((READ_NAME_MAX + 1, 1000)));
    for check in [OpenCheck::Crc, OpenCheck::Full] {
        let got = Frozen::from_bytes(&long, check).err();
        assert!(matches!(got, Some(Error::Limit { what: "pack name", max: 1024 })), "a {}-byte name: {got:?}", READ_NAME_MAX + 1);
    }
    let edge = spread_pack(0, 1, 0, false, Some((READ_NAME_MAX, 1000)));
    let pack = Frozen::from_bytes(&edge, OpenCheck::Full).expect("a name at the bound opens");
    let row = pack.table("t").expect("table").row(0).expect("row");
    assert_eq!(row.fields().filter(Result::is_ok).count(), 1000);
    assert!(row.field(&"a".repeat(READ_NAME_MAX)).expect("field").is_some());
    assert!(row.field("zz").expect("field").is_none());
    assert!(row.nonce(&"a".repeat(READ_NAME_MAX)).expect("nonce").is_some());
}

fn leb(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Mythos final G, G-2: a slice's table count was checked at 3 bytes a
/// table and then reserved whole, 120 bytes a table: a 1 MiB slice made one
/// 40 MiB request before any table was read (a 1 GiB one, 40 GiB). Tables
/// are now reserved as they are read.
#[test]
fn a_slice_table_count_does_not_reserve_a_multiple_of_the_input() {
    use cretula::proof::Slice;
    let _serial = serial();
    let filler = vec![0u8; 1 << 20];
    let mut bytes = vec![1u8, 2];
    bytes.extend_from_slice(&[0x11; 32]);
    bytes.push(0);
    leb((filler.len() / 3) as u64, &mut bytes);
    bytes.extend_from_slice(&filler);
    let (got, largest) = largest_during(|| Slice::decode(&bytes).is_ok());
    assert!(!got, "the slice decoded");
    assert!(largest < 8 * bytes.len(), "decoding a {}-byte slice reserved {largest} bytes at once", bytes.len());
}

/// Mythos final G, G-2: a proof's node count was checked at 2 bytes a node
/// and reserved whole, 24 bytes a node, and empty nodes then filled it: 12
/// times the input. A path that verifies has at most 65 nodes (root height
/// at most 64), so a larger count is refused before anything is reserved.
#[test]
fn a_proof_node_count_past_a_path_is_refused_before_reserving() {
    use cretula::proof::Proof;
    let _serial = serial();
    let filler = vec![0u8; 1 << 20];
    let mut bytes = vec![1u8, 1];
    bytes.extend_from_slice(&[0x11; 32]);
    bytes.push(0);
    bytes.extend_from_slice(&[1, b'a', 1, b'a', 0]);
    leb((filler.len() / 2) as u64, &mut bytes);
    bytes.extend_from_slice(&filler);
    let (got, largest) = largest_during(|| Proof::decode(&bytes).is_ok());
    assert!(!got, "the proof decoded");
    assert!(largest < 64 << 10, "decoding a {}-byte proof reserved {largest} bytes at once", bytes.len());
}
