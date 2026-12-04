// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A short block or section cannot make a reader reserve the length or
//! count it declares.
//!
//! The allocator records the largest single request. Each test holds one
//! lock for its whole run, so only one test measures at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use cretula::Error;
use cretula::build::{
    BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, GroupSpec, LetterSpec, PoolSpec, TrieSpec,
    build_pack,
};
use cretula::ce::Value;
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Frozen, OpenCheck, PartKey};
use cretula::hash::sha256::sha256;
use cretula::record::Field;
use cretula::vlz;
use cretula::vtx::{Dump, Record};

struct PeakAlloc;

static LARGEST: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for PeakAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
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

/// Four cold partitions, each one record holding a 1 MiB run of one letter.
/// The builder writes consistent hashes, so a full open reaches every row;
/// each block fits the cold total alone but not all four together.
#[test]
fn cold_blocks_add_up_across_rows() {
    const RUN: usize = 1 << 20;
    let _serial = serial();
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
