// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A short block cannot make a reader reserve the length it declares.
//!
//! The allocator records the largest single request. Each test holds one
//! lock for its whole run, so only one test measures at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use cretula::Error;
use cretula::build::{DumpSource, FreezeProfile, build_pack};
use cretula::ce::Value;
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Frozen, OpenCheck};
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
const SEC_STRB: u16 = 3;
const HOT_COMPRESSED: u8 = 3;
const BLOCK_RAW_MAX: u64 = 1 << 30;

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

fn hot_compressed_pack() -> Vec<u8> {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![Record::Live {
            id: "a1".to_owned(),
            fields: vec![Field {
                name: "title".to_owned(),
                nonce: [1; 16],
                value: Value::Str("hello".to_owned()),
            }],
        }],
    })
    .expect("dump");
    let mut profile = FreezeProfile::default();
    profile.compress_hot = true;
    build_pack(&src, &profile).expect("pack")
}

/// Sets the first hot compressed block's stored `raw_len` and its VLZ
/// header to `raw_len`, then repairs the section CRC and the pack hash.
fn declare_block_len(pack: &[u8], raw_len: u32) -> Vec<u8> {
    let mut file = pack.to_vec();
    let sections = read_u32(&file, 84) as usize;
    let dir = (0..sections)
        .map(|index| PACK_HEADER + index * PACK_DIR)
        .find(|&at| u16::from_le_bytes([file[at], file[at + 1]]) == SEC_STRB)
        .expect("string block section");
    let off = read_u64(&file, dir + 8);
    let len = read_u64(&file, dir + 16);
    let count = read_u32(&file, off);
    let mut at = off + 4;
    let mut patched = false;
    for _ in 0..count {
        let flags = file[at + 4];
        let stored_len = read_u32(&file, at + 12) as usize;
        let data = at + 16;
        if flags == HOT_COMPRESSED {
            assert_eq!(&file[data..data + 4], b"VLZ1");
            file[at + 8..at + 12].copy_from_slice(&raw_len.to_le_bytes());
            file[data + 4..data + 12].copy_from_slice(&u64::from(raw_len).to_le_bytes());
            patched = true;
            break;
        }
        at = data + stored_len;
    }
    assert!(patched, "no hot compressed block");
    let crc = crc32c(&file[off..off + len]);
    file[dir + 24..dir + 28].copy_from_slice(&crc.to_le_bytes());
    let body = file.len() - PACK_HASH;
    let digest = sha256(&file[..body]);
    file[body..].copy_from_slice(&digest);
    file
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
fn vpk_compressed_block_over_cap_is_refused() {
    let _serial = serial();
    let pack = hot_compressed_pack();
    assert!(Frozen::from_bytes(&pack, OpenCheck::Full).is_ok(), "unpatched pack opens");
    let bad = declare_block_len(&pack, u32::MAX);
    let (got, largest) = largest_during(|| Frozen::from_bytes(&bad, OpenCheck::Crc).err());
    assert!(
        matches!(got, Some(Error::Limit { what: "string block", max: BLOCK_RAW_MAX })),
        "huge raw_len: {got:?}"
    );
    assert!(largest < LARGE, "a 4 GiB string block asked for {largest} bytes");
}
