// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! On-disk layout of a frozen pack.
//!
//! Version 1.0 (local and test packs):
//!
//! ```text
//! file      = body || pack_hash
//! pack_hash = SHA-256(body)                         // 32 bytes, not hashed
//! body      = header[96] || directory || sections
//! header    = magic "VPK1" | major u16 | minor u16 | flags u32
//!           | generation u64 | root[32] | profile_hash[32]
//!           | section_count u32 | header_crc u32 | reserved u32
//! header_crc = CRC-32C of the first 88 header bytes
//! ```
//!
//! `minor` is 0. `flags` is 0 or [`FLAG_PROOF`] only. The reserved word at
//! offset 92 is 0, and `body` is every byte except the last 32. The 1.0
//! reader refuses any other minor, any other flags, and a non-zero reserved
//! word, so a 1.1 file is not read as 1.0.
//!
//! Version 1.1 (formal packs):
//!
//! ```text
//! file      = body || pack_hash[32] || trailer
//! pack_hash = SHA-256(body) = SHA-256(file[0 .. body_len])
//! header    = the 1.0 header; minor = 1; flags = FLAG_PROOF | FLAG_FORMAL
//!           | offset 92 u32 = body_len
//! trailer   = "VTRL" | version u16 = 1 | count u16 = 2 | total_len u32
//!           | { kind u16 | len u32 | bytes } × 2 | crc32c u32
//! ```
//!
//! `pack_hash` is SHA-256 of `body` alone. The 32 bytes after `body` are a
//! copy of that digest; they are not hashed again. `total_len` is the whole
//! trailer. Kind 1 is the Release seal and kind 2 is the Snapshot seal, each
//! the canonical eleven-field CE map (scope, root, state, chain, prev, seq,
//! actor, time_ms, alg, public_key, signature) in that order. The trailer
//! carries no chain and no anchor. `body_len` is at most 1 GiB, the trailer
//! at most 8 KiB, and each seal at most 4 KiB.
//!
//! Before any section payload is read, three length equations hold:
//! `body_len` equals the end of the last section, sections abut from the end
//! of the directory with no gap, and `file_len = body_len + 32 + total_len`.
//! A short file is [`Error::Corrupt`]. A length past those caps is
//! [`Error::Limit`]. An extra trailer byte, a bad trailer kind, or a seal
//! that is not that CE map (including a stored record, which carries a nonce
//! per field) is [`Error::Tampered`].
//!
//! The shipping formal write entry does not take a caller-built ticket. It
//! stays closed until a publish ticket is issued. The frame assembler is
//! compiled only for tests and is not part of a shipping build.
//!
//! # Directory
//!
//! Each directory entry is 32 bytes, `section_count` times (at most 64):
//!
//! ```text
//! kind u16 | flags u16 | reserved u32 | offset u64 | length u64
//! | crc32c u32 | reserved u32
//! ```
//!
//! `offset` is from the start of the file, which is the start of `body`.
//! Kinds strictly ascend. Directory `flags` bit 0 ([`DIR_REQUIRED`]) means a
//! reader that does not implement `kind` stops with [`Error::Unsupported`].
//! Bit 0 clear on an unknown kind means the reader checks bounds and
//! checksum, then skips the section. On a formal pack every known kind that
//! is present must set bit 0; a cleared bit is [`Error::Corrupt`]. A formal
//! reader also refuses, as [`Error::Corrupt`], any `flags` bit above bit 0
//! (`section flag`) and a non-zero reserved word in either position
//! (`section reserved`). A known kind therefore has `flags` exactly 1, and an
//! unknown skippable kind exactly 0.
//!
//! Kinds: NAME 1, PART 2, STRB 3, RECS 4, HIDX 5, BNDL 6, PROOF 7, LTR2 8,
//! POOL 9, TRIE 10, GRP 11, SELFTEST 12, SRCS 13, SLCW 14, REQM 15. A 1.0
//! pack always has NAME, PART, STRB, RECS, HIDX, and SELFTEST. BNDL, PROOF,
//! LTR2, POOL, TRIE, and GRP are omitted when empty. A formal pack also
//! requires PROOF, SRCS, SLCW, and REQM, and its flags are exactly 3.
//!
//! SRCS is the five-key CE map `version`, `tree`, `state`, `git`, `policy`.
//! Its payload is at most 12 KiB, and every list or map in it has at most
//! 256 entries. Both caps are applied before the payload is decoded.
//!
//! SLCW and REQM stay opaque in `Candidate::open`. `pack::bind_release`
//! decodes them after that open. REQM is canonical CE of the release
//! profile. SLCW is the direct skeleton. Encode and decode share
//! `frozen_profile::SLCW_MAX`, and the length is checked before the decoder
//! allocates. That cap is a fixture: no representative pack has
//! been measured, and it is not a shipping limit. An empty level root is
//! `hashing::db_root` of no tables. Each kept table's `schema_version` and
//! `columns` live in the profile. They are not a new section.
//!
//! SRCS does not carry `as_of_ms` or `seen`. Those fields stay absent until
//! the frame defines them.
//! The same body with a new trailer is a different file.
//! File names are not chosen here.
//! Builtin identity, the minimum reader, and the shipping manifest are not
//! this frame.
//! This frame checks a seal only as a structural CE map. It does not verify
//! signatures or the scope table.
//!
//! Hot string blocks are uncompressed so `from_static` can borrow them.
//! Cold blocks may be VLZ-compressed. A block is at most 64 KiB of
//! uncompressed text unless one record's new strings alone are larger.
//! String references are `(block, offset, length)`, each a `u32`.

use crate::error::{Error, Result};

pub(crate) const MAGIC: &[u8; 4] = b"VPK1";
pub(crate) const MAJOR: u16 = 1;
pub(crate) const MINOR: u16 = 0;
/// Formal packs. The 1.0 reader refuses this minor.
pub(crate) const FORMAL_MINOR: u16 = 1;
pub(crate) const HEADER_LEN: usize = 96;
pub(crate) const DIR_ENTRY: usize = 32;
pub(crate) const TRAILER: usize = 32;
pub(crate) const MAX_SECTIONS: usize = 64;
/// Directory flag: a reader that does not know this kind must refuse the pack.
pub(crate) const DIR_REQUIRED: u16 = 1;
#[cfg(feature = "build")]
pub(crate) const BLOCK_SOFT_MAX: usize = 64 * 1024;
pub(crate) const EMPTY: u32 = u32::MAX;

pub(crate) const SEC_NAME: u16 = 1;
pub(crate) const SEC_PART: u16 = 2;
pub(crate) const SEC_STRB: u16 = 3;
pub(crate) const SEC_RECS: u16 = 4;
pub(crate) const SEC_HIDX: u16 = 5;
pub(crate) const SEC_BNDL: u16 = 6;
pub(crate) const SEC_PROOF: u16 = 7;
pub(crate) const SEC_LTR2: u16 = 8;
pub(crate) const SEC_POOL: u16 = 9;
pub(crate) const SEC_TRIE: u16 = 10;
pub(crate) const SEC_GRP: u16 = 11;
pub(crate) const SEC_SELFTEST: u16 = 12;
/// Source tree, state, git object id, and policy id. Five-key CE map.
pub(crate) const SEC_SRCS: u16 = 13;
/// Slice witness. Opaque until `pack::bind_release`. Direct skeleton, cap `SLCW_MAX`.
pub(crate) const SEC_SLCW: u16 = 14;
/// `CE` of the release profile. Opaque until `pack::bind_release`. Not the trust decision.
pub(crate) const SEC_REQM: u16 = 15;

/// Kinds a formal pack must contain, in file order.
pub(crate) const FORMAL_REQUIRED: [u16; 10] = [
    SEC_NAME, SEC_PART, SEC_STRB, SEC_RECS, SEC_HIDX, SEC_PROOF, SEC_SELFTEST, SEC_SRCS, SEC_SLCW, SEC_REQM,
];

/// Header flag: the pack has a proof section.
pub(crate) const FLAG_PROOF: u32 = 1;
/// Header flag: this is a formal 1.1 pack.
pub(crate) const FLAG_FORMAL: u32 = 2;
/// The only header flags a formal pack may carry.
pub(crate) const FORMAL_FLAGS: u32 = FLAG_PROOF | FLAG_FORMAL;

pub(crate) const VTRL_MAGIC: &[u8; 4] = b"VTRL";
pub(crate) const VTRL_VERSION: u16 = 1;
pub(crate) const VTRL_COUNT: u16 = 2;
pub(crate) const VTRL_HEAD: usize = 12;
pub(crate) const SEAL_RELEASE: u16 = 1;
pub(crate) const SEAL_SNAPSHOT: u16 = 2;
/// Largest formal body, in bytes. The same cap as a slice.
pub(crate) const BODY_MAX: u64 = 1 << 30;
/// Largest formal trailer, in bytes.
pub(crate) const TRAILER_MAX: u64 = 8 << 10;
/// Largest one seal inside the trailer, in bytes.
pub(crate) const SEAL_MAX: u64 = 4 << 10;
/// Largest SRCS payload, in bytes. A 256-level source fits under this.
pub(crate) const SRCS_MAX: u64 = 12 << 10;
/// Largest list or map count inside SRCS, applied before decode allocates.
pub(crate) const SRCS_COUNT_MAX: u64 = 256;
/// Header generation of an offline shadow pack. Formal open refuses it.
pub(crate) const SHADOW_GENERATION: u64 = 0x5348_4144_4F57;

pub(crate) const BLOCK_HOT: u8 = 1;
pub(crate) const BLOCK_COMPRESSED: u8 = 2;

pub(crate) const ROW_MASKED: u32 = 1;

pub(crate) const V_NULL: u8 = 0;
pub(crate) const V_BOOL: u8 = 1;
pub(crate) const V_INT: u8 = 2;
pub(crate) const V_NUM: u8 = 3;
pub(crate) const V_STR: u8 = 4;
pub(crate) const V_BYTES: u8 = 5;
pub(crate) const V_LIST: u8 = 6;
pub(crate) const V_MAP: u8 = 7;
pub(crate) const V_REF: u8 = 8;

pub(crate) const MAX_DEPTH: usize = 64;
pub(crate) const MAX_ROWS: usize = 1_000_000;
/// Largest stored `raw_len` of a compressed string block the reader decodes.
/// The same cap as [`BODY_MAX`]: no section holds more text than that.
pub(crate) const BLOCK_RAW_MAX: u64 = 1 << 30;
/// Largest total `raw_len` of the compressed hot blocks one open decodes.
/// An uncompressed hot pack holds at most [`BODY_MAX`] of text, so a
/// compressed one may not hold more once open.
pub(crate) const HOT_RAW_MAX: u64 = 1 << 30;
/// The compressed hot blocks may also decode to at most this many times the
/// file length. Built packs measure under 1; a run of one repeated byte
/// reaches about 150.
pub(crate) const HOT_RAW_RATIO: u64 = 64;
/// Cold blocks decoded by one call context, or by one proof pass, may hold
/// at most this many times the file length. No fixed cap: cold text is
/// meant to be loaded a part at a time.
pub(crate) const COLD_RAW_RATIO: u64 = 64;
/// One proof pass (full open, self-test, release binding, one record hash)
/// may copy at most this many times the file length out of it: names, ids,
/// bodies, proofs, and every string a value names, each time it is named.
/// Many 13-byte references to one string would otherwise each copy it.
pub(crate) const PROOF_COPY_RATIO: u64 = 256;
/// Longest record id a reader takes. Writers keep ids to 512 bytes.
pub(crate) const READ_ID_MAX: usize = 1024;
/// Longest table name a reader takes, as writers do.
pub(crate) const READ_TABLE_NAME_MAX: usize = 255;
/// One pass over a pack (a full open, a self-test, a release binding) may
/// take at most this many steps per byte of the file: a hash probe is one
/// step plus the id bytes it compares. A self-test query that walks a
/// long probe run, repeated, cannot then outgrow the file.
pub(crate) const WORK_RATIO: u64 = 64;
/// Largest `REQM` payload decoded, in bytes. It is checked before the
/// profile is decoded; a real profile is a few KiB.
pub(crate) const REQM_MAX: u64 = 1 << 20;
/// Longest entry of the `NAME` section a reader takes (a field name, a map
/// key, a partition or index name). Writers keep each to 255 bytes, field
/// names by the record rules.
pub(crate) const READ_NAME_MAX: usize = 1024;

pub(crate) fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

pub(crate) fn tampered(what: &'static str) -> Error {
    Error::Tampered { what }
}

/// FNV-1a 64. The same function builds and probes every open-addressing table.
pub(crate) fn hash_key(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

/// Power-of-two slot count with load factor at most 1/2. Zero stays zero.
pub(crate) fn slot_capacity(rows: usize) -> usize {
    if rows == 0 {
        0
    } else {
        rows.saturating_mul(2).next_power_of_two()
    }
}

#[cfg(feature = "build")]
pub(crate) fn insert_slot(slots: &mut [u32], key_hash: u64, value: u32) -> Result<()> {
    if slots.is_empty() {
        return Err(corrupt("hash table has no slots"));
    }
    let mask = slots.len() - 1;
    let mut index = (key_hash as usize) & mask;
    for _ in 0..slots.len() {
        if slots[index] == EMPTY {
            slots[index] = value;
            return Ok(());
        }
        index = (index + 1) & mask;
    }
    Err(corrupt("hash table is full"))
}

#[cfg(feature = "build")]
pub(crate) struct Section {
    pub kind: u16,
    pub bytes: Vec<u8>,
}

#[cfg(feature = "build")]
pub(crate) fn section_name(kind: u16) -> &'static str {
    match kind {
        SEC_NAME => "name",
        SEC_PART => "part",
        SEC_STRB => "strings",
        SEC_RECS => "records",
        SEC_HIDX => "hash",
        SEC_BNDL => "bundle",
        SEC_PROOF => "proof",
        SEC_LTR2 => "letters",
        SEC_POOL => "pool",
        SEC_TRIE => "trie",
        SEC_GRP => "group",
        SEC_SELFTEST => "selftest",
        SEC_SRCS => "source",
        SEC_SLCW => "witness",
        SEC_REQM => "manifest",
        _ => "section",
    }
}

#[cfg(feature = "build")]
pub(crate) struct Writer {
    pub buf: Vec<u8>,
}

#[cfg(feature = "build")]
impl Writer {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }
}

pub(crate) struct Reader<'a> {
    pub(crate) data: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub(crate) fn rest(&self) -> usize {
        self.data.len().saturating_sub(self.at)
    }

    /// Fails like a short read when `count` items of at least `each` bytes
    /// cannot fit in the rest, so a caller reserves only what the bytes back.
    pub(crate) fn fits(&self, count: usize, each: usize) -> Result<()> {
        match count.checked_mul(each) {
            Some(need) if need <= self.rest() => Ok(()),
            _ => Err(corrupt("truncated section")),
        }
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        let byte = *self.data.get(self.at).ok_or(corrupt("truncated section"))?;
        self.at += 1;
        Ok(byte)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(bytes);
        Ok(u32::from_le_bytes(buf))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(buf))
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .ok_or(corrupt("section offset overflow"))?;
        let bytes = self.data.get(self.at..end).ok_or(corrupt("truncated section"))?;
        self.at = end;
        Ok(bytes)
    }

    pub(crate) fn finish(&self) -> Result<()> {
        if self.at != self.data.len() {
            return Err(corrupt("trailing section bytes"));
        }
        Ok(())
    }
}

pub(crate) fn read_u16(data: &[u8], at: usize) -> Result<u16> {
    let bytes = data.get(at..at + 2).ok_or(corrupt("truncated header"))?;
    let mut buf = [0u8; 2];
    buf.copy_from_slice(bytes);
    Ok(u16::from_le_bytes(buf))
}

pub(crate) fn read_u32_at(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data.get(at..at + 4).ok_or(corrupt("truncated header"))?;
    let mut buf = [0u8; 4];
    buf.copy_from_slice(bytes);
    Ok(u32::from_le_bytes(buf))
}

pub(crate) fn read_u64_at(data: &[u8], at: usize) -> Result<u64> {
    let bytes = data.get(at..at + 8).ok_or(corrupt("truncated header"))?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::Reader;

    #[test]
    fn fits_counts_every_byte_of_each_item() {
        let data = [0u8; 24];
        let mut reader = Reader::new(&data);
        assert!(reader.fits(3, 8).is_ok());
        assert!(reader.fits(4, 8).is_err(), "one item past the end");
        assert!(reader.fits(1, 25).is_err(), "one byte past the end");
        assert!(reader.fits(usize::MAX, 2).is_err(), "overflow");
        assert!(reader.fits(0, usize::MAX).is_ok());
        reader.take(8).expect("take");
        assert!(reader.fits(2, 8).is_ok());
        assert!(reader.fits(3, 8).is_err(), "counts only the rest");
    }
}
