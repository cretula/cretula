// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! VLZ1, an LZ77 block format with an LZ4-style token.
//!
//! # Block
//!
//! ```text
//! magic:    b"VLZ1"          (4 bytes)
//! raw_len:  u64 little-endian uncompressed length
//! sequences until `raw_len` bytes have been produced
//! ```
//!
//! A block whose `raw_len` is 0 is only those 12 header bytes.
//!
//! # Token
//!
//! Each sequence starts with one token byte:
//!
//! - high nibble = literal length, `0..=15`
//! - low nibble = match-length code, `0..=15`
//!
//! When a nibble is `15`, it is followed by extra length bytes (see below).
//! Literal bytes come next. If the literals have already produced exactly
//! `raw_len` bytes, the match nibble must be `0` and the sequence ends
//! there (no offset). Otherwise a match follows:
//!
//! - offset: `u16` little-endian, range `1..=65535`, and at most the number
//!   of bytes already written
//! - match length: `4 + match-length code` (the code `0` means 4)
//!
//! # Lengths
//!
//! A nibble below `15` is the whole length contribution. A nibble of `15`
//! is followed by one or more bytes. Each byte `0..=254` is added once and
//! ends the run; a byte of `255` adds 255 and continues. The encoder uses
//! the shortest run. The decoder accepts any run that stays inside the
//! limits below.
//!
//! # End
//!
//! Decoding stops when the output length equals `raw_len`. Two endings are
//! valid: a final literal sequence whose match nibble is `0`, or a match
//! that lands exactly on `raw_len`. Bytes left unread are an error. The
//! encoder always uses the literal ending, except when a match already
//! consumed the whole input, in which case it writes no empty tail.
//!
//! # Matcher
//!
//! Compression is a pure function of the input. A 4-byte little-endian word
//! is hashed as `(word * 0x9E3779B1) >> (32 - bits)`. `bits` is 12 when the
//! input is shorter than 4096 bytes, 14 when it is shorter than 65536, and
//! 16 otherwise. Each bucket keeps two positions, newest first. The match
//! is the longest candidate whose offset is `1..=65535`; equal lengths keep
//! the newer one. A candidate past the window ends that chain. After a miss,
//! the cursor advances by `max(1, misses >> 6)` and the miss count resets
//! when a match is emitted. Positions covered by a match are inserted for
//! later searches. Only positions `0..=u32::MAX-1` are inserted; a longer
//! input continues as literals. The minimum match is 4 bytes.
//!
//! # Limits
//!
//! [`decompress`] checks every length, offset, and copy against the bytes
//! still available. A declared `raw_len` above `max_output` returns
//! [`Error::OutputLimit`] before any output buffer is allocated. The first
//! reservation is the smaller of `raw_len` and 255 bytes per body byte, and
//! the output grows only up to `raw_len`. A bad block returns [`Error`] and
//! does not panic. [`compress`] returns a block for every input.

use std::fmt;

const MAGIC: &[u8; 4] = b"VLZ1";
const HEADER_LEN: usize = 12;
const MIN_MATCH: usize = 4;
const MAX_OFFSET: usize = 65_535;
const HASH_MUL: u32 = 0x9E37_79B1;
const CHAIN: usize = 2;
const SKIP_TRIGGER: usize = 6;
/// Largest position stored in the hash table (`pos + 1` must fit in `u32`).
const MAX_POS: usize = (u32::MAX - 1) as usize;

/// Why a VLZ block was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The first four bytes are not `VLZ1`.
    BadMagic,
    /// The block ended inside a header, token, length, literal, or offset.
    Truncated,
    /// A length does not fit the declared size, the remaining input, or `usize`.
    BadLength,
    /// An offset is `0` or points behind the bytes already written.
    BadOffset,
    /// The declared uncompressed size is above `max_output`.
    OutputLimit,
    /// Bytes remain after a block that already produced `raw_len`.
    Trailing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadMagic => "VLZ magic is not VLZ1",
            Self::Truncated => "truncated VLZ block",
            Self::BadLength => "VLZ length is inconsistent",
            Self::BadOffset => "VLZ offset is out of range",
            Self::OutputLimit => "VLZ output would exceed the limit",
            Self::Trailing => "trailing bytes after VLZ block",
        })
    }
}

impl std::error::Error for Error {}

/// Compresses `input` into one VLZ1 block.
///
/// The same input always produces the same bytes. See the module docs for
/// the token layout and the matcher.
#[must_use]
pub fn compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(output_capacity(input.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(input.len() as u64).to_le_bytes());
    if input.len() < MIN_MATCH {
        if !input.is_empty() {
            push_sequence(&mut out, input, None);
        }
        return out;
    }
    encode_matches(input, &mut out);
    out
}

/// Decompresses one VLZ1 block.
///
/// `max_output` is the most uncompressed bytes the caller will accept.
/// The output buffer is allocated only after the declared length is known
/// to be within that cap, its first reservation is bounded by what the
/// block body can produce, and the returned vector is never longer than
/// `max_output`. Corrupt input returns an error.
///
/// # Errors
///
/// Returns [`Error`] when the block is truncated, inconsistent, or larger
/// than `max_output`.
pub fn decompress(input: &[u8], max_output: usize) -> Result<Vec<u8>, Error> {
    if input.len() < MAGIC.len() {
        return Err(Error::Truncated);
    }
    if input[..MAGIC.len()] != *MAGIC {
        return Err(Error::BadMagic);
    }
    if input.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    let mut len_buf = [0u8; 8];
    len_buf.copy_from_slice(&input[4..HEADER_LEN]);
    let raw_len_u = u64::from_le_bytes(len_buf);
    if raw_len_u > max_output as u64 {
        return Err(Error::OutputLimit);
    }
    let raw_len = raw_len_u as usize;
    if raw_len == 0 {
        if input.len() != HEADER_LEN {
            return Err(Error::Trailing);
        }
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(first_reserve(raw_len, input.len() - HEADER_LEN));
    let mut pos = HEADER_LEN;
    while out.len() < raw_len {
        if pos >= input.len() {
            return Err(Error::Truncated);
        }
        let token = input[pos];
        pos += 1;
        let lit_nibble = usize::from(token >> 4);
        let mat_nibble = usize::from(token & 0x0F);
        let room = raw_len - out.len();
        let lit_len = if lit_nibble == 15 {
            read_ext(input, &mut pos, 15, room)?
        } else {
            lit_nibble
        };
        if lit_len > room {
            return Err(Error::BadLength);
        }
        let Some(lit_end) = pos.checked_add(lit_len) else {
            return Err(Error::BadLength);
        };
        if lit_end > input.len() {
            return Err(Error::Truncated);
        }
        out.extend_from_slice(&input[pos..lit_end]);
        pos = lit_end;
        if out.len() == raw_len {
            if mat_nibble != 0 {
                return Err(Error::BadLength);
            }
            break;
        }
        copy_referenced(input, &mut pos, &mut out, raw_len, mat_nibble)?;
    }
    if pos != input.len() {
        return Err(Error::Trailing);
    }
    if out.len() != raw_len {
        return Err(Error::BadLength);
    }
    Ok(out)
}

/// The output reservation made before decoding starts.
///
/// One body byte yields at most 255 output bytes: a literal byte yields one,
/// an extension byte adds at most 255, and a token with its offset is three
/// bytes for at most 19. A valid block therefore reserves exactly `raw_len`.
fn first_reserve(raw_len: usize, body_len: usize) -> usize {
    raw_len.min(body_len.saturating_mul(255))
}

/// Reads the offset and match length that follow a token, then copies the match.
fn copy_referenced(
    input: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
    raw_len: usize,
    mat_nibble: usize,
) -> Result<(), Error> {
    let room = raw_len - out.len();
    if room < MIN_MATCH {
        return Err(Error::BadLength);
    }
    if pos.saturating_add(2) > input.len() {
        return Err(Error::Truncated);
    }
    let offset = usize::from(u16::from_le_bytes([input[*pos], input[*pos + 1]]));
    *pos += 2;
    if offset == 0 || offset > out.len() {
        return Err(Error::BadOffset);
    }
    let add = if mat_nibble == 15 {
        read_ext(input, pos, 15, room - MIN_MATCH)?
    } else {
        mat_nibble
    };
    let mlen = MIN_MATCH + add;
    if mlen > room {
        return Err(Error::BadLength);
    }
    copy_match(out, offset, mlen);
    Ok(())
}

fn read_ext(input: &[u8], pos: &mut usize, start: usize, limit: usize) -> Result<usize, Error> {
    if start > limit {
        return Err(Error::BadLength);
    }
    let mut total = start;
    loop {
        if *pos >= input.len() {
            return Err(Error::Truncated);
        }
        let byte = input[*pos];
        *pos += 1;
        let Some(next) = total.checked_add(usize::from(byte)) else {
            return Err(Error::BadLength);
        };
        if next > limit {
            return Err(Error::BadLength);
        }
        total = next;
        if byte != 255 {
            return Ok(total);
        }
    }
}

fn copy_match(out: &mut Vec<u8>, offset: usize, len: usize) {
    let src0 = out.len() - offset;
    let mut left = len;
    while left > 0 {
        let n = (out.len() - src0).min(left);
        out.extend_from_within(src0..src0 + n);
        left -= n;
    }
}

fn output_capacity(len: usize) -> usize {
    HEADER_LEN.saturating_add(len).saturating_add(len / 15).saturating_add(64)
}

fn table_bits(len: usize) -> u32 {
    if len < 4_096 {
        12
    } else if len < 65_536 {
        14
    } else {
        16
    }
}

fn encode_matches(input: &[u8], out: &mut Vec<u8>) {
    let bits = table_bits(input.len());
    let mut table = vec![[0u32; CHAIN]; 1usize << (bits as usize)];
    let last = input.len() - MIN_MATCH;
    let mut anchor = 0usize;
    let mut pos = 0usize;
    let mut misses = 0usize;
    while pos <= last {
        if pos > MAX_POS {
            break;
        }
        let old = insert(&mut table[hash4(input, pos, bits)], pos);
        if let Some((offset, mlen)) = best_match(input, pos, old) {
            push_sequence(out, &input[anchor..pos], Some((offset, mlen)));
            let end = pos + mlen;
            if end <= last {
                let mut p = pos + 1;
                let limit = end.min(MAX_POS.saturating_add(1));
                while p < limit {
                    let _ = insert(&mut table[hash4(input, p, bits)], p);
                    p += 1;
                }
            }
            pos = end;
            anchor = end;
            misses = 0;
            continue;
        }
        misses = misses.saturating_add(1);
        let mut step = misses >> SKIP_TRIGGER;
        if step == 0 {
            step = 1;
        }
        let next = pos.saturating_add(step);
        if next <= pos {
            break;
        }
        pos = next;
    }
    if anchor < input.len() {
        push_sequence(out, &input[anchor..], None);
    }
}

fn insert(slot: &mut [u32; CHAIN], pos: usize) -> [u32; CHAIN] {
    let old = *slot;
    slot[1] = slot[0];
    slot[0] = (pos as u32) + 1;
    old
}

fn best_match(input: &[u8], pos: usize, chain: [u32; CHAIN]) -> Option<(usize, usize)> {
    let needle = load4(input, pos);
    let mut best_len = 0usize;
    let mut best_off = 0usize;
    let mut i = 0;
    while i < CHAIN {
        let stored = chain[i];
        if stored == 0 {
            break;
        }
        let cand = stored as usize - 1;
        if cand >= pos {
            i += 1;
            continue;
        }
        let offset = pos - cand;
        if offset > MAX_OFFSET {
            break;
        }
        if load4(input, cand) == needle {
            let mlen = extend_match(input, cand, pos);
            if mlen > best_len {
                best_len = mlen;
                best_off = offset;
            }
        }
        i += 1;
    }
    if best_len >= MIN_MATCH {
        Some((best_off, best_len))
    } else {
        None
    }
}

fn extend_match(input: &[u8], cand: usize, pos: usize) -> usize {
    let max = input.len() - pos;
    let mut n = MIN_MATCH;
    while n + 8 <= max {
        let diff = load8(input, cand + n) ^ load8(input, pos + n);
        if diff != 0 {
            return n + ((diff.trailing_zeros() >> 3) as usize);
        }
        n += 8;
    }
    while n < max && input[cand + n] == input[pos + n] {
        n += 1;
    }
    n
}

#[inline(always)]
fn hash4(input: &[u8], i: usize, bits: u32) -> usize {
    let mixed = load4(input, i).wrapping_mul(HASH_MUL);
    (mixed >> (32 - bits)) as usize
}

#[inline(always)]
fn load4(input: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([input[i], input[i + 1], input[i + 2], input[i + 3]])
}

#[inline(always)]
fn load8(input: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        input[i],
        input[i + 1],
        input[i + 2],
        input[i + 3],
        input[i + 4],
        input[i + 5],
        input[i + 6],
        input[i + 7],
    ])
}

fn push_sequence(out: &mut Vec<u8>, literals: &[u8], mat: Option<(usize, usize)>) {
    let lit_len = literals.len();
    let (mat_nibble, mat_extra, offset) = match mat {
        Some((offset, mlen)) => {
            let add = mlen - MIN_MATCH;
            if add < 15 {
                (add as u8, None, Some(offset))
            } else {
                (15, Some(add - 15), Some(offset))
            }
        }
        None => (0, None, None),
    };
    let (lit_nibble, lit_extra) = if lit_len < 15 {
        (lit_len as u8, None)
    } else {
        (15, Some(lit_len - 15))
    };
    out.push((lit_nibble << 4) | mat_nibble);
    if let Some(extra) = lit_extra {
        push_extra(out, extra);
    }
    out.extend_from_slice(literals);
    let Some(offset) = offset else {
        return;
    };
    let offset = u16::try_from(offset).expect("match offset fits in u16");
    out.extend_from_slice(&offset.to_le_bytes());
    if let Some(extra) = mat_extra {
        push_extra(out, extra);
    }
}

fn push_extra(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

#[cfg(test)]
mod tests {
    use super::{compress, decompress, Error};
    use crate::rand::SplitMix64;

    fn golden(input: &[u8], body: &[u8]) {
        let mut expect = Vec::with_capacity(12 + body.len());
        expect.extend_from_slice(b"VLZ1");
        expect.extend_from_slice(&(input.len() as u64).to_le_bytes());
        expect.extend_from_slice(body);
        let got = compress(input);
        assert_eq!(got, expect);
        assert_eq!(compress(input), got);
        assert_eq!(decompress(&got, input.len()).unwrap(), input);
        if !input.is_empty() {
            assert_eq!(decompress(&got, input.len() - 1), Err(Error::OutputLimit));
        }
    }

    fn roundtrip(input: &[u8]) {
        let once = compress(input);
        assert_eq!(compress(input), once);
        assert_eq!(decompress(&once, input.len()).unwrap(), input);
        assert_eq!(decompress(&once, input.len() + 32).unwrap(), input);
        if !input.is_empty() {
            assert_eq!(decompress(&once, input.len() - 1), Err(Error::OutputLimit));
        }
    }

    #[test]
    fn empty_input() {
        golden(b"", b"");
    }

    #[test]
    fn one_byte() {
        golden(b"A", &[0x10, b'A']);
    }

    #[test]
    fn four_literals() {
        golden(&[0, 1, 2, 3], &[0x40, 0, 1, 2, 3]);
    }

    #[test]
    fn fifteen_literals() {
        let input: Vec<u8> = (0..15).collect();
        let mut body = vec![0xF0, 0];
        body.extend_from_slice(&input);
        golden(&input, &body);
    }

    #[test]
    fn twenty_literals() {
        let input: Vec<u8> = (0..20).collect();
        let mut body = vec![0xF0, 5];
        body.extend_from_slice(&input);
        golden(&input, &body);
    }

    #[test]
    fn five_identical() {
        golden(b"aaaaa", &[0x10, b'a', 0x01, 0x00]);
    }

    #[test]
    fn six_identical() {
        golden(b"aaaaaa", &[0x11, b'a', 0x01, 0x00]);
    }

    #[test]
    fn all_same() {
        let input = vec![0xABu8; 8_192];
        let packed = compress(&input);
        assert!(packed.len() < 64, "packed {} bytes", packed.len());
        roundtrip(&input);
    }

    #[test]
    fn all_random() {
        let mut rng = SplitMix64::new(0x5241_4E44);
        let mut input = vec![0u8; 4_096];
        for byte in &mut input {
            *byte = rng.next_u64() as u8;
        }
        roundtrip(&input);
    }

    #[test]
    fn text() {
        let unit = "分類 tw：您好，這是測試文字，請稍後再撥。group=tw hello=你好\n";
        roundtrip(unit.repeat(40).as_bytes());
    }

    #[test]
    fn repeated_pattern_and_hash_boundaries() {
        roundtrip(b"abcabcabcabcXYZ");
        roundtrip(&vec![7u8; 4_095]);
        roundtrip(&vec![7u8; 4_096]);
        roundtrip(&vec![9u8; 65_536]);
    }

    #[test]
    fn bad_magic_and_truncated_header() {
        assert_eq!(decompress(b"VL", 8), Err(Error::Truncated));
        assert_eq!(decompress(b"VLZ0xxxxxxxx", 8), Err(Error::BadMagic));
        assert_eq!(decompress(b"VLZ1", 8), Err(Error::Truncated));
    }

    #[test]
    fn trailing_bad_offset_and_huge_length() {
        let mut extra = compress(b"A");
        extra.push(0);
        assert_eq!(decompress(&extra, 1), Err(Error::Trailing));

        let mut empty = compress(b"");
        empty.push(1);
        assert_eq!(decompress(&empty, 0), Err(Error::Trailing));

        let mut bad_off = Vec::from(&b"VLZ1"[..]);
        bad_off.extend_from_slice(&5u64.to_le_bytes());
        bad_off.extend_from_slice(&[0x10, b'a', 0x00, 0x00]);
        assert_eq!(decompress(&bad_off, 5), Err(Error::BadOffset));

        let mut huge = Vec::from(&b"VLZ1"[..]);
        huge.extend_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(decompress(&huge, 0), Err(Error::OutputLimit));
        assert_eq!(decompress(&huge, 64), Err(Error::OutputLimit));
    }

    #[test]
    fn truncated_match_offset() {
        let mut block = Vec::from(&b"VLZ1"[..]);
        block.extend_from_slice(&5u64.to_le_bytes());
        block.extend_from_slice(&[0x10, b'a']);
        assert_eq!(decompress(&block, 5), Err(Error::Truncated));
    }
}
