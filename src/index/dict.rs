// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! One segment's dictionary.
//!
//! The in-memory key is `(facet, type tag, canonical value)`. The posting
//! is one bitmap; its cardinality is the stored row count. Nothing here
//! reads a store. [`Dict::storage_pairs`] is the key-value image a later
//! stage writes: one bitmap, one pair, never split.
//!
//! Storage key, with `0x00` separators:
//!
//! `table ‖ 0x00 ‖ segment id (u32 big-endian) ‖ facet ‖ 0x00 ‖ tag ‖ body`
//!
//! `body` starts with a form tag. At most [`DICT_INLINE_MAX`] bytes, the
//! body is `0x00 ‖ canonical value`. Past that, the body is
//! `0xFF ‖ SHA-256(canonical value)` and the posting stores the full value
//! in front of the bitmap. A prefix over those values is not a key range
//! ([`PrefixHit::overflow_scan`]).
//!
//! Two different inputs do not share a key. The bytes before `body` parse
//! one way: table and facet contain no `0x00`, and the segment is four
//! bytes, so `(table, segment, facet, tag)` is recovered exactly. The first
//! body byte is then `0x00` or `0xFF`, so an inline body cannot equal a
//! hash body, even when the inline bytes are `0xFF ‖ SHA-256` of something
//! else. Two inline bodies are equal only when the canonical bytes are
//! equal. Two hash bodies are equal only when the SHA-256 digests are
//! equal, which for distinct values means a SHA-256 collision.
//!
//! Tags match the query binder: string 1, ref 2, int 3, bool 4, date 5.
//! Canonical bytes match too: text is UTF-8; int and date are 8 big-endian
//! bytes with the sign bit flipped (byte order is numeric order); bool is
//! one byte, 0 or 1. Prefix lookup is byte-wise and only for strings.
//! A row number at or past [`crate::index::MAX_SEGMENT_ROWS`] is
//! [`crate::Error::Limit`].

use std::collections::BTreeMap;

use crate::hash::sha256::sha256;
use crate::index::roaring::Bitmap;
use crate::index::{corrupt, limit, rows_ok};
use crate::Result;

/// Longest canonical value stored directly in the key.
pub const DICT_INLINE_MAX: usize = 512;

/// Longest storage key, the same cap as the store's key limit.
pub const MAX_DICT_KEY: usize = 1024;

const POSTING_MAGIC: &[u8] = b"DP\x01";
/// First body byte when the canonical value sits in the key.
const INLINE_MARK: u8 = 0x00;
/// First body byte when the key holds only a SHA-256 of the value.
const OVERFLOW_MARK: u8 = 0xFF;

/// Type tag of a dictionary value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TypeTag {
    /// UTF-8 text.
    Str = 1,
    /// Id of another record.
    Ref = 2,
    /// `i64`.
    Int = 3,
    /// `false` or `true`.
    Bool = 4,
    /// Days from 1970-01-01, as `i64`.
    Date = 5,
}

impl TypeTag {
    /// Tag byte.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Tag of a known byte.
    #[must_use]
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Str,
            2 => Self::Ref,
            3 => Self::Int,
            4 => Self::Bool,
            5 => Self::Date,
            _ => return None,
        })
    }
}

/// A facet value. `num` is not a facet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FacetValue {
    /// String.
    Str(String),
    /// Reference id.
    Ref(String),
    /// Integer.
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Date as days from 1970-01-01.
    Date(i64),
}

impl FacetValue {
    /// Tag and canonical bytes.
    #[must_use]
    pub fn canonical(&self) -> (TypeTag, Vec<u8>) {
        match self {
            Self::Str(s) => (TypeTag::Str, s.as_bytes().to_vec()),
            Self::Ref(s) => (TypeTag::Ref, s.as_bytes().to_vec()),
            Self::Int(n) | Self::Date(n) => {
                let tag = if matches!(self, Self::Int(_)) {
                    TypeTag::Int
                } else {
                    TypeTag::Date
                };
                (tag, order_i64(*n).to_vec())
            }
            Self::Bool(b) => (TypeTag::Bool, vec![u8::from(*b)]),
        }
    }
}

/// `i64` as 8 big-endian bytes with the sign bit flipped.
#[must_use]
pub fn order_i64(n: i64) -> [u8; 8] {
    ((n as u64) ^ (1u64 << 63)).to_be_bytes()
}

/// Inverse of [`order_i64`]. The slice must be 8 bytes.
#[must_use]
pub fn unorder_i64(bytes: &[u8]) -> Option<i64> {
    let b: [u8; 8] = bytes.try_into().ok()?;
    Some((u64::from_be_bytes(b) ^ (1u64 << 63)) as i64)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PostKey {
    facet: String,
    tag: u8,
    value: Vec<u8>,
}

/// Postings for one segment.
#[derive(Clone, Debug, Default)]
pub struct Dict {
    map: BTreeMap<PostKey, Bitmap>,
}

/// One decoded storage key. `tail` is either the canonical value or
/// `0xFF ‖ SHA-256`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictKey {
    /// Table name.
    pub table: String,
    /// Segment id.
    pub segment: u32,
    /// Facet name.
    pub facet: String,
    /// Type tag.
    pub tag: TypeTag,
    /// Bytes after the tag.
    pub tail: Vec<u8>,
}

/// A decoded posting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posting {
    /// Rows that carry the value.
    pub bitmap: Bitmap,
    /// Full canonical value when it did not fit in the key.
    pub value: Option<Vec<u8>>,
}

/// Result of a string prefix.
#[derive(Clone, Debug)]
pub struct PrefixHit {
    /// Union of the matching postings.
    pub union: Bitmap,
    /// Each match as canonical bytes and posting cardinality, key order.
    pub by_value: Vec<(Vec<u8>, u64)>,
    /// This facet has at least one string longer than [`DICT_INLINE_MAX`].
    /// A storage-key range misses those; compare their full values.
    pub overflow_scan: bool,
}

impl Dict {
    /// Empty dictionary.
    #[must_use]
    pub fn new() -> Self {
        Self { map: BTreeMap::new() }
    }

    /// Adds `rows` to the posting. Duplicates collapse. A row at or past
    /// the segment cap is [`crate::Error::Limit`].
    pub fn add(&mut self, facet: &str, value: &FacetValue, rows: &[u32]) -> Result<()> {
        check_name(facet, "facet name")?;
        for &row in rows {
            rows_ok(row)?;
        }
        let (tag, canon) = value.canonical();
        let bitmap = Bitmap::try_from_rows(rows.iter().copied())?;
        let key = PostKey { facet: facet.to_owned(), tag: tag.as_u8(), value: canon };
        if let Some(old) = self.map.get(&key) {
            let merged = old.or(&bitmap);
            self.map.insert(key, merged);
        } else {
            self.map.insert(key, bitmap);
        }
        Ok(())
    }

    /// Posting of one value, if any row carries it.
    pub fn get(&self, facet: &str, value: &FacetValue) -> Result<Option<&Bitmap>> {
        check_name(facet, "facet name")?;
        let (tag, canon) = value.canonical();
        let key = PostKey { facet: facet.to_owned(), tag: tag.as_u8(), value: canon };
        Ok(self.map.get(&key))
    }

    /// String values of `facet` whose canonical bytes start with `prefix`.
    /// An empty prefix is every string of that facet. Not for other types.
    pub fn prefix(&self, facet: &str, prefix: &str) -> Result<PrefixHit> {
        check_name(facet, "facet name")?;
        let overflow_scan = self.str_overflow(facet);
        let start = PostKey {
            facet: facet.to_owned(),
            tag: TypeTag::Str.as_u8(),
            value: prefix.as_bytes().to_vec(),
        };
        let end = match prefix_end(prefix.as_bytes()) {
            Some(value) => PostKey { facet: facet.to_owned(), tag: TypeTag::Str.as_u8(), value },
            None => PostKey {
                facet: facet.to_owned(),
                tag: TypeTag::Str.as_u8() + 1,
                value: Vec::new(),
            },
        };
        let mut union = Bitmap::new();
        let mut by_value = Vec::new();
        for (key, bitmap) in self.map.range(start..end) {
            union = union.or(bitmap);
            by_value.push((key.value.clone(), bitmap.cardinality()));
        }
        Ok(PrefixHit { union, by_value, overflow_scan })
    }

    /// Whether any string of `facet` is longer than [`DICT_INLINE_MAX`].
    #[must_use]
    pub fn str_overflow(&self, facet: &str) -> bool {
        let start = PostKey { facet: facet.to_owned(), tag: TypeTag::Str.as_u8(), value: Vec::new() };
        let end = PostKey {
            facet: facet.to_owned(),
            tag: TypeTag::Str.as_u8() + 1,
            value: Vec::new(),
        };
        self.map.range(start..end).any(|(k, _)| k.value.len() > DICT_INLINE_MAX)
    }

    /// How many distinct values are stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// No postings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Storage pairs for this segment. One posting, one pair. A key past
    /// [`MAX_DICT_KEY`] is [`crate::Error::Limit`] and nothing is omitted.
    pub fn storage_pairs(&self, table: &str, segment: u32) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        check_name(table, "table name")?;
        let mut out = Vec::with_capacity(self.map.len());
        for (key, bitmap) in &self.map {
            let tag = TypeTag::from_u8(key.tag).ok_or_else(|| corrupt("dict tag"))?;
            let storage_key = encode_key(table, segment, &key.facet, tag, &key.value)?;
            let posting = encode_posting(bitmap, &key.value);
            out.push((storage_key, posting));
        }
        Ok(out)
    }
}

/// Smallest byte string strictly above every string that starts with
/// `prefix`, or `None` when none exists (empty prefix, or all `0xff`).
/// Same rule as the store's prefix end.
#[must_use]
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xff {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

/// Encodes a storage key. See the module docs for the layout.
pub fn encode_key(table: &str, segment: u32, facet: &str, tag: TypeTag, canon: &[u8]) -> Result<Vec<u8>> {
    check_name(table, "table name")?;
    check_name(facet, "facet name")?;
    let overflow = canon.len() > DICT_INLINE_MAX;
    let tail_len = if overflow { 33 } else { 1 + canon.len() };
    let total = table.len() + 1 + 4 + facet.len() + 1 + 1 + tail_len;
    if total > MAX_DICT_KEY {
        return Err(limit("dict key", MAX_DICT_KEY as u64));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(table.as_bytes());
    out.push(0);
    out.extend_from_slice(&segment.to_be_bytes());
    out.extend_from_slice(facet.as_bytes());
    out.push(0);
    out.push(tag.as_u8());
    if overflow {
        out.push(OVERFLOW_MARK);
        out.extend_from_slice(&sha256(canon));
    } else {
        out.push(INLINE_MARK);
        out.extend_from_slice(canon);
    }
    Ok(out)
}

/// Splits a storage key. Does not hash-check an overflow tail; the posting
/// does that.
pub fn decode_key(bytes: &[u8]) -> Result<DictKey> {
    let Some(split) = bytes.iter().position(|b| *b == 0) else {
        return Err(corrupt("dict key"));
    };
    if split == 0 || split + 1 + 4 >= bytes.len() {
        return Err(corrupt("dict key"));
    }
    let table = std::str::from_utf8(&bytes[..split]).map_err(|_| corrupt("dict key"))?;
    let seg_at = split + 1;
    let mut seg_buf = [0u8; 4];
    seg_buf.copy_from_slice(&bytes[seg_at..seg_at + 4]);
    let segment = u32::from_be_bytes(seg_buf);
    let rest = &bytes[seg_at + 4..];
    let Some(split_f) = rest.iter().position(|b| *b == 0) else {
        return Err(corrupt("dict key"));
    };
    if split_f == 0 || split_f + 1 >= rest.len() {
        return Err(corrupt("dict key"));
    }
    let facet = std::str::from_utf8(&rest[..split_f]).map_err(|_| corrupt("dict key"))?;
    let tag = TypeTag::from_u8(rest[split_f + 1]).ok_or_else(|| corrupt("dict tag"))?;
    let tail = rest[split_f + 2..].to_vec();
    Ok(DictKey { table: table.to_owned(), segment, facet: facet.to_owned(), tag, tail })
}

/// Encodes a posting: magic, flags, cardinality, optional full value, bitmap.
#[must_use]
pub fn encode_posting(bitmap: &Bitmap, canon: &[u8]) -> Vec<u8> {
    let overflow = canon.len() > DICT_INLINE_MAX;
    let mut out = Vec::new();
    out.extend_from_slice(POSTING_MAGIC);
    out.push(u8::from(overflow));
    out.extend_from_slice(&bitmap.cardinality().to_le_bytes());
    if overflow {
        out.extend_from_slice(&(canon.len() as u32).to_le_bytes());
        out.extend_from_slice(canon);
    }
    out.extend_from_slice(&bitmap.encode());
    out
}

/// Decodes a posting and checks the stored cardinality.
pub fn decode_posting(bytes: &[u8]) -> Result<Posting> {
    if bytes.len() < POSTING_MAGIC.len() + 1 + 8 {
        return Err(corrupt("dict value"));
    }
    if &bytes[..POSTING_MAGIC.len()] != POSTING_MAGIC {
        return Err(corrupt("dict value"));
    }
    let mut i = POSTING_MAGIC.len();
    let flags = bytes[i];
    i += 1;
    if flags > 1 {
        return Err(corrupt("dict value"));
    }
    let mut card_buf = [0u8; 8];
    card_buf.copy_from_slice(&bytes[i..i + 8]);
    i += 8;
    let card = u64::from_le_bytes(card_buf);
    let value = if flags == 1 {
        if bytes.len() < i + 4 {
            return Err(corrupt("dict value"));
        }
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&bytes[i..i + 4]);
        i += 4;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len <= DICT_INLINE_MAX || bytes.len() < i + len {
            return Err(corrupt("dict value"));
        }
        let v = bytes[i..i + len].to_vec();
        i += len;
        Some(v)
    } else {
        None
    };
    let bitmap = Bitmap::decode(&bytes[i..])?;
    if bitmap.cardinality() != card {
        return Err(corrupt("dict cardinality"));
    }
    if let Some(v) = &value
        && v.len() <= DICT_INLINE_MAX
    {
        return Err(corrupt("dict value"));
    }
    Ok(Posting { bitmap, value })
}

/// The key tail and the posting describe the same canonical value.
///
/// An inline tail is `0x00 ‖ value`. A hash tail is `0xFF ‖ SHA-256(value)`.
/// Those two shapes cannot be equal.
pub fn consistent(tail: &[u8], posting: &Posting) -> Result<()> {
    let Some((mark, rest)) = tail.split_first() else {
        return Err(corrupt("dict key"));
    };
    match *mark {
        INLINE_MARK => {
            if posting.value.is_some() || rest.len() > DICT_INLINE_MAX {
                return Err(corrupt("dict key"));
            }
            Ok(())
        }
        OVERFLOW_MARK => {
            let Some(full) = &posting.value else {
                return Err(corrupt("dict key"));
            };
            if full.len() <= DICT_INLINE_MAX || rest.len() != 32 || rest != sha256(full) {
                return Err(corrupt("dict key"));
            }
            Ok(())
        }
        _ => Err(corrupt("dict key")),
    }
}

fn check_name(name: &str, what: &'static str) -> Result<()> {
    if name.is_empty() || name.as_bytes().contains(&0) {
        Err(crate::Error::invalid(what))
    } else {
        Ok(())
    }
}
