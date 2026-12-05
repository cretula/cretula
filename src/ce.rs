// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Canonical encoding of values.
//!
//! A value is one tag byte followed by a payload. Lengths and counts are the
//! shortest unsigned LEB128. Signed integers are zigzag LEB128.
//!
//! Tags: null `0x00`, false `0x01`, true `0x02`, int `0x03`, num `0x04`,
//! str `0x05`, bytes `0x06`, list `0x07`, map `0x08`, ref `0x09`.
//!
//! A num is the original JSON number text (RFC 8259), not a binary float.
//! `1.0`, `1e3`, and `-0` stay as written, and they are not the same value
//! as an int. A map keeps its key order: the wire lists keys in the order
//! they are stored, so `{b, a}` and `{a, b}` are different values with
//! different bytes. Ordering keys by a schema is the writer's job. [`encode`]
//! and [`decode`] reject repeated keys. [`decode`] also rejects a
//! non-shortest varint, bytes left over after the value, and nesting deeper
//! than [`MAX_DEPTH`].
//!
//! [`Value`] equality and byte equality agree: two values are equal exactly
//! when they encode to the same bytes.
use std::fmt;

use crate::varint;

pub(crate) const TAG_NULL: u8 = 0x00;
pub(crate) const TAG_FALSE: u8 = 0x01;
pub(crate) const TAG_TRUE: u8 = 0x02;
pub(crate) const TAG_INT: u8 = 0x03;
pub(crate) const TAG_NUM: u8 = 0x04;
pub(crate) const TAG_STR: u8 = 0x05;
pub(crate) const TAG_BYTES: u8 = 0x06;
pub(crate) const TAG_LIST: u8 = 0x07;
pub(crate) const TAG_MAP: u8 = 0x08;
pub(crate) const TAG_REF: u8 = 0x09;

/// Most nested lists and maps accepted in one value.
///
/// The outermost container is level 1. A value with 64 nested containers
/// encodes; a 65th container is [`Error::DepthLimit`]. The cap matches the
/// default record limit and keeps a hostile byte string from overflowing
/// the stack.
pub const MAX_DEPTH: usize = 64;

/// Items a list or map reserves before decoding them. A count only has to
/// fit one byte per item while a decoded item takes far more, and every
/// nesting level reserves again: more items grow as they decode.
const PREALLOC_ITEMS: usize = 256;

/// A value.
///
/// Map entries keep the order they were stored in, and the encoding keeps
/// that order; see the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Integer in the `i64` range.
    Int(i64),
    /// Decimal number, stored as its original text.
    Num(String),
    /// UTF-8 text.
    Str(String),
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// Ordered list.
    List(Vec<Value>),
    /// Map of unique text keys. Stored order is the caller's order.
    Map(Vec<(String, Value)>),
    /// Id of another record.
    Ref(String),
}

/// Why a value could not be encoded or a byte string was not canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ended before the value was complete.
    Truncated,
    /// Bytes remain after one complete value.
    TrailingBytes,
    /// The tag byte is not one of the ten value tags.
    UnknownType(u8),
    /// A length, count, or integer is not the shortest LEB128.
    NonCanonicalVarint,
    /// A LEB128 integer does not fit in `u64`.
    VarintOverflow,
    /// A LEB128 integer continues past ten bytes.
    VarintTooLong,
    /// A num, str, map key, or ref is not UTF-8.
    InvalidUtf8,
    /// Two map keys are equal.
    DuplicateKey,
    /// A num is not a JSON number.
    InvalidNum,
    /// More than [`MAX_DEPTH`] nested lists and maps.
    DepthLimit,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("canonical encoding is truncated"),
            Self::TrailingBytes => f.write_str("canonical encoding has trailing bytes"),
            Self::UnknownType(tag) => write!(f, "unknown canonical type tag {tag:#04x}"),
            Self::NonCanonicalVarint => f.write_str("varint is not the shortest encoding"),
            Self::VarintOverflow => f.write_str("varint does not fit in u64"),
            Self::VarintTooLong => f.write_str("varint is longer than 10 bytes"),
            Self::InvalidUtf8 => f.write_str("text is not utf-8"),
            Self::DuplicateKey => f.write_str("map key is duplicated"),
            Self::InvalidNum => f.write_str("num is not a json number"),
            Self::DepthLimit => f.write_str("value is nested deeper than 64"),
        }
    }
}

impl std::error::Error for Error {}

/// Encodes `value` to its canonical byte string.
///
/// Map keys are emitted in their stored order. Duplicate keys, a num that
/// is not a JSON number, and nesting past [`MAX_DEPTH`] are errors.
pub fn encode(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_value(value, &mut out, 0)?;
    Ok(out)
}

/// Decodes one canonical value and rejects anything after it.
pub fn decode(input: &[u8]) -> Result<Value, Error> {
    let (value, used) = decode_value(input, 0)?;
    if used != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(value)
}

fn encode_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
    match value {
        Value::Null => out.push(TAG_NULL),
        Value::Bool(false) => out.push(TAG_FALSE),
        Value::Bool(true) => out.push(TAG_TRUE),
        Value::Int(n) => {
            out.push(TAG_INT);
            varint::encode_i64(*n, out);
        }
        Value::Num(text) => {
            if !is_json_number(text) {
                return Err(Error::InvalidNum);
            }
            out.push(TAG_NUM);
            push_slice(out, text.as_bytes());
        }
        Value::Str(text) => {
            out.push(TAG_STR);
            push_slice(out, text.as_bytes());
        }
        Value::Bytes(bytes) => {
            out.push(TAG_BYTES);
            push_slice(out, bytes);
        }
        Value::List(items) => encode_list(items, out, depth)?,
        Value::Map(pairs) => encode_map(pairs, out, depth)?,
        Value::Ref(id) => {
            out.push(TAG_REF);
            push_slice(out, id.as_bytes());
        }
    }
    Ok(())
}

fn encode_list(items: &[Value], out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::DepthLimit);
    }
    out.push(TAG_LIST);
    varint::encode_u64(items.len() as u64, out);
    for item in items {
        encode_value(item, out, depth + 1)?;
    }
    Ok(())
}

fn encode_map(pairs: &[(String, Value)], out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::DepthLimit);
    }
    if has_duplicate(pairs.iter().map(|(k, _)| k.as_str())) {
        return Err(Error::DuplicateKey);
    }
    out.push(TAG_MAP);
    varint::encode_u64(pairs.len() as u64, out);
    for (key, value) in pairs {
        push_slice(out, key.as_bytes());
        encode_value(value, out, depth + 1)?;
    }
    Ok(())
}

fn has_duplicate<'a>(keys: impl ExactSizeIterator<Item = &'a str>) -> bool {
    if keys.len() < 2 {
        return false;
    }
    let mut sorted: Vec<&str> = keys.collect();
    sorted.sort_unstable();
    sorted.windows(2).any(|w| w[0] == w[1])
}

fn push_slice(out: &mut Vec<u8>, bytes: &[u8]) {
    varint::encode_u64(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn decode_value(input: &[u8], depth: usize) -> Result<(Value, usize), Error> {
    if input.is_empty() {
        return Err(Error::Truncated);
    }
    let tag = input[0];
    let rest = &input[1..];
    let (value, used) = match tag {
        TAG_NULL => (Value::Null, 0),
        TAG_FALSE => (Value::Bool(false), 0),
        TAG_TRUE => (Value::Bool(true), 0),
        TAG_INT => {
            let (n, used) = read_i64(rest)?;
            (Value::Int(n), used)
        }
        TAG_NUM => decode_num(rest)?,
        TAG_STR => {
            let (text, used) = take_text(rest)?;
            (Value::Str(text), used)
        }
        TAG_BYTES => {
            let (bytes, used) = take_slice(rest)?;
            (Value::Bytes(bytes.to_vec()), used)
        }
        TAG_LIST => decode_list(rest, depth)?,
        TAG_MAP => decode_map(rest, depth)?,
        TAG_REF => {
            let (text, used) = take_text(rest)?;
            (Value::Ref(text), used)
        }
        other => return Err(Error::UnknownType(other)),
    };
    Ok((value, 1 + used))
}

fn decode_num(input: &[u8]) -> Result<(Value, usize), Error> {
    let (text, used) = take_text(input)?;
    if !is_json_number(&text) {
        return Err(Error::InvalidNum);
    }
    Ok((Value::Num(text), used))
}

fn decode_list(input: &[u8], depth: usize) -> Result<(Value, usize), Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::DepthLimit);
    }
    let (count, mut offset) = read_count(input)?;
    let mut items: Vec<Value> = Vec::with_capacity(count.min(PREALLOC_ITEMS));
    for _ in 0..count {
        let (item, used) = decode_value(&input[offset..], depth + 1)?;
        offset += used;
        items.push(item);
    }
    Ok((Value::List(items), offset))
}

fn decode_map(input: &[u8], depth: usize) -> Result<(Value, usize), Error> {
    if depth >= MAX_DEPTH {
        return Err(Error::DepthLimit);
    }
    let (count, mut offset) = read_count(input)?;
    let mut pairs: Vec<(String, Value)> = Vec::with_capacity(count.min(PREALLOC_ITEMS));
    for _ in 0..count {
        let (key_used, key) = {
            let (key_bytes, key_used) = take_slice(&input[offset..])?;
            let key = std::str::from_utf8(key_bytes).map_err(|_| Error::InvalidUtf8)?.to_owned();
            (key_used, key)
        };
        offset += key_used;
        let (value, value_used) = decode_value(&input[offset..], depth + 1)?;
        offset += value_used;
        pairs.push((key, value));
    }
    if has_duplicate(pairs.iter().map(|(k, _)| k.as_str())) {
        return Err(Error::DuplicateKey);
    }
    Ok((Value::Map(pairs), offset))
}

fn read_count(input: &[u8]) -> Result<(usize, usize), Error> {
    let (count, used) = read_u64(input)?;
    let Ok(count) = usize::try_from(count) else {
        return Err(Error::Truncated);
    };
    let available = input.len().saturating_sub(used);
    if count > available {
        return Err(Error::Truncated);
    }
    Ok((count, used))
}

fn take_slice(input: &[u8]) -> Result<(&[u8], usize), Error> {
    let (len, used) = read_u64(input)?;
    let rest = &input[used..];
    let Ok(len) = usize::try_from(len) else {
        return Err(Error::Truncated);
    };
    if len > rest.len() {
        return Err(Error::Truncated);
    }
    Ok((&rest[..len], used + len))
}

fn take_text(input: &[u8]) -> Result<(String, usize), Error> {
    let (bytes, used) = take_slice(input)?;
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
    Ok((text.to_owned(), used))
}

fn map_varint<T>(result: Result<T, varint::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(varint::Error::Truncated) => Err(Error::Truncated),
        Err(varint::Error::NonCanonical) => Err(Error::NonCanonicalVarint),
        Err(varint::Error::Overflow) => Err(Error::VarintOverflow),
        Err(varint::Error::TooLong) => Err(Error::VarintTooLong),
    }
}

fn read_u64(input: &[u8]) -> Result<(u64, usize), Error> {
    map_varint(varint::decode_u64(input))
}

fn read_i64(input: &[u8]) -> Result<(i64, usize), Error> {
    map_varint(varint::decode_i64(input))
}

/// Reports whether `text` is a JSON number (RFC 8259).
fn is_json_number(text: &str) -> bool {
    is_json_number_bytes(text.as_bytes())
}

/// Reports whether `bytes` is a JSON number (RFC 8259). Every valid JSON
/// number is pure ASCII and therefore valid UTF-8.
pub(crate) fn is_json_number_bytes(bytes: &[u8]) -> bool {
    check_json_number_bytes_bounded(bytes, bytes.len()).0
}

/// Reports whether `bytes` is a JSON number (RFC 8259), inspecting at most
/// `max_scan` bytes, and returns `(is_valid, bytes_inspected)`.
pub(crate) fn check_json_number_bytes_bounded(bytes: &[u8], max_scan: usize) -> (bool, usize) {
    if bytes.is_empty() {
        return (false, 0);
    }
    let limit = bytes.len().min(max_scan);
    let mut i = 0;
    if i >= limit {
        return (false, i);
    }
    if bytes[i] == b'-' {
        i += 1;
        if i >= limit {
            return (false, i);
        }
    }
    if bytes[i] == b'0' {
        i += 1;
    } else if bytes[i].is_ascii_digit() {
        i += 1;
        while i < limit && bytes[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return (false, i + 1);
    }
    if i < limit && bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < limit && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return (false, (i + 1).min(limit));
        }
    }
    if i < limit && (bytes[i] == b'e' || bytes[i] == b'E') {
        i += 1;
        if i < limit && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let start = i;
        while i < limit && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return (false, (i + 1).min(limit));
        }
    }
    let ok = i == bytes.len();
    let inspected = if ok { i } else { (i + 1).min(limit) };
    (ok, inspected)
}
