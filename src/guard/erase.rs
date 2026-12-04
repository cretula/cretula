// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The salted scan credential of an immediate purge and the purge gate.
//!
//! A credential holds, for every searched field of every target version,
//! `SHA256("cretula/v1/purge-scan\0" || salt || content)` of:
//!
//! | content | of |
//! |---|---|
//! | `"v" || CE(scalar)` | every scalar of the value except `Null` (lists and map values one by one; bytes that decode as `CE` are opened, and during scans malformed `CE` bytes are scanned tolerantly for embedded scalars) |
//! | `"n" || text::normalize(s)` | every string scalar, when the normal form is not empty |
//! | `"k" || nonce` | the field's nonce |
//!
//! Lists, maps, and bytes opened as `CE` (including malformed `CE` bytes
//! scanned during matching) share one depth budget of [`ce::MAX_DEPTH`]
//! levels, counted across the outer value and everything opened inside it.
//! A value the scan cannot open to the end is [`Error::Limit`], never a
//! value with fewer contents: building a credential, the residue scan, and
//! the write gate all fail closed on it.
//!
//! A value hits when any of its contents does, except a key position: a
//! string of a system record (table name starting with `_`) that is
//! exactly a table name or record id equal to a target value. Keys are
//! outside the purge and the preview lists them; a data value of a
//! user record still hits. The credential never holds
//! a value or an unsalted digest; it lives in the local store only and the
//! purge rewrite drops it with the old file.
//!
//! Everything here is pure; storage glue is in `crate::trash`.

use std::collections::BTreeSet;

use super::codes::ReasonInstance;
use super::report::Report;
use super::{bad, ce_bytes, sha};
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::record::{Nonce, Record};
use crate::text;

/// Domain of credential digests.
pub const DOMAIN_PURGE_SCAN: &[u8] = b"cretula/v1/purge-scan\0";
/// First bytes of an encoded credential.
pub const CREDENTIAL_MAGIC: &[u8] = b"cretula/v1/purge-credential\0";
/// Code of a purge whose own report would carry a target value.
pub const PURGE_OUTPUT_HIT: &str = "purge-output-hit";
/// Code of a write that brings a target value back while a purge waits for
/// its rewrite.
pub const PURGE_TARGET_REINTRODUCED: &str = "purge-target-reintroduced";
/// Code of a purge of a control version in force.
pub const PURGE_ACTIVE_CONTROL: &str = "purge-active-control";

/// A place a target value or nonce was found: one field of one stored
/// record version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record version.
    pub version: Hash,
    /// Top-level field.
    pub field: String,
}

impl Position {
    fn to_value(&self) -> Value {
        Value::List(vec![
            Value::Str(self.table.clone()),
            Value::Str(self.id.clone()),
            Value::Bytes(self.version.0.to_vec()),
            Value::Str(self.field.clone()),
        ])
    }

    fn from_value(v: &Value) -> Result<Self> {
        match v {
            Value::List(items) => match items.as_slice() {
                [Value::Str(table), Value::Str(id), Value::Bytes(h), Value::Str(field)] => Ok(Position {
                    table: table.clone(),
                    id: id.clone(),
                    version: Hash(h.as_slice().try_into().map_err(|_| bad("credential position hash is not 32 bytes"))?),
                    field: field.clone(),
                }),
                _ => Err(bad("credential position is not [table, id, version, field]")),
            },
            _ => Err(bad("credential position is not a list")),
        }
    }
}

/// The salted scan credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanCredential {
    /// The plan it was made for.
    pub plan_hash: Hash,
    /// 32 bytes from the operating system.
    pub salt: [u8; 32],
    /// Salted digests of every searched content.
    pub digests: BTreeSet<Hash>,
    /// The explicit keep list: positions the owner keeps, by position only.
    pub keep: BTreeSet<Position>,
    /// Salted digests (`"v" || CE(Str)`) of the table names and record ids
    /// equal to a target value: keys are outside the purge and the
    /// preview lists them, so a string scalar of a system record equal to
    /// one of them is a key position, not a hit.
    pub keys: BTreeSet<Hash>,
}

/// The [`Error::Limit`] of a value the scan cannot open to the end.
fn too_deep() -> Error {
    Error::Limit {
        what: "purge scan depth",
        max: ce::MAX_DEPTH as u64,
    }
}

/// Decodes an unsigned LEB128 integer, accepting non-canonical (overlong)
/// zero-padded encodings as long as the value fits in `u64`.
///
/// Continuation bytes (`>= 0x80`) are disjoint from CE tags (`0x00..=0x09`),
/// so scanning across continuation bytes never overlaps with a later tag
/// start and keeps the overall scan linear in input length.
fn decode_u64_relaxed(input: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (i, &byte) in input.iter().enumerate() {
        let low = u64::from(byte & 0x7F);
        if shift < 63 {
            value |= low << shift;
        } else if shift == 63 {
            if low > 1 {
                return None;
            }
            value |= low << 63;
        } else if low != 0 {
            return None;
        }
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift = shift.saturating_add(7);
    }
    None
}

fn decode_i64_relaxed(input: &[u8]) -> Option<(i64, usize)> {
    let (u, used) = decode_u64_relaxed(input)?;
    Some((crate::varint::zigzag_decode(u), used))
}

/// Reads a relaxed LEB128 length at `offset` and checks that `len` bytes
/// remain in `b`, without allocating.
fn take_len_range(b: &[u8], offset: usize) -> Option<(usize, usize)> {
    let (len, used) = decode_u64_relaxed(b.get(offset..)?)?;
    let len = usize::try_from(len).ok()?;
    let data_start = offset.checked_add(used)?;
    let data_end = data_start.checked_add(len)?;
    if data_end > b.len() {
        return None;
    }
    Some((data_start, data_end))
}

/// Monotonic UTF-8 validation cache for a single byte slice `b`.
///
/// Invariant: `b[valid_from..valid_to]` is valid UTF-8. When `bad_at` is
/// `Some(p)`, `p == valid_to` starts a byte sequence that cannot prefix any
/// valid UTF-8 (`error_len().is_some()`), so any slice starting on a UTF-8
/// boundary in `valid_from..=p` and ending past `p` is invalid. This keeps
/// repeated UTF-8 checks on malformed inputs strictly linear in `b.len()`.
struct Utf8Cache {
    valid_from: usize,
    valid_to: usize,
    bad_at: Option<usize>,
}

impl Utf8Cache {
    fn new() -> Self {
        Self { valid_from: 0, valid_to: 0, bad_at: None }
    }

    fn is_boundary(b: &[u8], i: usize) -> bool {
        i == b.len() || (b[i] & 0xC0) != 0x80
    }

    fn is_valid(&mut self, b: &[u8], start: usize, end: usize) -> bool {
        if start == end {
            return true;
        }
        if !Self::is_boundary(b, start) {
            return false;
        }
        if start >= self.valid_from && start <= self.valid_to {
            if end <= self.valid_to {
                return end == self.valid_to || Self::is_boundary(b, end);
            }
            if self.bad_at.is_some() {
                return false;
            }
            match std::str::from_utf8(&b[self.valid_to..end]) {
                Ok(_) => {
                    self.valid_to = end;
                    return true;
                }
                Err(e) => {
                    let new_to = self.valid_to + e.valid_up_to();
                    self.valid_to = new_to;
                    if e.error_len().is_some() {
                        self.bad_at = Some(new_to);
                    }
                    return false;
                }
            }
        }
        match std::str::from_utf8(&b[start..end]) {
            Ok(_) => {
                if end >= self.valid_to {
                    self.valid_from = start;
                    self.valid_to = end;
                    self.bad_at = None;
                }
                true
            }
            Err(e) => {
                let ok_end = start + e.valid_up_to();
                if start >= self.valid_to || ok_end > self.valid_to {
                    self.valid_from = start;
                    self.valid_to = ok_end;
                    self.bad_at = e.error_len().map(|_| ok_end);
                }
                false
            }
        }
    }
}

fn starts_with_plausible_ce(b: &[u8], offset: usize, utf8: &mut Utf8Cache) -> bool {
    let Some(&tag) = b.get(offset) else { return false };
    let next = offset + 1;
    match tag {
        ce::TAG_NULL | ce::TAG_FALSE | ce::TAG_TRUE => true,
        ce::TAG_INT => decode_i64_relaxed(&b[next..]).is_some(),
        ce::TAG_NUM => take_len_range(b, next).is_some_and(|(s, e)| ce::is_json_number_bytes(&b[s..e])),
        ce::TAG_STR | ce::TAG_REF => take_len_range(b, next).is_some_and(|(s, e)| utf8.is_valid(b, s, e)),
        ce::TAG_BYTES => take_len_range(b, next).is_some(),
        ce::TAG_LIST | ce::TAG_MAP => decode_u64_relaxed(&b[next..]).is_some(),
        _ => false,
    }
}

fn starts_with_plausible_map_entry(b: &[u8], offset: usize, utf8: &mut Utf8Cache) -> bool {
    let Some((ks, ke)) = take_len_range(b, offset) else { return false };
    utf8.is_valid(b, ks, ke) && starts_with_plausible_ce(b, ke, utf8)
}

enum MalformedFrame {
    List { remaining: u64 },
    Map { remaining: u64, expecting_key: bool },
}

fn finish_malformed_value(stack: &mut Vec<MalformedFrame>) {
    while let Some(top) = stack.last_mut() {
        match top {
            MalformedFrame::List { remaining } => {
                *remaining -= 1;
                if *remaining == 0 {
                    stack.pop();
                } else {
                    break;
                }
            }
            MalformedFrame::Map { remaining, expecting_key } => {
                *remaining -= 1;
                if *remaining == 0 {
                    stack.pop();
                } else {
                    *expecting_key = true;
                    break;
                }
            }
        }
    }
}

/// Fault-tolerant CE scalar scanner for `Value::Bytes` buffers rejected by
/// strict [`ce::decode`] for reasons other than [`ce::Error::DepthLimit`]
/// (trailing bytes, truncated containers, non-canonical varints, duplicate
/// map keys, leading junk).
///
/// Work is linear in `b.len()` per nesting level (bounded by
/// [`ce::MAX_DEPTH`]), and container counts never trigger preallocation.
/// Reaching [`ce::MAX_DEPTH`] on real nested containers or nested bytes
/// fails closed with [`too_deep`]. After resyncing past non-CE bytes at top
/// level, 1-2 byte trivial scalars (`Bool`, empty `Str`/`Bytes`/`Ref`, and
/// canonical 1-byte `Int`) are skipped so random binary payloads do not
/// trigger false positives against unrelated credentials.
fn scan_malformed_ce<F>(
    b: &[u8],
    base_depth: usize,
    bytes_nesting: usize,
    initial_resynced: bool,
    f: &mut F,
) -> Result<()>
where
    F: FnMut(&Value) -> Result<()>,
{
    let start_depth = base_depth + 1;
    let mut stack: Vec<MalformedFrame> = Vec::new();
    let mut utf8 = Utf8Cache::new();
    let mut pos = 0usize;
    let mut resynced = initial_resynced;

    while pos < b.len() {
        if let Some(MalformedFrame::Map { expecting_key, .. }) = stack.last_mut()
            && *expecting_key
        {
            if let Some((ks, ke)) = take_len_range(b, pos)
                && utf8.is_valid(b, ks, ke)
            {
                *expecting_key = false;
                pos = ke;
                continue;
            }
            stack.clear();
            resynced = true;
        }

        let tag = b[pos];
        let next = pos + 1;
        let cur_depth = start_depth + stack.len();

        match tag {
            ce::TAG_NULL => {
                pos = next;
                finish_malformed_value(&mut stack);
            }
            ce::TAG_FALSE | ce::TAG_TRUE => {
                if !resynced {
                    f(&Value::Bool(tag == ce::TAG_TRUE))?;
                }
                pos = next;
                finish_malformed_value(&mut stack);
            }
            ce::TAG_INT => {
                if let Some((n, used)) = decode_i64_relaxed(&b[next..]) {
                    if !resynced || used >= 2 {
                        f(&Value::Int(n))?;
                    }
                    pos = next + used;
                    finish_malformed_value(&mut stack);
                } else {
                    stack.clear();
                    resynced = true;
                    pos += 1;
                }
            }
            ce::TAG_NUM => {
                if let Some((ds, de)) = take_len_range(b, next)
                    && ce::is_json_number_bytes(&b[ds..de])
                    && let Ok(text) = std::str::from_utf8(&b[ds..de])
                {
                    f(&Value::Num(text.to_owned()))?;
                    pos = de;
                    finish_malformed_value(&mut stack);
                } else {
                    stack.clear();
                    resynced = true;
                    pos += 1;
                }
            }
            ce::TAG_STR | ce::TAG_REF => {
                if let Some((ds, de)) = take_len_range(b, next)
                    && utf8.is_valid(b, ds, de)
                    && let Ok(text) = std::str::from_utf8(&b[ds..de])
                {
                    if !resynced || !text.is_empty() {
                        let v = if tag == ce::TAG_STR {
                            Value::Str(text.to_owned())
                        } else {
                            Value::Ref(text.to_owned())
                        };
                        f(&v)?;
                    }
                    pos = de;
                    finish_malformed_value(&mut stack);
                } else {
                    stack.clear();
                    resynced = true;
                    pos += 1;
                }
            }
            ce::TAG_BYTES => {
                if let Some((ds, de)) = take_len_range(b, next) {
                    let slice = &b[ds..de];
                    if !resynced || !slice.is_empty() {
                        f(&Value::Bytes(slice.to_vec()))?;
                        if utf8.is_valid(b, ds, de)
                            && let Ok(text) = std::str::from_utf8(slice)
                        {
                            f(&Value::Str(text.to_owned()))?;
                        }
                    }
                    if !slice.is_empty() && (!resynced || slice.len() > 2) {
                        scan_nested_bytes(slice, cur_depth, bytes_nesting, stack.len(), resynced, f)?;
                    }
                    pos = de;
                    finish_malformed_value(&mut stack);
                } else {
                    stack.clear();
                    resynced = true;
                    pos += 1;
                }
            }
            ce::TAG_LIST | ce::TAG_MAP => {
                let is_map = tag == ce::TAG_MAP;
                if let Some((count, used)) = decode_u64_relaxed(&b[next..]) {
                    let after = next + used;
                    if count == 0 {
                        pos = after;
                        finish_malformed_value(&mut stack);
                    } else if after >= b.len() {
                        pos = b.len();
                    } else if cur_depth >= ce::MAX_DEPTH {
                        let plausible = stack.len() >= 2
                            || bytes_nesting >= 2
                            || if is_map {
                                starts_with_plausible_map_entry(b, after, &mut utf8)
                            } else {
                                starts_with_plausible_ce(b, after, &mut utf8)
                            };
                        if plausible {
                            return Err(too_deep());
                        }
                        stack.clear();
                        resynced = true;
                        pos += 1;
                    } else {
                        let frame = if is_map {
                            MalformedFrame::Map { remaining: count, expecting_key: true }
                        } else {
                            MalformedFrame::List { remaining: count }
                        };
                        stack.push(frame);
                        pos = after;
                    }
                } else {
                    stack.clear();
                    resynced = true;
                    pos += 1;
                }
            }
            _ => {
                stack.clear();
                resynced = true;
                pos += 1;
            }
        }
    }
    Ok(())
}

fn scan_nested_bytes<F>(
    slice: &[u8],
    cur_depth: usize,
    bytes_nesting: usize,
    stack_len: usize,
    resynced: bool,
    f: &mut F,
) -> Result<()>
where
    F: FnMut(&Value) -> Result<()>,
{
    match ce::decode(slice) {
        Ok(inner) if cur_depth < ce::MAX_DEPTH => visit_scalars(&inner, true, cur_depth + 1, bytes_nesting + 1, f),
        Ok(_) | Err(ce::Error::DepthLimit) => Err(too_deep()),
        Err(_) => {
            if cur_depth < ce::MAX_DEPTH {
                scan_malformed_ce(slice, cur_depth, bytes_nesting + 1, resynced, f)
            } else if bytes_nesting >= 2 || stack_len >= 2 || starts_with_plausible_ce(slice, 0, &mut Utf8Cache::new()) {
                Err(too_deep())
            } else {
                Ok(())
            }
        }
    }
}

/// Visits every scalar of `v`, which sits under `depth` levels. A list, a
/// map, and bytes opened as `CE` are one level each, one budget of
/// [`ce::MAX_DEPTH`] across the outer value and every value opened inside
/// it: a scan never stops early, a value it cannot open to the end is an
/// error.
///
/// When `tolerant` is `false` (building a credential), `Value::Bytes` is
/// opened only when it is one whole canonical CE value (`ce::decode`), so
/// arbitrary binary targets cannot pollute credential digests with small
/// incidental scalars. When `tolerant` is `true` (scanning writes or stored
/// records against an existing credential), bytes rejected by `ce::decode`
/// for reasons other than [`ce::Error::DepthLimit`] are passed through the
/// bounded fault-tolerant CE scalar scanner (`scan_malformed_ce`).
fn visit_scalars<F>(v: &Value, tolerant: bool, depth: usize, bytes_nesting: usize, f: &mut F) -> Result<()>
where
    F: FnMut(&Value) -> Result<()>,
{
    match v {
        Value::Null => {}
        Value::List(_) | Value::Map(_) if depth >= ce::MAX_DEPTH => return Err(too_deep()),
        Value::List(items) => {
            for i in items {
                visit_scalars(i, tolerant, depth + 1, bytes_nesting, f)?;
            }
        }
        Value::Map(entries) => {
            for (_, i) in entries {
                visit_scalars(i, tolerant, depth + 1, bytes_nesting, f)?;
            }
        }
        Value::Bytes(b) => {
            f(v)?;
            // Bytes may be a text stored as raw UTF-8, whether or not they
            // also read as an encoded value: compared as that text as well.
            if let Ok(s) = std::str::from_utf8(b) {
                f(&Value::Str(s.to_owned()))?;
            }
            match ce::decode(b) {
                Ok(inner) if depth < ce::MAX_DEPTH => {
                    visit_scalars(&inner, tolerant, depth + 1, bytes_nesting + 1, f)?;
                }
                Ok(_) | Err(ce::Error::DepthLimit) => return Err(too_deep()),
                Err(_) if tolerant && !b.is_empty() => {
                    scan_malformed_ce(b, depth, bytes_nesting, false, f)?;
                }
                Err(_) => {}
            }
        }
        other => f(other)?,
    }
    Ok(())
}

/// The searched contents of one value (module docs), unsalted.
///
/// # Errors
///
/// [`Error::Invalid`] when a scalar does not encode; [`Error::Limit`] when
/// the value nests, counting bytes opened as `CE`, deeper than
/// [`ce::MAX_DEPTH`].
pub fn value_contents(v: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    visit_scalars(v, false, 0, 0, &mut |s| {
        out.extend(scalar_contents(s)?);
        Ok(())
    })?;
    Ok(out)
}

/// The searched contents of one scalar: `"v" || CE`, and for a string its
/// normal form.
fn scalar_contents(s: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(2);
    let mut c = b"v".to_vec();
    c.extend_from_slice(&ce_bytes(s)?);
    out.push(c);
    if let Value::Str(t) = s {
        let n = text::normalize(t);
        if !n.is_empty() {
            let mut c = b"n".to_vec();
            c.extend_from_slice(n.as_bytes());
            out.push(c);
        }
    }
    Ok(out)
}

fn nonce_content(n: &Nonce) -> Vec<u8> {
    let mut c = b"k".to_vec();
    c.extend_from_slice(n);
    c
}

impl ScanCredential {
    /// A credential over `fields` of every target version in `targets`
    /// (full records). A field a version does not have adds nothing.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn new(plan_hash: Hash, salt: [u8; 32], targets: &[Record], fields: &[String], keep: BTreeSet<Position>) -> Result<Self> {
        let mut c = ScanCredential {
            plan_hash,
            salt,
            digests: BTreeSet::new(),
            keep,
            keys: BTreeSet::new(),
        };
        for rec in targets {
            for f in rec.fields.iter().filter(|f| fields.contains(&f.name)) {
                for content in value_contents(&f.value)? {
                    let d = c.digest(&content);
                    c.digests.insert(d);
                }
                let d = c.digest(&nonce_content(&f.nonce));
                c.digests.insert(d);
            }
        }
        Ok(c)
    }

    fn digest(&self, content: &[u8]) -> Hash {
        sha(&[DOMAIN_PURGE_SCAN, &self.salt, content])
    }

    /// Whether any searched content of `v` is a target's.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_value(&self, v: &Value) -> Result<bool> {
        let mut hit = false;
        visit_scalars(v, true, 0, 0, &mut |s| {
            if !hit && scalar_contents(s)?.iter().any(|c| self.digests.contains(&self.digest(c))) {
                hit = true;
            }
            Ok(())
        })?;
        Ok(hit)
    }

    /// Whether `n` is a target field's nonce.
    #[must_use]
    pub fn hits_nonce(&self, n: &Nonce) -> bool {
        self.digests.contains(&self.digest(&nonce_content(n)))
    }

    /// Whether the text `s` (a table name or a record id) is a target value.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_text(&self, s: &str) -> Result<bool> {
        self.hits_value(&Value::Str(s.to_owned()))
    }

    fn key_digest(&self, text: &str) -> Result<Hash> {
        let mut c = b"v".to_vec();
        c.extend_from_slice(&ce_bytes(&Value::Str(text.to_owned()))?);
        Ok(self.digest(&c))
    }

    /// Records `text` (a table name or record id equal to a target value)
    /// as a key position.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn add_key(&mut self, text: &str) -> Result<()> {
        let d = self.key_digest(text)?;
        self.keys.insert(d);
        Ok(())
    }

    /// Whether string `s` in a record of `table` is a key position: the
    /// table is a system table and `s` is exactly a recorded key.
    fn key_position(&self, table: &str, s: &Value) -> Result<bool> {
        match s {
            Value::Str(t) if table.starts_with('_') && !self.keys.is_empty() => Ok(self.keys.contains(&self.key_digest(t)?)),
            _ => Ok(false),
        }
    }

    /// The fields of `rec` whose value or nonce hits, in record order. A
    /// string of a system record that is exactly a recorded key is a key
    /// position and does not hit; the same text in a user record is a
    /// data value and does.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hit_fields(&self, rec: &Record) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for f in &rec.fields {
            let mut hit = self.hits_nonce(&f.nonce);
            if !hit {
                visit_scalars(&f.value, true, 0, 0, &mut |s| {
                    if !hit
                        && !self.key_position(&rec.table, s)?
                        && scalar_contents(s)?.iter().any(|c| self.digests.contains(&self.digest(c)))
                    {
                        hit = true;
                    }
                    Ok(())
                })?;
            }
            if hit {
                out.push(f.name.clone());
            }
        }
        Ok(out)
    }

    /// The bytes stored for this credential.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it does not encode.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let v = Value::Map(vec![
            (
                "digests".to_owned(),
                Value::List(self.digests.iter().map(|d| Value::Bytes(d.0.to_vec())).collect()),
            ),
            ("keep".to_owned(), Value::List(self.keep.iter().map(Position::to_value).collect())),
            (
                "keys".to_owned(),
                Value::List(self.keys.iter().map(|d| Value::Bytes(d.0.to_vec())).collect()),
            ),
            ("plan".to_owned(), Value::Bytes(self.plan_hash.0.to_vec())),
            ("salt".to_owned(), Value::Bytes(self.salt.to_vec())),
        ]);
        let mut out = CREDENTIAL_MAGIC.to_vec();
        out.extend_from_slice(&ce_bytes(&v)?);
        Ok(out)
    }

    /// Reads [`ScanCredential::encode`] back.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything else.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let body = b.strip_prefix(CREDENTIAL_MAGIC).ok_or_else(|| bad("not a purge scan credential"))?;
        let v = ce::decode(body).map_err(|e| bad(&format!("purge scan credential: {e}")))?;
        let Value::Map(m) = &v else { return Err(bad("purge scan credential is not a map")) };
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v).ok_or_else(|| bad("purge scan credential misses a key"));
        let h32 = |v: &Value| -> Result<[u8; 32]> {
            match v {
                Value::Bytes(b) => b.as_slice().try_into().map_err(|_| bad("credential hash is not 32 bytes")),
                _ => Err(bad("credential hash is not bytes")),
            }
        };
        let list = |v: &Value| -> Result<Vec<Value>> {
            match v {
                Value::List(l) => Ok(l.clone()),
                _ => Err(bad("credential list is not a list")),
            }
        };
        let c = ScanCredential {
            plan_hash: Hash(h32(get("plan")?)?),
            salt: h32(get("salt")?)?,
            digests: list(get("digests")?)?.iter().map(|d| h32(d).map(Hash)).collect::<Result<_>>()?,
            keep: list(get("keep")?)?.iter().map(Position::from_value).collect::<Result<_>>()?,
            keys: list(get("keys")?)?.iter().map(|d| h32(d).map(Hash)).collect::<Result<_>>()?,
        };
        if c.encode()? != b {
            return Err(bad("purge scan credential is not canonical"));
        }
        Ok(c)
    }
}

/// Every dimension value of report keys 9, 14, and 17 (groups, drift
/// groups, reason objects), in report order.
#[must_use]
pub fn report_dims(report: &Report) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for g in &report.groups {
        for d in g.group.dims.iter().flatten() {
            out.push((g.group.table.clone(), d.clone()));
        }
    }
    if let Some(drift) = &report.drift {
        for g in &drift.groups {
            for d in g.group.dims.iter().flatten() {
                out.push((g.group.table.clone(), d.clone()));
            }
        }
    }
    for r in &report.reasons {
        for d in r.instance.dims().into_iter().flatten() {
            out.push((r.instance.table().unwrap_or_default().to_owned(), d.clone()));
        }
    }
    out
}

/// The first table whose report dimension value hits `cred`, if any.
///
/// # Errors
///
/// As [`value_contents`].
pub fn report_hit(cred: &ScanCredential, report: &Report) -> Result<Option<String>> {
    for (table, v) in report_dims(report) {
        if cred.hits_value(&v)? {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

/// The refusal of a purge reason: [`Error::Invalid`] whose text starts
/// with the code, then the object.
#[must_use]
pub fn refusal(code: &str, instance: &ReasonInstance) -> Error {
    Error::invalid(&format!("{code}: {:?}", instance.object_value()))
}

/// P1 refuses when its own report carries a target value:
/// [`PURGE_OUTPUT_HIT`], nothing written.
///
/// # Errors
///
/// [`Error::Invalid`] naming [`PURGE_OUTPUT_HIT`] on a hit.
pub fn output_gate(cred: &ScanCredential, report: &Report) -> Result<()> {
    if report_hit(cred, report)?.is_some() {
        return Err(output_hit());
    }
    Ok(())
}

/// The [`PURGE_OUTPUT_HIT`] refusal (object all `Null`).
#[must_use]
pub fn output_hit() -> Error {
    match ReasonInstance::new(PURGE_OUTPUT_HIT, None, None, None) {
        Ok(i) => refusal(PURGE_OUTPUT_HIT, &i),
        Err(e) => e,
    }
}

/// The purge gate of a local write while a purge waits for its rewrite:
/// every value and nonce of every
/// record version the write stores, and every dimension value of the
/// report it lands. A hit is [`PURGE_TARGET_REINTRODUCED`], object
/// `[table, Null, Null]`; no confirmation releases it.
///
/// # Errors
///
/// [`Error::Invalid`] naming [`PURGE_TARGET_REINTRODUCED`] on a hit.
pub fn write_gate(cred: &ScanCredential, written: &[Record], report: Option<&Report>) -> Result<()> {
    let mut table = None;
    for rec in written {
        if !cred.hit_fields(rec)?.is_empty() {
            table = Some(rec.table.clone());
            break;
        }
    }
    if table.is_none()
        && let Some(r) = report
    {
        table = report_hit(cred, r)?;
    }
    match table {
        Some(t) => Err(refusal(
            PURGE_TARGET_REINTRODUCED,
            &ReasonInstance::new(PURGE_TARGET_REINTRODUCED, Some(&t), None, None)?,
        )),
        None => Ok(()),
    }
}
