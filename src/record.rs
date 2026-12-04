// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Records, their object encoding, and their masked form (candidate
//! format 1).
//!
//! A record is a table name, an id, and ordered top-level fields. Field
//! order is part of the content. Every top-level field carries its own
//! 16-byte random nonce, and the record commits to each value through
//! `vcommit(nonce, CE(value))` ([`crate::hashing`]).
//!
//! # Nonces
//!
//! - **New**: a field that is new, or whose CE differs from the previous
//!   version of the same `(table, id)`, gets a fresh nonce from the
//!   operating system ([`os_nonce`]). A record deleted and created again
//!   with the same id gets fresh nonces for every field.
//! - **Kept**: a field whose CE equals the previous version keeps its nonce,
//!   in put, patch, merge, and load alike, so changing a meta field leaves
//!   the content hash alone ([`Record::from_values`]).
//! - **Restored**: undelete, restore, and a revert that sets a whole field
//!   back to an earlier version bring that version's nonce back with the
//!   value. A value made by combining versions follows the first rule.
//! - **Replayed**: replay and load only read the nonces in the dump; a
//!   missing nonce is an error.
//! - **Merged**: [`merged_nonce`] picks the nonce of a three-way merge so
//!   every machine computes the same root.
//!
//! Nonces come only from the operating system's cryptographic random
//! source (`/dev/urandom` on Unix). Anything else is an error; there is no
//! fallback to time or counters. Store writes and nonce generation are
//! supported on Unix hosts only.
//!
//! # Full object (`ObjKind::RECORD`, full form)
//!
//! ```text
//! 0x01 | len table | len id | len n | n x (len name | nonce[16] | len value) | n x CE(value)
//! ```
//!
//! `len` is the shortest unsigned LEB128; `len table` is followed by the
//! table bytes, and so on. The directory comes first so one field can be
//! read without decoding the others.
//!
//! # Masked object (`ObjKind::RECORD`, masked form)
//!
//! ```text
//! 0x81 | len table | len id | len n | n x (len name | vcommit[32])
//! ```
//!
//! The masked form keeps no value and no nonce and hashes to the same
//! record hash: each leaf is recomputed from the stored name and value
//! commitment, and the leaf count is part of the hash, so a renamed or
//! dropped field does not verify. Every full object admitted has a masked
//! form within [`MAX_MASKED_LEN`]; admission checks it.
//!
//! # Rules both forms follow
//!
//! - Table: 1 to [`MAX_TABLE_LEN`] bytes, no NUL. Id: 1 to
//!   [`Limits::max_id_len`] bytes, no NUL.
//! - Field names: 1 to [`MAX_NAME_LEN`] bytes, no NUL, unique, not `_k`.
//! - Values are canonical CE ([`crate::ce`]); map keys keep their order and
//!   are unique. Every map that is an element of a list carries the element
//!   key `_k`: a str `HEX12-SEQ` ([`is_element_key`]), unique within its
//!   list. `_k` appears nowhere else.
//! - Every str is at most [`Limits::max_str_len`] bytes; the full object is
//!   at most [`Limits::max_record_len`] bytes.

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::hashing;
use crate::varint;

/// Bytes in a field nonce.
pub const NONCE_LEN: usize = 16;
/// Name of the element key on maps inside lists.
pub const ELEMENT_KEY: &str = "_k";
/// Longest table name, in bytes.
pub const MAX_TABLE_LEN: usize = 128;
/// Longest field name, in bytes.
pub const MAX_NAME_LEN: usize = 255;
/// Largest id limit a store may set.
pub const MAX_ID_LEN: usize = 512;
/// Largest record limit a store may set.
pub const MAX_RECORD_LEN: usize = 16 << 20;
/// Largest string limit a store may set.
pub const MAX_STR_LEN: usize = 4 << 20;
/// Largest masked object. Equal to the storage limit for masked objects.
pub const MAX_MASKED_LEN: usize = 1 << 20;

const TAG_FULL: u8 = 0x01;
const TAG_MASKED: u8 = 0x81;
const CE_STR: u8 = 0x05;

/// A field nonce.
pub type Nonce = [u8; NONCE_LEN];

/// Size limits a store applies to records. Each may be lowered, never
/// raised past the `MAX_*` constants. The object hasher checks the maxima.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Longest id, in bytes.
    pub max_id_len: usize,
    /// Largest full object, in bytes.
    pub max_record_len: usize,
    /// Longest str value, in bytes.
    pub max_str_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_id_len: MAX_ID_LEN,
            max_record_len: MAX_RECORD_LEN,
            max_str_len: MAX_STR_LEN,
        }
    }
}

impl Limits {
    /// Rejects a limit above its maximum.
    pub fn validate(&self) -> Result<()> {
        if self.max_id_len > MAX_ID_LEN || self.max_record_len > MAX_RECORD_LEN || self.max_str_len > MAX_STR_LEN {
            return Err(Error::invalid("record limit is above its maximum"));
        }
        Ok(())
    }
}

/// One top-level field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Field name.
    pub name: String,
    /// Nonce of the value commitment.
    pub nonce: Nonce,
    /// The value.
    pub value: Value,
}

/// A record version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Table name.
    pub table: String,
    /// Record id, unique within the table.
    pub id: String,
    /// Fields in content order.
    pub fields: Vec<Field>,
}

/// The masked form of a record version: names and value commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Masked {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Field names and value commitments, in field order.
    pub fields: Vec<(String, Hash)>,
}

impl Record {
    /// A record with no fields.
    #[must_use]
    pub fn new(table: &str, id: &str) -> Self {
        Self {
            table: table.to_owned(),
            id: id.to_owned(),
            fields: Vec::new(),
        }
    }

    /// A record from field values, applying the nonce rules: a field whose
    /// name and CE match a field of `prev` keeps that nonce; any other field
    /// takes a nonce from `fresh` ([`os_nonce`] in production).
    pub fn from_values(
        table: &str,
        id: &str,
        values: Vec<(String, Value)>,
        prev: Option<&Record>,
        fresh: &mut dyn FnMut() -> Result<Nonce>,
    ) -> Result<Record> {
        let mut fields = Vec::with_capacity(values.len());
        for (name, value) in values {
            let kept = match prev.and_then(|p| p.fields.iter().find(|f| f.name == name)) {
                Some(old) if same_ce(&old.value, &value)? => Some(old.nonce),
                _ => None,
            };
            let nonce = match kept {
                Some(n) => n,
                None => fresh()?,
            };
            fields.push(Field { name, nonce, value });
        }
        Ok(Record {
            table: table.to_owned(),
            id: id.to_owned(),
            fields,
        })
    }

    /// Value of field `name`.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Value> {
        self.fields.iter().find(|f| f.name == name).map(|f| &f.value)
    }

    /// Full object bytes under the default limits.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(self.encode_with(&Limits::default())?.0)
    }

    /// Full object bytes and record hash under `limits`. A record that
    /// breaks a rule is [`Error::Invalid`] or [`Error::Limit`].
    pub fn encode_with(&self, limits: &Limits) -> Result<(Vec<u8>, Hash)> {
        let out = self.bytes_with(limits)?;
        let view = parse_full(&out, limits).map_err(|f| f.into_error(false))?;
        let hash = view.hash();
        Ok((out, hash))
    }

    /// The rules [`Record::encode`] checks, without hashing: `Ok` exactly
    /// when `encode` is, with the same error otherwise.
    pub(crate) fn check(&self) -> Result<()> {
        let limits = Limits::default();
        let out = self.bytes_with(&limits)?;
        parse_full(&out, &limits).map_err(|f| f.into_error(false))?;
        Ok(())
    }

    fn bytes_with(&self, limits: &Limits) -> Result<Vec<u8>> {
        limits.validate()?;
        let mut out = vec![TAG_FULL];
        push_text(&mut out, &self.table);
        push_text(&mut out, &self.id);
        varint::encode_u64(self.fields.len() as u64, &mut out);
        let mut values = Vec::with_capacity(self.fields.len());
        for f in &self.fields {
            let ce = ce::encode(&f.value).map_err(|e| Error::invalid(&format!("field {:?}: {e}", f.name)))?;
            push_text(&mut out, &f.name);
            out.extend_from_slice(&f.nonce);
            varint::encode_u64(ce.len() as u64, &mut out);
            values.push(ce);
        }
        for ce in &values {
            out.extend_from_slice(ce);
        }
        Ok(out)
    }

    /// Record hash.
    pub fn hash(&self) -> Result<Hash> {
        Ok(self.encode_with(&Limits::default())?.1)
    }

    /// Content hash: only the fields `is_content` accepts.
    pub fn content_hash(&self, is_content: &dyn Fn(&str) -> bool) -> Result<Hash> {
        Ok(self.mask()?.content_hash(is_content))
    }

    /// The masked form.
    pub fn mask(&self) -> Result<Masked> {
        let bytes = self.encode()?;
        let view = parse_full(&bytes, &Limits::default()).map_err(|f| f.into_error(false))?;
        Ok(view.mask())
    }

    /// Decodes and checks a full object.
    pub fn decode(bytes: &[u8]) -> Result<Record> {
        let view = parse_full(bytes, &Limits::default()).map_err(|f| f.into_error(true))?;
        let mut fields = Vec::with_capacity(view.fields.len());
        for (name, nonce, ce) in &view.fields {
            let value = ce::decode(ce).map_err(|_| corrupt("record value"))?;
            fields.push(Field {
                name: (*name).to_owned(),
                nonce: *nonce,
                value,
            });
        }
        Ok(Record {
            table: view.table.to_owned(),
            id: view.id.to_owned(),
            fields,
        })
    }
}

impl Masked {
    /// Masked object bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![TAG_MASKED];
        push_text(&mut out, &self.table);
        push_text(&mut out, &self.id);
        varint::encode_u64(self.fields.len() as u64, &mut out);
        for (name, commit) in &self.fields {
            push_text(&mut out, name);
            out.extend_from_slice(&commit.0);
        }
        parse_masked(&out).map_err(|f| f.into_error(false))?;
        Ok(out)
    }

    /// Decodes and checks a masked object.
    pub fn decode(bytes: &[u8]) -> Result<Masked> {
        let v = parse_masked(bytes).map_err(|f| f.into_error(true))?;
        Ok(Masked {
            table: v.table.to_owned(),
            id: v.id.to_owned(),
            fields: v.fields.iter().map(|(n, h)| ((*n).to_owned(), *h)).collect(),
        })
    }

    /// Record hash; equal to the hash of the full version it came from.
    #[must_use]
    pub fn hash(&self) -> Hash {
        let leaves: Vec<Hash> = self.fields.iter().map(|(n, c)| hashing::field_leaf(n, c)).collect();
        hashing::record_hash(&self.table, &self.id, &leaves)
    }

    /// Content hash over the fields `is_content` accepts.
    #[must_use]
    pub fn content_hash(&self, is_content: &dyn Fn(&str) -> bool) -> Hash {
        let leaves: Vec<Hash> = self
            .fields
            .iter()
            .filter(|(n, _)| is_content(n))
            .map(|(n, c)| hashing::field_leaf(n, c))
            .collect();
        hashing::content_hash(&self.table, &self.id, &leaves)
    }
}

/// Record hash of full object bytes. Rejects bytes that are not a
/// canonical record within the maximum limits.
pub fn hash_full(bytes: &[u8]) -> Result<Hash> {
    let view = parse_full(bytes, &Limits::default()).map_err(|f| f.into_error(true))?;
    Ok(view.hash())
}

/// Whether the fast path named `letter` is switched off by the
/// `CRETULA_OFF` environment variable (a set of letters, read once; unset or
/// empty keeps every path on). `E`: one hash per object; `F`: parallel
/// record encoding. Each path gives the same bytes and hashes as with it
/// off.
pub(crate) fn speed_off(letter: char) -> bool {
    static OFF: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OFF.get_or_init(|| std::env::var("CRETULA_OFF").unwrap_or_default()).contains(letter)
}

/// Record hash of masked object bytes.
pub fn hash_masked(bytes: &[u8]) -> Result<Hash> {
    let v = parse_masked(bytes).map_err(|f| f.into_error(true))?;
    let leaves: Vec<Hash> = v.fields.iter().map(|(n, c)| hashing::field_leaf(n, c)).collect();
    Ok(hashing::record_hash(v.table, v.id, &leaves))
}

/// Masked object bytes made from full object bytes, without decoding the
/// values.
pub fn mask_bytes(full: &[u8]) -> Result<Vec<u8>> {
    let view = parse_full(full, &Limits::default()).map_err(|f| f.into_error(true))?;
    view.mask().encode()
}

/// Whether `key` is an element key: 12 lower-case hex digits, `-`, and a
/// decimal `u64` without a leading zero.
#[must_use]
pub fn is_element_key(key: &str) -> bool {
    is_element_key_bytes(key.as_bytes())
}

fn is_element_key_bytes(b: &[u8]) -> bool {
    if b.len() < 14 || b.get(12) != Some(&b'-') {
        return false;
    }
    let (hex, seq) = (&b[..12], &b[13..]);
    hex.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && seq.iter().all(u8::is_ascii_digit)
        && (seq.len() == 1 || seq[0] != b'0')
        && std::str::from_utf8(seq).is_ok_and(|s| s.parse::<u64>().is_ok())
}

/// Element key for the `seq`-th element created by the session whose short
/// hash is `origin` (12 lower-case hex digits).
pub fn element_key(origin: &str, seq: u64) -> Result<String> {
    let key = format!("{origin}-{seq}");
    if !is_element_key(&key) {
        return Err(Error::invalid("element key origin must be 12 lower-case hex digits"));
    }
    Ok(key)
}

/// A fresh nonce from the operating system's cryptographic random source
/// (`/dev/urandom`). Fails where there is none, where that path is not a
/// character device, or when a read gives zero bytes only; never falls
/// back.
///
/// The source is read [`OS_POOL_NONCES`] nonces at a time and cut into
/// 16-byte slices ([`NoncePool`]): one read serves a whole write step
/// instead of one open and read per field.
pub fn os_nonce() -> Result<Nonce> {
    #[cfg(unix)]
    {
        static POOL: std::sync::Mutex<Option<NoncePool>> = std::sync::Mutex::new(None);
        let mut pool = POOL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.get_or_insert_with(|| NoncePool::device(std::path::Path::new("/dev/urandom"), OS_POOL_NONCES)).fresh()
    }
    #[cfg(not(unix))]
    {
        Err(Error::invalid("no operating-system random source on this platform; write stores on Unix"))
    }
}

/// Nonces [`os_nonce`] reads from the source at once (16 KiB).
pub const OS_POOL_NONCES: usize = 1024;

/// Nonces cut from large reads of one random source. Each read fills the
/// buffer with the next fresh source bytes; every 16-byte slice is handed
/// out once, in order, and zeroed. A source that cannot be opened, runs
/// short, or gives a read of zero bytes only is an error, never a fallback,
/// and leaves nothing to hand out. A pool whose process id or parent
/// process id changed since it read (a `fork`, or a parent that exited)
/// drops what it holds and reads again. Two processes that both see the
/// same pair as the reader did are not told apart: a process recycled to
/// the reader's id and parent id, or the first process of a new PID
/// namespace started from the first process of another (both 1, parent 0).
#[doc(hidden)]
pub struct NoncePool {
    source: std::path::PathBuf,
    chunk: usize,
    device: bool,
    file: Option<std::fs::File>,
    buf: Vec<u8>,
    pos: usize,
    owner: (u32, u32),
}

fn is_char_device(f: &std::fs::File) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        Ok(std::os::unix::fs::FileTypeExt::is_char_device(&f.metadata()?.file_type()))
    }
    #[cfg(not(unix))]
    {
        let _ = f;
        Ok(true)
    }
}

/// This process's id and its parent's.
fn process_pair() -> (u32, u32) {
    #[cfg(unix)]
    {
        (std::process::id(), std::os::unix::process::parent_id())
    }
    #[cfg(not(unix))]
    {
        (std::process::id(), 0)
    }
}

impl NoncePool {
    /// A pool reading `nonces` nonces from `source` at a time (at least 1).
    #[must_use]
    pub fn new(source: &std::path::Path, nonces: usize) -> Self {
        Self {
            source: source.to_owned(),
            chunk: nonces.max(1) * NONCE_LEN,
            device: false,
            file: None,
            buf: Vec::new(),
            pos: 0,
            owner: process_pair(),
        }
    }

    /// [`NoncePool::new`] for a source that must be a character device (on
    /// Unix): a regular file at that path, such as a `/dev/urandom` a
    /// sandbox put in place, is an error.
    #[must_use]
    pub fn device(source: &std::path::Path, nonces: usize) -> Self {
        Self { device: true, ..Self::new(source, nonces) }
    }

    /// The next nonce.
    pub fn fresh(&mut self) -> Result<Nonce> {
        let now = process_pair();
        if self.owner != now {
            self.drop_all();
            self.owner = now;
        }
        if self.buf.len() - self.pos < NONCE_LEN {
            self.refill()?;
        }
        let slot = &mut self.buf[self.pos..self.pos + NONCE_LEN];
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(slot);
        slot.fill(0);
        self.pos += NONCE_LEN;
        Ok(n)
    }

    fn drop_all(&mut self) {
        self.buf.fill(0);
        self.buf.clear();
        self.pos = 0;
        self.file = None;
    }

    /// Reads the next `chunk` bytes of the source, which stays open between
    /// reads.
    fn refill(&mut self) -> Result<()> {
        use std::io::Read;
        let file = self.file.take();
        self.drop_all();
        let mut file = match file {
            Some(f) => f,
            None => {
                let f = std::fs::File::open(&self.source)?;
                if self.device && !is_char_device(&f)? {
                    return Err(Error::invalid("the random source is not a character device"));
                }
                f
            }
        };
        let mut buf = vec![0u8; self.chunk];
        let read = file.read_exact(&mut buf);
        // Kept open after a failed read too: a retry goes on from where the
        // source stopped, never back to bytes already read.
        self.file = Some(file);
        if let Err(e) = read {
            buf.fill(0);
            return Err(e.into());
        }
        if buf.iter().all(|b| *b == 0) {
            return Err(Error::invalid("the random source gave zero bytes only"));
        }
        self.buf = buf;
        Ok(())
    }
}

/// Reads one nonce from `source`. Any failure to open or read it is an
/// error; there is no other source to fall back to.
#[doc(hidden)]
pub fn nonce_from_source(source: &std::path::Path) -> Result<Nonce> {
    use std::io::Read;
    let mut n = [0u8; NONCE_LEN];
    std::fs::File::open(source)?.read_exact(&mut n)?;
    Ok(n)
}

/// Nonce of a field whose merged value combines two sides:
/// `SHA-256("cretula/v1/nonce-merge\0" || min(a, b) || max(a, b))`, first
/// 16 bytes.
#[must_use]
pub fn merge_nonce(a: &Nonce, b: &Nonce) -> Nonce {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut h = Sha256::new();
    h.update(hashing::DOMAIN_NONCE_MERGE);
    h.update(lo);
    h.update(hi);
    let d = h.finalize();
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&d[..NONCE_LEN]);
    n
}

/// Nonce of a top-level field after a three-way merge in which both sides
/// have the field. The whole value taken from one side keeps that side's
/// nonce; both sides with the same value and different nonces give the
/// smaller nonce; a value made from both sides gives [`merge_nonce`]. The
/// result does not depend on which side is which.
pub fn merged_nonce(ours: (&Nonce, &Value), theirs: (&Nonce, &Value), merged: &Value) -> Result<Nonce> {
    let from_ours = same_ce(ours.1, merged)?;
    let from_theirs = same_ce(theirs.1, merged)?;
    Ok(match (from_ours, from_theirs) {
        (true, true) => *ours.0.min(theirs.0),
        (true, false) => *ours.0,
        (false, true) => *theirs.0,
        (false, false) => merge_nonce(ours.0, theirs.0),
    })
}

fn same_ce(a: &Value, b: &Value) -> Result<bool> {
    let enc = |v: &Value| ce::encode(v).map_err(|e| Error::invalid(&e.to_string()));
    Ok(enc(a)? == enc(b)?)
}

// ---------------------------------------------------------------- parsing

type Fr<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, Debug)]
enum Fault {
    Bad(&'static str),
    Limit(&'static str, usize),
}

impl Fault {
    /// `stored`: the bytes came from storage (corrupt) rather than a caller.
    fn into_error(self, stored: bool) -> Error {
        match self {
            Fault::Limit(what, max) => Error::Limit { what, max: max as u64 },
            Fault::Bad(what) if stored => corrupt(what),
            Fault::Bad(what) => Error::invalid(what),
        }
    }
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn push_text(out: &mut Vec<u8>, s: &str) {
    varint::encode_u64(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn varint_len(n: usize) -> usize {
    let mut len = 1;
    let mut n = n >> 7;
    while n != 0 {
        len += 1;
        n >>= 7;
    }
    len
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a [u8] {
        self.b.get(self.pos..).unwrap_or(&[])
    }

    fn byte(&mut self) -> Fr<u8> {
        let b = *self.rest().first().ok_or(Fault::Bad("record is truncated"))?;
        self.pos += 1;
        Ok(b)
    }

    fn len(&mut self) -> Fr<usize> {
        let (n, used) = read_len(self.rest())?;
        self.pos += used;
        Ok(n)
    }

    fn bytes(&mut self, n: usize) -> Fr<&'a [u8]> {
        let s = self.rest().get(..n).ok_or(Fault::Bad("record is truncated"))?;
        self.pos += n;
        Ok(s)
    }

    fn text(&mut self) -> Fr<&'a str> {
        let n = self.len()?;
        let s = self.bytes(n)?;
        std::str::from_utf8(s).map_err(|_| Fault::Bad("record text is not utf-8"))
    }

    fn array<const N: usize>(&mut self) -> Fr<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }
}

fn read_len(input: &[u8]) -> Fr<(usize, usize)> {
    let (n, used) = varint::decode_u64(input).map_err(|_| Fault::Bad("bad length varint"))?;
    let n = usize::try_from(n).map_err(|_| Fault::Bad("length does not fit"))?;
    Ok((n, used))
}

/// Table name rule shared with database roots.
pub(crate) fn table_name_ok(table: &str) -> bool {
    !table.is_empty() && table.len() <= MAX_TABLE_LEN && !table.contains('\0')
}

fn check_table(table: &str) -> Fr<()> {
    if !table_name_ok(table) {
        return Err(Fault::Bad("table name must be 1 to 128 bytes without NUL"));
    }
    Ok(())
}

fn check_id(id: &str, limits: &Limits) -> Fr<()> {
    if id.len() > limits.max_id_len {
        return Err(Fault::Limit("record id length", limits.max_id_len));
    }
    if id.is_empty() || id.contains('\0') {
        return Err(Fault::Bad("record id must be non-empty without NUL"));
    }
    Ok(())
}

fn check_names(names: &mut [&str]) -> Fr<()> {
    for name in names.iter() {
        if name.is_empty() || name.len() > MAX_NAME_LEN || name.contains('\0') {
            return Err(Fault::Bad("field name must be 1 to 255 bytes without NUL"));
        }
        if *name == ELEMENT_KEY {
            return Err(Fault::Bad("field name is reserved"));
        }
    }
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err(Fault::Bad("field name appears twice"));
    }
    Ok(())
}

/// Size of the masked object of a record with these table, id, and names.
fn masked_len<'a>(table: &str, id: &str, names: impl ExactSizeIterator<Item = &'a str>) -> usize {
    let mut len = 1 + varint_len(table.len()) + table.len() + varint_len(id.len()) + id.len() + varint_len(names.len());
    for n in names {
        len += varint_len(n.len()) + n.len() + 32;
    }
    len
}

struct FullView<'a> {
    table: &'a str,
    id: &'a str,
    fields: Vec<(&'a str, Nonce, &'a [u8])>,
}

impl FullView<'_> {
    fn commits(&self) -> Vec<Hash> {
        self.fields.iter().map(|(_, nonce, ce)| hashing::vcommit(nonce, ce)).collect()
    }

    fn hash(&self) -> Hash {
        let leaves: Vec<Hash> = self
            .fields
            .iter()
            .zip(self.commits())
            .map(|((n, _, _), c)| hashing::field_leaf(n, &c))
            .collect();
        hashing::record_hash(self.table, self.id, &leaves)
    }

    fn mask(&self) -> Masked {
        Masked {
            table: self.table.to_owned(),
            id: self.id.to_owned(),
            fields: self.fields.iter().zip(self.commits()).map(|((n, _, _), c)| ((*n).to_owned(), c)).collect(),
        }
    }
}

fn parse_full<'a>(b: &'a [u8], limits: &Limits) -> Fr<FullView<'a>> {
    if b.len() > limits.max_record_len {
        return Err(Fault::Limit("record length", limits.max_record_len));
    }
    let mut r = Reader { b, pos: 0 };
    if r.byte()? != TAG_FULL {
        return Err(Fault::Bad("not a full record object"));
    }
    let table = r.text()?;
    check_table(table)?;
    let id = r.text()?;
    check_id(id, limits)?;
    let n = r.len()?;
    if n > r.rest().len() / (NONCE_LEN + 3) {
        return Err(Fault::Bad("record field count is too large"));
    }
    let mut dir = Vec::with_capacity(n);
    for _ in 0..n {
        let name = r.text()?;
        let nonce = r.array::<NONCE_LEN>()?;
        let len = r.len()?;
        dir.push((name, nonce, len));
    }
    let mut names: Vec<&str> = dir.iter().map(|(n, _, _)| *n).collect();
    if masked_len(table, id, names.iter().copied()) > MAX_MASKED_LEN {
        return Err(Fault::Limit("masked record length", MAX_MASKED_LEN));
    }
    check_names(&mut names)?;
    let walk = Walk { limits, keys: true };
    let mut fields = Vec::with_capacity(n);
    for (name, nonce, len) in dir {
        let ce = r.bytes(len)?;
        let (used, _) = walk.value(ce, 0, false)?;
        if used != ce.len() {
            return Err(Fault::Bad("record value has trailing bytes"));
        }
        fields.push((name, nonce, ce));
    }
    if !r.rest().is_empty() {
        return Err(Fault::Bad("record has trailing bytes"));
    }
    Ok(FullView { table, id, fields })
}

struct MaskedView<'a> {
    table: &'a str,
    id: &'a str,
    fields: Vec<(&'a str, Hash)>,
}

fn parse_masked(b: &[u8]) -> Fr<MaskedView<'_>> {
    if b.len() > MAX_MASKED_LEN {
        return Err(Fault::Limit("masked record length", MAX_MASKED_LEN));
    }
    let mut r = Reader { b, pos: 0 };
    if r.byte()? != TAG_MASKED {
        return Err(Fault::Bad("not a masked record object"));
    }
    let table = r.text()?;
    check_table(table)?;
    let id = r.text()?;
    check_id(id, &Limits::default())?;
    let n = r.len()?;
    if n > r.rest().len() / 34 {
        return Err(Fault::Bad("masked field count is too large"));
    }
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let name = r.text()?;
        let commit = Hash(r.array::<32>()?);
        fields.push((name, commit));
    }
    let mut names: Vec<&str> = fields.iter().map(|(n, _)| *n).collect();
    check_names(&mut names)?;
    if !r.rest().is_empty() {
        return Err(Fault::Bad("masked record has trailing bytes"));
    }
    Ok(MaskedView { table, id, fields })
}

// ---------------------------------------------------------------- CE check

/// Checks canonical CE without building values. Accepts exactly what
/// [`ce::decode`] accepts, plus the element-key and string-length rules
/// when `keys` is set.
struct Walk<'l> {
    limits: &'l Limits,
    keys: bool,
}

fn take(input: &[u8]) -> Fr<(&[u8], usize)> {
    let (len, used) = read_len(input)?;
    let s = input.get(used..).and_then(|r| r.get(..len)).ok_or(Fault::Bad("value is truncated"))?;
    Ok((s, used + len))
}

fn utf8(b: &[u8]) -> Fr<&str> {
    std::str::from_utf8(b).map_err(|_| Fault::Bad("text is not utf-8"))
}

fn repeats(keys: &mut [&[u8]]) -> bool {
    keys.sort_unstable();
    keys.windows(2).any(|w| w[0] == w[1])
}

impl Walk<'_> {
    /// Length of the value at the front of `input`, and its element key
    /// when `element` is set and the value is a map.
    fn value<'a>(&self, input: &'a [u8], depth: usize, element: bool) -> Fr<(usize, Option<&'a [u8]>)> {
        let (&tag, rest) = input.split_first().ok_or(Fault::Bad("value is truncated"))?;
        let used = match tag {
            0x00..=0x02 => 0,
            0x03 => varint::decode_i64(rest).map_err(|_| Fault::Bad("bad integer"))?.1,
            0x04 => {
                let (t, used) = take(rest)?;
                if !is_json_number(utf8(t)?) {
                    return Err(Fault::Bad("num is not a json number"));
                }
                used
            }
            CE_STR => {
                let (t, used) = take(rest)?;
                utf8(t)?;
                if t.len() > self.limits.max_str_len {
                    return Err(Fault::Limit("string length", self.limits.max_str_len));
                }
                used
            }
            0x06 => take(rest)?.1,
            0x07 => return Ok((1 + self.list(rest, depth)?, None)),
            0x08 => {
                let (used, key) = self.map(rest, depth, element)?;
                return Ok((1 + used, key));
            }
            0x09 => {
                let (t, used) = take(rest)?;
                utf8(t)?;
                used
            }
            _ => return Err(Fault::Bad("unknown value type")),
        };
        Ok((1 + used, None))
    }

    fn count(input: &[u8], depth: usize) -> Fr<(usize, usize)> {
        if depth >= ce::MAX_DEPTH {
            return Err(Fault::Bad("value is nested too deep"));
        }
        let (count, used) = read_len(input)?;
        if count > input.len().saturating_sub(used) {
            return Err(Fault::Bad("value is truncated"));
        }
        Ok((count, used))
    }

    fn list(&self, input: &[u8], depth: usize) -> Fr<usize> {
        let (count, mut off) = Self::count(input, depth)?;
        let mut keys: Vec<&[u8]> = Vec::new();
        for _ in 0..count {
            let (used, key) = self.value(&input[off..], depth + 1, true)?;
            off += used;
            if let Some(k) = key {
                keys.push(k);
            }
        }
        if repeats(&mut keys) {
            return Err(Fault::Bad("element key repeats in a list"));
        }
        Ok(off)
    }

    fn map<'a>(&self, input: &'a [u8], depth: usize, element: bool) -> Fr<(usize, Option<&'a [u8]>)> {
        let (count, mut off) = Self::count(input, depth)?;
        let mut keys: Vec<&[u8]> = Vec::with_capacity(count);
        let mut element_key = None;
        for _ in 0..count {
            let (key, used) = take(&input[off..])?;
            off += used;
            utf8(key)?;
            keys.push(key);
            let start = off;
            let (used, _) = self.value(&input[off..], depth + 1, false)?;
            off += used;
            if self.keys && key == ELEMENT_KEY.as_bytes() {
                if !element {
                    return Err(Fault::Bad("element key outside a list element"));
                }
                let v = &input[start..off];
                let text = match v.split_first() {
                    Some((&CE_STR, rest)) => take(rest)?.0,
                    _ => return Err(Fault::Bad("element key is not a str")),
                };
                if !is_element_key_bytes(text) {
                    return Err(Fault::Bad("element key is malformed"));
                }
                element_key = Some(text);
            }
        }
        if repeats(&mut keys) {
            return Err(Fault::Bad("map key repeats"));
        }
        if self.keys && element && element_key.is_none() {
            return Err(Fault::Bad("map in a list has no element key"));
        }
        Ok((off, element_key))
    }
}

/// Whether `text` is a JSON number (RFC 8259). Same rule as [`crate::ce`].
fn is_json_number(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let digits = |i: &mut usize| {
        let start = *i;
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
        *i > start
    };
    match b.get(i) {
        Some(b'0') => i += 1,
        Some(c) if c.is_ascii_digit() => {
            digits(&mut i);
        }
        _ => return false,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !digits(&mut i) {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !digits(&mut i) {
            return false;
        }
    }
    i == b.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::SplitMix64;

    fn random_value(rng: &mut SplitMix64, depth: u32) -> Value {
        let pick = if depth > 3 { rng.next_below(7) } else { rng.next_below(9) };
        match pick {
            0 => Value::Null,
            1 => Value::Bool(rng.next_below(2) == 1),
            2 => Value::Int(rng.next_u64() as i64 >> rng.next_below(64)),
            3 => Value::Num(["1.5", "-0", "1e3", "0.25E-2"][rng.next_below(4) as usize].to_owned()),
            4 => Value::Str("é".repeat(rng.next_below(5) as usize)),
            5 => Value::Bytes(vec![rng.next_below(256) as u8; rng.next_below(4) as usize]),
            6 => Value::Ref(format!("r{}", rng.next_below(10))),
            7 => Value::List((0..rng.next_below(4)).map(|_| random_value(rng, depth + 1)).collect()),
            _ => Value::Map(
                (0..rng.next_below(4))
                    .map(|i| (format!("k{}", 3 - i), random_value(rng, depth + 1)))
                    .collect(),
            ),
        }
    }

    /// Without the element-key rule the checker agrees with `ce::decode`
    /// on valid values and on random corruptions of them.
    #[test]
    fn checker_matches_ce_decode() {
        let mut rng = SplitMix64::new(7);
        let limits = Limits {
            max_str_len: usize::MAX,
            ..Limits::default()
        };
        let walk = Walk { limits: &limits, keys: false };
        let full = |b: &[u8]| walk.value(b, 0, false).map(|(n, _)| n == b.len()).unwrap_or(false);
        for _ in 0..20_000 {
            let v = random_value(&mut rng, 0);
            let mut bytes = ce::encode(&v).expect("encode");
            assert!(full(&bytes));
            for _ in 0..=rng.next_below(3) {
                let i = rng.next_below(bytes.len() as u64) as usize;
                match rng.next_below(3) {
                    0 => bytes[i] = rng.next_below(256) as u8,
                    1 => {
                        bytes.truncate(i);
                    }
                    _ => bytes.insert(i, rng.next_below(256) as u8),
                }
                if bytes.is_empty() {
                    break;
                }
            }
            assert_eq!(full(&bytes), ce::decode(&bytes).is_ok(), "{bytes:02x?}");
        }
    }

    #[test]
    fn json_number_rule() {
        for ok in ["0", "-0", "12", "1.5", "1e3", "-1.25E+10", "0.0"] {
            assert!(is_json_number(ok), "{ok}");
        }
        for bad in ["", "-", "01", "1.", ".5", "1e", "+1", "1e+", "NaN", "1.5.2"] {
            assert!(!is_json_number(bad), "{bad}");
        }
    }

    #[test]
    fn varint_len_matches_encoder() {
        for n in [0usize, 1, 127, 128, 16_383, 16_384, 1 << 21, usize::MAX >> 1] {
            let mut v = Vec::new();
            varint::encode_u64(n as u64, &mut v);
            assert_eq!(varint_len(n), v.len(), "{n}");
        }
    }
}
