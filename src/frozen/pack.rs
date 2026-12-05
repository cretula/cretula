// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Reading a frozen pack. This module compiles with the `frozen` feature alone.

use std::sync::Arc;

use crate::ce;
use crate::crc32c::crc32c;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::{Sha256, sha256};
use crate::varint;
use crate::vlz;

use super::format::*;

/// How much of a pack to check after the header and the pack hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenCheck {
    /// Section checksums and UTF-8 of hot string blocks and record ids.
    Crc,
    /// [`Crc`](Self::Crc), then every record, string reference, and hash slot.
    /// With a proof section, also recomputes each record hash, each table
    /// root, and the database root, and compares them with the stored bytes.
    Full,
}

/// Table name and partition name that select cold string blocks for one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartKey<'a> {
    /// Table name.
    pub table: &'a str,
    /// Partition name. This is the dump scope unless the profile overrides it.
    pub partition: &'a str,
}

#[derive(Clone, Copy)]
struct NameSpan {
    off: u32,
    len: u32,
}

struct PartRec {
    table_name: u32,
    part_name: u32,
}

#[derive(Clone, Copy)]
struct BlockMeta {
    part: u32,
    flags: u8,
    /// File offset of the stored bytes.
    data_off: u32,
    raw_len: u32,
    stored_len: u32,
}

enum HotStr {
    /// Uncompressed hot block borrowed from a `'static` pack.
    Static(&'static str),
    /// Copied or decompressed text.
    Owned(Box<str>),
    /// Not loaded. A [`CallCx`] fills this for the partitions it was given.
    Cold,
}

struct RowRec {
    id_off: u32,
    id_len: u32,
    body_off: u32,
    body_len: u32,
    part: u32,
    masked: bool,
}

struct TableRec {
    name: u32,
    /// Table-major index of the table's first row: its proof entry is found
    /// without counting the rows of every table before it.
    first: usize,
    rows: Vec<RowRec>,
    slots: Vec<u32>,
}

struct BundleItemRec {
    table: u32,
    row: u32,
    /// [`EMPTY`] when the item is the whole record.
    field: u32,
}

struct BundleKeyRec {
    key: String,
    items: Vec<BundleItemRec>,
}

struct BundleRec {
    name: u32,
    slots: Vec<u32>,
    keys: Vec<BundleKeyRec>,
}

struct LetterRec {
    name: u32,
    slots: Vec<u32>,
}

struct PoolEntryRec {
    row: u32,
    prefix: u64,
}

struct PoolKeyRec {
    key: String,
    total: u64,
    entries: Vec<PoolEntryRec>,
}

struct PoolRec {
    name: u32,
    slots: Vec<u32>,
    keys: Vec<PoolKeyRec>,
}

struct TrieNodeRec {
    child: [u32; 10],
    value: u32,
}

struct TrieRec {
    name: u32,
    nodes: Vec<TrieNodeRec>,
}

struct GroupKeyRec {
    key: String,
    rows: Vec<u32>,
}

struct GroupRec {
    name: u32,
    slots: Vec<u32>,
    keys: Vec<GroupKeyRec>,
}

struct Frame {
    generation: u64,
    root: Hash,
    profile: Hash,
    names: Vec<NameSpan>,
    parts: Vec<PartRec>,
    blocks: Vec<BlockMeta>,
    tables: Vec<TableRec>,
    /// Table indexes ordered by name bytes: a name is found by binary search.
    table_order: Vec<u32>,
    bundles: Vec<BundleRec>,
    letters: Vec<LetterRec>,
    pools: Vec<PoolRec>,
    tries: Vec<TrieRec>,
    groups: Vec<GroupRec>,
    /// File offset of each proof payload, in table-major row order.
    proof: Vec<u32>,
    has_proof: bool,
    selftest_off: usize,
    selftest_len: usize,
}

enum Hold {
    Static(&'static [u8]),
    Shared(Arc<[u8]>),
}

impl Hold {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Shared(bytes) => bytes.as_ref(),
        }
    }
}

/// A frozen pack kept in memory for the rest of the process.
///
/// `from_static` borrows uncompressed hot string blocks. [`Frozen::open`]
/// copies those blocks once into owned text. Neither path reads the file
/// again after it returns.
pub struct Frozen {
    hold: Hold,
    hash: Hash,
    hot: Vec<HotStr>,
    frame: Frame,
}

/// Cold string blocks for one call. Drop it when the call ends.
///
/// Building this decompresses the requested cold blocks. Reading through it
/// after that does not allocate, lock, or decompress.
pub struct CallCx<'a> {
    pack: &'a Frozen,
    cold: Vec<Option<Box<str>>>,
}

/// One table inside a pack.
pub struct TableRef<'a> {
    pack: &'a Frozen,
    index: usize,
}

/// A borrowed record.
pub struct RecordRef<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    table: usize,
    row: usize,
}

/// A borrowed value.
#[derive(Clone, Copy)]
pub enum ValueRef<'a> {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
    /// Decimal text.
    Num(&'a str),
    /// UTF-8 text.
    Str(&'a str),
    /// Raw bytes stored outside the string blocks.
    Bytes(&'a [u8]),
    /// A list.
    List(ListRef<'a>),
    /// A map.
    Map(MapRef<'a>),
    /// Id of another record.
    Ref(&'a str),
}

/// A borrowed list.
#[derive(Clone, Copy)]
pub struct ListRef<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    count: u32,
    body: &'a [u8],
}

/// A borrowed map. Keys stay in the order stored at build time.
#[derive(Clone, Copy)]
pub struct MapRef<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    count: u32,
    body: &'a [u8],
}

/// Cursor over a [`ListRef`].
pub struct ListIter<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    left: u32,
    body: &'a [u8],
    at: usize,
}

/// Cursor over a [`MapRef`].
pub struct MapIter<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    left: u32,
    body: &'a [u8],
    at: usize,
}

/// One bundle lookup: the items declared for a key, in stored order.
#[derive(Clone, Copy)]
pub struct BundleRef<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    bundle: usize,
    key: usize,
}

/// One item in a [`BundleRef`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleItem {
    /// Table index.
    pub table: u32,
    /// Row index inside that table.
    pub row: u32,
    /// Field name, or [`None`] for the whole record.
    pub field: Option<u32>,
}

/// One proof record. Present when the pack was built with a proof section.
pub struct ProofRef<'a> {
    pack: &'a Frozen,
    bytes: &'a [u8],
}

/// One field in a proof record, in the dump's field order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofField<'a> {
    /// The value is in the pack. `nonce` is 16 bytes.
    Kept {
        /// Field name.
        name: &'a str,
        /// Field nonce.
        nonce: &'a [u8],
    },
    /// The value was omitted. `commitment` is 32 bytes.
    Dropped {
        /// Field name.
        name: &'a str,
        /// Value commitment.
        commitment: &'a [u8],
    },
}

/// A weighted pool for one key.
#[derive(Clone, Copy)]
pub struct PoolRef<'a> {
    key: &'a PoolKeyRec,
}

/// A digit prefix trie.
#[derive(Clone, Copy)]
pub struct DigitTrieRef<'a> {
    nodes: &'a [TrieNodeRec],
}

impl Frozen {
    /// Opens `bytes` without copying uncompressed hot string blocks.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`], [`Error::Tampered`], [`Error::Unsupported`],
    /// or [`Error::Limit`] when the bytes are not a pack this build can read.
    pub fn from_static(bytes: &'static [u8], check: OpenCheck) -> Result<Self> {
        let frame = parse_frame(bytes, check)?;
        let hot = materialize_static(bytes, &frame.blocks)?;
        let hash = pack_hash_of(bytes);
        if check == OpenCheck::Full {
            walk_records(bytes, &frame, &hot)?;
        }
        Ok(Self {
            hold: Hold::Static(bytes),
            hash,
            hot,
            frame,
        })
    }

    /// Copies `bytes` into an [`Arc`] and opens that.
    ///
    /// Uncompressed hot blocks are copied once into owned text.
    ///
    /// # Errors
    ///
    /// Same as [`from_static`](Self::from_static).
    pub fn from_bytes(bytes: &[u8], check: OpenCheck) -> Result<Self> {
        let arc: Arc<[u8]> = Arc::from(bytes);
        Self::open(arc, check)
    }

    /// Opens an owned buffer. Hot uncompressed blocks are copied once.
    ///
    /// # Errors
    ///
    /// Same as [`from_static`](Self::from_static).
    ///
    /// This is the 1.0 entry. A formal pack is [`open_candidate`](Self::open_candidate).
    pub fn open(bytes: Arc<[u8]>, check: OpenCheck) -> Result<Self> {
        let frame = parse_frame(bytes.as_ref(), check)?;
        let hot = materialize_owned(bytes.as_ref(), &frame.blocks)?;
        let hash = pack_hash_of(bytes.as_ref());
        if check == OpenCheck::Full {
            walk_records(bytes.as_ref(), &frame, &hot)?;
        }
        Ok(Self {
            hold: Hold::Shared(bytes),
            hash,
            hot,
            frame,
        })
    }

    /// Opens a formal 1.1 pack as a [`Candidate`].
    ///
    /// The candidate has no table or record query. Only a later verify step
    /// can turn it into a pack a caller may read.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the file is short or a checksum fails,
    /// [`Error::Limit`] when the body, trailer, or a seal is over its cap,
    /// [`Error::Tampered`] when the hash copy, the trailer, or a seal encoding
    /// is wrong, and [`Error::Unsupported`] when the version, flags, or a
    /// required section is not the formal set.
    pub fn open_candidate(bytes: &[u8]) -> Result<Candidate> {
        Candidate::open(bytes)
    }

    /// Generation stored in the header.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.frame.generation
    }

    /// Sliced database root stored in the header.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.frame.root
    }

    /// SHA-256 of every byte except the 32-byte trailer.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.hash
    }

    /// Hash of the build profile stored in the header.
    #[must_use]
    pub fn profile_hash(&self) -> Hash {
        self.frame.profile
    }

    /// Byte length of the file, trailer included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hold.as_slice().len()
    }

    /// Whether the file is empty. A valid pack is never empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hold.as_slice().is_empty()
    }

    /// Loads the cold blocks for `parts` into a call context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] when a part names nothing in the pack,
    /// [`Error::Limit`] when the selected cold blocks together hold more
    /// than a fixed multiple of the file length, and [`Error::Corrupt`] when
    /// a cold block is not valid text.
    pub fn call_cx<'a>(&'a self, parts: &[PartKey<'_>]) -> Result<CallCx<'a>> {
        let mut picked = vec![false; self.frame.blocks.len()];
        let mut total = 0u64;
        let max = cold_raw_max(self.hold.as_slice().len());
        for part in parts {
            let Some(part_index) = self.find_part(part.table, part.partition) else {
                return Err(Error::invalid("unknown partition"));
            };
            for (index, block) in self.frame.blocks.iter().enumerate() {
                if block.part != part_index || block.flags & BLOCK_HOT != 0 || picked[index] {
                    continue;
                }
                picked[index] = true;
                total = total.saturating_add(u64::from(block.raw_len));
                if total > max {
                    return Err(Error::Limit { what: "cold string blocks", max });
                }
            }
        }
        let mut cold = Vec::with_capacity(self.frame.blocks.len());
        for (block, &load) in self.frame.blocks.iter().zip(&picked) {
            cold.push(if load { Some(decode_block(self.hold.as_slice(), block)?) } else { None });
        }
        Ok(CallCx { pack: self, cold })
    }

    /// The named table.
    #[must_use]
    pub fn table<'a>(&'a self, name: &str) -> Option<TableRef<'a>> {
        self.find_table(name).map(|index| TableRef { pack: self, index })
    }

    /// Point lookup of one record. Probes stop after `budget` steps.
    ///
    /// A budget of zero returns [`Error::Truncated`] before hashing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the probe budget runs out, and
    /// [`Error::Corrupt`] when a stored id is not valid text.
    pub fn get_budget<'a>(
        &'a self,
        table: &str,
        id: &str,
        budget: u32,
    ) -> Result<Option<RecordRef<'a>>> {
        lookup(self, None, table, id, budget)
    }

    /// Point lookup with a probe budget large enough for any pack this build accepts.
    ///
    /// # Errors
    ///
    /// Same as [`get_budget`](Self::get_budget).
    pub fn get<'a>(&'a self, table: &str, id: &str) -> Result<Option<RecordRef<'a>>> {
        self.get_budget(table, id, u32::MAX)
    }

    /// Bundle `name` for `key`.
    ///
    /// Keys longer than 64 bytes return [`Error::Truncated`] and are not hashed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for a long key.
    pub fn bundle<'a>(&'a self, name: &str, key: &str) -> Result<Option<BundleRef<'a>>> {
        bundle_at(self, None, name, key)
    }

    /// Rows of group `name` for `key`, or [`None`] when the group or key is absent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `key` is longer than 64 bytes.
    pub fn group(&self, name: &str, key: &str) -> Result<Option<&[u32]>> {
        if key.len() > 64 {
            return Err(Error::Truncated);
        }
        let Some(group) = find_named(&self.frame.groups, |item| item.name, name, self)? else {
            return Ok(None);
        };
        let Some(index) = probe_key(&group.slots, &group.keys, key, |item| item.key.as_str())? else {
            return Ok(None);
        };
        let found = group
            .keys
            .get(index)
            .ok_or(corrupt("hash slot is outside the table"))?;
        Ok(Some(found.rows.as_slice()))
    }

    /// Weighted pool `name` for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `key` is longer than 64 bytes.
    pub fn pool<'a>(&'a self, name: &str, key: &str) -> Result<Option<PoolRef<'a>>> {
        if key.len() > 64 {
            return Err(Error::Truncated);
        }
        let Some(pool) = find_named(&self.frame.pools, |item| item.name, name, self)? else {
            return Ok(None);
        };
        let Some(index) = probe_key(&pool.slots, &pool.keys, key, |item| item.key.as_str())? else {
            return Ok(None);
        };
        let found = pool
            .keys
            .get(index)
            .ok_or(corrupt("hash slot is outside the table"))?;
        Ok(Some(PoolRef { key: found }))
    }

    /// Direct lookup of two ASCII letters in table `name`.
    ///
    /// Any byte outside `a`..=`z` yields [`None`].
    #[must_use]
    pub fn lookup2(&self, name: &str, letters: [u8; 2]) -> Option<u32> {
        if !letters.iter().all(|byte| byte.is_ascii_lowercase()) {
            return None;
        }
        let index = usize::from(letters[0] - b'a') * 26 + usize::from(letters[1] - b'a');
        let found = self.frame.letters.iter().find(|item| self.name_is(item.name, name))?;
        let value = *found.slots.get(index)?;
        if value == EMPTY { None } else { Some(value) }
    }

    /// Digit prefix trie `name`.
    #[must_use]
    pub fn digit_trie<'a>(&'a self, name: &str) -> Option<DigitTrieRef<'a>> {
        let found = self.frame.tries.iter().find(|item| self.name_is(item.name, name))?;
        Some(DigitTrieRef { nodes: &found.nodes })
    }

    /// Runs the queries stored in the self-test section and compares the
    /// digest of their answers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the section is damaged, and
    /// [`Error::Tampered`] when an answer does not match.
    pub fn selftest(&self) -> Result<()> {
        run_selftest(self)
    }

    fn file(&self) -> &[u8] {
        self.hold.as_slice()
    }

    fn name(&self, id: u32) -> Option<&str> {
        std::str::from_utf8(name_bytes(self.file(), &self.frame.names, id)?).ok()
    }

    /// Whether name `id` is `want`. Compares bytes: the open checked every
    /// name's UTF-8 once, so a lookup does not check it again.
    fn name_is(&self, id: u32, want: &str) -> bool {
        name_bytes(self.file(), &self.frame.names, id) == Some(want.as_bytes())
    }

    /// Binary search over the names the open sorted: about `log2(tables)`
    /// comparisons of at most [`READ_TABLE_NAME_MAX`] bytes each.
    fn find_table(&self, name: &str) -> Option<usize> {
        let file = self.file();
        let frame = &self.frame;
        let at = frame
            .table_order
            .binary_search_by(|index| {
                let stored = frame.tables.get(*index as usize).and_then(|table| name_bytes(file, &frame.names, table.name)).unwrap_or_default();
                stored.cmp(name.as_bytes())
            })
            .ok()?;
        frame.table_order.get(at).map(|index| *index as usize)
    }

    fn find_part(&self, table: &str, partition: &str) -> Option<u32> {
        self.frame.parts.iter().position(|part| {
            self.name_is(part.table_name, table) && self.name_is(part.part_name, partition)
        }).map(|index| index as u32)
    }
}

impl<'a> CallCx<'a> {
    /// The pack this context borrows.
    #[must_use]
    pub fn pack(&self) -> &'a Frozen {
        self.pack
    }

    /// Point lookup. Cold strings of this context are readable on the record.
    ///
    /// # Errors
    ///
    /// Same as [`Frozen::get`].
    pub fn get(&self, table: &str, id: &str) -> Result<Option<RecordRef<'_>>> {
        lookup(self.pack, Some(self.cold.as_slice()), table, id, u32::MAX)
    }

    /// Point lookup with a probe budget.
    ///
    /// # Errors
    ///
    /// Same as [`Frozen::get_budget`].
    pub fn get_budget(&self, table: &str, id: &str, budget: u32) -> Result<Option<RecordRef<'_>>> {
        lookup(self.pack, Some(self.cold.as_slice()), table, id, budget)
    }

    /// Bundle lookup through this context, so item records can read its cold blocks.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when `key` is longer than 64 bytes.
    pub fn bundle(&self, name: &str, key: &str) -> Result<Option<BundleRef<'_>>> {
        bundle_at(self.pack, Some(self.cold.as_slice()), name, key)
    }
}

impl<'a> TableRef<'a> {
    /// Table name.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.pack.name(self.pack.frame.tables[self.index].name).unwrap_or("")
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pack.frame.tables[self.index].rows.len()
    }

    /// Whether the table has no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Id of row `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the row is missing or the id is not text.
    pub fn id(&self, index: usize) -> Result<&'a str> {
        let row = self
            .pack
            .frame
            .tables
            .get(self.index)
            .and_then(|table| table.rows.get(index))
            .ok_or(corrupt("row is missing"))?;
        id_text(self.pack.file(), row)
    }

    /// The record at `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the row is missing.
    pub fn row(&self, index: usize) -> Result<RecordRef<'a>> {
        if index >= self.len() {
            return Err(corrupt("row is missing"));
        }
        Ok(RecordRef {
            pack: self.pack,
            cold: None,
            table: self.index,
            row: index,
        })
    }
}

impl<'a> RecordRef<'a> {
    /// Record id.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the stored id is not text.
    pub fn id(&self) -> Result<&'a str> {
        id_text(self.pack.file(), self.row_rec())
    }

    /// Whether the record stores commitments instead of values.
    #[must_use]
    pub fn is_masked(&self) -> bool {
        self.row_rec().masked
    }

    /// Record hash recomputed from the stored fields.
    ///
    /// [`None`] when the pack has no proof section. Kept fields are hashed
    /// from the name, the nonce, and the canonical encoding of the value.
    /// Dropped fields stay out of the hash. A masked record is hashed from
    /// the commitments stored in its body. The result is compared with the
    /// hash stored in the proof section.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the body or the proof record is
    /// damaged, and [`Error::Tampered`] when the recomputed hash does not
    /// match the stored hash.
    pub fn record_hash(&self) -> Result<Option<Hash>> {
        if !self.pack.frame.has_proof {
            return Ok(None);
        }
        let mut cache = ProofCache::default();
        let hash = recompute_row(
            &mut ProofCx {
                file: self.pack.file(),
                frame: &self.pack.frame,
                hot: &self.pack.hot,
                cache: &mut cache,
            },
            self.table,
            self.row,
            true,
        )?;
        Ok(Some(hash))
    }

    /// Field `name`.
    ///
    /// A masked record has no values, so this returns [`None`]. A cold string
    /// whose block was not loaded into the surrounding call context returns
    /// [`Error::Invalid`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] for a damaged body and [`Error::Invalid`]
    /// when a cold block is required and absent.
    pub fn field(&self, name: &str) -> Result<Option<ValueRef<'a>>> {
        if self.is_masked() {
            return Ok(None);
        }
        let mut reader = Reader::new(self.body()?);
        let count = reader.u32()?;
        for _ in 0..count {
            let name_id = reader.u32()?;
            let _nonce = reader.take(16)?;
            let (value, _span) = read_value(&mut reader, 0)?;
            if self.pack.name_is(name_id, name) {
                return Ok(Some(self.bind(value)?));
            }
        }
        reader.finish()?;
        Ok(None)
    }

    /// Nonce stored next to a kept field. [`None`] when the field is absent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] for a damaged body.
    pub fn nonce(&self, name: &str) -> Result<Option<[u8; 16]>> {
        if self.is_masked() {
            return Ok(None);
        }
        let mut reader = Reader::new(self.body()?);
        let count = reader.u32()?;
        for _ in 0..count {
            let name_id = reader.u32()?;
            let nonce = reader.take(16)?;
            let (_value, _span) = read_value(&mut reader, 0)?;
            if self.pack.name_is(name_id, name) {
                let mut out = [0u8; 16];
                out.copy_from_slice(nonce);
                return Ok(Some(out));
            }
        }
        Ok(None)
    }

    /// Kept fields in stored order.
    ///
    /// # Errors
    ///
    /// The iterator yields [`Error::Corrupt`] when the body is damaged.
    pub fn fields(&self) -> FieldIter<'a> {
        let body = self.body().unwrap_or(&[]);
        // A body too short for its count yields one error, not no fields:
        // the first step reads past the end and reports it.
        let (count, at) = match field_count(body) {
            Ok(pair) => pair,
            Err(_) => (1, body.len()),
        };
        FieldIter {
            pack: self.pack,
            cold: self.cold,
            masked: self.is_masked(),
            left: count,
            body,
            at,
            failed: false,
        }
    }

    /// Proof record for this row.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the proof section does not cover the row.
    pub fn proof(&self) -> Result<Option<ProofRef<'a>>> {
        Ok(self.proof_bytes()?.map(|bytes| ProofRef { pack: self.pack, bytes }))
    }

    fn row_rec(&self) -> &RowRec {
        &self.pack.frame.tables[self.table].rows[self.row]
    }

    fn body(&self) -> Result<&'a [u8]> {
        let row = self.row_rec();
        let start = row.body_off as usize;
        let end = start.checked_add(row.body_len as usize).ok_or(corrupt("record body is outside the pack"))?;
        self.pack.file().get(start..end).ok_or(corrupt("record body is outside the pack"))
    }

    fn proof_bytes(&self) -> Result<Option<&'a [u8]>> {
        if !self.pack.frame.has_proof {
            return Ok(None);
        }
        let bytes = proof_slice(self.pack.file(), &self.pack.frame.proof, global_row(&self.pack.frame, self.table, self.row))?;
        Ok(Some(bytes))
    }

    fn bind(&self, value: RawValue<'a>) -> Result<ValueRef<'a>> {
        Ok(match value {
            RawValue::Null => ValueRef::Null,
            RawValue::Bool(value) => ValueRef::Bool(value),
            RawValue::Int(value) => ValueRef::Int(value),
            RawValue::Num(at) => ValueRef::Num(self.pack.text_at(self.cold, at)?),
            RawValue::Str(at) => ValueRef::Str(self.pack.text_at(self.cold, at)?),
            RawValue::Ref(at) => ValueRef::Ref(self.pack.text_at(self.cold, at)?),
            RawValue::Bytes(bytes) => ValueRef::Bytes(bytes),
            RawValue::List { count, body } => ValueRef::List(ListRef {
                pack: self.pack,
                cold: self.cold,
                count,
                body,
            }),
            RawValue::Map { count, body } => ValueRef::Map(MapRef {
                pack: self.pack,
                cold: self.cold,
                count,
                body,
            }),
        })
    }
}

/// Iterator of kept fields.
pub struct FieldIter<'a> {
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    masked: bool,
    left: u32,
    body: &'a [u8],
    at: usize,
    failed: bool,
}

impl<'a> Iterator for FieldIter<'a> {
    type Item = Result<(&'a str, ValueRef<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.masked || self.left == 0 {
            return None;
        }
        self.left -= 1;
        let mut reader = Reader::new(self.body);
        reader.at = self.at;
        let step = (|| {
            let name_id = reader.u32()?;
            let _nonce = reader.take(16)?;
            let (raw, _) = read_value(&mut reader, 0)?;
            let name = self.pack.name(name_id).ok_or(corrupt("field name is missing"))?;
            let record = RecordRef {
                pack: self.pack,
                cold: self.cold,
                table: 0,
                row: 0,
            };
            // `bind` only needs the pack and the cold slice.
            let value = record.bind(raw)?;
            Ok((name, value, reader.at))
        })();
        match step {
            Ok((name, value, at)) => {
                self.at = at;
                Some(Ok((name, value)))
            }
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}

impl<'a> ListRef<'a> {
    /// Number of elements.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Whether the list has no elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Element `index`, scanning from the start.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the list is damaged, and [`Ok`]`(`[`None`]`)`
    /// when `index` is past the end.
    pub fn get(&self, index: u32) -> Result<Option<ValueRef<'a>>> {
        if index >= self.count {
            return Ok(None);
        }
        let mut reader = Reader::new(self.body);
        for _ in 0..index {
            let _ = read_value(&mut reader, 0)?;
        }
        let (raw, _) = read_value(&mut reader, 0)?;
        RecordRef { pack: self.pack, cold: self.cold, table: 0, row: 0 }.bind(raw).map(Some)
    }

    /// Elements in stored order.
    #[must_use]
    pub fn iter(&self) -> ListIter<'a> {
        ListIter {
            pack: self.pack,
            cold: self.cold,
            left: self.count,
            body: self.body,
            at: 0,
        }
    }
}

impl<'a> Iterator for ListIter<'a> {
    type Item = Result<ValueRef<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let mut reader = Reader::new(self.body);
        reader.at = self.at;
        match read_value(&mut reader, 0) {
            Ok((raw, _)) => {
                self.at = reader.at;
                Some(RecordRef { pack: self.pack, cold: self.cold, table: 0, row: 0 }.bind(raw))
            }
            Err(err) => {
                self.left = 0;
                Some(Err(err))
            }
        }
    }
}

impl<'a> MapRef<'a> {
    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Whether the map has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The value stored under `name`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the map is damaged.
    pub fn get(&self, name: &str) -> Result<Option<ValueRef<'a>>> {
        for item in self.iter() {
            let (key, value) = item?;
            if key == name {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Entries in stored order.
    #[must_use]
    pub fn iter(&self) -> MapIter<'a> {
        MapIter {
            pack: self.pack,
            cold: self.cold,
            left: self.count,
            body: self.body,
            at: 0,
        }
    }
}

impl<'a> Iterator for MapIter<'a> {
    type Item = Result<(&'a str, ValueRef<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let mut reader = Reader::new(self.body);
        reader.at = self.at;
        let step = (|| {
            let name_id = reader.u32()?;
            let (raw, _) = read_value(&mut reader, 0)?;
            let name = self.pack.name(name_id).ok_or(corrupt("map key is missing"))?;
            let value = RecordRef { pack: self.pack, cold: self.cold, table: 0, row: 0 }.bind(raw)?;
            Ok((name, value, reader.at))
        })();
        match step {
            Ok((name, value, at)) => {
                self.at = at;
                Some(Ok((name, value)))
            }
            Err(err) => {
                self.left = 0;
                Some(Err(err))
            }
        }
    }
}

impl<'a> BundleRef<'a> {
    /// Number of items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pack.frame.bundles[self.bundle].keys[self.key].items.len()
    }

    /// Whether the bundle key has no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Item `index`.
    #[must_use]
    pub fn item(&self, index: usize) -> Option<BundleItem> {
        let item = self.pack.frame.bundles[self.bundle].keys[self.key].items.get(index)?;
        Some(BundleItem {
            table: item.table,
            row: item.row,
            field: if item.field == EMPTY { None } else { Some(item.field) },
        })
    }

    /// The record of item `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the item points outside the pack.
    pub fn record(&self, index: usize) -> Result<Option<RecordRef<'a>>> {
        let Some(item) = self.pack.frame.bundles[self.bundle].keys[self.key].items.get(index) else {
            return Ok(None);
        };
        let table = item.table as usize;
        let row = item.row as usize;
        if self.pack.frame.tables.get(table).and_then(|t| t.rows.get(row)).is_none() {
            return Err(corrupt("bundle item is outside the pack"));
        }
        Ok(Some(RecordRef {
            pack: self.pack,
            cold: self.cold,
            table,
            row,
        }))
    }

    /// Field name of item `index`, or [`None`] when the item is the whole record
    /// or the index is past the end.
    #[must_use]
    pub fn field_name(&self, index: usize) -> Option<&'a str> {
        let item = self.pack.frame.bundles[self.bundle].keys[self.key].items.get(index)?;
        if item.field == EMPTY {
            None
        } else {
            self.pack.name(item.field)
        }
    }
}

impl<'a> ProofRef<'a> {
    /// Hash stored with this proof record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the record is shorter than 32 bytes.
    pub fn record_hash(&self) -> Result<Hash> {
        let head = self.bytes.get(..32).ok_or(corrupt("proof record is truncated"))?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(head);
        Ok(Hash(digest))
    }

    /// Field count `N`, kept fields plus omitted fields.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the record is truncated.
    pub fn field_count(&self) -> Result<u32> {
        read_u32_at(self.bytes, 32)
    }

    /// Fields in dump order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Corrupt`] when the record is truncated or a name is missing.
    pub fn fields(&self) -> Result<Vec<ProofField<'a>>> {
        let mut reader = Reader::new(self.bytes);
        let _hash = reader.take(32)?;
        let count = reader.u32()? as usize;
        reader.fits(count, 8 + 16)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = reader.u8()?;
            let _pad = reader.take(3)?;
            let name_id = reader.u32()?;
            let name = self.pack.name(name_id).ok_or(corrupt("proof field name is missing"))?;
            if kind == 0 {
                let nonce = reader.take(16)?;
                out.push(ProofField::Kept { name, nonce });
            } else if kind == 1 {
                let commitment = reader.take(32)?;
                out.push(ProofField::Dropped { name, commitment });
            } else {
                return Err(corrupt("proof field kind"));
            }
        }
        reader.finish()?;
        Ok(out)
    }
}

impl PoolRef<'_> {
    /// Sum of weights.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.key.total
    }

    /// Number of weighted rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.key.entries.len()
    }

    /// Whether every weight was zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.key.entries.is_empty()
    }

    /// Row whose prefix sum covers `token % total`.
    #[must_use]
    pub fn pick(&self, token: u64) -> Option<u32> {
        if self.key.total == 0 || self.key.entries.is_empty() {
            return None;
        }
        let target = token % self.key.total;
        let mut lo = 0;
        let mut hi = self.key.entries.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key.entries[mid].prefix <= target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        self.key.entries.get(lo).map(|entry| entry.row)
    }
}

impl DigitTrieRef<'_> {
    /// Longest prefix of `digits` that was inserted.
    ///
    /// A non-digit stops the walk. The result is the last node that stored a row.
    #[must_use]
    pub fn find(&self, digits: &str) -> Option<u32> {
        let mut node = 0usize;
        let mut found = None;
        if let Some(value) = self.nodes.get(node).filter(|item| item.value != EMPTY) {
            found = Some(value.value);
        }
        for byte in digits.bytes() {
            if !byte.is_ascii_digit() {
                break;
            }
            let next = self.nodes.get(node)?.child[usize::from(byte - b'0')];
            if next == EMPTY {
                break;
            }
            node = next as usize;
            if let Some(value) = self.nodes.get(node).filter(|item| item.value != EMPTY) {
                found = Some(value.value);
            }
        }
        found
    }
}

fn lookup<'a>(
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    table: &str,
    id: &str,
    budget: u32,
) -> Result<Option<RecordRef<'a>>> {
    lookup_in(pack, cold, table, id, budget, None)
}

/// [`lookup`], charging each probe and the id bytes it compares to `work`.
/// Stored ids were checked as UTF-8 when the pack opened, so a probe
/// compares bytes only.
fn lookup_in<'a>(
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    table: &str,
    id: &str,
    mut budget: u32,
    mut work: Option<&mut Work>,
) -> Result<Option<RecordRef<'a>>> {
    if budget == 0 {
        return Err(Error::Truncated);
    }
    if let Some(work) = work.as_deref_mut() {
        let steps = usize::BITS - pack.frame.tables.len().leading_zeros();
        work.charge((steps as usize + 1).saturating_mul(table.len().min(READ_TABLE_NAME_MAX)))?;
    }
    let Some(table_index) = pack.find_table(table) else {
        return Ok(None);
    };
    let table_rec = &pack.frame.tables[table_index];
    if table_rec.slots.is_empty() {
        return Ok(None);
    }
    let mask = table_rec.slots.len() - 1;
    let mut index = (hash_key(id.as_bytes()) as usize) & mask;
    for _ in 0..table_rec.slots.len() {
        if budget == 0 {
            return Err(Error::Truncated);
        }
        budget -= 1;
        let slot = *table_rec
            .slots
            .get(index)
            .ok_or(corrupt("hash slot is outside the table"))?;
        if slot == EMPTY {
            return Ok(None);
        }
        let row = slot as usize;
        let row_rec = table_rec
            .rows
            .get(row)
            .ok_or(corrupt("hash slot is outside the table"))?;
        let stored = id_bytes(pack.file(), row_rec)?;
        if let Some(work) = work.as_deref_mut() {
            work.charge(stored.len().min(id.len()))?;
        }
        if stored == id.as_bytes() {
            return Ok(Some(RecordRef {
                pack,
                cold,
                table: table_index,
                row,
            }));
        }
        index = (index + 1) & mask;
    }
    Ok(None)
}

fn bundle_at<'a>(
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    name: &str,
    key: &str,
) -> Result<Option<BundleRef<'a>>> {
    bundle_at_in(pack, cold, name, key, None)
}

/// [`bundle_at`], charging the bundles it compares and its probes to `work`.
fn bundle_at_in<'a>(
    pack: &'a Frozen,
    cold: Option<&'a [Option<Box<str>>]>,
    name: &str,
    key: &str,
    mut work: Option<&mut Work>,
) -> Result<Option<BundleRef<'a>>> {
    if key.len() > 64 {
        return Err(Error::Truncated);
    }
    if let Some(work) = work.as_deref_mut() {
        work.charge(pack.frame.bundles.len().saturating_mul(name.len().saturating_add(1)))?;
    }
    // Bytes compare: names were checked as UTF-8 at open, and a length that
    // differs ends the comparison at once.
    let Some(bundle) = pack
        .frame
        .bundles
        .iter()
        .position(|item| name_bytes(pack.file(), &pack.frame.names, item.name) == Some(name.as_bytes()))
    else {
        return Ok(None);
    };
    let found = &pack.frame.bundles[bundle];
    let Some(key_index) = probe_key_in(&found.slots, &found.keys, key, |item| item.key.as_str(), work)? else {
        return Ok(None);
    };
    Ok(Some(BundleRef {
        pack,
        cold,
        bundle,
        key: key_index,
    }))
}

fn probe_key<T>(
    slots: &[u32],
    keys: &[T],
    key: &str,
    name_of: impl Fn(&T) -> &str,
) -> Result<Option<usize>> {
    probe_key_in(slots, keys, key, name_of, None)
}

/// [`probe_key`], charging each probe to `work`.
fn probe_key_in<T>(
    slots: &[u32],
    keys: &[T],
    key: &str,
    name_of: impl Fn(&T) -> &str,
    mut work: Option<&mut Work>,
) -> Result<Option<usize>> {
    if slots.is_empty() {
        return Ok(None);
    }
    let mask = slots.len() - 1;
    let mut index = (hash_key(key.as_bytes()) as usize) & mask;
    for _ in 0..slots.len() {
        let slot = *slots.get(index).ok_or(corrupt("hash slot is outside the table"))?;
        if slot == EMPTY {
            return Ok(None);
        }
        let found = keys
            .get(slot as usize)
            .ok_or(corrupt("hash slot is outside the table"))?;
        if let Some(work) = work.as_deref_mut() {
            work.charge(key.len())?;
        }
        if name_of(found) == key {
            return Ok(Some(slot as usize));
        }
        index = (index + 1) & mask;
    }
    Ok(None)
}

fn find_named<'a, T>(
    items: &'a [T],
    name_of: impl Fn(&T) -> u32,
    name: &str,
    pack: &Frozen,
) -> Result<Option<&'a T>> {
    Ok(items.iter().find(|item| pack.name_is(name_of(item), name)))
}

fn id_bytes<'a>(file: &'a [u8], row: &RowRec) -> Result<&'a [u8]> {
    let start = row.id_off as usize;
    let end = start.checked_add(row.id_len as usize).ok_or(corrupt("record id is outside the pack"))?;
    file.get(start..end).ok_or(corrupt("record id is outside the pack"))
}

fn id_text<'a>(file: &'a [u8], row: &RowRec) -> Result<&'a str> {
    std::str::from_utf8(id_bytes(file, row)?).map_err(|_| corrupt("record id is not utf-8"))
}

fn field_count(body: &[u8]) -> Result<(u32, usize)> {
    let mut reader = Reader::new(body);
    let count = reader.u32()?;
    Ok((count, reader.at))
}

fn pack_hash_of(file: &[u8]) -> Hash {
    let body_len = file.len().saturating_sub(TRAILER);
    Hash(sha256(&file[..body_len]))
}

fn proof_slice<'a>(file: &'a [u8], offs: &[u32], index: usize) -> Result<&'a [u8]> {
    let start = *offs.get(index).ok_or(corrupt("proof index is short"))? as usize;
    let end = if let Some(next) = offs.get(index + 1) {
        *next as usize
    } else {
        // The writer appends the end offset as the last entry.
        return Err(corrupt("proof index is short"));
    };
    file.get(start..end).ok_or(corrupt("proof record is outside the pack"))
}

struct DirEntry {
    kind: u16,
    off: usize,
    len: usize,
}

fn parse_frame(file: &[u8], _check: OpenCheck) -> Result<Frame> {
    if file.len() < HEADER_LEN + TRAILER {
        return Err(corrupt("pack is truncated"));
    }
    let body = &file[..file.len() - TRAILER];
    if body.len() < HEADER_LEN {
        return Err(corrupt("pack is truncated"));
    }
    if &body[0..4] != MAGIC {
        return Err(corrupt("pack magic"));
    }
    let major = read_u16(body, 4)?;
    let minor = read_u16(body, 6)?;
    if major != MAJOR || minor != MINOR {
        // 1.1 stores body_len at offset 92 and a trailer after the hash.
        // Reading it as 1.0 would hash the wrong range.
        return Err(Error::Unsupported {
            found: (major, minor),
            supported: (MAJOR, MINOR),
        });
    }
    let digest = sha256(body);
    let trailer = &file[file.len() - TRAILER..];
    if digest.as_slice() != trailer {
        return Err(tampered("pack hash"));
    }
    let header_crc = read_u32_at(body, 88)?;
    if crc32c(&body[..88]) != header_crc {
        return Err(corrupt("header checksum"));
    }
    let header_flags = read_u32_at(body, 8)?;
    if header_flags != 0 && header_flags != FLAG_PROOF {
        return Err(Error::Unsupported {
            found: (u16::try_from(header_flags).unwrap_or(u16::MAX), minor),
            supported: (FLAG_PROOF as u16, MINOR),
        });
    }
    let generation = read_u64_at(body, 12)?;
    let mut root = [0u8; 32];
    root.copy_from_slice(body.get(20..52).ok_or(corrupt("truncated header"))?);
    let mut profile = [0u8; 32];
    profile.copy_from_slice(body.get(52..84).ok_or(corrupt("truncated header"))?);
    let reserved = read_u32_at(body, 92)?;
    if reserved != 0 {
        // A later minor version stores body_len. v1.0 has no
        // trailer, so a non-zero word means this reader would hash the wrong
        // range.
        return Err(Error::Unsupported {
            found: (MAJOR, 1),
            supported: (MAJOR, MINOR),
        });
    }
    let section_count = read_u32_at(body, 84)? as usize;
    if section_count > MAX_SECTIONS {
        return Err(Error::Limit {
            what: "pack sections",
            max: MAX_SECTIONS as u64,
        });
    }
    let dir_end = HEADER_LEN + section_count * DIR_ENTRY;
    if body.len() < dir_end {
        return Err(corrupt("section directory is truncated"));
    }
    let mut dirs: Vec<DirEntry> = Vec::with_capacity(section_count);
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(section_count);
    let mut prev_kind: Option<u16> = None;
    for index in 0..section_count {
        let at = HEADER_LEN + index * DIR_ENTRY;
        let kind = read_u16(body, at)?;
        let sec_flags = read_u16(body, at + 2)?;
        let off = usize::try_from(read_u64_at(body, at + 8)?).map_err(|_| corrupt("section offset"))?;
        let len = usize::try_from(read_u64_at(body, at + 16)?).map_err(|_| corrupt("section length"))?;
        let crc = read_u32_at(body, at + 24)?;
        let end = off.checked_add(len).ok_or(corrupt("section length"))?;
        if off < dir_end || end > body.len() {
            return Err(corrupt("section is outside the pack"));
        }
        if crc32c(&body[off..end]) != crc {
            return Err(corrupt("section checksum"));
        }
        if prev_kind.is_some_and(|prev| kind <= prev) {
            return Err(corrupt("section order"));
        }
        prev_kind = Some(kind);
        if spans.iter().any(|(start, stop)| off < *stop && *start < end) {
            return Err(corrupt("section overlap"));
        }
        spans.push((off, end));
        if !known_section(kind) {
            if sec_flags & DIR_REQUIRED != 0 {
                return Err(Error::Unsupported {
                    found: (kind, 0),
                    supported: (MAJOR, MINOR),
                });
            }
            continue;
        }
        dirs.push(DirEntry { kind, off, len });
    }
    frame_of(file, &dirs, generation, Hash(root), Hash(profile))
}

/// The frame of a pack whose directory is checked: every section parsed,
/// the 1.0 reader and the formal self-test share it.
fn frame_of(file: &[u8], dirs: &[DirEntry], generation: u64, root: Hash, profile: Hash) -> Result<Frame> {
    let names = parse_names(file, section(dirs, SEC_NAME)?)?;
    let parts = parse_parts(file, section(dirs, SEC_PART)?)?;
    let blocks = parse_blocks(file, section(dirs, SEC_STRB)?)?;
    let tables = parse_tables(file, section(dirs, SEC_RECS)?, &names)?;
    let tables = parse_hash(file, section(dirs, SEC_HIDX)?, tables)?;
    let max_rows = tables.iter().map(|table| table.rows.len()).max().unwrap_or(0);
    let bundles = match optional(dirs, SEC_BNDL)? {
        Some(sec) => parse_bundles(file, sec, &tables, names.len())?,
        None => Vec::new(),
    };
    let letters = match optional(dirs, SEC_LTR2)? {
        Some(sec) => parse_letters(file, sec)?,
        None => Vec::new(),
    };
    let pools = match optional(dirs, SEC_POOL)? {
        Some(sec) => parse_pools(file, sec, max_rows)?,
        None => Vec::new(),
    };
    let tries = match optional(dirs, SEC_TRIE)? {
        Some(sec) => parse_tries(file, sec)?,
        None => Vec::new(),
    };
    let groups = match optional(dirs, SEC_GRP)? {
        Some(sec) => parse_groups(file, sec, max_rows)?,
        None => Vec::new(),
    };
    let selftest = section(dirs, SEC_SELFTEST)?;
    let total_rows: usize = tables.iter().map(|table| table.rows.len()).sum();
    let (has_proof, proof) = match optional(dirs, SEC_PROOF)? {
        Some(sec) => (true, parse_proof_index(file, sec, total_rows)?),
        None => (false, Vec::new()),
    };
    // UTF-8 of every id and every hot uncompressed block is checked while
    // materializing. Compressed hot blocks are checked after decompression.
    // `parse_tables` bounded the id bytes by their region, so this is linear.
    for table in &tables {
        for row in &table.rows {
            let _ = id_text(file, row)?;
        }
    }
    names_are_utf8(file, &names)?;
    let table_order = table_order(file, &names, &tables)?;
    Ok(Frame {
        generation,
        root,
        profile,
        names,
        parts,
        blocks,
        tables,
        table_order,
        bundles,
        letters,
        pools,
        tries,
        groups,
        proof,
        has_proof,
        selftest_off: selftest.off,
        selftest_len: selftest.len,
    })
}

fn known_section(kind: u16) -> bool {
    (SEC_NAME..=SEC_SELFTEST).contains(&kind)
}

fn section(dirs: &[DirEntry], kind: u16) -> Result<&DirEntry> {
    dirs.iter().find(|entry| entry.kind == kind).ok_or(corrupt("required section is missing"))
}

fn optional(dirs: &[DirEntry], kind: u16) -> Result<Option<&DirEntry>> {
    Ok(dirs.iter().find(|entry| entry.kind == kind))
}

/// The bytes of name `id`, if the span is inside the file.
fn name_bytes<'a>(file: &'a [u8], names: &[NameSpan], id: u32) -> Option<&'a [u8]> {
    let span = names.get(id as usize)?;
    let start = span.off as usize;
    let end = start.checked_add(span.len as usize)?;
    file.get(start..end)
}

/// Table indexes sorted by name bytes. Two tables with one name are refused:
/// a lookup could not tell them apart.
fn table_order(file: &[u8], names: &[NameSpan], tables: &[TableRec]) -> Result<Vec<u32>> {
    let name_of = |index: u32| name_bytes(file, names, tables[index as usize].name).ok_or(corrupt("table name is missing"));
    let mut order: Vec<u32> = (0..u32::try_from(tables.len()).map_err(|_| corrupt("pack tables"))?).collect();
    for &index in &order {
        name_of(index)?;
    }
    order.sort_by(|left, right| name_of(*left).unwrap_or_default().cmp(name_of(*right).unwrap_or_default()));
    if order.windows(2).any(|pair| name_of(pair[0]).ok() == name_of(pair[1]).ok()) {
        return Err(corrupt("table name repeats"));
    }
    Ok(order)
}

/// Every name is at most [`READ_NAME_MAX`] bytes and UTF-8. Many fields may
/// share one name, so a name compared or checked once per field must stay
/// short for that work to stay linear in the file. Run after `parse_tables`,
/// so a long table name is refused as one.
fn names_are_utf8(file: &[u8], names: &[NameSpan]) -> Result<()> {
    for span in names {
        if span.len as usize > READ_NAME_MAX {
            return Err(Error::Limit { what: "pack name", max: READ_NAME_MAX as u64 });
        }
        let start = span.off as usize;
        let end = start.checked_add(span.len as usize).ok_or(corrupt("name is outside the pack"))?;
        let bytes = file.get(start..end).ok_or(corrupt("name is outside the pack"))?;
        if std::str::from_utf8(bytes).is_err() {
            return Err(corrupt("name is not utf-8"));
        }
    }
    Ok(())
}

fn parse_names(file: &[u8], dir: &DirEntry) -> Result<Vec<NameSpan>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    if count > MAX_ROWS {
        return Err(Error::Limit { what: "pack names", max: MAX_ROWS as u64 });
    }
    reader.fits(count, 4)?;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let len = reader.u32()? as usize;
        let start = dir.off + reader.at;
        let _bytes = reader.take(len)?;
        names.push(NameSpan {
            off: u32::try_from(start).map_err(|_| corrupt("name offset"))?,
            len: u32::try_from(len).map_err(|_| corrupt("name length"))?,
        });
    }
    reader.finish()?;
    Ok(names)
}

fn parse_parts(file: &[u8], dir: &DirEntry) -> Result<Vec<PartRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 8)?;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        parts.push(PartRec {
            table_name: reader.u32()?,
            part_name: reader.u32()?,
        });
    }
    reader.finish()?;
    Ok(parts)
}

fn parse_blocks(file: &[u8], dir: &DirEntry) -> Result<Vec<BlockMeta>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    if count > MAX_ROWS {
        return Err(Error::Limit { what: "string blocks", max: MAX_ROWS as u64 });
    }
    reader.fits(count, 16)?;
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        let part = reader.u32()?;
        let flags = reader.u8()?;
        let _pad = reader.take(3)?;
        let raw_len = reader.u32()?;
        let stored_len = reader.u32()?;
        let data_off = dir.off + reader.at;
        let _data = reader.take(stored_len as usize)?;
        blocks.push(BlockMeta {
            part,
            flags,
            data_off: u32::try_from(data_off).map_err(|_| corrupt("string block offset"))?,
            raw_len,
            stored_len,
        });
    }
    reader.finish()?;
    Ok(blocks)
}

/// Reads `RECS`. Every id is at most [`READ_ID_MAX`] bytes and every table
/// name at most [`READ_TABLE_NAME_MAX`]; the ids together fit their region
/// and the bodies theirs, so rows cannot all name one long id or one large
/// body and multiply the work of every later pass by the row count. A
/// writer lays both out one after the other, which meets this exactly.
fn parse_tables(file: &[u8], dir: &DirEntry, names: &[NameSpan]) -> Result<Vec<TableRec>> {
    let bytes = &file[dir.off..dir.off + dir.len];
    let mut reader = Reader::new(bytes);
    let table_count = reader.u32()? as usize;
    if table_count > MAX_ROWS {
        return Err(Error::Limit { what: "pack tables", max: MAX_ROWS as u64 });
    }
    let id_blob = reader.u32()? as usize;
    let body_blob = reader.u32()? as usize;
    reader.fits(table_count, 12)?;
    let mut tables = Vec::with_capacity(table_count);
    let mut total_rows = 0usize;
    let (mut id_total, mut body_total) = (0usize, 0usize);
    for _ in 0..table_count {
        let first = total_rows;
        let name = reader.u32()?;
        let row_count = reader.u32()? as usize;
        let rows_off = reader.u32()? as usize;
        let name_len = names.get(name as usize).ok_or(corrupt("table name is missing"))?.len as usize;
        if name_len > READ_TABLE_NAME_MAX {
            return Err(Error::Limit { what: "table name", max: READ_TABLE_NAME_MAX as u64 });
        }
        if row_count > MAX_ROWS {
            return Err(Error::Limit { what: "pack rows", max: MAX_ROWS as u64 });
        }
        // Tables may not share row entries: all of them together must fit.
        total_rows = total_rows.saturating_add(row_count);
        if total_rows.saturating_mul(24) > bytes.len() {
            return Err(corrupt("truncated header"));
        }
        let rows_fit = row_count == 0
            || row_count
                .checked_mul(24)
                .and_then(|need| rows_off.checked_add(need))
                .is_some_and(|end| end <= bytes.len());
        if !rows_fit {
            return Err(corrupt("truncated header"));
        }
        let mut rows = Vec::with_capacity(row_count);
        let mut cursor = rows_off;
        for _ in 0..row_count {
            let id_off = read_u32_at(bytes, cursor)? as usize;
            let id_len = read_u32_at(bytes, cursor + 4)? as usize;
            let body_off = read_u32_at(bytes, cursor + 8)? as usize;
            let body_len = read_u32_at(bytes, cursor + 12)? as usize;
            let part = read_u32_at(bytes, cursor + 16)?;
            let flags = read_u32_at(bytes, cursor + 20)?;
            cursor += 24;
            let id_end = id_off.checked_add(id_len).ok_or(corrupt("record id length"))?;
            let body_end = body_off.checked_add(body_len).ok_or(corrupt("record body length"))?;
            if id_off < id_blob || id_end > body_blob || body_off < body_blob || body_end > bytes.len() {
                return Err(corrupt("record pointer is outside the section"));
            }
            if id_len > READ_ID_MAX {
                return Err(Error::Limit { what: "record id", max: READ_ID_MAX as u64 });
            }
            id_total = id_total.saturating_add(id_len);
            body_total = body_total.saturating_add(body_len);
            if id_total > body_blob.saturating_sub(id_blob) {
                return Err(corrupt("record ids overlap"));
            }
            if body_total > bytes.len().saturating_sub(body_blob) {
                return Err(corrupt("record bodies overlap"));
            }
            rows.push(RowRec {
                id_off: u32::try_from(dir.off + id_off).map_err(|_| corrupt("record id offset"))?,
                id_len: u32::try_from(id_len).map_err(|_| corrupt("record id length"))?,
                body_off: u32::try_from(dir.off + body_off).map_err(|_| corrupt("record body offset"))?,
                body_len: u32::try_from(body_len).map_err(|_| corrupt("record body length"))?,
                part,
                masked: flags & ROW_MASKED != 0,
            });
        }
        tables.push(TableRec { name, first, rows, slots: Vec::new() });
    }
    let _ = id_blob;
    Ok(tables)
}

/// Checks the hash section and attaches each table's slots in one pass.
/// A capacity must match the table's rows before its slots are reserved.
fn parse_hash(file: &[u8], dir: &DirEntry, mut tables: Vec<TableRec>) -> Result<Vec<TableRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    if count != tables.len() {
        return Err(corrupt("hash table count"));
    }
    for table in &mut tables {
        let capacity = reader.u32()? as usize;
        if capacity != slot_capacity(table.rows.len()) {
            return Err(corrupt("hash table capacity"));
        }
        reader.fits(capacity, 4)?;
        let mut slots = Vec::with_capacity(capacity);
        let mut filled = 0usize;
        for _ in 0..capacity {
            let slot = reader.u32()?;
            if slot != EMPTY {
                filled += 1;
                if slot as usize >= table.rows.len() {
                    return Err(corrupt("hash slot is outside the table"));
                }
            }
            slots.push(slot);
        }
        if filled != table.rows.len() {
            return Err(corrupt("hash table occupancy"));
        }
        table.slots = slots;
    }
    reader.finish()?;
    Ok(tables)
}

fn parse_bundles(
    file: &[u8],
    dir: &DirEntry,
    tables: &[TableRec],
    name_count: usize,
) -> Result<Vec<BundleRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 12)?;
    let mut bundles = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u32()?;
        let key_count = reader.u32()? as usize;
        let capacity = reader.u32()? as usize;
        if key_count > MAX_ROWS || capacity != slot_capacity(key_count) {
            return Err(if key_count > MAX_ROWS {
                Error::Limit { what: "pack rows", max: MAX_ROWS as u64 }
            } else {
                corrupt("hash table capacity")
            });
        }
        reader.fits(capacity, 4)?;
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(reader.u32()?);
        }
        check_slots(&slots, key_count)?;
        reader.fits(key_count, 8)?;
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let key_len = reader.u32()? as usize;
            if key_len > 1024 {
                return Err(corrupt("bundle key is not utf-8"));
            }
            let key_bytes = reader.take(key_len)?;
            let key = std::str::from_utf8(key_bytes)
                .map_err(|_| corrupt("bundle key is not utf-8"))?
                .to_owned();
            let item_count = reader.u32()? as usize;
            if item_count > MAX_ROWS {
                return Err(Error::Limit { what: "pack rows", max: MAX_ROWS as u64 });
            }
            reader.fits(item_count, 12)?;
            let mut items = Vec::with_capacity(item_count);
            for _ in 0..item_count {
                let table = reader.u32()?;
                let row = reader.u32()?;
                let field = reader.u32()?;
                let rows = tables
                    .get(table as usize)
                    .ok_or(corrupt("bundle item is outside the pack"))?;
                if row as usize >= rows.rows.len() {
                    return Err(corrupt("bundle item is outside the pack"));
                }
                if field != EMPTY && field as usize >= name_count {
                    return Err(corrupt("bundle item is outside the pack"));
                }
                items.push(BundleItemRec { table, row, field });
            }
            keys.push(BundleKeyRec { key, items });
        }
        bundles.push(BundleRec { name, slots, keys });
    }
    reader.finish()?;
    Ok(bundles)
}

fn parse_letters(file: &[u8], dir: &DirEntry) -> Result<Vec<LetterRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 4 + 676 * 4)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u32()?;
        let mut slots = Vec::with_capacity(676);
        for _ in 0..676 {
            slots.push(reader.u32()?);
        }
        out.push(LetterRec { name, slots });
    }
    reader.finish()?;
    Ok(out)
}

fn parse_pools(file: &[u8], dir: &DirEntry, max_rows: usize) -> Result<Vec<PoolRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 12)?;
    let mut pools = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u32()?;
        let key_count = reader.u32()? as usize;
        let capacity = reader.u32()? as usize;
        if key_count > MAX_ROWS || capacity != slot_capacity(key_count) {
            return Err(if key_count > MAX_ROWS {
                Error::Limit { what: "pack rows", max: MAX_ROWS as u64 }
            } else {
                corrupt("hash table capacity")
            });
        }
        reader.fits(capacity, 4)?;
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(reader.u32()?);
        }
        check_slots(&slots, key_count)?;
        reader.fits(key_count, 16)?;
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let key_len = reader.u32()? as usize;
            if key_len > 1024 {
                return Err(corrupt("pool key is not utf-8"));
            }
            let key = std::str::from_utf8(reader.take(key_len)?)
                .map_err(|_| corrupt("pool key is not utf-8"))?
                .to_owned();
            let total = reader.u64()?;
            let n = reader.u32()? as usize;
            if n > MAX_ROWS {
                return Err(Error::Limit { what: "pack rows", max: MAX_ROWS as u64 });
            }
            reader.fits(n, 16)?;
            let mut entries = Vec::with_capacity(n);
            let mut prev = 0u64;
            for _ in 0..n {
                let row = reader.u32()?;
                let weight = reader.u32()?;
                let prefix = reader.u64()?;
                if weight == 0 || u64::from(weight) > prefix || prefix < prev || row as usize >= max_rows {
                    return Err(corrupt("pool weight"));
                }
                prev = prefix;
                entries.push(PoolEntryRec { row, prefix });
            }
            if n > 0 && prev != total {
                return Err(corrupt("pool weight"));
            }
            keys.push(PoolKeyRec { key, total, entries });
        }
        pools.push(PoolRec { name, slots, keys });
    }
    reader.finish()?;
    Ok(pools)
}

fn parse_tries(file: &[u8], dir: &DirEntry) -> Result<Vec<TrieRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 8)?;
    let mut tries = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u32()?;
        let node_count = reader.u32()? as usize;
        reader.fits(node_count, 11 * 4)?;
        let mut nodes = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            let mut child = [EMPTY; 10];
            for slot in &mut child {
                *slot = reader.u32()?;
            }
            nodes.push(TrieNodeRec { child, value: reader.u32()? });
        }
        tries.push(TrieRec { name, nodes });
    }
    reader.finish()?;
    Ok(tries)
}

fn parse_groups(file: &[u8], dir: &DirEntry, max_rows: usize) -> Result<Vec<GroupRec>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    reader.fits(count, 12)?;
    let mut groups = Vec::with_capacity(count);
    for _ in 0..count {
        let name = reader.u32()?;
        let key_count = reader.u32()? as usize;
        let capacity = reader.u32()? as usize;
        if key_count > MAX_ROWS || capacity != slot_capacity(key_count) {
            return Err(if key_count > MAX_ROWS {
                Error::Limit { what: "pack rows", max: MAX_ROWS as u64 }
            } else {
                corrupt("hash table capacity")
            });
        }
        reader.fits(capacity, 4)?;
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(reader.u32()?);
        }
        check_slots(&slots, key_count)?;
        reader.fits(key_count, 8)?;
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let key_len = reader.u32()? as usize;
            if key_len > 1024 {
                return Err(corrupt("group key is not utf-8"));
            }
            let key = std::str::from_utf8(reader.take(key_len)?)
                .map_err(|_| corrupt("group key is not utf-8"))?
                .to_owned();
            let n = reader.u32()? as usize;
            if n > MAX_ROWS {
                return Err(Error::Limit { what: "pack rows", max: MAX_ROWS as u64 });
            }
            reader.fits(n, 4)?;
            let mut rows = Vec::with_capacity(n);
            for _ in 0..n {
                let row = reader.u32()?;
                if row as usize >= max_rows {
                    return Err(corrupt("group row"));
                }
                rows.push(row);
            }
            keys.push(GroupKeyRec { key, rows });
        }
        groups.push(GroupRec { name, slots, keys });
    }
    reader.finish()?;
    Ok(groups)
}

fn parse_proof_index(file: &[u8], dir: &DirEntry, rows: usize) -> Result<Vec<u32>> {
    let mut reader = Reader::new(&file[dir.off..dir.off + dir.len]);
    let count = reader.u32()? as usize;
    // The writer stores `rows + 1` offsets: each payload start, then the end.
    if count != rows + 1 {
        return Err(corrupt("proof count"));
    }
    reader.fits(count, 4)?;
    let mut offs = Vec::with_capacity(count);
    for _ in 0..count {
        let rel = reader.u32()? as usize;
        if rel > dir.len {
            return Err(corrupt("proof offset"));
        }
        offs.push(u32::try_from(dir.off + rel).map_err(|_| corrupt("proof offset"))?);
    }
    let _ = file;
    Ok(offs)
}

/// Refuses a pack whose compressed hot blocks together would decode past
/// [`HOT_RAW_MAX`] or [`HOT_RAW_RATIO`] times the file, before any is decoded.
fn check_hot_raw(file_len: usize, blocks: &[BlockMeta]) -> Result<()> {
    let max = HOT_RAW_MAX.min((file_len as u64).saturating_mul(HOT_RAW_RATIO));
    let mut total = 0u64;
    for block in blocks {
        if block.flags & BLOCK_HOT != 0 && block.flags & BLOCK_COMPRESSED != 0 {
            total = total.saturating_add(u64::from(block.raw_len));
            if total > max {
                return Err(Error::Limit { what: "hot string blocks", max });
            }
        }
    }
    Ok(())
}

fn materialize_static(file: &'static [u8], blocks: &[BlockMeta]) -> Result<Vec<HotStr>> {
    check_hot_raw(file.len(), blocks)?;
    let mut hot = Vec::with_capacity(blocks.len());
    for block in blocks {
        if block.flags & BLOCK_HOT == 0 {
            hot.push(HotStr::Cold);
            continue;
        }
        if block.flags & BLOCK_COMPRESSED == 0 {
            let bytes = block_bytes(file, block)?;
            let text = std::str::from_utf8(bytes).map_err(|_| corrupt("string block is not utf-8"))?;
            hot.push(HotStr::Static(text));
        } else {
            hot.push(HotStr::Owned(decode_block(file, block)?));
        }
    }
    Ok(hot)
}

fn materialize_owned(file: &[u8], blocks: &[BlockMeta]) -> Result<Vec<HotStr>> {
    check_hot_raw(file.len(), blocks)?;
    let mut hot = Vec::with_capacity(blocks.len());
    for block in blocks {
        if block.flags & BLOCK_HOT == 0 {
            hot.push(HotStr::Cold);
            continue;
        }
        hot.push(HotStr::Owned(decode_block(file, block)?));
    }
    Ok(hot)
}

fn block_bytes<'a>(file: &'a [u8], block: &BlockMeta) -> Result<&'a [u8]> {
    let start = block.data_off as usize;
    let end = start.checked_add(block.stored_len as usize).ok_or(corrupt("string block is outside the pack"))?;
    file.get(start..end).ok_or(corrupt("string block is outside the pack"))
}

fn decode_block(file: &[u8], block: &BlockMeta) -> Result<Box<str>> {
    let stored = block_bytes(file, block)?;
    let raw = if block.flags & BLOCK_COMPRESSED != 0 {
        if u64::from(block.raw_len) > BLOCK_RAW_MAX {
            return Err(Error::Limit { what: "string block", max: BLOCK_RAW_MAX });
        }
        vlz::decompress(stored, block.raw_len as usize).map_err(|_| corrupt("string block compression"))?
    } else {
        if stored.len() != block.raw_len as usize {
            return Err(corrupt("string block length"));
        }
        stored.to_vec()
    };
    if raw.len() != block.raw_len as usize {
        return Err(corrupt("string block length"));
    }
    let text = String::from_utf8(raw).map_err(|_| corrupt("string block is not utf-8"))?;
    Ok(text.into_boxed_str())
}

impl Frozen {
    fn text_at<'a>(&'a self, cold: Option<&'a [Option<Box<str>>]>, at: StrAt) -> Result<&'a str> {
        let block = self
            .frame
            .blocks
            .get(at.block as usize)
            .ok_or(corrupt("string reference block"))?;
        let text = match &self.hot[at.block as usize] {
            HotStr::Static(text) => *text,
            HotStr::Owned(text) => text.as_ref(),
            HotStr::Cold => {
                let loaded = cold
                    .and_then(|slots| slots.get(at.block as usize))
                    .and_then(|slot| slot.as_deref())
                    .ok_or_else(|| Error::invalid("cold string is not loaded"))?;
                let _ = block;
                return piece(loaded, at.off, at.len);
            }
        };
        piece(text, at.off, at.len)
    }
}

fn piece(text: &str, off: u32, len: u32) -> Result<&str> {
    let start = off as usize;
    // Two `u32` values overflow a 32-bit `usize`.
    let end = start.checked_add(len as usize).ok_or(corrupt("string reference is not a character range"))?;
    if end > text.len() || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return Err(corrupt("string reference is not a character range"));
    }
    Ok(&text[start..end])
}

#[derive(Clone, Copy)]
struct StrAt {
    block: u32,
    off: u32,
    len: u32,
}

enum RawValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Num(StrAt),
    Str(StrAt),
    Ref(StrAt),
    Bytes(&'a [u8]),
    List { count: u32, body: &'a [u8] },
    Map { count: u32, body: &'a [u8] },
}

fn read_value<'a>(reader: &mut Reader<'a>, depth: usize) -> Result<(RawValue<'a>, &'a [u8])> {
    if depth > MAX_DEPTH {
        return Err(corrupt("value is nested too deeply"));
    }
    let start = reader.at;
    let tag = reader.u8()?;
    let value = match tag {
        V_NULL => RawValue::Null,
        V_BOOL => {
            let byte = reader.u8()?;
            if byte > 1 {
                return Err(corrupt("boolean value"));
            }
            RawValue::Bool(byte == 1)
        }
        V_INT => {
            let bytes = reader.take(8)?;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(bytes);
            RawValue::Int(i64::from_le_bytes(buf))
        }
        V_NUM => RawValue::Num(read_str_at(reader)?),
        V_STR => RawValue::Str(read_str_at(reader)?),
        V_REF => RawValue::Ref(read_str_at(reader)?),
        V_BYTES => {
            let len = reader.u32()? as usize;
            if len > reader.rest() {
                return Err(corrupt("byte value length"));
            }
            RawValue::Bytes(reader.take(len)?)
        }
        V_LIST => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("list length"));
            }
            let body_at = reader.at;
            for _ in 0..count {
                let _ = read_value(reader, depth + 1)?;
            }
            RawValue::List {
                count,
                body: reader.data_between(body_at, reader.at)?,
            }
        }
        V_MAP => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("map length"));
            }
            let body_at = reader.at;
            for _ in 0..count {
                let _name = reader.u32()?;
                let _ = read_value(reader, depth + 1)?;
            }
            RawValue::Map {
                count,
                body: reader.data_between(body_at, reader.at)?,
            }
        }
        _ => return Err(corrupt("value tag")),
    };
    let end = reader.at;
    let span = reader.data_between(start, end)?;
    Ok((value, span))
}

fn read_str_at(reader: &mut Reader<'_>) -> Result<StrAt> {
    Ok(StrAt {
        block: reader.u32()?,
        off: reader.u32()?,
        len: reader.u32()?,
    })
}

impl<'a> Reader<'a> {
    fn data_between(&self, start: usize, end: usize) -> Result<&'a [u8]> {
        self.data.get(start..end).ok_or(corrupt("value is outside the record"))
    }
}

fn walk_records(file: &[u8], frame: &Frame, hot: &[HotStr]) -> Result<()> {
    let mut work = Work::for_file(file.len());
    for table in &frame.tables {
        if table.slots.len() != slot_capacity(table.rows.len()) {
            return Err(corrupt("hash table capacity"));
        }
        for (row_index, row) in table.rows.iter().enumerate() {
            if row.part as usize >= frame.parts.len() {
                return Err(corrupt("record partition"));
            }
            let id = id_bytes(file, row)?;
            if !probe_finds(&table.slots, &table.rows, file, id, row_index, &mut work)? {
                return Err(corrupt("hash table missed a row"));
            }
            let start = row.body_off as usize;
            let end = start.checked_add(row.body_len as usize).ok_or(corrupt("record body is outside the pack"))?;
            let body = file.get(start..end).ok_or(corrupt("record body is outside the pack"))?;
            if row.masked {
                check_masked(body)?;
            } else {
                check_live(body, frame, hot)?;
            }
        }
    }
    if frame.has_proof {
        verify_roots(file, frame, hot)?;
    }
    Ok(())
}

fn check_slots(slots: &[u32], key_count: usize) -> Result<()> {
    if slots.len() != slot_capacity(key_count) {
        return Err(corrupt("hash table capacity"));
    }
    let mut filled = 0usize;
    for &slot in slots {
        if slot != EMPTY {
            if slot as usize >= key_count {
                return Err(corrupt("hash slot is outside the table"));
            }
            filled += 1;
        }
    }
    if filled != key_count {
        return Err(corrupt("hash table occupancy"));
    }
    Ok(())
}

fn probe_finds(slots: &[u32], rows: &[RowRec], file: &[u8], id: &[u8], expect: usize, work: &mut Work) -> Result<bool> {
    if slots.is_empty() {
        return Ok(false);
    }
    let mask = slots.len() - 1;
    let mut index = (hash_key(id) as usize) & mask;
    for _ in 0..slots.len() {
        let slot = *slots.get(index).ok_or(corrupt("hash slot is outside the table"))?;
        if slot == EMPTY {
            return Ok(false);
        }
        let row = rows.get(slot as usize).ok_or(corrupt("hash slot is outside the table"))?;
        let stored = id_bytes(file, row)?;
        work.charge(stored.len().min(id.len()))?;
        if stored == id {
            return Ok(slot as usize == expect);
        }
        index = (index + 1) & mask;
    }
    Ok(false)
}

fn check_masked(body: &[u8]) -> Result<()> {
    let mut reader = Reader::new(body);
    let count = reader.u32()?;
    for _ in 0..count {
        let _name = reader.u32()?;
        let _commit = reader.take(32)?;
    }
    reader.finish()
}

fn check_live(body: &[u8], frame: &Frame, hot: &[HotStr]) -> Result<()> {
    let mut reader = Reader::new(body);
    let count = reader.u32()?;
    for _ in 0..count {
        let name = reader.u32()?;
        if name as usize >= frame.names.len() {
            return Err(corrupt("field name is missing"));
        }
        let _nonce = reader.take(16)?;
        check_value(&mut reader, 0, frame, hot)?;
    }
    reader.finish()
}

/// Checks one value in a single pass: the same rules as [`read_value`],
/// plus string references and map keys, without reading a nested value
/// again at every level above it.
fn check_value(reader: &mut Reader<'_>, depth: usize, frame: &Frame, hot: &[HotStr]) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(corrupt("value is nested too deeply"));
    }
    match reader.u8()? {
        V_NULL => Ok(()),
        V_BOOL => {
            if reader.u8()? > 1 {
                return Err(corrupt("boolean value"));
            }
            Ok(())
        }
        V_INT => reader.take(8).map(|_| ()),
        V_NUM | V_STR | V_REF => check_str(read_str_at(reader)?, frame, hot),
        V_BYTES => {
            let len = reader.u32()? as usize;
            if len > reader.rest() {
                return Err(corrupt("byte value length"));
            }
            reader.take(len).map(|_| ())
        }
        V_LIST => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("list length"));
            }
            for _ in 0..count {
                check_value(reader, depth + 1, frame, hot)?;
            }
            Ok(())
        }
        V_MAP => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("map length"));
            }
            for _ in 0..count {
                let name = reader.u32()?;
                if name as usize >= frame.names.len() {
                    return Err(corrupt("map key is missing"));
                }
                check_value(reader, depth + 1, frame, hot)?;
            }
            Ok(())
        }
        _ => Err(corrupt("value tag")),
    }
}

fn check_str(at: StrAt, frame: &Frame, hot: &[HotStr]) -> Result<()> {
    let block = frame.blocks.get(at.block as usize).ok_or(corrupt("string reference block"))?;
    match hot.get(at.block as usize) {
        Some(HotStr::Static(text)) => {
            piece(text, at.off, at.len)?;
            Ok(())
        }
        Some(HotStr::Owned(text)) => {
            piece(text.as_ref(), at.off, at.len)?;
            Ok(())
        }
        Some(HotStr::Cold) | None => {
            // Cold references are checked when the call context loads the block,
            // and again while a proof section is recomputed.
            let _ = block.raw_len;
            Ok(())
        }
    }
}

struct ProofCx<'a> {
    file: &'a [u8],
    frame: &'a Frame,
    hot: &'a [HotStr],
    cache: &'a mut ProofCache,
}

/// State shared by one proof pass: the cold blocks decoded so far and the
/// bytes they hold, and every byte copied out of the file for hashing.
#[derive(Default)]
struct ProofCache {
    blocks: Vec<Option<Box<str>>>,
    total: u64,
    copied: u64,
}

impl ProofCache {
    /// Counts `len` more bytes copied out of a file of `file_len` bytes.
    /// Many references may name the same text, so the copies, not the
    /// file, are what this bounds.
    fn charge(&mut self, file_len: usize, len: usize) -> Result<()> {
        let max = (file_len as u64).saturating_mul(PROOF_COPY_RATIO);
        let copied = self.copied.saturating_add(len as u64);
        if copied > max {
            return Err(Error::Limit { what: "proof copies", max });
        }
        self.copied = copied;
        Ok(())
    }
}

/// Steps one pass over a pack has taken: a full open's walk, one self-test,
/// or one release binding. A pack whose ids crowd one probe run, or whose
/// self-test asks for that run over and over, stops at [`WORK_RATIO`] steps
/// per byte of the file instead of taking time that grows faster than it.
struct Work {
    done: u64,
    max: u64,
}

impl Work {
    fn for_file(file_len: usize) -> Work {
        Work { done: 0, max: (file_len as u64).saturating_mul(WORK_RATIO) }
    }

    /// One step plus `bytes` compared or walked.
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.done = self.done.saturating_add(bytes as u64).saturating_add(1);
        if self.done > self.max {
            return Err(Error::Limit { what: "pack work", max: self.max });
        }
        Ok(())
    }
}

/// Most cold text one call context or one proof pass may decode for `file_len`.
fn cold_raw_max(file_len: usize) -> u64 {
    (file_len as u64).saturating_mul(COLD_RAW_RATIO)
}

struct LeafIn {
    name_id: u32,
    nonce: [u8; 16],
    commitment: Hash,
    leaf: Hash,
}

fn run_selftest(pack: &Frozen) -> Result<()> {
    let (claimed, recomputed) = selftest_pair(pack)?;
    if claimed != recomputed {
        return Err(tampered("selftest"));
    }
    Ok(())
}

/// Runs the stored self-test queries and returns the digest the section
/// claims and the one the answers hash to.
fn selftest_pair(pack: &Frozen) -> Result<([u8; 32], [u8; 32])> {
    let start = pack.frame.selftest_off;
    let end = start + pack.frame.selftest_len;
    let bytes = pack.file().get(start..end).ok_or(corrupt("selftest section"))?;
    let mut reader = Reader::new(bytes);
    let version = reader.u32()?;
    if version != 1 {
        return Err(Error::Unsupported {
            found: (MAJOR, u16::try_from(version).unwrap_or(u16::MAX)),
            supported: (MAJOR, MINOR),
        });
    }
    let mut transcript = Vec::new();
    let gets = reader.u32()? as usize;
    if gets > MAX_ROWS {
        return Err(Error::Limit { what: "selftest", max: MAX_ROWS as u64 });
    }
    // One cache for every query: a block is decoded once, and the cold and
    // copy totals cover the whole self-test, repeated queries included. One
    // work count covers every lookup the same way.
    let mut cache = ProofCache::default();
    let mut work = Work::for_file(pack.file().len());
    for _ in 0..gets {
        let table = read_lp(&mut reader)?;
        let id = read_lp(&mut reader)?;
        let Some(rec) = lookup_in(pack, None, &table, &id, u32::MAX, Some(&mut work))? else {
            return Err(tampered("selftest"));
        };
        let hash = recompute_row(
            &mut ProofCx {
                file: pack.file(),
                frame: &pack.frame,
                hot: &pack.hot,
                cache: &mut cache,
            },
            rec.table,
            rec.row,
            pack.frame.has_proof,
        )?;
        transcript.push(b'G');
        transcript.extend(table.as_bytes());
        transcript.push(0);
        transcript.extend(id.as_bytes());
        transcript.push(0);
        transcript.extend(&hash.0);
    }
    let misses = reader.u32()? as usize;
    if misses > MAX_ROWS {
        return Err(Error::Limit { what: "selftest", max: MAX_ROWS as u64 });
    }
    for _ in 0..misses {
        let table = read_lp(&mut reader)?;
        let id = read_lp(&mut reader)?;
        if lookup_in(pack, None, &table, &id, u32::MAX, Some(&mut work))?.is_some() {
            return Err(tampered("selftest"));
        }
        transcript.push(b'M');
        transcript.extend(table.as_bytes());
        transcript.push(0);
        transcript.extend(id.as_bytes());
        transcript.push(0);
    }
    let bundles = reader.u32()? as usize;
    if bundles > MAX_ROWS {
        return Err(Error::Limit { what: "selftest", max: MAX_ROWS as u64 });
    }
    for _ in 0..bundles {
        let name = read_lp(&mut reader)?;
        let key = read_lp(&mut reader)?;
        let Some(bundle) = bundle_at_in(pack, None, &name, &key, Some(&mut work))? else {
            return Err(tampered("selftest"));
        };
        let len = u32::try_from(bundle.len()).map_err(|_| corrupt("selftest query"))?;
        transcript.push(b'B');
        transcript.extend(name.as_bytes());
        transcript.push(0);
        transcript.extend(key.as_bytes());
        transcript.push(0);
        transcript.extend(&len.to_le_bytes());
    }
    let expect = reader.take(32)?;
    reader.finish()?;
    let mut claimed = [0u8; 32];
    claimed.copy_from_slice(expect);
    Ok((claimed, sha256(&transcript)))
}

/// The self-test of a sealed formal pack, run on the file's own bytes.
///
/// The digest the `SELFTEST` section claims and the digest of the answers
/// the pack gives to its stored queries, in that order. A query the pack
/// cannot answer is [`Error::Tampered`] with `selftest`, a damaged section
/// is [`Error::Corrupt`]. The pack is read only to answer these queries; it
/// is not a readable pack, and the queries are not a verification.
///
/// # Errors
///
/// As above, plus the frame errors of the sections.
pub fn selftest_digests(file: &[u8], candidate: &Candidate) -> Result<(Hash, Hash)> {
    candidate.opened_from(file)?;
    let dirs = formal_dirs(candidate)?;
    let frame = frame_of(file, &dirs, candidate.generation(), candidate.root(), candidate.profile_hash())?;
    let hot = materialize_owned(file, &frame.blocks)?;
    let pack = Frozen {
        hold: Hold::Shared(Arc::from(file)),
        hash: candidate.pack_hash(),
        hot,
        frame,
    };
    let (claimed, recomputed) = selftest_pair(&pack)?;
    Ok((Hash(claimed), Hash(recomputed)))
}

/// Runs the self-test of a sealed formal pack ([`selftest_digests`]) and
/// fails when the two digests differ.
///
/// # Errors
///
/// [`Error::Tampered`] with `selftest` when they differ; the errors of
/// [`selftest_digests`].
pub fn selftest_formal(file: &[u8], candidate: &Candidate) -> Result<()> {
    let (claimed, recomputed) = selftest_digests(file, candidate)?;
    if claimed != recomputed {
        return Err(tampered("selftest"));
    }
    Ok(())
}

fn read_lp(reader: &mut Reader<'_>) -> Result<String> {
    let len = reader.u32()? as usize;
    if len > 1024 {
        return Err(corrupt("selftest query"));
    }
    let bytes = reader.take(len)?;
    let text = std::str::from_utf8(bytes).map_err(|_| corrupt("selftest query"))?;
    Ok(text.to_owned())
}

fn verify_roots(file: &[u8], frame: &Frame, hot: &[HotStr]) -> Result<()> {
    let mut cache = ProofCache::default();
    let mut pairs = Vec::new();
    for (table_index, table) in frame.tables.iter().enumerate() {
        if table.rows.is_empty() {
            continue;
        }
        let mut entries = Vec::with_capacity(table.rows.len());
        for row_index in 0..table.rows.len() {
            let hash = recompute_row(
                &mut ProofCx {
                    file,
                    frame,
                    hot,
                    cache: &mut cache,
                },
                table_index,
                row_index,
                true,
            )?;
            let id = id_text(file, &table.rows[row_index])?;
            cache.charge(file.len(), id.len())?;
            entries.push((id.as_bytes().to_vec(), hash));
        }
        let root = prolly_root(&entries)?;
        let name = name_at(file, &frame.names, table.name)?;
        cache.charge(file.len(), name.len())?;
        let name = name.to_owned();
        pairs.push((name, root));
    }
    if db_root_of(&pairs)? != frame.root {
        return Err(tampered("database root"));
    }
    Ok(())
}

fn recompute_row(cx: &mut ProofCx<'_>, table_index: usize, row_index: usize, check_proof: bool) -> Result<Hash> {
    let table = cx.frame.tables.get(table_index).ok_or(corrupt("row is missing"))?;
    let row = table.rows.get(row_index).ok_or(corrupt("row is missing"))?;
    let table_name = name_at(cx.file, &cx.frame.names, table.name)?;
    let id = id_text(cx.file, row)?;
    let masked = row.masked;
    let start = row.body_off as usize;
    let end = start.checked_add(row.body_len as usize).ok_or(corrupt("record body is outside the pack"))?;
    let body = cx.file.get(start..end).ok_or(corrupt("record body is outside the pack"))?;
    cx.cache.charge(cx.file.len(), table_name.len() + id.len() + body.len())?;
    let (table_name, id, body) = (table_name.to_owned(), id.to_owned(), body.to_vec());
    let mut reader = Reader::new(&body);
    let count = reader.u32()? as usize;
    if count > 10_000 {
        return Err(corrupt("record body"));
    }
    let mut leaves = Vec::with_capacity(count);
    for _ in 0..count {
        let name_id = reader.u32()?;
        let name = name_at(cx.file, &cx.frame.names, name_id)?;
        cx.cache.charge(cx.file.len(), name.len())?;
        let name = name.to_owned();
        if masked {
            let bytes = reader.take(32)?;
            let mut commitment = [0u8; 32];
            commitment.copy_from_slice(bytes);
            let commitment = Hash(commitment);
            let leaf = field_leaf_of(&name, &commitment);
            leaves.push(LeafIn {
                name_id,
                nonce: [0; 16],
                commitment,
                leaf,
            });
        } else {
            let nonce_bytes = reader.take(16)?;
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(nonce_bytes);
            let (value, _) = read_value(&mut reader, 0)?;
            let encoded = ce::encode(&raw_to_ce(cx, value, 0)?).map_err(|_| corrupt("field value"))?;
            let commitment = vcommit_of(&nonce, &encoded);
            let leaf = field_leaf_of(&name, &commitment);
            leaves.push(LeafIn {
                name_id,
                nonce,
                commitment,
                leaf,
            });
        }
    }
    reader.finish()?;
    let hash_leaves: Vec<Hash> = leaves.iter().map(|leaf| leaf.leaf).collect();
    let hash = record_hash_of(&table_name, &id, &hash_leaves);
    if check_proof {
        check_proof_row(cx, table_index, row_index, masked, &leaves, hash)?;
    }
    Ok(hash)
}

fn check_proof_row(
    cx: &ProofCx<'_>,
    table_index: usize,
    row_index: usize,
    masked: bool,
    leaves: &[LeafIn],
    hash: Hash,
) -> Result<()> {
    let index = global_row(cx.frame, table_index, row_index);
    let proof = proof_slice(cx.file, &cx.frame.proof, index)?;
    let mut reader = Reader::new(proof);
    let stored = reader.take(32)?;
    let n = reader.u32()? as usize;
    if n > 10_000 {
        return Err(corrupt("proof record is truncated"));
    }
    if masked {
        let mut proof_fields = Vec::with_capacity(n);
        for _ in 0..n {
            let kind = reader.u8()?;
            let _pad = reader.take(3)?;
            let name_id = reader.u32()?;
            if kind != 1 {
                return Err(corrupt("proof field kind"));
            }
            let bytes = reader.take(32)?;
            let mut commitment = [0u8; 32];
            commitment.copy_from_slice(bytes);
            proof_fields.push((name_id, Hash(commitment)));
        }
        reader.finish()?;
        let mut at = 0usize;
        for leaf in leaves {
            while at < proof_fields.len() && proof_fields[at].0 != leaf.name_id {
                at += 1;
            }
            let Some(found) = proof_fields.get(at) else {
                return Err(corrupt("proof field"));
            };
            if found.1 != leaf.commitment {
                return Err(tampered("proof field"));
            }
            at += 1;
        }
    } else {
        let mut kept = 0usize;
        for _ in 0..n {
            let kind = reader.u8()?;
            let _pad = reader.take(3)?;
            let name_id = reader.u32()?;
            if kind == 0 {
                let nonce = reader.take(16)?;
                let leaf = leaves.get(kept).ok_or(corrupt("proof kept field"))?;
                if leaf.name_id != name_id || leaf.nonce.as_slice() != nonce {
                    return Err(corrupt("proof kept field"));
                }
                kept += 1;
            } else if kind == 1 {
                let _commitment = reader.take(32)?;
            } else {
                return Err(corrupt("proof field kind"));
            }
        }
        reader.finish()?;
        if kept != leaves.len() {
            return Err(corrupt("proof kept field"));
        }
    }
    if stored != hash.0.as_slice() {
        return Err(tampered("record hash"));
    }
    Ok(())
}

/// Table-major index of a row: one addition, so a pack of many empty tables
/// before its rows does not make each row's lookup walk them.
fn global_row(frame: &Frame, table: usize, row: usize) -> usize {
    frame.tables[table].first + row
}

fn name_at<'a>(file: &'a [u8], names: &[NameSpan], id: u32) -> Result<&'a str> {
    let span = names.get(id as usize).ok_or(corrupt("field name is missing"))?;
    let start = span.off as usize;
    let end = start.checked_add(span.len as usize).ok_or(corrupt("name is outside the pack"))?;
    let bytes = file.get(start..end).ok_or(corrupt("name is outside the pack"))?;
    std::str::from_utf8(bytes).map_err(|_| corrupt("name is not utf-8"))
}

fn raw_to_ce(cx: &mut ProofCx<'_>, value: RawValue<'_>, depth: usize) -> Result<ce::Value> {
    if depth > MAX_DEPTH {
        return Err(corrupt("value is nested too deeply"));
    }
    Ok(match value {
        RawValue::Null => ce::Value::Null,
        RawValue::Bool(bit) => ce::Value::Bool(bit),
        RawValue::Int(number) => ce::Value::Int(number),
        RawValue::Num(at) => ce::Value::Num(string_at(cx, at)?),
        RawValue::Str(at) => ce::Value::Str(string_at(cx, at)?),
        RawValue::Ref(at) => ce::Value::Ref(string_at(cx, at)?),
        RawValue::Bytes(bytes) => {
            cx.cache.charge(cx.file.len(), bytes.len())?;
            ce::Value::Bytes(bytes.to_vec())
        }
        RawValue::List { count, body } => {
            let mut reader = Reader::new(body);
            let items = ce_list(cx, &mut reader, count, depth)?;
            reader.finish()?;
            items
        }
        RawValue::Map { count, body } => {
            let mut reader = Reader::new(body);
            let pairs = ce_map(cx, &mut reader, count, depth)?;
            reader.finish()?;
            pairs
        }
    })
}

/// The elements of a list of `count` values at `depth`, read in one pass.
/// Each element is charged as the value it becomes, not the byte it takes
/// in the file: a list of a million one-byte nulls is a million values.
fn ce_list(cx: &mut ProofCx<'_>, reader: &mut Reader<'_>, count: u32, depth: usize) -> Result<ce::Value> {
    let count = count as usize;
    cx.cache.charge(cx.file.len(), count.saturating_mul(std::mem::size_of::<ce::Value>()))?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(ce_value(cx, reader, depth + 1)?);
    }
    Ok(ce::Value::List(items))
}

/// The pairs of a map of `count` entries at `depth`, read in one pass.
fn ce_map(cx: &mut ProofCx<'_>, reader: &mut Reader<'_>, count: u32, depth: usize) -> Result<ce::Value> {
    let count = count as usize;
    cx.cache.charge(cx.file.len(), count.saturating_mul(std::mem::size_of::<(String, ce::Value)>()))?;
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let name_id = reader.u32()?;
        let name = name_at(cx.file, &cx.frame.names, name_id)?;
        cx.cache.charge(cx.file.len(), name.len())?;
        let name = name.to_owned();
        pairs.push((name, ce_value(cx, reader, depth + 1)?));
    }
    Ok(ce::Value::Map(pairs))
}

/// One value read and converted in the same pass ([`read_value`]'s rules).
fn ce_value(cx: &mut ProofCx<'_>, reader: &mut Reader<'_>, depth: usize) -> Result<ce::Value> {
    if depth > MAX_DEPTH {
        return Err(corrupt("value is nested too deeply"));
    }
    match reader.u8()? {
        V_LIST => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("list length"));
            }
            ce_list(cx, reader, count, depth)
        }
        V_MAP => {
            let count = reader.u32()?;
            if count as usize > reader.rest() {
                return Err(corrupt("map length"));
            }
            ce_map(cx, reader, count, depth)
        }
        _ => {
            // A scalar: step back over the tag and read it the usual way.
            reader.at -= 1;
            let (value, _) = read_value(reader, depth)?;
            raw_to_ce(cx, value, depth)
        }
    }
}

fn string_at(cx: &mut ProofCx<'_>, at: StrAt) -> Result<String> {
    cx.cache.charge(cx.file.len(), at.len as usize)?;
    let index = at.block as usize;
    let block = *cx
        .frame
        .blocks
        .get(index)
        .ok_or(corrupt("string reference block"))?;
    let kind = match cx.hot.get(index) {
        Some(HotStr::Static(_)) => 0u8,
        Some(HotStr::Owned(_)) => 1,
        Some(HotStr::Cold) => 2,
        None => return Err(corrupt("string reference block")),
    };
    if kind == 0 {
        let HotStr::Static(text) = cx.hot[index] else {
            return Err(corrupt("string reference block"));
        };
        return Ok(piece(text, at.off, at.len)?.to_owned());
    }
    if kind == 1 {
        let HotStr::Owned(text) = &cx.hot[index] else {
            return Err(corrupt("string reference block"));
        };
        return Ok(piece(text, at.off, at.len)?.to_owned());
    }
    if cx.cache.blocks.len() != cx.frame.blocks.len() {
        let count = cx.frame.blocks.len();
        cx.cache.blocks.resize_with(count, || None);
    }
    if cx.cache.blocks[index].is_none() {
        let max = cold_raw_max(cx.file.len());
        let total = cx.cache.total.saturating_add(u64::from(block.raw_len));
        if total > max {
            return Err(Error::Limit { what: "cold string blocks", max });
        }
        cx.cache.blocks[index] = Some(decode_block(cx.file, &block)?);
        cx.cache.total = total;
    }
    let text = cx.cache.blocks[index].as_deref().ok_or(corrupt("string block"))?;
    Ok(piece(text, at.off, at.len)?.to_owned())
}

fn domain_digest(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Hash(hasher.finalize())
}

fn leb(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(2);
    varint::encode_u64(n as u64, &mut out);
    out
}

fn vcommit_of(nonce: &[u8], encoded: &[u8]) -> Hash {
    domain_digest(&[b"cretula/v1/vcommit\0", nonce, encoded])
}

fn field_leaf_of(name: &str, commit: &Hash) -> Hash {
    let len = leb(name.len());
    domain_digest(&[b"cretula/v1/field\0", &len, name.as_bytes(), &commit.0])
}

fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => Hash::ZERO,
        [one] => *one,
        _ => {
            let mut k = 1usize;
            while k * 2 < leaves.len() {
                k *= 2;
            }
            let (left, right) = leaves.split_at(k);
            let left = merkle_root(left);
            let right = merkle_root(right);
            domain_digest(&[b"cretula/v1/merkle\0", &left.0, &right.0])
        }
    }
}

fn record_hash_of(table: &str, id: &str, leaves: &[Hash]) -> Hash {
    let count = leb(leaves.len());
    let root = merkle_root(leaves);
    domain_digest(&[
        b"cretula/v1/record\0",
        table.as_bytes(),
        &[0],
        id.as_bytes(),
        &[0],
        &count,
        &root.0,
    ])
}

fn node_hash_of(node: &[u8]) -> Hash {
    domain_digest(&[b"cretula/v1/node\0", node])
}

fn key_level(key: &[u8]) -> u8 {
    let hash = domain_digest(&[b"cretula/v1/level\0", key]);
    let mut zeros = 0u32;
    for byte in hash.0 {
        if byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.leading_zeros();
            break;
        }
    }
    u8::try_from(zeros / 5).unwrap_or(u8::MAX)
}

fn db_root_of(tables: &[(String, Hash)]) -> Result<Hash> {
    let empty = node_hash_of(&[0]);
    let mut order: Vec<usize> = (0..tables.len()).collect();
    order.sort_unstable_by(|&left, &right| tables[left].0.as_bytes().cmp(tables[right].0.as_bytes()));
    let mut out = Vec::new();
    let mut prev: Option<&str> = None;
    for index in order {
        let (name, root) = &tables[index];
        if name.is_empty() || name.len() > 128 || name.as_bytes().contains(&0) {
            return Err(corrupt("table name"));
        }
        if prev == Some(name.as_str()) {
            return Err(corrupt("table name appears twice"));
        }
        prev = Some(name.as_str());
        if *root == empty {
            continue;
        }
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&root.0);
    }
    Ok(domain_digest(&[b"cretula/v1/db\0", &out]))
}

const PROLLY_FANOUT: usize = 512;

struct Pend {
    key: Vec<u8>,
    hash: Hash,
    level: u8,
}

struct Made {
    hash: Hash,
    entries: Vec<(Vec<u8>, Hash)>,
}

struct FreshTree {
    pending: Vec<Vec<Pend>>,
    made: Vec<u32>,
    last: Vec<Hash>,
    nodes: Vec<Made>,
}

fn prolly_root(entries: &[(Vec<u8>, Hash)]) -> Result<Hash> {
    let mut tree = FreshTree {
        pending: Vec::new(),
        made: Vec::new(),
        last: Vec::new(),
        nodes: Vec::new(),
    };
    let mut prev: Option<&[u8]> = None;
    for (key, hash) in entries {
        if key.is_empty() || key.len() > 1024 {
            return Err(corrupt("record id length"));
        }
        if prev.is_some_and(|have| have >= key.as_slice()) {
            return Err(corrupt("record id order"));
        }
        prev = Some(key.as_slice());
        tree.push(0, key.clone(), *hash, key_level(key));
    }
    tree.finish()
}

impl FreshTree {
    fn grow(&mut self, height: usize) {
        while self.pending.len() <= height {
            self.pending.push(Vec::new());
            self.made.push(0);
            self.last.push(Hash::ZERO);
        }
    }

    fn push(&mut self, height: usize, key: Vec<u8>, hash: Hash, level: u8) {
        self.grow(height);
        self.pending[height].push(Pend { key, hash, level });
        if usize::from(level) > height || self.pending[height].len() >= PROLLY_FANOUT {
            self.cut(height);
        }
    }

    fn cut(&mut self, height: usize) {
        let entries = std::mem::take(&mut self.pending[height]);
        let Some(last) = entries.last() else {
            return;
        };
        let last_key = last.key.clone();
        let last_level = last.level;
        let stored: Vec<(Vec<u8>, Hash)> = entries.into_iter().map(|entry| (entry.key, entry.hash)).collect();
        let bytes = encode_node(u8::try_from(height).unwrap_or(u8::MAX), &stored);
        let hash = node_hash_of(&bytes);
        self.nodes.push(Made { hash, entries: stored });
        self.emit(height, last_key, hash, last_level);
    }

    fn emit(&mut self, height: usize, key: Vec<u8>, hash: Hash, level: u8) {
        self.grow(height);
        self.made[height] += 1;
        self.last[height] = hash;
        self.push(height + 1, key, hash, level);
    }

    fn finish(mut self) -> Result<Hash> {
        let mut height = 0usize;
        loop {
            self.grow(height);
            if !self.pending[height].is_empty() {
                self.cut(height);
            }
            if self.made[height] <= 1 {
                break;
            }
            height += 1;
            if height > 64 {
                return Err(corrupt("prolly height"));
            }
        }
        if self.made[height] == 0 {
            return Ok(node_hash_of(&[0]));
        }
        let mut root = self.last[height];
        while height > 0 {
            let Some(node) = self.nodes.iter().rev().find(|node| node.hash == root) else {
                return Err(corrupt("prolly node is missing"));
            };
            match node.entries.as_slice() {
                [(_, only)] => {
                    root = *only;
                    height -= 1;
                }
                _ => break,
            }
        }
        Ok(root)
    }
}

fn encode_node(height: u8, entries: &[(Vec<u8>, Hash)]) -> Vec<u8> {
    let mut out = vec![height];
    let mut prev: &[u8] = &[];
    for (key, hash) in entries {
        let shared = prev.iter().zip(key.iter()).take_while(|(left, right)| left == right).count();
        varint::encode_u64(shared as u64, &mut out);
        varint::encode_u64((key.len() - shared) as u64, &mut out);
        out.extend_from_slice(&key[shared..]);
        out.extend_from_slice(&hash.0);
        prev = key.as_slice();
    }
    out
}

/// One section a [`Candidate`] retained. Payloads are not exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionView {
    /// Directory kind.
    pub kind: u16,
    /// File offset of the payload.
    pub offset: u64,
    /// Payload length.
    pub length: u64,
    /// Directory required bit.
    pub required: bool,
}

/// A formal pack whose frame, checksums, and seal encodings checked.
///
/// There is no table, record, or proof query on this type. Reading the pack
/// waits until a later verify step accepts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    minor: u16,
    flags: u32,
    generation: u64,
    root: Hash,
    profile: Hash,
    pack_hash: Hash,
    body_len: u32,
    trailer_len: u32,
    sections: Vec<SectionView>,
    release_seal: Vec<u8>,
    snapshot_seal: Vec<u8>,
}

impl Candidate {
    /// Checks the 1.1 frame. The hash of `body` is computed once.
    ///
    /// # Errors
    ///
    /// See [`Frozen::open_candidate`].
    pub fn open(file: &[u8]) -> Result<Self> {
        let head = formal_head(file)?;
        let entries = formal_directory(file, &head)?;
        let trailer = formal_trailer(file, &head)?;
        let pack_hash = formal_hash(file, head.body_len)?;
        formal_contents(file, &head, &entries, &trailer)?;
        Ok(Self {
            minor: FORMAL_MINOR,
            flags: FORMAL_FLAGS,
            generation: head.generation,
            root: Hash(head.root),
            profile: Hash(head.profile),
            pack_hash,
            body_len: u32::try_from(head.body_len).unwrap_or(u32::MAX),
            trailer_len: trailer.total_len,
            sections: entries
                .iter()
                .map(|entry| SectionView {
                    kind: entry.kind,
                    offset: entry.off as u64,
                    length: entry.len as u64,
                    required: entry.flags & DIR_REQUIRED != 0,
                })
                .collect(),
            release_seal: file[trailer.release].to_vec(),
            snapshot_seal: file[trailer.snapshot].to_vec(),
        })
    }

    /// Formal minor. This entry only returns 1.
    #[must_use]
    pub fn minor(&self) -> u16 {
        self.minor
    }

    /// Header flags. This entry only returns 3.
    #[must_use]
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Header generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Header root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root
    }

    /// Header profile hash.
    #[must_use]
    pub fn profile_hash(&self) -> Hash {
        self.profile
    }

    /// SHA-256 of `body`, not of the copy that follows it.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.pack_hash
    }

    /// `body_len` from offset 92.
    #[must_use]
    pub fn body_len(&self) -> u32 {
        self.body_len
    }

    /// Trailer `total_len`, including its header and checksum.
    #[must_use]
    pub fn trailer_len(&self) -> u32 {
        self.trailer_len
    }

    /// `file` is the one this candidate was opened from: its length and its
    /// stored hash copy are the candidate's. The entries that take the file
    /// and the candidate apart check this first, so bytes of another length
    /// are an error, never an out-of-range slice.
    fn opened_from(&self, file: &[u8]) -> Result<()> {
        let body = self.body_len as usize;
        let total = body.checked_add(TRAILER).and_then(|end| end.checked_add(self.trailer_len as usize));
        if total != Some(file.len()) || file.get(body..body + TRAILER) != Some(self.pack_hash.0.as_slice()) {
            return Err(Error::invalid("the file is not the one this candidate was opened from"));
        }
        Ok(())
    }

    /// Scope of trailer kind 1. This entry only returns `release`.
    #[must_use]
    pub fn release_scope(&self) -> &'static str {
        "release"
    }

    /// Scope of trailer kind 2. This entry only returns `snapshot`.
    #[must_use]
    pub fn snapshot_scope(&self) -> &'static str {
        "snapshot"
    }

    /// Canonical Release seal bytes from the trailer. Same bytes as in `VTB1`.
    #[must_use]
    pub fn release_seal(&self) -> &[u8] {
        &self.release_seal
    }

    /// Canonical Snapshot seal bytes from the trailer.
    #[must_use]
    pub fn snapshot_seal(&self) -> &[u8] {
        &self.snapshot_seal
    }

    /// Directory entries in file order, including an unknown optional section.
    #[must_use]
    pub fn sections(&self) -> &[SectionView] {
        &self.sections
    }
}

/// A formal pack whose profile, skeleton, and delivered rows were checked
/// against the caller's release profile.
///
/// `REQM` is what the file stored. It is not the claim. [`bind_release`]
/// compares it with the caller's profile and then uses the caller's profile
/// for the slice.
#[cfg(feature = "frozen")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRelease {
    /// Profile decoded from `REQM`.
    pub reported: crate::frozen_profile::ReleaseProfile,
    /// Skeleton decoded from `SLCW`.
    pub skeleton: crate::frozen_profile::Skeleton,
    /// Slice rebuilt from the skeleton plus `RECS` and `PROOF`.
    pub slice: crate::proof::Slice,
    /// Verified view of `slice`.
    pub contents: crate::proof::SliceContents,
}

/// Decodes `REQM` and `SLCW` after [`Candidate::open`], rebuilds the slice
/// from `RECS` and `PROOF`, and checks it against `trusted`.
///
/// `Candidate::open` leaves those two sections opaque. This function does
/// not run `SELFTEST` and does not turn the candidate into a verified pack.
/// The claim is `trusted`, never the profile stored in the file. A level
/// header root is the database-object hash, not the state hash. `Level(0)`
/// stays a level.
///
/// The `SLCW` length is checked against [`crate::frozen_profile::SLCW_MAX`]
/// before the skeleton is decoded. That cap is a fixture, not a
/// shipping limit.
///
/// # Errors
///
/// [`Error::Limit`] when `SLCW` is over the fixture cap, `REQM` is over
/// `REQM_MAX`, or rebuilding the rows would decode or copy more than a
/// fixed multiple of the file.
/// [`Error::Invalid`] when the caller's profile, a column, a cut, or a kept
/// row does not match the file.
/// [`Error::Tampered`] when a nonce, a hash, a profile, or the cross-partition
/// index does not match.
/// [`Error::Corrupt`] when a required section or a record body is not the pack layout.
#[cfg(feature = "frozen")]
pub fn bind_release(file: &[u8], candidate: &Candidate, trusted: &crate::frozen_profile::ReleaseProfile) -> Result<BoundRelease> {
    candidate.opened_from(file)?;
    crate::frozen_profile::accept_formal_minor(crate::frozen_profile::FORMAL_MAJOR, candidate.minor())?;
    let slcw_len = payload_len(candidate, SEC_SLCW)?;
    if slcw_len > crate::frozen_profile::SLCW_MAX {
        return Err(Error::Limit { what: "slcw", max: crate::frozen_profile::SLCW_MAX });
    }
    if payload_len(candidate, SEC_REQM)? > REQM_MAX {
        return Err(Error::Limit { what: "reqm", max: REQM_MAX });
    }
    let reported = crate::frozen_profile::ReleaseProfile::from_ce(section_bytes(file, candidate, SEC_REQM)?)?;
    if reported.profile_hash()? != candidate.profile_hash() {
        return Err(tampered("profile hash"));
    }
    crate::frozen_profile::same_release(trusted, &reported)?;
    let skeleton = crate::frozen_profile::Skeleton::decode(section_bytes(file, candidate, SEC_SLCW)?)?;
    let mut rows = packed_rows(file, candidate)?;
    rows.sort_by(|left, right| (left.table.as_bytes(), left.id.as_bytes()).cmp(&(right.table.as_bytes(), right.id.as_bytes())));
    let slice = crate::frozen_profile::reconstruct(trusted, &skeleton, &rows)?;
    let contents = crate::proof::verify_slice(&slice, &slice.root)?;
    let object = crate::proof::rebuilt_object(&contents)?;
    if object == Hash::ZERO {
        return Err(Error::invalid("level root must not be zero"));
    }
    if object != candidate.root() {
        return Err(tampered("header root"));
    }
    // Level(0) is a level of the state. The claim keeps it as Level(0).
    crate::proof::check_slice_claim(&contents, &trusted.slice_claim())?;
    let parts = delivered_parts(&rows)?;
    let delivered: Vec<crate::proof::Delivered<'_>> = rows
        .iter()
        .zip(&parts)
        .map(|(row, fields)| crate::proof::Delivered { table: row.table.as_str(), id: row.id.as_str(), fields })
        .collect();
    crate::proof::check_delivered(&contents, &delivered)?;
    Ok(BoundRelease { reported, skeleton, slice, contents })
}

#[cfg(feature = "frozen")]
fn payload_len(candidate: &Candidate, kind: u16) -> Result<u64> {
    candidate
        .sections()
        .iter()
        .find(|section| section.kind == kind)
        .map(|section| section.length)
        .ok_or(corrupt("required section is missing"))
}

#[cfg(feature = "frozen")]
fn section_bytes<'a>(file: &'a [u8], candidate: &Candidate, kind: u16) -> Result<&'a [u8]> {
    let section = candidate
        .sections()
        .iter()
        .find(|section| section.kind == kind)
        .ok_or(corrupt("required section is missing"))?;
    let off = usize::try_from(section.offset).map_err(|_| corrupt("section offset"))?;
    let len = usize::try_from(section.length).map_err(|_| corrupt("section length"))?;
    let end = off.checked_add(len).ok_or(corrupt("section length"))?;
    if end > candidate.body_len() as usize || end > file.len() {
        return Err(corrupt("section is outside the pack"));
    }
    Ok(&file[off..end])
}

fn formal_dirs(candidate: &Candidate) -> Result<Vec<DirEntry>> {
    let mut dirs = Vec::new();
    for section in candidate.sections() {
        let off = usize::try_from(section.offset).map_err(|_| corrupt("section offset"))?;
        let len = usize::try_from(section.length).map_err(|_| corrupt("section length"))?;
        dirs.push(DirEntry { kind: section.kind, off, len });
    }
    Ok(dirs)
}

#[cfg(feature = "frozen")]
fn packed_rows(file: &[u8], candidate: &Candidate) -> Result<Vec<crate::frozen_profile::PackedRow>> {
    let dirs = formal_dirs(candidate)?;
    let names = parse_names(file, section(&dirs, SEC_NAME)?)?;
    let parts = parse_parts(file, section(&dirs, SEC_PART)?)?;
    let blocks = parse_blocks(file, section(&dirs, SEC_STRB)?)?;
    let tables = parse_tables(file, section(&dirs, SEC_RECS)?, &names)?;
    let tables = parse_hash(file, section(&dirs, SEC_HIDX)?, tables)?;
    names_are_utf8(file, &names)?;
    probe_identity(file, &tables)?;
    let total_rows: usize = tables.iter().map(|table| table.rows.len()).sum();
    let proof = parse_proof_index(file, section(&dirs, SEC_PROOF)?, total_rows)?;
    let frame = Frame {
        generation: candidate.generation(),
        root: candidate.root(),
        profile: candidate.profile_hash(),
        names,
        parts,
        blocks,
        tables,
        table_order: Vec::new(),
        bundles: Vec::new(),
        letters: Vec::new(),
        pools: Vec::new(),
        tries: Vec::new(),
        groups: Vec::new(),
        proof,
        has_proof: true,
        selftest_off: 0,
        selftest_len: 0,
    };
    let hot = materialize_owned(file, &frame.blocks)?;
    let mut cache = ProofCache::default();
    let mut cx = ProofCx { file, frame: &frame, hot: &hot, cache: &mut cache };
    let mut rows = Vec::new();
    for table_index in 0..cx.frame.tables.len() {
        let table_name = name_at(cx.file, &cx.frame.names, cx.frame.tables[table_index].name)?;
        cx.cache.charge(cx.file.len(), table_name.len())?;
        let table_name = table_name.to_owned();
        let row_count = cx.frame.tables[table_index].rows.len();
        for row_index in 0..row_count {
            rows.push(packed_row(&mut cx, table_index, row_index, &table_name)?);
        }
    }
    Ok(rows)
}

#[cfg(feature = "frozen")]
fn probe_identity(file: &[u8], tables: &[TableRec]) -> Result<()> {
    let mut work = Work::for_file(file.len());
    for table in tables {
        for (row_index, row) in table.rows.iter().enumerate() {
            let id = id_text(file, row)?.as_bytes();
            if !probe_finds(&table.slots, &table.rows, file, id, row_index, &mut work)? {
                return Err(tampered("cross-partition index"));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "frozen")]
struct BodyField {
    name_id: u32,
    nonce: [u8; 16],
    ce: Vec<u8>,
    commitment: Hash,
}

#[cfg(feature = "frozen")]
fn packed_row(cx: &mut ProofCx<'_>, table_index: usize, row_index: usize, table_name: &str) -> Result<crate::frozen_profile::PackedRow> {
    // Every row keeps its own copy of the table name.
    cx.cache.charge(cx.file.len(), table_name.len())?;
    let (id, masked, body) = {
        let row = &cx.frame.tables[table_index].rows[row_index];
        let id = id_text(cx.file, row)?;
        let start = row.body_off as usize;
        let end = start.checked_add(row.body_len as usize).ok_or(corrupt("record body is outside the pack"))?;
        let body = cx.file.get(start..end).ok_or(corrupt("record body is outside the pack"))?;
        cx.cache.charge(cx.file.len(), id.len() + body.len())?;
        (id.to_owned(), row.masked, body.to_vec())
    };
    let mut body_fields = body_fields(cx, &body, masked)?;
    let index = global_row(cx.frame, table_index, row_index);
    let proof = proof_slice(cx.file, &cx.frame.proof, index)?;
    cx.cache.charge(cx.file.len(), proof.len())?;
    let proof = proof.to_vec();
    let mut reader = Reader::new(&proof);
    let _stored = reader.take(32)?;
    let count = reader.u32()? as usize;
    if count > 10_000 {
        return Err(corrupt("proof record is truncated"));
    }
    let mut fields = Vec::with_capacity(count);
    let mut body_at = 0usize;
    for _ in 0..count {
        let kind = reader.u8()?;
        let _pad = reader.take(3)?;
        let name_id = reader.u32()?;
        let name = name_at(cx.file, &cx.frame.names, name_id)?;
        cx.cache.charge(cx.file.len(), name.len())?;
        let name = name.to_owned();
        if kind == 0 {
            if masked {
                return Err(corrupt("proof field kind"));
            }
            let nonce_bytes = reader.take(16)?;
            let mut proof_nonce = [0u8; 16];
            proof_nonce.copy_from_slice(nonce_bytes);
            let body = body_fields.get_mut(body_at).ok_or(corrupt("proof kept field"))?;
            if body.name_id != name_id {
                return Err(corrupt("proof kept field"));
            }
            if body.nonce != proof_nonce {
                return Err(tampered("nonce"));
            }
            // The value was charged when it was read; move it, do not copy it.
            let ce = std::mem::take(&mut body.ce);
            let commitment = vcommit_of(&proof_nonce, &ce);
            fields.push(crate::frozen_profile::PackedField {
                name,
                nonce: proof_nonce,
                commitment,
                value_ce: Some(ce),
            });
            body_at += 1;
        } else if kind == 1 {
            let bytes = reader.take(32)?;
            let mut commitment = [0u8; 32];
            commitment.copy_from_slice(bytes);
            if masked {
                let body = body_fields.get(body_at).ok_or(corrupt("proof field"))?;
                if body.name_id != name_id || body.commitment != Hash(commitment) {
                    return Err(tampered("proof field"));
                }
                body_at += 1;
            }
            fields.push(crate::frozen_profile::PackedField {
                name,
                nonce: [0; 16],
                commitment: Hash(commitment),
                value_ce: None,
            });
        } else {
            return Err(corrupt("proof field kind"));
        }
    }
    reader.finish()?;
    if body_at != body_fields.len() {
        return Err(Error::invalid("RECS has a field the proof omits"));
    }
    Ok(crate::frozen_profile::PackedRow {
        table: table_name.to_owned(),
        id,
        masked,
        held: false,
        fields,
    })
}

#[cfg(feature = "frozen")]
fn body_fields(cx: &mut ProofCx<'_>, body: &[u8], masked: bool) -> Result<Vec<BodyField>> {
    let mut reader = Reader::new(body);
    let count = reader.u32()? as usize;
    if count > 10_000 {
        return Err(corrupt("record body"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_id = reader.u32()?;
        if masked {
            let bytes = reader.take(32)?;
            let mut commitment = [0u8; 32];
            commitment.copy_from_slice(bytes);
            out.push(BodyField { name_id, nonce: [0; 16], ce: Vec::new(), commitment: Hash(commitment) });
        } else {
            let nonce_bytes = reader.take(16)?;
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(nonce_bytes);
            let (value, _) = read_value(&mut reader, 0)?;
            let encoded = ce::encode(&raw_to_ce(cx, value, 0)?).map_err(|_| corrupt("field value"))?;
            out.push(BodyField { name_id, nonce, ce: encoded, commitment: Hash::ZERO });
        }
    }
    reader.finish()?;
    Ok(out)
}

#[cfg(feature = "frozen")]
fn delivered_parts(rows: &[crate::frozen_profile::PackedRow]) -> Result<Vec<Vec<crate::proof::FieldPart>>> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = Vec::with_capacity(row.fields.len());
        for field in &row.fields {
            fields.push(crate::proof::part_from_recs(&crate::proof::RecsDelivery {
                name: &field.name,
                nonce: &field.nonce,
                commitment: &field.commitment,
                recs_ce: field.value_ce.as_deref(),
            })?);
        }
        out.push(fields);
    }
    Ok(out)
}

struct FormalHead {
    generation: u64,
    root: [u8; 32],
    profile: [u8; 32],
    body_len: usize,
    dir_end: usize,
}

struct FormalEntry {
    kind: u16,
    flags: u16,
    off: usize,
    len: usize,
    crc: u32,
}

struct FormalTrailer {
    at: usize,
    total_len: u32,
    release: std::ops::Range<usize>,
    snapshot: std::ops::Range<usize>,
}

fn formal_head(file: &[u8]) -> Result<FormalHead> {
    if file.len() < HEADER_LEN {
        return Err(corrupt("pack is truncated"));
    }
    if &file[..4] != MAGIC {
        return Err(corrupt("pack magic"));
    }
    let major = read_u16(file, 4)?;
    let minor = read_u16(file, 6)?;
    if major != MAJOR || minor != FORMAL_MINOR {
        return Err(Error::Unsupported {
            found: (major, minor),
            supported: (MAJOR, FORMAL_MINOR),
        });
    }
    if crc32c(&file[..88]) != read_u32_at(file, 88)? {
        return Err(corrupt("header checksum"));
    }
    let flags = read_u32_at(file, 8)?;
    if flags != FORMAL_FLAGS {
        return Err(Error::Unsupported {
            found: (u16::try_from(flags).unwrap_or(u16::MAX), minor),
            supported: (FORMAL_FLAGS as u16, FORMAL_MINOR),
        });
    }
    let generation = read_u64_at(file, 12)?;
    if generation == SHADOW_GENERATION {
        return Err(Error::Unsupported {
            found: (0x5348, 0x4F57),
            supported: (MAJOR, FORMAL_MINOR),
        });
    }
    let body_len = read_u32_at(file, 92)? as u64;
    if body_len > BODY_MAX {
        return Err(Error::Limit { what: "pack body", max: BODY_MAX });
    }
    let section_count = read_u32_at(file, 84)? as usize;
    if section_count > MAX_SECTIONS {
        return Err(Error::Limit {
            what: "pack sections",
            max: MAX_SECTIONS as u64,
        });
    }
    let dir_bytes = section_count.checked_mul(DIR_ENTRY).ok_or(corrupt("section directory is truncated"))?;
    let dir_end = HEADER_LEN.checked_add(dir_bytes).ok_or(corrupt("section directory is truncated"))?;
    if body_len < dir_end as u64 || file.len() < dir_end {
        return Err(corrupt("pack is truncated"));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&file[20..52]);
    let mut profile = [0u8; 32];
    profile.copy_from_slice(&file[52..84]);
    Ok(FormalHead {
        generation,
        root,
        profile,
        body_len: body_len as usize,
        dir_end,
    })
}

fn formal_directory(file: &[u8], head: &FormalHead) -> Result<Vec<FormalEntry>> {
    let section_count = (head.dir_end - HEADER_LEN) / DIR_ENTRY;
    let mut entries = Vec::with_capacity(section_count);
    let mut cursor = head.dir_end;
    let mut prev: Option<u16> = None;
    for index in 0..section_count {
        let at = HEADER_LEN + index * DIR_ENTRY;
        let kind = read_u16(file, at)?;
        let flags = read_u16(file, at + 2)?;
        let reserved_a = read_u32_at(file, at + 4)?;
        let off = usize::try_from(read_u64_at(file, at + 8)?).map_err(|_| corrupt("section offset"))?;
        let len = usize::try_from(read_u64_at(file, at + 16)?).map_err(|_| corrupt("section length"))?;
        let crc = read_u32_at(file, at + 24)?;
        let reserved_b = read_u32_at(file, at + 28)?;
        let end = off.checked_add(len).ok_or(corrupt("section length"))?;
        if prev.is_some_and(|prev| kind <= prev) {
            return Err(corrupt("section order"));
        }
        prev = Some(kind);
        if off != cursor {
            return Err(corrupt("section gap"));
        }
        if end > head.body_len {
            return Err(corrupt("section is outside the pack"));
        }
        if flags & !DIR_REQUIRED != 0 {
            return Err(corrupt("section flag"));
        }
        if reserved_a != 0 || reserved_b != 0 {
            return Err(corrupt("section reserved"));
        }
        if !formal_known(kind) && flags & DIR_REQUIRED != 0 {
            return Err(Error::Unsupported {
                found: (kind, 0),
                supported: (MAJOR, FORMAL_MINOR),
            });
        }
        if formal_known(kind) && flags & DIR_REQUIRED == 0 {
            return Err(corrupt("section flag"));
        }
        cursor = end;
        entries.push(FormalEntry { kind, flags, off, len, crc });
    }
    if cursor != head.body_len {
        return Err(corrupt("body length"));
    }
    for kind in FORMAL_REQUIRED {
        if !entries.iter().any(|entry| entry.kind == kind) {
            return Err(Error::Unsupported {
                found: (0, kind),
                supported: (MAJOR, FORMAL_MINOR),
            });
        }
    }
    Ok(entries)
}

fn formal_known(kind: u16) -> bool {
    (SEC_NAME..=SEC_REQM).contains(&kind)
}

fn formal_trailer(file: &[u8], head: &FormalHead) -> Result<FormalTrailer> {
    let hash_at = head.body_len;
    let at = hash_at.checked_add(TRAILER).ok_or(corrupt("pack is truncated"))?;
    if file.len() < at.checked_add(VTRL_HEAD).ok_or(corrupt("pack is truncated"))? {
        return Err(corrupt("pack is truncated"));
    }
    if &file[at..at + 4] != VTRL_MAGIC {
        return Err(tampered("trailer magic"));
    }
    if read_u16(file, at + 4)? != VTRL_VERSION {
        return Err(tampered("trailer version"));
    }
    if read_u16(file, at + 6)? != VTRL_COUNT {
        return Err(tampered("trailer count"));
    }
    let total_len = read_u32_at(file, at + 8)?;
    if u64::from(total_len) > TRAILER_MAX {
        return Err(Error::Limit {
            what: "pack trailer",
            max: TRAILER_MAX,
        });
    }
    if total_len < VTRL_HEAD as u32 + 4 {
        return Err(tampered("trailer length"));
    }
    let expected = hash_at.checked_add(TRAILER).and_then(|n| n.checked_add(total_len as usize)).ok_or(corrupt("pack is truncated"))?;
    if file.len() < expected {
        return Err(corrupt("pack is truncated"));
    }
    if file.len() > expected {
        return Err(tampered("trailer trailing bytes"));
    }
    let crc_at = at + total_len as usize - 4;
    let mut cursor = at + VTRL_HEAD;
    let mut spans = Vec::with_capacity(2);
    while cursor < crc_at {
        if crc_at - cursor < 6 {
            return Err(tampered("trailer length"));
        }
        let kind = read_u16(file, cursor)?;
        let len = read_u32_at(file, cursor + 2)?;
        if u64::from(len) > SEAL_MAX {
            return Err(Error::Limit { what: "seal", max: SEAL_MAX });
        }
        let start = cursor + 6;
        let end = start.checked_add(len as usize).ok_or(tampered("trailer length"))?;
        if end > crc_at {
            return Err(tampered("trailer length"));
        }
        spans.push((kind, start..end));
        cursor = end;
    }
    if cursor != crc_at {
        return Err(tampered("trailer length"));
    }
    let [release, snapshot] = spans.as_slice() else {
        return Err(tampered("trailer kind"));
    };
    if release.0 != SEAL_RELEASE || snapshot.0 != SEAL_SNAPSHOT {
        return Err(tampered("trailer kind"));
    }
    Ok(FormalTrailer {
        at,
        total_len,
        release: release.1.clone(),
        snapshot: snapshot.1.clone(),
    })
}

fn formal_hash(file: &[u8], body_len: usize) -> Result<Hash> {
    let digest = sha256(&file[..body_len]);
    if file.get(body_len..body_len + TRAILER).ok_or(corrupt("pack is truncated"))? != digest {
        return Err(tampered("pack hash"));
    }
    Ok(Hash(digest))
}

fn formal_contents(file: &[u8], head: &FormalHead, entries: &[FormalEntry], trailer: &FormalTrailer) -> Result<()> {
    for entry in entries {
        let end = entry.off + entry.len;
        if crc32c(&file[entry.off..end]) != entry.crc {
            return Err(corrupt("section checksum"));
        }
        // SLCW and REQM stay opaque. Witness bytes, table schema, and the
        // profile a caller trusts are not decided in this frame.
        if entry.kind == SEC_SRCS {
            srcs_budget(&file[entry.off..end])?;
            if let Err(what) = srcs_fault(&file[entry.off..end], &head.root) {
                return Err(fault_error(what));
            }
        }
    }
    let crc_at = trailer.at + trailer.total_len as usize - 4;
    if crc32c(&file[trailer.at..crc_at]) != read_u32_at(file, crc_at)? {
        return Err(corrupt("trailer checksum"));
    }
    if let Err(what) = seal_fault(&file[trailer.release.clone()], "release") {
        return Err(fault_error(what));
    }
    if let Err(what) = seal_fault(&file[trailer.snapshot.clone()], "snapshot") {
        return Err(fault_error(what));
    }
    Ok(())
}

const SEAL_FIELDS: [&str; 11] = [
    "scope", "root", "state", "chain", "prev", "seq", "actor", "time_ms", "alg", "public_key", "signature",
];

const SRCS_FIELDS: [&str; 5] = ["version", "tree", "state", "git", "policy"];

/// Fault code of [`srcs_fault`]: an integer `version` other than 1.
pub(crate) const SRCS_VERSION_UNSUPPORTED: &str = "source version";
/// Fault code of [`seal_fault`]: a scope outside the table (batch, snapshot,
/// release, carry), as against a known scope in the wrong slot (`seal scope`).
pub(crate) const SEAL_SCOPE_UNSUPPORTED: &str = "seal scope unsupported";

/// The error of a structural fault code: a version or a seal
/// scope this build does not know [`Error::Unsupported`] (neither carries a
/// format number here, so `found` is `(0, 0)`); every other fault is a
/// tampered section or seal.
pub(crate) fn fault_error(what: &'static str) -> Error {
    if what == SRCS_VERSION_UNSUPPORTED || what == SEAL_SCOPE_UNSUPPORTED {
        return Error::Unsupported { found: (0, 0), supported: (1, 0) };
    }
    tampered(what)
}

/// Structural check of one canonical eleven-field seal. Not the seal codec:
/// signatures and the scope table stay with that codec.
pub(crate) fn seal_fault(bytes: &[u8], scope: &str) -> std::result::Result<(), &'static str> {
    let value = ce::decode(bytes).map_err(|_| "seal encoding")?;
    let Some(pairs) = as_map(&value) else {
        return Err("seal encoding");
    };
    if pairs.len() != SEAL_FIELDS.len() {
        return Err("seal encoding");
    }
    for (pair, name) in pairs.iter().zip(SEAL_FIELDS) {
        if pair.0 != name {
            return Err("seal encoding");
        }
    }
    let ce::Value::Str(got) = &pairs[0].1 else {
        return Err("seal encoding");
    };
    if got != scope {
        return Err(if matches!(got.as_str(), "batch" | "snapshot" | "release" | "carry") { "seal scope" } else { SEAL_SCOPE_UNSUPPORTED });
    }
    if !seal_tail(pairs) {
        return Err("seal encoding");
    }
    Ok(())
}

fn seal_tail(pairs: &[(String, ce::Value)]) -> bool {
    is_bytes32(&pairs[1].1)
        && seal_state(&pairs[2].1)
        && is_str(&pairs[3].1)
        && is_opt_hash(&pairs[4].1)
        && is_int(&pairs[5].1)
        && is_str(&pairs[6].1)
        && is_int(&pairs[7].1)
        && is_str(&pairs[8].1)
        && is_bytes(&pairs[9].1)
        && is_bytes(&pairs[10].1)
}

/// Refuses an SRCS payload before `ce::decode` allocates for it.
///
/// The length cap and every list or map count are applied here. A count over
/// the cap is [`Error::Limit`] even when the following bytes are short.
pub(crate) fn srcs_budget(bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 > SRCS_MAX {
        return Err(Error::Limit { what: "source section", max: SRCS_MAX });
    }
    if skip_value(bytes, 0) == Walk::Over {
        return Err(Error::Limit {
            what: "source section",
            max: SRCS_COUNT_MAX,
        });
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    Pass(usize),
    Over,
    Stop,
}

fn skip_value(input: &[u8], depth: usize) -> Walk {
    if input.is_empty() {
        return Walk::Stop;
    }
    match input[0] {
        0x00..=0x02 => Walk::Pass(1),
        0x03 => match skip_varint(&input[1..]) {
            Some(used) => Walk::Pass(1 + used),
            None => Walk::Stop,
        },
        0x04 | 0x05 | 0x06 | 0x09 => match skip_prefixed(&input[1..]) {
            Some(used) => Walk::Pass(1 + used),
            None => Walk::Stop,
        },
        0x07..=0x08 => skip_container(&input[1..], input[0], depth),
        _ => Walk::Stop,
    }
}

fn skip_container(rest: &[u8], tag: u8, depth: usize) -> Walk {
    if depth >= crate::ce::MAX_DEPTH {
        return Walk::Stop;
    }
    let Some((count, mut offset)) = varint::decode_u64(rest).ok() else {
        return Walk::Stop;
    };
    if count > SRCS_COUNT_MAX {
        return Walk::Over;
    }
    for _ in 0..count {
        if offset > rest.len() {
            return Walk::Stop;
        }
        if tag == 0x08 {
            let Some(used) = skip_prefixed(&rest[offset..]) else {
                return Walk::Stop;
            };
            let Some(next) = offset.checked_add(used) else {
                return Walk::Stop;
            };
            offset = next;
        }
        if offset > rest.len() {
            return Walk::Stop;
        }
        match skip_value(&rest[offset..], depth + 1) {
            Walk::Pass(used) => {
                let Some(next) = offset.checked_add(used) else {
                    return Walk::Stop;
                };
                offset = next;
            }
            other => return other,
        }
    }
    match offset.checked_add(1) {
        Some(total) => Walk::Pass(total),
        None => Walk::Stop,
    }
}

fn skip_varint(input: &[u8]) -> Option<usize> {
    varint::decode_u64(input).ok().map(|(_, used)| used)
}

fn skip_prefixed(input: &[u8]) -> Option<usize> {
    let (len, used) = varint::decode_u64(input).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = used.checked_add(len)?;
    if end > input.len() {
        None
    } else {
        Some(end)
    }
}

/// Structural check of SRCS. Timing fields are not accepted.
///
/// Call `srcs_budget` first. This decode allocates only for lists and maps
/// that budget already accepted.
pub(crate) fn srcs_fault(bytes: &[u8], header_root: &[u8; 32]) -> std::result::Result<(), &'static str> {
    let value = ce::decode(bytes).map_err(|_| "source section")?;
    let Some(pairs) = as_map(&value) else {
        return Err("source section");
    };
    if pairs.len() != SRCS_FIELDS.len() {
        return Err("source section");
    }
    for (pair, name) in pairs.iter().zip(SRCS_FIELDS) {
        if pair.0 != name {
            return Err("source section");
        }
    }
    match &pairs[0].1 {
        ce::Value::Int(1) => {}
        ce::Value::Int(_) => return Err(SRCS_VERSION_UNSUPPORTED),
        _ => return Err("source section"),
    }
    if !seal_state(&pairs[2].1) {
        return Err("source section");
    }
    let Some(state) = as_map(&pairs[2].1) else {
        return Err("source section");
    };
    let ce::Value::Bytes(db) = &state[0].1 else {
        return Err("source section");
    };
    let ce::Value::List(items) = &pairs[1].1 else {
        return Err("source section");
    };
    if let Some(level) = tree_level(items)? {
        if !level_matches(&state[1].1, level, header_root)? {
            return Err("header root");
        }
    } else if items.len() == 1 && items[0] == ce::Value::Str("db".to_owned()) {
        if db.as_slice() != header_root {
            return Err("header root");
        }
    } else {
        return Err("source section");
    }
    match &pairs[3].1 {
        ce::Value::Bytes(git) if git.len() == 20 || git.len() == 32 => {}
        _ => return Err("source section"),
    }
    match &pairs[4].1 {
        ce::Value::Bytes(policy) if policy.len() == 32 => {}
        _ => return Err("source section"),
    }
    Ok(())
}

fn tree_level(items: &[ce::Value]) -> std::result::Result<Option<i64>, &'static str> {
    if items.len() == 2 && items[0] == ce::Value::Str("level".to_owned()) {
        let ce::Value::Int(level) = &items[1] else {
            return Err("source section");
        };
        if !(0..=255).contains(level) {
            return Err("source section");
        }
        return Ok(Some(*level));
    }
    Ok(None)
}

fn level_matches(levels: &ce::Value, level: i64, header_root: &[u8; 32]) -> std::result::Result<bool, &'static str> {
    let Some(items) = as_list(levels) else {
        return Err("source section");
    };
    for item in items {
        let Some(pair) = as_list(item) else {
            return Err("source section");
        };
        let [ce::Value::Int(n), ce::Value::Bytes(hash)] = pair else {
            return Err("source section");
        };
        if *n == level {
            return Ok(hash.as_slice() == header_root);
        }
    }
    Ok(false)
}

fn seal_state(value: &ce::Value) -> bool {
    if matches!(value, ce::Value::Null) {
        return true;
    }
    let Some(pairs) = as_map(value) else {
        return false;
    };
    if pairs.len() != 2 || pairs[0].0 != "db_root" || pairs[1].0 != "level_roots" || !is_bytes32(&pairs[0].1) {
        return false;
    }
    let Some(levels) = as_list(&pairs[1].1) else {
        return false;
    };
    let mut prev: Option<i64> = None;
    for level in levels {
        let Some(pair) = as_list(level) else {
            return false;
        };
        let [ce::Value::Int(n), hash] = pair else {
            return false;
        };
        if !(0..=255).contains(n) || !is_bytes32(hash) || prev.is_some_and(|prev| *n <= prev) {
            return false;
        }
        prev = Some(*n);
    }
    true
}

fn as_map(value: &ce::Value) -> Option<&[(String, ce::Value)]> {
    match value {
        ce::Value::Map(pairs) => Some(pairs.as_slice()),
        _ => None,
    }
}

fn as_list(value: &ce::Value) -> Option<&[ce::Value]> {
    match value {
        ce::Value::List(items) => Some(items.as_slice()),
        _ => None,
    }
}

fn is_bytes32(value: &ce::Value) -> bool {
    matches!(value, ce::Value::Bytes(bytes) if bytes.len() == 32)
}

fn is_bytes(value: &ce::Value) -> bool {
    matches!(value, ce::Value::Bytes(_))
}

fn is_opt_hash(value: &ce::Value) -> bool {
    matches!(value, ce::Value::Null) || is_bytes32(value)
}

fn is_str(value: &ce::Value) -> bool {
    matches!(value, ce::Value::Str(_))
}

fn is_int(value: &ce::Value) -> bool {
    matches!(value, ce::Value::Int(_))
}
