// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Inclusion proofs, field proofs, and slices (candidate format 1).
//!
//! Verification is a pure function of the proof bytes and a trusted root:
//! it needs no store, no tree module, and no record module, so it builds
//! with only the `frozen` feature and can check a proof pasted into an
//! issue. Making proofs needs the `build` feature; reading them out of a
//! store needs `store`.
//!
//! The hash rules are the ones in `crate::hashing` and
//! `crate::commit`; this module repeats the few it needs so that the
//! verifier stands alone. Tests check both give the same hashes.
//!
//! # What a proof shows
//!
//! A [`Proof`] shows that the tree of a database root object holds the
//! record `(table, id)` with a given record hash, and optionally opens
//! some of its fields:
//!
//! - every node from the table root down to the leaf that holds `id`, in
//!   full (a node hash covers the whole node, so siblings come along);
//! - the roots of the other tables of the same database root object;
//! - the record, as one of [`RecordPart`]: its hash only, every field (each
//!   open with name, nonce, and value, or sealed with name and value
//!   commitment), or Merkle paths of chosen fields (name, nonce, value,
//!   index, field count, and the `ceil(log2 N)` sibling hashes);
//! - an [`Anchor`]: either the database root itself is trusted, or the
//!   trusted root is a state hash (`crate::commit::State`) and the tree is
//!   its database root or one of its level roots.
//!
//! The verifier checks along the path that each node hashes to its parent
//! entry, child heights drop by one, every key lies inside the range its
//! parent's separators give, each child's last key equals its parent
//! entry, the root of an inner tree has two or more entries, and `id` is
//! in the leaf. A single proof does not check where cuts fall: inclusion
//! follows from the hash chain alone, and the tree's shape was checked when
//! its commit was published. A [`Slice`] checks cuts too, because a slice
//! also claims completeness.
//!
//! # Slices
//!
//! A [`Slice`] is the tree of a database root object with some parts cut:
//! whole tables, id prefixes of a table, and fields of a table's records.
//! Kept nodes are carried in full; a cut subtree is the 32-byte hash its
//! parent already holds; a cut record is its leaf entry; a cut field is its
//! name and value commitment. Each kept table declares its cut prefixes and
//! cut fields, and the verifier checks every cut subtree's key range
//! (from the neighbouring separators) lies inside one declared prefix, no
//! kept record is under one, every sealed field is a declared cut field
//! and no open field is, and every kept node is cut where the tree rule
//! cuts. So the slice shows exactly the records of the kept ranges, and
//! the root it rebuilds is the root of the full tree.
//!
//! # Bytes
//!
//! `len` is the shortest unsigned LEB128. Every byte is checked: decoding
//! rejects trailing bytes, and every field takes part in a hash.
//!
//! ```text
//! proof   = 0x01 | 0x01 | root[32] | anchor | len table | table | len id | id
//!         | len o | o x (len name | name | root[32])         other tables, ascending
//!         | len k | k x (len node | node)                     table root first
//!         | record
//! record  = 0x00 | record_hash[32]                            hash only
//!         | 0x01 | len n | n x part                           every field
//!         | 0x02 | count | len k | k x (index | len name | name | nonce[16] | len ce | ce | len s | s x sibling[32])
//! part    = 0x00 | len name | name | nonce[16] | len ce | ce  open
//!         | 0x01 | len name | name | commit[32]               sealed
//! anchor  = 0x00                                              the root is the database root
//!         | 0x01 | tree | [db_root[32] when tree is a level] | len l | l x (level u8 | root[32])
//! tree    = 0x00 | 0x01 level u8
//! slice   = 0x01 | 0x02 | root[32] | anchor | len t | t x table
//! table   = len name | name | 0x00 | root[32]                 cut whole
//!         | len name | name | 0x01 | len p | p x (len prefix | prefix) | len f | f x (len field | field) | snode
//! snode   = len node | node | one child per entry
//! child   = 0x00                                              cut subtree or cut record
//!         | 0x01 | snode                                      inner node kept
//!         | 0x01 | len n | n x part                           leaf entry kept
//! ```
//!
//! Field paths use the RFC 6962 split; siblings are listed from the leaf
//! up. A hash-only proof still names the record hash it proves, so a proof
//! edited to name a neighbouring id in the same leaf does not verify. The
//! other levels of an anchor exclude the proven level and ascend. Field
//! counts are at most [`MAX_FIELDS`]; proofs are at most [`MAX_PROOF_LEN`]
//! and slices [`MAX_SLICE_LEN`] bytes, for the encoder and the decoder
//! alike.
//!
//! # What a proof discloses
//!
//! Whole nodes show the other keys of those nodes and their record or
//! child hashes; the other tables' names and roots are listed. A field path
//! shows the opened fields (name, nonce, value, position, field count) and
//! sibling hashes, which let a reader tell whether those hidden fields stay
//! the same between versions, but not their names or values. A field list
//! and a slice show every field name and the value commitments of sealed
//! fields. To publish chosen fields use field paths. A proof checks a
//! claim only together with what the caller expects: compare
//! [`Verified`] with the expected tree, table, id, and version
//! ([`Verified::check`]).
//!
//! # Text form (version 1)
//!
//! ```text
//! cretula-proof 1
//! root db v1:<64 hex digits> | root state v1:<64 hex digits>
//! tree db | tree level <n>
//! table <name>
//! id <id>
//! open <k> <field> ... <field>          k fields, k may be 0
//! begin
//! <the proof bytes in standard Base64, 64 characters a line>
//! end
//! ```
//!
//! UTF-8 without BOM, LF line ends, one LF after `end`. Names are written
//! with `\\` for a backslash and `\u{<lower-case hex>}` for any whitespace
//! or control character, every other character as is. Only the Base64 body
//! is read; the text is then written again from it and must be exactly the
//! input, so the lines above are a summary of a proof that parses. A name's
//! format characters (bidirectional controls such as U+202E, zero-width
//! characters such as U+200B) are written as is, so a summary line can
//! display other text than the name it holds; read the name from the
//! output of `cretula-verify`, which escapes them. Escaping them needs a
//! new text version, planned for 0.3. The text version, the binary format byte and kind, and the hash
//! rules are separate: a new summary line needs a new text version.
//! Callers pulling a proof out of an issue may turn CRLF into LF and add
//! the last LF before parsing; nothing else is normalized.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::{base64, varint};

/// First line of the text form.
pub const TEXT_HEADER: &str = "cretula-proof 1";
/// Format byte of proofs and slices.
pub const FORMAT: u8 = 1;
/// Largest proof, in bytes, the encoder writes and the decoder accepts.
pub const MAX_PROOF_LEN: usize = 64 << 20;
/// Largest slice, in bytes, the encoder writes and the decoder accepts.
pub const MAX_SLICE_LEN: usize = 1 << 30;
/// Most fields a record in a proof may have. An admitted record has a
/// masked form of at most 1 MiB and every masked field takes at least 34
/// bytes, so a real record has fewer than 31,000 fields.
pub const MAX_FIELDS: u64 = 1 << 16;

const KIND_PROOF: u8 = 1;
const KIND_SLICE: u8 = 2;
const NONCE_LEN: usize = 16;
const MAX_TABLE_LEN: usize = 128;
const MAX_ID_LEN: usize = 512;
const MAX_NAME_LEN: usize = 255;
const MAX_KEY_LEN: usize = 1024;
const MAX_NODE_ENTRIES: usize = 512;
const MAX_HEIGHT: u8 = 64;
const LEVEL_BITS: u32 = 5;
const TEXT_WIDTH: usize = 64;
/// Most items a decoder reserves for one count before it reads them.
const RESERVE_ITEMS: usize = 1024;

const DOMAIN_VCOMMIT: &[u8] = b"cretula/v1/vcommit\0";
const DOMAIN_FIELD: &[u8] = b"cretula/v1/field\0";
const DOMAIN_RECORD: &[u8] = b"cretula/v1/record\0";
const DOMAIN_NODE: &[u8] = b"cretula/v1/node\0";
const DOMAIN_DB: &[u8] = b"cretula/v1/db\0";
const DOMAIN_LEVEL: &[u8] = b"cretula/v1/level\0";
const DOMAIN_MERKLE: &[u8] = b"cretula/v1/merkle\0";
const DOMAIN_STATE: &[u8] = b"cretula/v1/state\0";

// ---------------------------------------------------------------- hash rules

fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn leb(n: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(2);
    varint::encode_u64(n, &mut v);
    v
}

fn vcommit(nonce: &[u8; NONCE_LEN], ce: &[u8]) -> Hash {
    digest(&[DOMAIN_VCOMMIT, nonce, ce])
}

fn field_leaf(name: &str, commit: &Hash) -> Hash {
    digest(&[DOMAIN_FIELD, &leb(name.len() as u64), name.as_bytes(), &commit.0])
}

fn merkle_node(left: &Hash, right: &Hash) -> Hash {
    digest(&[DOMAIN_MERKLE, &left.0, &right.0])
}

/// Largest power of two strictly below `n`, for `n >= 2`; 1 below that.
/// Cannot overflow for any `u64`.
fn split_point(n: u64) -> u64 {
    if n <= 2 {
        return 1;
    }
    1u64 << (63 - (n - 1).leading_zeros())
}

fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => Hash::ZERO,
        [one] => *one,
        _ => {
            let k = split_point(leaves.len() as u64) as usize;
            merkle_node(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

fn record_hash(table: &str, id: &str, count: u64, list_root: &Hash) -> Hash {
    digest(&[
        DOMAIN_RECORD,
        table.as_bytes(),
        &[0],
        id.as_bytes(),
        &[0],
        &leb(count),
        &list_root.0,
    ])
}

fn node_hash(bytes: &[u8]) -> Hash {
    digest(&[DOMAIN_NODE, bytes])
}

fn empty_root() -> Hash {
    static EMPTY: OnceLock<Hash> = OnceLock::new();
    *EMPTY.get_or_init(|| node_hash(&[0]))
}

fn key_level(key: &[u8]) -> u32 {
    let h = digest(&[DOMAIN_LEVEL, key]);
    let mut zeros = 0u32;
    for b in h.0 {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros / LEVEL_BITS
}

/// Root of a field list from one leaf, its index, the leaf count, and the
/// siblings listed from the leaf up (RFC 6962 audit path).
fn path_root(index: u64, count: u64, leaf: Hash, siblings: &[Hash]) -> Result<Hash> {
    if count > MAX_FIELDS {
        return Err(bad("field count is above the limit"));
    }
    if index >= count {
        return Err(bad("field index is not below the field count"));
    }
    let (mut i, mut n) = (index, count);
    let mut left = Vec::new();
    while n > 1 {
        let k = split_point(n);
        if i < k {
            left.push(true);
            n = k;
        } else {
            left.push(false);
            i -= k;
            n -= k;
        }
    }
    if left.len() != siblings.len() {
        return Err(bad("field path has the wrong number of siblings"));
    }
    let mut h = leaf;
    for (is_left, s) in left.iter().rev().zip(siblings) {
        h = if *is_left { merkle_node(&h, s) } else { merkle_node(s, &h) };
    }
    Ok(h)
}

fn bad(what: &'static str) -> Error {
    Error::Tampered { what }
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.as_bytes().contains(&0)
}

fn check_table(s: &str) -> Result<()> {
    if text_ok(s, MAX_TABLE_LEN) { Ok(()) } else { Err(bad("table name breaks the name rule")) }
}

fn check_id(s: &str) -> Result<()> {
    if text_ok(s, MAX_ID_LEN) { Ok(()) } else { Err(bad("record id breaks the id rule")) }
}

fn check_field_name(s: &str) -> Result<()> {
    if text_ok(s, MAX_NAME_LEN) && s != "_k" {
        Ok(())
    } else {
        Err(bad("field name breaks the name rule"))
    }
}

fn check_ce(ce: &[u8]) -> Result<Value> {
    let v = ce::decode(ce).map_err(|_| bad("field value is not canonical"))?;
    if ce::encode(&v).map_err(|_| bad("field value is not canonical"))? != ce {
        return Err(bad("field value is not canonical"));
    }
    Ok(v)
}

/// A decoded tree node: height and `(key, hash)` entries.
type NodeEntries = (u8, Vec<(Vec<u8>, Hash)>);

/// Decodes node bytes with the rules of `crate::prolly`.
fn decode_node(bytes: &[u8]) -> Result<NodeEntries> {
    let (&height, mut rest) = bytes.split_first().ok_or(bad("node is empty"))?;
    if height > MAX_HEIGHT {
        return Err(bad("node height is too large"));
    }
    let mut entries: Vec<(Vec<u8>, Hash)> = Vec::new();
    while !rest.is_empty() {
        if entries.len() == MAX_NODE_ENTRIES {
            return Err(bad("node has too many entries"));
        }
        let (shared, used) = read_varint(rest)?;
        rest = &rest[used..];
        let (suffix_len, used) = read_varint(rest)?;
        rest = &rest[used..];
        if suffix_len > rest.len() || shared.saturating_add(suffix_len) > MAX_KEY_LEN {
            return Err(bad("node key is too long or truncated"));
        }
        let (suffix, tail) = rest.split_at(suffix_len);
        let prev: &[u8] = entries.last().map_or(&[], |e| e.0.as_slice());
        if shared > prev.len() || (shared < prev.len() && suffix.first().is_none_or(|&c| c == prev[shared])) {
            return Err(bad("node key prefix is not canonical"));
        }
        let mut key = Vec::with_capacity(shared + suffix_len);
        key.extend_from_slice(&prev[..shared]);
        key.extend_from_slice(suffix);
        if key.is_empty() || (!entries.is_empty() && key.as_slice() <= prev) {
            return Err(bad("node keys are not ascending"));
        }
        let (h, tail) = tail.split_at_checked(32).ok_or(bad("node is truncated"))?;
        let mut a = [0u8; 32];
        a.copy_from_slice(h);
        entries.push((key, Hash(a)));
        rest = tail;
    }
    if entries.is_empty() && height != 0 {
        return Err(bad("inner node has no entries"));
    }
    Ok((height, entries))
}

fn read_varint(input: &[u8]) -> Result<(usize, usize)> {
    let (n, used) = varint::decode_u64(input).map_err(|_| bad("bad varint"))?;
    Ok((usize::try_from(n).map_err(|_| bad("bad varint"))?, used))
}

// ---------------------------------------------------------------- shared types

/// Which tree of a state a proof climbs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// The database root.
    Db,
    /// The root of one grade level.
    Level(u8),
}

/// How the database root object a proof rebuilds connects to the trusted
/// root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// The trusted root is the database root itself.
    Db,
    /// The trusted root is a state hash. The rebuilt object is `tree`;
    /// the proof carries the rest of the state.
    State {
        /// Which root of the state the proof rebuilds.
        tree: Tree,
        /// The database root, when `tree` is a level; `None` for
        /// [`Tree::Db`].
        db_root: Option<Hash>,
        /// The other level roots, levels ascending, without `tree`'s level.
        levels: Vec<(u8, Hash)>,
    },
}

impl Anchor {
    fn tree(&self) -> Tree {
        match self {
            Anchor::Db => Tree::Db,
            Anchor::State { tree, .. } => *tree,
        }
    }

    /// The trusted root, given the hash of the rebuilt database root object.
    fn climb(&self, rebuilt: Hash) -> Result<Hash> {
        let Anchor::State { tree, db_root, levels } = self else {
            return Ok(rebuilt);
        };
        if levels.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(bad("state levels do not ascend"));
        }
        let mut all = levels.clone();
        let db = match (tree, db_root) {
            (Tree::Db, None) => rebuilt,
            (Tree::Level(l), Some(db)) => {
                let at = all.partition_point(|(x, _)| x < l);
                if all.get(at).is_some_and(|(x, _)| x == l) {
                    return Err(bad("state names the proven level twice"));
                }
                all.insert(at, (*l, rebuilt));
                *db
            }
            _ => return Err(bad("state anchor does not match its tree")),
        };
        if db == Hash::ZERO || all.iter().any(|(_, h)| *h == Hash::ZERO) {
            return Err(bad("state roots must not be zero"));
        }
        let mut out = Vec::with_capacity(33 + 33 * all.len());
        out.extend_from_slice(&db.0);
        varint::encode_u64(all.len() as u64, &mut out);
        for (level, root) in &all {
            out.push(*level);
            out.extend_from_slice(&root.0);
        }
        Ok(digest(&[DOMAIN_STATE, &out]))
    }
}

/// One top-level field of a record in a proof or slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldPart {
    /// An opened field: name, nonce, and canonical value encoding.
    Open {
        /// Field name.
        name: String,
        /// Nonce of the value commitment.
        nonce: [u8; NONCE_LEN],
        /// Canonical encoding of the value.
        ce: Vec<u8>,
    },
    /// A sealed field: name and value commitment.
    Sealed {
        /// Field name.
        name: String,
        /// Value commitment `vcommit(nonce, CE(value))`.
        commit: Hash,
    },
}

impl FieldPart {
    /// Field name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            FieldPart::Open { name, .. } | FieldPart::Sealed { name, .. } => name,
        }
    }

    /// Value commitment.
    #[must_use]
    pub fn commit(&self) -> Hash {
        match self {
            FieldPart::Open { nonce, ce, .. } => vcommit(nonce, ce),
            FieldPart::Sealed { commit, .. } => *commit,
        }
    }

    /// The value of an open field; `None` for a sealed one.
    #[must_use]
    pub fn value(&self) -> Option<Value> {
        match self {
            FieldPart::Open { ce, .. } => ce::decode(ce).ok(),
            FieldPart::Sealed { .. } => None,
        }
    }

    fn leaf(&self) -> Hash {
        field_leaf(self.name(), &self.commit())
    }
}

/// Record hash of `(table, id)` from every field, in field order. Checks
/// the name rules, that names are unique, and that open values are
/// canonical. This is the rule a pack's proof section uses to rebuild a
/// record hash from kept fields (nonce and value) and cut fields (value
/// commitment).
pub fn record_hash_of(table: &str, id: &str, parts: &[FieldPart]) -> Result<Hash> {
    check_table(table)?;
    check_id(id)?;
    if parts.len() as u64 > MAX_FIELDS {
        return Err(bad("field count is above the limit"));
    }
    let mut names = BTreeSet::new();
    let mut leaves = Vec::with_capacity(parts.len());
    for p in parts {
        check_field_name(p.name())?;
        if !names.insert(p.name()) {
            return Err(bad("field name appears twice"));
        }
        if let FieldPart::Open { ce, .. } = p {
            check_ce(ce)?;
        }
        leaves.push(p.leaf());
    }
    Ok(record_hash(table, id, parts.len() as u64, &merkle_root(&leaves)))
}

/// Hash of the database root object made of `(name, root)` pairs that are
/// already in ascending order with no empty tree.
fn db_hash(tables: &[(&str, Hash)]) -> Result<Hash> {
    let empty = empty_root();
    let mut out = Vec::new();
    for (i, (name, root)) in tables.iter().enumerate() {
        check_table(name)?;
        if i > 0 && tables[i - 1].0.as_bytes() >= name.as_bytes() {
            return Err(bad("table names do not ascend"));
        }
        if *root == empty {
            return Err(bad("an empty table is listed"));
        }
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&root.0);
    }
    Ok(digest(&[DOMAIN_DB, &out]))
}

// ---------------------------------------------------------------- proofs

/// A field opened with its Merkle path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldPath {
    /// Position of the field in the record.
    pub index: u64,
    /// Field name.
    pub name: String,
    /// Nonce of the value commitment.
    pub nonce: [u8; NONCE_LEN],
    /// Canonical encoding of the value.
    pub ce: Vec<u8>,
    /// Sibling hashes from the leaf up.
    pub siblings: Vec<Hash>,
}

/// What a proof shows of the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordPart {
    /// Only the record hash, which must be the leaf entry.
    Hash(Hash),
    /// Every field, each open or sealed.
    Fields(Vec<FieldPart>),
    /// Chosen fields with their Merkle paths; other fields stay hidden,
    /// names included.
    Paths {
        /// Number of fields in the record.
        count: u64,
        /// Opened fields, indices ascending.
        fields: Vec<FieldPath>,
    },
}

/// A proof that a tree holds one record, with what it opens of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The root the proof claims: the database root, or a state hash.
    pub root: Hash,
    /// How the rebuilt database root object connects to `root`.
    pub anchor: Anchor,
    /// Table of the record.
    pub table: String,
    /// Record id.
    pub id: String,
    /// The other tables of the database root object, names ascending.
    pub tables: Vec<(String, Hash)>,
    /// Node bytes from the table root down to the leaf.
    pub nodes: Vec<Vec<u8>>,
    /// What the proof shows of the record.
    pub record: RecordPart,
}

/// What a valid proof shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The trusted root it was checked against.
    pub root: Hash,
    /// Which tree of the state holds the record.
    pub tree: Tree,
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hash.
    pub record_hash: Hash,
    /// Number of fields, when the proof shows it.
    pub count: Option<u64>,
    /// Fields shown: every field for [`RecordPart::Fields`], the opened
    /// fields for [`RecordPart::Paths`], none for [`RecordPart::Hash`].
    pub fields: Vec<FieldPart>,
}

impl Verified {
    /// Value of an opened field.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<Value> {
        self.fields.iter().find(|f| f.name() == name).and_then(FieldPart::value)
    }

    /// Checks the proof shows the claim the caller expects: this tree,
    /// table, and id, and, when given, this record version.
    pub fn check(&self, tree: Tree, table: &str, id: &str, version: Option<&Hash>) -> Result<()> {
        if self.tree != tree {
            return Err(bad("proof is for another tree of the state"));
        }
        if self.table != table || self.id != id {
            return Err(bad("proof is for another record"));
        }
        if version.is_some_and(|v| *v != self.record_hash) {
            return Err(bad("proof is for another version"));
        }
        Ok(())
    }
}

/// Checks `proof` against the trusted `root`. Pure: needs no store.
pub fn verify_proof(proof: &Proof, root: &Hash) -> Result<Verified> {
    if proof.root != *root {
        return Err(bad("proof is for another root"));
    }
    check_table(&proof.table)?;
    check_id(&proof.id)?;
    let (table_root, leaf) = verify_path(&proof.id, &proof.nodes)?;
    let mut tables: Vec<(&str, Hash)> = Vec::with_capacity(proof.tables.len() + 1);
    let at = proof.tables.partition_point(|(n, _)| n.as_bytes() < proof.table.as_bytes());
    tables.extend(proof.tables[..at].iter().map(|(n, h)| (n.as_str(), *h)));
    tables.push((proof.table.as_str(), table_root));
    tables.extend(proof.tables[at..].iter().map(|(n, h)| (n.as_str(), *h)));
    let rebuilt = proof.anchor.climb(db_hash(&tables)?)?;
    if rebuilt != *root {
        return Err(bad("proof does not rebuild the root"));
    }
    let (count, fields) = match &proof.record {
        RecordPart::Hash(h) => {
            if *h != leaf {
                return Err(bad("record hash differs from the leaf entry"));
            }
            (None, Vec::new())
        }
        RecordPart::Fields(parts) => {
            if record_hash_of(&proof.table, &proof.id, parts)? != leaf {
                return Err(bad("fields do not rebuild the record hash"));
            }
            (Some(parts.len() as u64), parts.clone())
        }
        RecordPart::Paths { count, fields } => {
            verify_paths(&proof.table, &proof.id, *count, fields, &leaf)?;
            let open = fields
                .iter()
                .map(|f| FieldPart::Open {
                    name: f.name.clone(),
                    nonce: f.nonce,
                    ce: f.ce.clone(),
                })
                .collect();
            (Some(*count), open)
        }
    };
    Ok(Verified {
        root: *root,
        tree: proof.anchor.tree(),
        table: proof.table.clone(),
        id: proof.id.clone(),
        record_hash: leaf,
        count,
        fields,
    })
}

fn verify_paths(table: &str, id: &str, count: u64, fields: &[FieldPath], leaf: &Hash) -> Result<()> {
    if fields.is_empty() {
        return Err(bad("field proof opens no field"));
    }
    let mut list_root: Option<Hash> = None;
    let mut names = BTreeSet::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 && fields[i - 1].index >= f.index {
            return Err(bad("field indices do not ascend"));
        }
        check_field_name(&f.name)?;
        if !names.insert(f.name.as_str()) {
            return Err(bad("field name appears twice"));
        }
        check_ce(&f.ce)?;
        let r = path_root(f.index, count, field_leaf(&f.name, &vcommit(&f.nonce, &f.ce)), &f.siblings)?;
        if list_root.is_some_and(|x| x != r) {
            return Err(bad("field paths disagree"));
        }
        list_root = Some(r);
    }
    let list_root = list_root.ok_or(bad("field proof opens no field"))?;
    if record_hash(table, id, count, &list_root) != *leaf {
        return Err(bad("field paths do not rebuild the record hash"));
    }
    Ok(())
}

/// One pass over node bytes looking for `target`, with the checks of
/// `decode_node` and no allocation per entry.
struct Scanned {
    height: u8,
    entries: usize,
    first: Vec<u8>,
    last: Vec<u8>,
    /// The first entry whose key is at least `target`: its key, its hash,
    /// and the key before it.
    found: Option<(Vec<u8>, Hash, Option<Vec<u8>>)>,
}

fn scan_node(bytes: &[u8], target: &[u8]) -> Result<Scanned> {
    let (&height, mut rest) = bytes.split_first().ok_or(bad("node is empty"))?;
    if height > MAX_HEIGHT {
        return Err(bad("node height is too large"));
    }
    let mut cur: Vec<u8> = Vec::with_capacity(64);
    let mut prev: Vec<u8> = Vec::with_capacity(64);
    let mut n = 0usize;
    let mut first = Vec::new();
    let mut found = None;
    while !rest.is_empty() {
        if n == MAX_NODE_ENTRIES {
            return Err(bad("node has too many entries"));
        }
        let (shared, used) = read_varint(rest)?;
        rest = &rest[used..];
        let (suffix_len, used) = read_varint(rest)?;
        rest = &rest[used..];
        if suffix_len > rest.len() || shared.saturating_add(suffix_len) > MAX_KEY_LEN {
            return Err(bad("node key is too long or truncated"));
        }
        let (suffix, tail) = rest.split_at(suffix_len);
        if shared > cur.len() || (shared < cur.len() && suffix.first().is_none_or(|&c| c == cur[shared])) {
            return Err(bad("node key prefix is not canonical"));
        }
        std::mem::swap(&mut prev, &mut cur);
        cur.clear();
        cur.extend_from_slice(&prev[..shared]);
        cur.extend_from_slice(suffix);
        if cur.is_empty() || (n > 0 && cur <= prev) {
            return Err(bad("node keys are not ascending"));
        }
        let (h, tail) = tail.split_at_checked(32).ok_or(bad("node is truncated"))?;
        if n == 0 {
            first.extend_from_slice(&cur);
        }
        if found.is_none() && cur.as_slice() >= target {
            let mut a = [0u8; 32];
            a.copy_from_slice(h);
            found = Some((cur.clone(), Hash(a), (n > 0).then(|| prev.clone())));
        }
        n += 1;
        rest = tail;
    }
    if n == 0 && height != 0 {
        return Err(bad("inner node has no entries"));
    }
    Ok(Scanned {
        height,
        entries: n,
        first,
        last: cur,
        found,
    })
}

/// Checks the node path for `id`; returns the table root and the leaf hash.
fn verify_path(id: &str, nodes: &[Vec<u8>]) -> Result<(Hash, Hash)> {
    let key = id.as_bytes();
    let last = nodes.len().checked_sub(1).ok_or(bad("proof has no nodes"))?;
    let mut table_root = Hash::ZERO;
    let mut expect: Option<(Hash, u8)> = None;
    let mut lo: Option<Vec<u8>> = None;
    let mut hi: Option<Vec<u8>> = None;
    for (depth, bytes) in nodes.iter().enumerate() {
        let h = node_hash(bytes);
        let s = scan_node(bytes, key)?;
        match expect {
            None => {
                table_root = h;
                if usize::from(s.height) != last {
                    return Err(bad("path length differs from the root height"));
                }
                if s.height > 0 && s.entries < 2 {
                    return Err(bad("tree root has one child"));
                }
            }
            Some((eh, eheight)) => {
                if h != eh {
                    return Err(bad("node does not hash to its parent entry"));
                }
                if s.height != eheight {
                    return Err(bad("child height is not one below its parent"));
                }
            }
        }
        if s.entries == 0 {
            return Err(bad("node on the path is empty"));
        }
        if lo.as_deref().is_some_and(|l| s.first.as_slice() <= l) {
            return Err(bad("node key is below its lower bound"));
        }
        if hi.as_ref().is_some_and(|hi| *hi != s.last) {
            return Err(bad("child's last key differs from its parent entry"));
        }
        let (k, child, before) = s.found.ok_or(bad("id is past the last key"))?;
        if s.height == 0 {
            if depth != last {
                return Err(bad("path continues below a leaf"));
            }
            if k != key {
                return Err(bad("id is not in the leaf"));
            }
            return Ok((table_root, child));
        }
        if before.is_some() {
            lo = before;
        }
        hi = Some(k);
        expect = Some((child, s.height - 1));
    }
    Err(bad("path does not reach a leaf"))
}

// ---------------------------------------------------------------- slices

/// A node of a slice and what is kept below it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceNode {
    /// Node bytes.
    pub bytes: Vec<u8>,
    /// One child per entry of the node.
    pub children: Vec<SliceChild>,
}

/// What a slice keeps of one node entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SliceChild {
    /// Cut: the subtree or record is only the hash in the entry.
    Cut,
    /// An inner node's child, kept.
    Node(SliceNode),
    /// A leaf entry's record, every field open or sealed.
    Record(Vec<FieldPart>),
}

/// One table of a slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SliceTable {
    /// The whole table is cut.
    Cut {
        /// Table name.
        name: String,
        /// Table root.
        root: Hash,
    },
    /// The table is kept apart from the declared cuts.
    Kept {
        /// Table name.
        name: String,
        /// Id prefixes cut, ascending, none a prefix of another.
        cut_prefixes: Vec<String>,
        /// Field names cut, ascending.
        cut_fields: Vec<String>,
        /// The table tree.
        tree: SliceNode,
    },
}

impl SliceTable {
    /// Table name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            SliceTable::Cut { name, .. } | SliceTable::Kept { name, .. } => name,
        }
    }
}

/// A database root object's tree with whole tables, id prefixes, and
/// fields cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slice {
    /// The root the slice claims.
    pub root: Hash,
    /// How the rebuilt database root object connects to `root`.
    pub anchor: Anchor,
    /// Every table of the database root object, names ascending.
    pub tables: Vec<SliceTable>,
}

/// A record a slice keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceRecord {
    /// Record id.
    pub id: String,
    /// Record hash.
    pub record_hash: Hash,
    /// Every field: open, or sealed when its name is a cut field.
    pub fields: Vec<FieldPart>,
}

/// One table of a verified slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableContents {
    /// Table name.
    pub name: String,
    /// Table root.
    pub root: Hash,
    /// Whether the whole table is cut.
    pub cut: bool,
    /// Id prefixes cut.
    pub cut_prefixes: Vec<String>,
    /// Field names cut.
    pub cut_fields: Vec<String>,
    /// Every record outside the cut prefixes, ids ascending.
    pub records: Vec<SliceRecord>,
}

/// What a valid slice shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceContents {
    /// The trusted root it was checked against.
    pub root: Hash,
    /// Which tree of the state the slice is of.
    pub tree: Tree,
    /// Every table of the tree, names ascending.
    pub tables: Vec<TableContents>,
}

/// The cut prefix `key` lies under, if any. `prefixes` ascend and none is a
/// prefix of another, so only the greatest prefix not above `key` can be.
fn covering<'p>(prefixes: &'p [String], key: &[u8]) -> Option<&'p str> {
    let i = prefixes.partition_point(|p| p.as_bytes() <= key);
    let p = prefixes.get(i.checked_sub(1)?)?;
    key.starts_with(p.as_bytes()).then_some(p.as_str())
}

struct TableCx<'a> {
    table: &'a str,
    prefixes: &'a [String],
    fields: &'a [String],
    records: Vec<SliceRecord>,
}

/// Checks `slice` against the trusted `root`. Pure: needs no store.
pub fn verify_slice(slice: &Slice, root: &Hash) -> Result<SliceContents> {
    if slice.root != *root {
        return Err(bad("slice is for another root"));
    }
    let mut roots: Vec<(&str, Hash)> = Vec::with_capacity(slice.tables.len());
    let mut out = Vec::with_capacity(slice.tables.len());
    for t in &slice.tables {
        match t {
            SliceTable::Cut { name, root } => {
                roots.push((name, *root));
                out.push(TableContents {
                    name: name.clone(),
                    root: *root,
                    cut: true,
                    cut_prefixes: Vec::new(),
                    cut_fields: Vec::new(),
                    records: Vec::new(),
                });
            }
            SliceTable::Kept {
                name,
                cut_prefixes,
                cut_fields,
                tree,
            } => {
                check_table(name)?;
                for (i, p) in cut_prefixes.iter().enumerate() {
                    if p.is_empty() || p.len() > MAX_ID_LEN || p.as_bytes().contains(&0) {
                        return Err(bad("cut prefix breaks the id rule"));
                    }
                    if i > 0 && cut_prefixes[i - 1].as_bytes() >= p.as_bytes() {
                        return Err(bad("cut prefixes do not ascend"));
                    }
                    if i > 0 && p.starts_with(cut_prefixes[i - 1].as_str()) {
                        return Err(bad("a cut prefix covers another"));
                    }
                }
                for (i, f) in cut_fields.iter().enumerate() {
                    check_field_name(f)?;
                    if i > 0 && cut_fields[i - 1].as_bytes() >= f.as_bytes() {
                        return Err(bad("cut fields do not ascend"));
                    }
                }
                let mut cx = TableCx {
                    table: name,
                    prefixes: cut_prefixes,
                    fields: cut_fields,
                    records: Vec::new(),
                };
                let h = verify_slice_node(&mut cx, tree, None, None, None, true)?;
                roots.push((name, h));
                out.push(TableContents {
                    name: name.clone(),
                    root: h,
                    cut: false,
                    cut_prefixes: cut_prefixes.clone(),
                    cut_fields: cut_fields.clone(),
                    records: cx.records,
                });
            }
        }
    }
    let rebuilt = slice.anchor.climb(db_hash(&roots)?)?;
    if rebuilt != *root {
        return Err(bad("slice does not rebuild the root"));
    }
    Ok(SliceContents {
        root: *root,
        tree: slice.anchor.tree(),
        tables: out,
    })
}

fn verify_slice_node(
    cx: &mut TableCx<'_>,
    node: &SliceNode,
    height_expected: Option<u8>,
    lo: Option<&[u8]>,
    hi: Option<&[u8]>,
    rightmost: bool,
) -> Result<Hash> {
    let (height, entries) = decode_node(&node.bytes)?;
    let m = entries.len();
    if m == 0 {
        return Err(bad("a kept table node is empty"));
    }
    if node.children.len() != m {
        return Err(bad("slice node has the wrong number of children"));
    }
    match height_expected {
        Some(h) if h != height => return Err(bad("child height is not one below its parent")),
        None if height > 0 && m < 2 => return Err(bad("tree root has one child")),
        _ => {}
    }
    if lo.is_some_and(|l| entries[0].0.as_slice() <= l) {
        return Err(bad("node key is below its lower bound"));
    }
    if hi.is_some_and(|h| entries[m - 1].0.as_slice() != h) {
        return Err(bad("child's last key differs from its parent entry"));
    }
    let h32 = u32::from(height);
    if entries[..m - 1].iter().any(|(k, _)| key_level(k) > h32) {
        return Err(bad("node is not cut where the tree rule cuts"));
    }
    if !(rightmost || m == MAX_NODE_ENTRIES || key_level(&entries[m - 1].0) > h32) {
        return Err(bad("node ends where the tree rule does not cut"));
    }
    for (j, ((key, hash), child)) in entries.iter().zip(&node.children).enumerate() {
        let lo_j: Option<&[u8]> = if j > 0 { Some(entries[j - 1].0.as_slice()) } else { lo };
        match (height, child) {
            (0, SliceChild::Cut) => {
                if covering(cx.prefixes, key).is_none() {
                    return Err(bad("a record outside the cut prefixes is cut"));
                }
            }
            (0, SliceChild::Record(parts)) => {
                if covering(cx.prefixes, key).is_some() {
                    return Err(bad("a record under a cut prefix is kept"));
                }
                let id = std::str::from_utf8(key).map_err(|_| bad("record id is not utf-8"))?;
                for p in parts {
                    let cut = cx.fields.binary_search_by(|f| f.as_str().cmp(p.name())).is_ok();
                    match (p, cut) {
                        (FieldPart::Sealed { .. }, false) => return Err(bad("a field that is not cut is sealed")),
                        (FieldPart::Open { .. }, true) => return Err(bad("a cut field is open")),
                        _ => {}
                    }
                }
                if record_hash_of(cx.table, id, parts)? != *hash {
                    return Err(bad("fields do not rebuild the record hash"));
                }
                cx.records.push(SliceRecord {
                    id: id.to_owned(),
                    record_hash: *hash,
                    fields: parts.clone(),
                });
            }
            (1.., SliceChild::Cut) => {
                let p = covering(cx.prefixes, key).ok_or(bad("a subtree outside the cut prefixes is cut"))?;
                if !lo_j.is_some_and(|l| l.starts_with(p.as_bytes())) {
                    return Err(bad("a cut subtree may hold ids outside its prefix"));
                }
            }
            (1.., SliceChild::Node(n)) => {
                let got = verify_slice_node(cx, n, Some(height - 1), lo_j, Some(key), rightmost && j + 1 == m)?;
                if got != *hash {
                    return Err(bad("node does not hash to its parent entry"));
                }
            }
            _ => return Err(bad("slice child does not fit its node")),
        }
    }
    Ok(node_hash(&node.bytes))
}

// ---------------------------------------------------------------- slice claims

/// One kept table a caller expects in a slice, with exactly these cuts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableClaim {
    /// Table name.
    pub name: String,
    /// Id prefixes cut, in any order; normalized as slices are.
    pub cut_prefixes: Vec<String>,
    /// Field names cut, in any order.
    pub cut_fields: Vec<String>,
}

/// What a caller expects a slice to be, taken from trusted settings (for a
/// pack: the release profile and the threshold), never from the slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceClaim {
    /// Which tree of the state the slice must be of.
    pub tree: Tree,
    /// The kept tables. Every other table of the tree must be cut whole.
    pub kept: Vec<TableClaim>,
}

/// Prefixes sorted, without repeats, without any prefix another covers.
fn normalize_prefixes(prefixes: &[String]) -> Vec<String> {
    let mut sorted = prefixes.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut out: Vec<String> = Vec::with_capacity(sorted.len());
    for p in sorted {
        if !out.last().is_some_and(|q| p.starts_with(q.as_str())) {
            out.push(p);
        }
    }
    out
}

/// Checks a verified slice is the slice the caller expects: the tree, the
/// kept tables, and their declared cuts are exactly the claim's. A slice
/// that verifies proves only what it declares; this ties the declaration
/// to trusted settings, so a kept table swapped for its cut root, another
/// grade level of the same state, or a wider cut is refused. A claimed
/// table the slice does not list is empty in that tree (empty tables are
/// not in a database root object).
pub fn check_slice_claim(contents: &SliceContents, claim: &SliceClaim) -> Result<()> {
    if contents.tree != claim.tree {
        return Err(bad("slice is of another tree of the state"));
    }
    for t in &contents.tables {
        let want = claim.kept.iter().find(|k| k.name == t.name);
        match (t.cut, want) {
            (true, None) => {}
            (true, Some(_)) => return Err(bad("a table the claim keeps is cut whole")),
            (false, None) => return Err(bad("a table the claim cuts is kept")),
            (false, Some(k)) => {
                let mut fields = k.cut_fields.clone();
                fields.sort();
                fields.dedup();
                if t.cut_prefixes != normalize_prefixes(&k.cut_prefixes) || t.cut_fields != fields {
                    return Err(bad("a kept table declares other cuts than the claim"));
                }
            }
        }
    }
    Ok(())
}

/// One record as a pack delivers it: every field, open (name, nonce,
/// value) or cut (name, value commitment), in field order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered<'a> {
    /// Table name.
    pub table: &'a str,
    /// Record id.
    pub id: &'a str,
    /// Fields in field order.
    pub fields: &'a [FieldPart],
}

/// Checks the records a pack delivers are exactly the records a verified
/// slice keeps: same tables and ids, same field names in the same order,
/// open fields with the same nonce and value, cut fields with the same
/// commitment. `rows` ascend by table name, then id. An extra, missing,
/// or different record is refused.
pub fn check_delivered(contents: &SliceContents, rows: &[Delivered<'_>]) -> Result<()> {
    let mut it = rows.iter();
    let mut prev: Option<(&str, &str)> = None;
    for t in contents.tables.iter().filter(|t| !t.cut) {
        for r in &t.records {
            let d = it.next().ok_or(bad("the pack lacks a record the slice keeps"))?;
            if prev.is_some_and(|p| (p.0.as_bytes(), p.1.as_bytes()) >= (d.table.as_bytes(), d.id.as_bytes())) {
                return Err(bad("pack records do not ascend"));
            }
            prev = Some((d.table, d.id));
            if d.table != t.name || d.id != r.id {
                return Err(bad("the pack's records differ from the slice's"));
            }
            if d.fields != r.fields.as_slice() {
                return Err(bad("a pack record's fields differ from the slice's"));
            }
        }
    }
    if it.next().is_some() {
        return Err(bad("the pack has a record the slice does not keep"));
    }
    Ok(())
}

/// Hash of the database root object a verified slice rebuilt.
///
/// A formal header stores this hash for a database pack and for a level
/// pack. It is the level root, not the state hash. [`SliceContents::root`]
/// is the state hash when the anchor is a state.
///
/// # Errors
///
/// [`Error::Tampered`] when a table name or an empty table breaks the
/// database-root rule.
pub fn rebuilt_object(contents: &SliceContents) -> Result<Hash> {
    let tables: Vec<(&str, Hash)> = contents.tables.iter().map(|table| (table.name.as_str(), table.root)).collect();
    db_hash(&tables)
}

/// One field as `RECS` and `PROOF` deliver it.
///
/// `recs_ce` is the canonical value from `RECS`. It is `None` when the
/// field is cut. The nonce and the commitment come from `PROOF`. A slice
/// witness does not carry either, and it cannot stand in for `recs_ce`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecsDelivery<'a> {
    /// Field name.
    pub name: &'a str,
    /// Nonce from `PROOF`. Compared with the nonce stored beside the `RECS` value.
    pub nonce: &'a [u8; NONCE_LEN],
    /// Value commitment from `PROOF`.
    pub commitment: &'a Hash,
    /// Canonical value from `RECS`. `None` when the field is cut.
    pub recs_ce: Option<&'a [u8]>,
}

/// Builds one [`FieldPart`] from `RECS` and `PROOF`.
///
/// An opened value is copied from [`RecsDelivery::recs_ce`] only, and only
/// when `vcommit(nonce, recs_ce)` equals the commitment. A sealed field
/// keeps the commitment and has no `RECS` bytes.
///
/// # Errors
///
/// [`Error::Tampered`] when an opened value does not commit to the proof.
pub fn part_from_recs(field: &RecsDelivery<'_>) -> Result<FieldPart> {
    match field.recs_ce {
        Some(ce) => {
            let commit = vcommit(field.nonce, ce);
            if commit != *field.commitment {
                return Err(bad("opened value does not match its commitment"));
            }
            Ok(FieldPart::Open {
                name: field.name.to_owned(),
                nonce: *field.nonce,
                ce: ce.to_vec(),
            })
        }
        None => Ok(FieldPart::Sealed {
            name: field.name.to_owned(),
            commit: *field.commitment,
        }),
    }
}

// ---------------------------------------------------------------- bytes

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn put_text(out: &mut Vec<u8>, s: &str) {
    put_len(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn put_anchor(out: &mut Vec<u8>, a: &Anchor) -> Result<()> {
    match a {
        Anchor::Db => out.push(0),
        Anchor::State { tree, db_root, levels } => {
            out.push(1);
            match (tree, db_root) {
                (Tree::Db, None) => out.push(0),
                (Tree::Level(l), Some(db)) => {
                    out.push(1);
                    out.push(*l);
                    out.extend_from_slice(&db.0);
                }
                _ => return Err(Error::invalid("state anchor carries a database root only for a level")),
            }
            put_len(out, levels.len());
            for (l, h) in levels {
                out.push(*l);
                out.extend_from_slice(&h.0);
            }
        }
    }
    Ok(())
}

fn put_part(out: &mut Vec<u8>, p: &FieldPart) {
    match p {
        FieldPart::Open { name, nonce, ce } => {
            out.push(0);
            put_text(out, name);
            out.extend_from_slice(nonce);
            put_len(out, ce.len());
            out.extend_from_slice(ce);
        }
        FieldPart::Sealed { name, commit } => {
            out.push(1);
            put_text(out, name);
            out.extend_from_slice(&commit.0);
        }
    }
}

/// The one size limit both the encoder and the decoder of a kind apply.
fn check_len(kind: u8, len: usize) -> Result<()> {
    let (what, max) = if kind == KIND_SLICE {
        ("slice length", MAX_SLICE_LEN)
    } else {
        ("proof length", MAX_PROOF_LEN)
    };
    if len > max {
        return Err(Error::Limit { what, max: max as u64 });
    }
    Ok(())
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (&x, rest) = self.b.split_first().ok_or(bad("proof is truncated"))?;
        self.b = rest;
        Ok(x)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (x, rest) = self.b.split_at_checked(n).ok_or(bad("proof is truncated"))?;
        self.b = rest;
        Ok(x)
    }

    fn len(&mut self) -> Result<usize> {
        let (n, used) = read_varint(self.b)?;
        self.b = &self.b[used..];
        Ok(n)
    }

    fn u64(&mut self) -> Result<u64> {
        let (n, used) = varint::decode_u64(self.b).map_err(|_| bad("bad varint"))?;
        self.b = &self.b[used..];
        Ok(n)
    }

    /// A count of items each at least `min` bytes long.
    fn count(&mut self, min: usize) -> Result<usize> {
        let n = self.len()?;
        if n.saturating_mul(min) > self.b.len() {
            return Err(bad("proof count exceeds its bytes"));
        }
        Ok(n)
    }

    /// An empty list for `n` counted items. An item in memory is larger
    /// than its least encoding (a slice table 120 bytes for 3), so at most
    /// [`RESERVE_ITEMS`] are reserved up front and the rest grow as items
    /// are read: a count alone does not reserve a multiple of the input.
    fn list<T>(n: usize) -> Vec<T> {
        Vec::with_capacity(n.min(RESERVE_ITEMS))
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(Hash(a))
    }

    fn nonce(&mut self) -> Result<[u8; NONCE_LEN]> {
        let mut a = [0u8; NONCE_LEN];
        a.copy_from_slice(self.take(NONCE_LEN)?);
        Ok(a)
    }

    fn text(&mut self) -> Result<String> {
        let n = self.len()?;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| bad("proof text is not utf-8"))
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let n = self.len()?;
        Ok(self.take(n)?.to_vec())
    }

    fn anchor(&mut self) -> Result<Anchor> {
        match self.byte()? {
            0 => Ok(Anchor::Db),
            1 => {
                let (tree, db_root) = match self.byte()? {
                    0 => (Tree::Db, None),
                    1 => {
                        let l = self.byte()?;
                        (Tree::Level(l), Some(self.hash()?))
                    }
                    _ => return Err(bad("bad tree tag")),
                };
                let n = self.count(33)?;
                let mut levels = Self::list(n);
                for _ in 0..n {
                    let l = self.byte()?;
                    levels.push((l, self.hash()?));
                }
                Ok(Anchor::State { tree, db_root, levels })
            }
            _ => Err(bad("bad anchor tag")),
        }
    }

    fn part(&mut self) -> Result<FieldPart> {
        match self.byte()? {
            0 => {
                let name = self.text()?;
                let nonce = self.nonce()?;
                let ce = self.bytes()?;
                Ok(FieldPart::Open { name, nonce, ce })
            }
            1 => {
                let name = self.text()?;
                Ok(FieldPart::Sealed {
                    name,
                    commit: self.hash()?,
                })
            }
            _ => Err(bad("bad field tag")),
        }
    }

    fn parts(&mut self) -> Result<Vec<FieldPart>> {
        let n = self.count(2)?;
        if n as u64 > MAX_FIELDS {
            return Err(bad("field count is above the limit"));
        }
        let mut out = Self::list(n);
        for _ in 0..n {
            out.push(self.part()?);
        }
        Ok(out)
    }

    fn header(&mut self, kind: u8) -> Result<()> {
        check_len(kind, self.b.len())?;
        let format = self.byte()?;
        if format != FORMAT {
            return Err(Error::Unsupported {
                found: (u16::from(format), 0),
                supported: (u16::from(FORMAT), 0),
            });
        }
        let found_kind = self.byte()?;
        if found_kind != kind {
            return Err(Error::Unsupported {
                found: (u16::from(format), u16::from(found_kind)),
                supported: (u16::from(FORMAT), u16::from(kind)),
            });
        }
        Ok(())
    }

    fn end(&self) -> Result<()> {
        if self.b.is_empty() { Ok(()) } else { Err(bad("proof has trailing bytes")) }
    }
}

impl Proof {
    /// Proof bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![FORMAT, KIND_PROOF];
        out.extend_from_slice(&self.root.0);
        put_anchor(&mut out, &self.anchor)?;
        put_text(&mut out, &self.table);
        put_text(&mut out, &self.id);
        put_len(&mut out, self.tables.len());
        for (name, root) in &self.tables {
            put_text(&mut out, name);
            out.extend_from_slice(&root.0);
        }
        put_len(&mut out, self.nodes.len());
        for n in &self.nodes {
            put_len(&mut out, n.len());
            out.extend_from_slice(n);
        }
        match &self.record {
            RecordPart::Hash(h) => {
                out.push(0);
                out.extend_from_slice(&h.0);
            }
            RecordPart::Fields(parts) => {
                out.push(1);
                put_len(&mut out, parts.len());
                for p in parts {
                    put_part(&mut out, p);
                }
            }
            RecordPart::Paths { count, fields } => {
                out.push(2);
                varint::encode_u64(*count, &mut out);
                put_len(&mut out, fields.len());
                for f in fields {
                    varint::encode_u64(f.index, &mut out);
                    put_text(&mut out, &f.name);
                    out.extend_from_slice(&f.nonce);
                    put_len(&mut out, f.ce.len());
                    out.extend_from_slice(&f.ce);
                    put_len(&mut out, f.siblings.len());
                    for s in &f.siblings {
                        out.extend_from_slice(&s.0);
                    }
                }
            }
        }
        check_len(KIND_PROOF, out.len())?;
        Ok(out)
    }

    /// Decodes proof bytes. Checks only the layout; [`verify_proof`]
    /// checks the content.
    pub fn decode(bytes: &[u8]) -> Result<Proof> {
        let mut r = Reader { b: bytes };
        r.header(KIND_PROOF)?;
        let root = r.hash()?;
        let anchor = r.anchor()?;
        let table = r.text()?;
        let id = r.text()?;
        let n = r.count(34)?;
        let mut tables = Reader::list(n);
        for _ in 0..n {
            let name = r.text()?;
            tables.push((name, r.hash()?));
        }
        let n = r.count(2)?;
        // A path that verifies runs from a root of height at most
        // `MAX_HEIGHT` down to a leaf, one node per level.
        if n > usize::from(MAX_HEIGHT) + 1 {
            return Err(bad("proof has more nodes than a path can"));
        }
        let mut nodes = Vec::with_capacity(n);
        for _ in 0..n {
            nodes.push(r.bytes()?);
        }
        let record = match r.byte()? {
            0 => RecordPart::Hash(r.hash()?),
            1 => RecordPart::Fields(r.parts()?),
            2 => {
                let count = r.u64()?;
                if count > MAX_FIELDS {
                    return Err(bad("field count is above the limit"));
                }
                let n = r.count(NONCE_LEN + 4)?;
                let mut fields = Reader::list(n);
                for _ in 0..n {
                    let index = r.u64()?;
                    let name = r.text()?;
                    let nonce = r.nonce()?;
                    let ce = r.bytes()?;
                    let s = r.count(32)?;
                    let mut siblings = Reader::list(s);
                    for _ in 0..s {
                        siblings.push(r.hash()?);
                    }
                    fields.push(FieldPath {
                        index,
                        name,
                        nonce,
                        ce,
                        siblings,
                    });
                }
                RecordPart::Paths { count, fields }
            }
            _ => return Err(bad("bad record tag")),
        };
        r.end()?;
        Ok(Proof {
            root,
            anchor,
            table,
            id,
            tables,
            nodes,
            record,
        })
    }

    /// The text form (see the module docs).
    pub fn to_text(&self) -> Result<String> {
        let bytes = self.encode()?;
        let mut out = String::new();
        out.push_str(TEXT_HEADER);
        out.push('\n');
        let kind = match self.anchor {
            Anchor::Db => "db",
            Anchor::State { .. } => "state",
        };
        out.push_str(&format!("root {kind} v1:{}\n", self.root.to_hex()));
        match self.anchor.tree() {
            Tree::Db => out.push_str("tree db\n"),
            Tree::Level(l) => out.push_str(&format!("tree level {l}\n")),
        }
        out.push_str(&format!("table {}\n", escape(&self.table)));
        out.push_str(&format!("id {}\n", escape(&self.id)));
        let open: Vec<String> = match &self.record {
            RecordPart::Hash(_) => Vec::new(),
            RecordPart::Fields(parts) => parts
                .iter()
                .filter(|p| matches!(p, FieldPart::Open { .. }))
                .map(|p| escape(p.name()))
                .collect(),
            RecordPart::Paths { fields, .. } => fields.iter().map(|f| escape(&f.name)).collect(),
        };
        out.push_str(&format!("open {}", open.len()));
        for name in &open {
            out.push(' ');
            out.push_str(name);
        }
        out.push('\n');
        out.push_str("begin\n");
        let b64 = base64::encode(&bytes);
        for chunk in b64.as_bytes().chunks(TEXT_WIDTH) {
            out.push_str(std::str::from_utf8(chunk).map_err(|_| Error::invalid("base64 is ascii"))?);
            out.push('\n');
        }
        out.push_str("end\n");
        Ok(out)
    }

    /// Parses the text form. The text must be exactly what
    /// [`Proof::to_text`] writes for the proof in its body.
    pub fn from_text(text: &str) -> Result<Proof> {
        let parse = |line: usize, msg: &str| Error::Parse {
            file: None,
            line: u32::try_from(line).unwrap_or(u32::MAX),
            msg: msg.to_owned(),
        };
        if text.len() > MAX_PROOF_LEN * 2 {
            return Err(parse(1, "proof text is too long"));
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let header = lines[0];
        if header != TEXT_HEADER {
            if let Some(version) = header.strip_prefix("cretula-proof ")
                && !version.is_empty()
                && (version == "0" || !version.starts_with('0'))
                && version.bytes().all(|b| b.is_ascii_digit())
            {
                // The error's version fields cannot carry arbitrarily large decimals.
                return Err(Error::Unsupported {
                    found: (version.parse::<u16>().unwrap_or(u16::MAX), 0),
                    supported: (1, 0),
                });
            }
            return Err(parse(1, "first line is not the proof header"));
        }
        let begin = lines.iter().position(|l| *l == "begin").ok_or(parse(1, "no begin line"))?;
        let end = lines.iter().position(|l| *l == "end").ok_or(parse(1, "no end line"))?;
        if end <= begin {
            return Err(parse(end + 1, "end comes before begin"));
        }
        let body: String = lines[begin + 1..end].concat();
        let bytes = base64::decode(body.as_bytes()).map_err(|e| parse(begin + 2, &format!("bad base64: {e}")))?;
        let proof = Proof::decode(&bytes).map_err(|e| match e {
            Error::Unsupported { .. } => e,
            _ => parse(begin + 2, &e.to_string()),
        })?;
        let again = proof.to_text().map_err(|e| parse(1, &e.to_string()))?;
        if again != text {
            let line = again
                .split('\n')
                .zip(text.split('\n'))
                .position(|(a, b)| a != b)
                .map_or(lines.len(), |i| i + 1);
            return Err(parse(line, "text differs from the proof it carries"));
        }
        Ok(proof)
    }
}

/// [`Proof::decode`] then [`verify_proof`].
pub fn verify_proof_bytes(bytes: &[u8], root: &Hash) -> Result<Verified> {
    verify_proof(&Proof::decode(bytes)?, root)
}

/// [`Proof::from_text`] then [`verify_proof`].
pub fn verify_proof_text(text: &str, root: &Hash) -> Result<Verified> {
    verify_proof(&Proof::from_text(text)?, root)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_whitespace() || c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

fn put_slice_node(out: &mut Vec<u8>, n: &SliceNode) -> Result<()> {
    put_len(out, n.bytes.len());
    out.extend_from_slice(&n.bytes);
    let (height, entries) = decode_node(&n.bytes).map_err(|_| Error::invalid("slice node bytes do not decode"))?;
    if entries.len() != n.children.len() {
        return Err(Error::invalid("slice node has the wrong number of children"));
    }
    for c in &n.children {
        match (height, c) {
            (_, SliceChild::Cut) => out.push(0),
            (1.., SliceChild::Node(child)) => {
                out.push(1);
                put_slice_node(out, child)?;
            }
            (0, SliceChild::Record(parts)) => {
                out.push(1);
                put_len(out, parts.len());
                for p in parts {
                    put_part(out, p);
                }
            }
            _ => return Err(Error::invalid("slice child does not fit its node")),
        }
    }
    Ok(())
}

fn read_slice_node(r: &mut Reader<'_>, depth: u8) -> Result<SliceNode> {
    if depth > MAX_HEIGHT {
        return Err(bad("slice is too deep"));
    }
    let bytes = r.bytes()?;
    let (height, entries) = decode_node(&bytes)?;
    let mut children = Vec::with_capacity(entries.len());
    for _ in 0..entries.len() {
        children.push(match (r.byte()?, height) {
            (0, _) => SliceChild::Cut,
            (1, 0) => SliceChild::Record(r.parts()?),
            (1, _) => SliceChild::Node(read_slice_node(r, depth + 1)?),
            _ => return Err(bad("bad slice child tag")),
        });
    }
    Ok(SliceNode { bytes, children })
}

impl Slice {
    /// Slice bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![FORMAT, KIND_SLICE];
        out.extend_from_slice(&self.root.0);
        put_anchor(&mut out, &self.anchor)?;
        put_len(&mut out, self.tables.len());
        for t in &self.tables {
            match t {
                SliceTable::Cut { name, root } => {
                    put_text(&mut out, name);
                    out.push(0);
                    out.extend_from_slice(&root.0);
                }
                SliceTable::Kept {
                    name,
                    cut_prefixes,
                    cut_fields,
                    tree,
                } => {
                    put_text(&mut out, name);
                    out.push(1);
                    put_len(&mut out, cut_prefixes.len());
                    for p in cut_prefixes {
                        put_text(&mut out, p);
                    }
                    put_len(&mut out, cut_fields.len());
                    for f in cut_fields {
                        put_text(&mut out, f);
                    }
                    put_slice_node(&mut out, tree)?;
                }
            }
            check_len(KIND_SLICE, out.len())?;
        }
        check_len(KIND_SLICE, out.len())?;
        Ok(out)
    }

    /// Decodes slice bytes. Checks only the layout; [`verify_slice`]
    /// checks the content.
    pub fn decode(bytes: &[u8]) -> Result<Slice> {
        let mut r = Reader { b: bytes };
        r.header(KIND_SLICE)?;
        let root = r.hash()?;
        let anchor = r.anchor()?;
        let n = r.count(3)?;
        let mut tables = Reader::list(n);
        for _ in 0..n {
            let name = r.text()?;
            tables.push(match r.byte()? {
                0 => SliceTable::Cut { name, root: r.hash()? },
                1 => {
                    let p = r.count(2)?;
                    let mut cut_prefixes = Reader::list(p);
                    for _ in 0..p {
                        cut_prefixes.push(r.text()?);
                    }
                    let f = r.count(2)?;
                    let mut cut_fields = Reader::list(f);
                    for _ in 0..f {
                        cut_fields.push(r.text()?);
                    }
                    let tree = read_slice_node(&mut r, 0)?;
                    SliceTable::Kept {
                        name,
                        cut_prefixes,
                        cut_fields,
                        tree,
                    }
                }
                _ => return Err(bad("bad slice table tag")),
            });
        }
        r.end()?;
        Ok(Slice { root, anchor, tables })
    }
}

#[cfg(feature = "build")]
pub use make::{AnchorSpec, RecordSource, RecordVersion, Reveal, SliceSpec, TableSpec, make_slice, prove};

#[cfg(feature = "build")]
mod make {
    use std::collections::HashSet;

    use super::{
        Anchor, FieldPart, FieldPath, Proof, RecordPart, Slice, SliceChild, SliceNode, SliceTable, Tree, covering,
        merkle_root, split_point,
    };
    use crate::ce;
    use crate::commit::{DbRoot, State};
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing;
    use crate::prolly::{Node, NodeSource};
    use crate::record::{Masked, Record};

    /// A stored record version.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum RecordVersion {
        /// The full version: values and nonces.
        Full(Record),
        /// The masked version: names and value commitments.
        Masked(Masked),
    }

    impl RecordVersion {
        fn table_id(&self) -> (&str, &str) {
            match self {
                RecordVersion::Full(r) => (&r.table, &r.id),
                RecordVersion::Masked(m) => (&m.table, &m.id),
            }
        }

        /// Every field, opened where `open` says so. Opening a field of a
        /// masked version is [`Error::Purged`].
        fn parts(&self, open: &dyn Fn(&str) -> bool) -> Result<Vec<FieldPart>> {
            match self {
                RecordVersion::Full(r) => r
                    .fields
                    .iter()
                    .map(|f| {
                        let ce = ce::encode(&f.value).map_err(|e| Error::invalid(&e.to_string()))?;
                        Ok(if open(&f.name) {
                            FieldPart::Open {
                                name: f.name.clone(),
                                nonce: f.nonce,
                                ce,
                            }
                        } else {
                            FieldPart::Sealed {
                                name: f.name.clone(),
                                commit: hashing::vcommit(&f.nonce, &ce),
                            }
                        })
                    })
                    .collect(),
                RecordVersion::Masked(m) => m
                    .fields
                    .iter()
                    .map(|(name, commit)| {
                        if open(name) {
                            Err(Error::Purged)
                        } else {
                            Ok(FieldPart::Sealed {
                                name: name.clone(),
                                commit: *commit,
                            })
                        }
                    })
                    .collect(),
            }
        }
    }

    /// Where record versions are read from, by record hash.
    pub trait RecordSource {
        /// The record version whose hash is `h`. A missing record is an
        /// error.
        fn record(&self, h: &Hash) -> Result<RecordVersion>;
    }

    /// What a proof opens.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Reveal {
        /// Nothing: the record hash only.
        Hash,
        /// Every field.
        All,
        /// Every field listed by name and commitment; these fields open.
        Fields(Vec<String>),
        /// Merkle paths of these fields only; other names stay hidden.
        Paths(Vec<String>),
    }

    /// What the trusted root is.
    #[derive(Clone, Copy, Debug)]
    pub enum AnchorSpec<'a> {
        /// The database root object being proven.
        Db,
        /// A state; the object being proven is its `tree`.
        State {
            /// The state.
            state: &'a State,
            /// Which of its roots the object is.
            tree: Tree,
        },
    }

    fn anchor_of(tree_obj: &DbRoot, spec: &AnchorSpec<'_>) -> Result<(Hash, Anchor)> {
        let h = tree_obj.hash()?;
        match spec {
            AnchorSpec::Db => Ok((h, Anchor::Db)),
            AnchorSpec::State { state, tree } => {
                let (db_root, levels) = match tree {
                    Tree::Db => {
                        if state.db_root != h {
                            return Err(Error::invalid("the object is not the state's database root"));
                        }
                        (None, state.level_roots.clone())
                    }
                    Tree::Level(l) => {
                        if state.level(*l) != Some(h) {
                            return Err(Error::invalid("the object is not the state's level root"));
                        }
                        let others = state.level_roots.iter().filter(|(x, _)| x != l).copied().collect();
                        (Some(state.db_root), others)
                    }
                };
                Ok((
                    state.hash()?,
                    Anchor::State {
                        tree: *tree,
                        db_root,
                        levels,
                    },
                ))
            }
        }
    }

    fn audit_path(i: usize, leaves: &[Hash], out: &mut Vec<Hash>) {
        if leaves.len() <= 1 {
            return;
        }
        let k = split_point(leaves.len() as u64) as usize;
        if i < k {
            audit_path(i, &leaves[..k], out);
            out.push(merkle_root(&leaves[k..]));
        } else {
            audit_path(i - k, &leaves[k..], out);
            out.push(merkle_root(&leaves[..k]));
        }
    }

    /// A proof that the tree of `tree_obj` holds `(table, id)`, opening
    /// what `reveal` asks. `NotFound` when the record is not there.
    pub fn prove(
        nodes: &dyn NodeSource,
        records: &dyn RecordSource,
        tree_obj: &DbRoot,
        anchor: &AnchorSpec<'_>,
        table: &str,
        id: &str,
        reveal: &Reveal,
    ) -> Result<Proof> {
        let (root, anchor) = anchor_of(tree_obj, anchor)?;
        let mut h = tree_obj.get(table).ok_or(Error::NotFound)?;
        let key = id.as_bytes();
        let mut path = Vec::new();
        let leaf = loop {
            let bytes = nodes.node(&h)?.into_owned();
            let node = Node::decode(&bytes)?;
            path.push(bytes);
            if node.height == 0 {
                let i = node
                    .entries
                    .binary_search_by(|(k, _)| k.as_slice().cmp(key))
                    .map_err(|_| Error::NotFound)?;
                break node.entries[i].1;
            }
            let j = node.entries.partition_point(|(k, _)| k.as_slice() < key);
            h = node.entries.get(j).ok_or(Error::NotFound)?.1;
        };
        let record = match reveal {
            Reveal::Hash => RecordPart::Hash(leaf),
            _ => {
                let rec = records.record(&leaf)?;
                if rec.table_id() != (table, id) {
                    return Err(Error::Corrupt {
                        page: None,
                        what: "record differs from its tree entry",
                    });
                }
                match reveal {
                    Reveal::Hash => RecordPart::Hash(leaf),
                    Reveal::All => RecordPart::Fields(rec.parts(&|_| true)?),
                    Reveal::Fields(names) => RecordPart::Fields(rec.parts(&|n| names.iter().any(|x| x.as_str() == n))?),
                    Reveal::Paths(names) => {
                        let wanted: HashSet<&str> = names.iter().map(String::as_str).collect();
                        let parts = rec.parts(&|n| wanted.contains(n))?;
                        let leaves: Vec<Hash> = parts.iter().map(FieldPart::leaf).collect();
                        let mut fields = Vec::new();
                        for (i, p) in parts.iter().enumerate() {
                            if let FieldPart::Open { name, nonce, ce } = p {
                                let mut siblings = Vec::new();
                                audit_path(i, &leaves, &mut siblings);
                                fields.push(FieldPath {
                                    index: i as u64,
                                    name: name.clone(),
                                    nonce: *nonce,
                                    ce: ce.clone(),
                                    siblings,
                                });
                            }
                        }
                        if fields.len() != wanted.len() {
                            return Err(Error::NotFound);
                        }
                        RecordPart::Paths {
                            count: parts.len() as u64,
                            fields,
                        }
                    }
                }
            }
        };
        let tables = tree_obj.tables.iter().filter(|(n, _)| n != table).cloned().collect();
        Ok(Proof {
            root,
            anchor,
            table: table.to_owned(),
            id: id.to_owned(),
            tables,
            nodes: path,
            record,
        })
    }

    /// One kept table of a slice and what is cut from it.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct TableSpec {
        /// Table name.
        pub name: String,
        /// Id prefixes to cut.
        pub cut_prefixes: Vec<String>,
        /// Field names to cut.
        pub cut_fields: Vec<String>,
    }

    /// What a slice keeps. Tables not listed are cut whole; listed tables
    /// that are empty are simply absent.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct SliceSpec {
        /// Kept tables.
        pub tables: Vec<TableSpec>,
    }

    struct Cx<'a> {
        nodes: &'a dyn NodeSource,
        records: &'a dyn RecordSource,
        prefixes: Vec<String>,
        fields: Vec<String>,
    }

    /// The slice of the tree of `tree_obj` that `spec` keeps.
    pub fn make_slice(
        nodes: &dyn NodeSource,
        records: &dyn RecordSource,
        tree_obj: &DbRoot,
        anchor: &AnchorSpec<'_>,
        spec: &SliceSpec,
    ) -> Result<Slice> {
        let (root, anchor) = anchor_of(tree_obj, anchor)?;
        let mut tables = Vec::with_capacity(tree_obj.tables.len());
        for (name, troot) in &tree_obj.tables {
            let Some(ts) = spec.tables.iter().find(|t| &t.name == name) else {
                tables.push(SliceTable::Cut {
                    name: name.clone(),
                    root: *troot,
                });
                continue;
            };
            let mut prefixes = ts.cut_prefixes.clone();
            prefixes.sort();
            prefixes.dedup();
            let mut kept: Vec<String> = Vec::with_capacity(prefixes.len());
            for p in prefixes {
                if p.is_empty() {
                    return Err(Error::invalid("cut prefix is empty; cut the whole table instead"));
                }
                if !kept.last().is_some_and(|q| p.starts_with(q.as_str())) {
                    kept.push(p);
                }
            }
            let mut fields = ts.cut_fields.clone();
            fields.sort();
            fields.dedup();
            let cx = Cx {
                nodes,
                records,
                prefixes: kept,
                fields,
            };
            let tree = slice_node(&cx, troot, None)?;
            tables.push(SliceTable::Kept {
                name: name.clone(),
                cut_prefixes: cx.prefixes,
                cut_fields: cx.fields,
                tree,
            });
        }
        Ok(Slice { root, anchor, tables })
    }

    fn slice_node(cx: &Cx<'_>, h: &Hash, lo: Option<&[u8]>) -> Result<SliceNode> {
        let bytes = cx.nodes.node(h)?.into_owned();
        let node = Node::decode(&bytes)?;
        let mut children = Vec::with_capacity(node.entries.len());
        for (j, (key, child)) in node.entries.iter().enumerate() {
            let lo_j: Option<&[u8]> = if j > 0 { Some(node.entries[j - 1].0.as_slice()) } else { lo };
            let under = covering(&cx.prefixes, key);
            children.push(if node.height == 0 {
                if under.is_some() {
                    SliceChild::Cut
                } else {
                    let rec = cx.records.record(child)?;
                    SliceChild::Record(rec.parts(&|n| cx.fields.binary_search_by(|f| f.as_str().cmp(n)).is_err())?)
                }
            } else if under.is_some_and(|p| lo_j.is_some_and(|l| l.starts_with(p.as_bytes()))) {
                SliceChild::Cut
            } else {
                SliceChild::Node(slice_node(cx, child, lo_j)?)
            });
        }
        Ok(SliceNode { bytes, children })
    }
}

#[cfg(feature = "store")]
pub use store_side::{StoreRecords, prove_in_db, prove_in_state};

#[cfg(feature = "store")]
mod store_side {
    use super::{AnchorSpec, Proof, RecordSource, RecordVersion, Reveal, Tree, prove};
    use crate::commit;
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing::StoreNodes;
    use crate::record::{Masked, Record};
    use crate::storage::{BackendRead, ObjKind, Repr};

    /// Reads record versions through a snapshot or transaction.
    #[derive(Clone, Copy)]
    pub struct StoreRecords<'a>(pub &'a dyn BackendRead);

    impl RecordSource for StoreRecords<'_> {
        fn record(&self, h: &Hash) -> Result<RecordVersion> {
            let obj = self.0.object(h)?.ok_or(Error::Corrupt {
                page: None,
                what: "record is missing",
            })?;
            if obj.kind != ObjKind::RECORD {
                return Err(Error::Corrupt {
                    page: None,
                    what: "tree leaf does not name a record",
                });
            }
            Ok(match obj.repr {
                Repr::Full => RecordVersion::Full(Record::decode(&obj.bytes)?),
                Repr::Masked => RecordVersion::Masked(Masked::decode(&obj.bytes)?),
            })
        }
    }

    /// A proof of `(table, id)` in the database root object `db_root`,
    /// trusting that root.
    pub fn prove_in_db(r: &dyn BackendRead, db_root: &Hash, table: &str, id: &str, reveal: &Reveal) -> Result<Proof> {
        let tree = commit::read_db(r, db_root)?;
        prove(&StoreNodes(r), &StoreRecords(r), &tree, &AnchorSpec::Db, table, id, reveal)
    }

    /// A proof of `(table, id)` in tree `tree` of the commit `commit`'s
    /// state, trusting the state hash (what a snapshot seal signs).
    pub fn prove_in_state(
        r: &dyn BackendRead,
        commit: &Hash,
        tree: Tree,
        table: &str,
        id: &str,
        reveal: &Reveal,
    ) -> Result<Proof> {
        let state = commit::read_commit(r, commit)?.state();
        let obj = match tree {
            Tree::Db => state.db_root,
            Tree::Level(l) => state.level(l).ok_or(Error::NotFound)?,
        };
        let tree_obj = commit::read_db(r, &obj)?;
        prove(
            &StoreNodes(r),
            &StoreRecords(r),
            &tree_obj,
            &AnchorSpec::State { state: &state, tree },
            table,
            id,
            reveal,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_point_never_overflows() {
        assert_eq!(split_point(2), 1);
        assert_eq!(split_point(3), 2);
        assert_eq!(split_point(4), 2);
        assert_eq!(split_point(5), 4);
        assert_eq!(split_point(1 << 63), 1 << 62);
        assert_eq!(split_point((1 << 63) + 1), 1 << 63);
        assert_eq!(split_point(u64::MAX), 1 << 63);
        for n in 2..2000u64 {
            let k = split_point(n);
            assert!(k.is_power_of_two() && k < n && k * 2 >= n, "n = {n}");
        }
    }

    #[test]
    fn path_root_with_huge_counts_returns() {
        let leaf = Hash([1; 32]);
        assert!(path_root(0, u64::MAX, leaf, &[]).is_err());
        assert!(path_root(u64::MAX - 1, u64::MAX, leaf, &[leaf; 64]).is_err());
    }
}
