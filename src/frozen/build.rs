// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Build a frozen pack from dump text. Compiled only with the `build` feature.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::frozen_profile::{self, KeptRow, ReleaseProfile, Skeleton};
use crate::hash::sha256::sha256;
use crate::hashing::{self, db_root};
use crate::prolly;
use crate::proof::{FieldPart, Slice, SliceChild, SliceTable};
use crate::record::{self, Field};
use crate::vlz;
use crate::vtx::{self, Dump, Record};

use super::format::*;

/// Where a record came from. [`DumpSource`] is the dump-text implementation.
pub trait RecordSource {
    /// Table names in any order.
    fn table_names(&self) -> Vec<String>;
    /// Records of `table` as `(partition, record)`. Partition is the dump scope.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot produce that table.
    fn records_of(&self, table: &str) -> Result<Vec<(String, Record)>>;
}

/// Dump files merged by table name.
#[derive(Clone, Debug, Default)]
pub struct DumpSource {
    tables: BTreeMap<String, TableRows>,
}

#[derive(Clone, Debug)]
struct Stored {
    scope: String,
    rec: Record,
}

#[derive(Clone, Debug, Default)]
struct TableRows {
    rows: Vec<Stored>,
    ids: BTreeSet<String>,
}

impl DumpSource {
    /// An empty source.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses loose dump text and merges it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parse`] for dump text that does not parse, and
    /// [`Error::Invalid`] for a duplicate id.
    pub fn add_vtx(&mut self, file: &str, text: &str) -> Result<()> {
        let dump = vtx::parse_loose(text).map_err(|err| Error::Parse {
            file: Some(file.to_owned()),
            line: err.line,
            msg: err.message,
        })?;
        self.add_dump(dump)
    }

    /// Merges an already parsed dump.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a bad table name or a duplicate id.
    pub fn add_dump(&mut self, dump: Dump) -> Result<()> {
        if !record::table_name_ok(&dump.table) {
            return Err(Error::invalid("table name must be 1 to 128 bytes without NUL"));
        }
        let rows = self.tables.entry(dump.table).or_default();
        for rec in dump.records {
            if !rows.ids.insert(rec.id().to_owned()) {
                return Err(Error::invalid("duplicate record id"));
            }
            rows.rows.push(Stored {
                scope: dump.scope.clone(),
                rec,
            });
        }
        Ok(())
    }

    /// Number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tables.values().map(|rows| rows.rows.len()).sum()
    }

    /// Whether nothing has been added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tables.values().all(|rows| rows.rows.is_empty())
    }
}

impl RecordSource for DumpSource {
    fn table_names(&self) -> Vec<String> {
        self.tables.keys().cloned().collect()
    }

    fn records_of(&self, table: &str) -> Result<Vec<(String, Record)>> {
        Ok(self
            .tables
            .get(table)
            .map(|rows| rows.rows.iter().map(|row| (row.scope.clone(), row.rec.clone())).collect())
            .unwrap_or_default())
    }
}

/// One key of a bundle and the records it pulls in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleKey {
    /// Lookup key. Keys longer than 64 bytes are rejected at read time.
    pub key: String,
    /// Items in the order a caller wants them returned.
    pub items: Vec<BundlePick>,
}

/// One record, and optionally one field, inside a bundle key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePick {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Field name. Empty means the whole record.
    pub field: String,
}

/// A named bundle of related records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleSpec {
    /// Bundle name.
    pub name: String,
    /// Keys. Stored in ascending byte order.
    pub keys: Vec<BundleKey>,
}

/// Two-letter direct table. The field value must be two bytes in `a`..=`z`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LetterSpec {
    /// Index name.
    pub name: String,
    /// Table the letters come from.
    pub table: String,
    /// Field that holds the two letters.
    pub field: String,
}

/// Weighted rows grouped by a string field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSpec {
    /// Pool name.
    pub name: String,
    /// Table.
    pub table: String,
    /// String field used as the pool key.
    pub key_field: String,
    /// Integer field used as the weight. Zero and negative weights are skipped
    /// or rejected: zero is skipped, negative is an error.
    pub weight_field: String,
}

/// Digit prefix trie over a string field of ASCII digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrieSpec {
    /// Trie name.
    pub name: String,
    /// Table.
    pub table: String,
    /// Digit field.
    pub field: String,
}

/// Rows grouped by a string field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSpec {
    /// Group name.
    pub name: String,
    /// Table.
    pub table: String,
    /// String field.
    pub field: String,
}

/// What a pack keeps and which accelerators it carries.
///
/// Specs are stored in ascending name order. Bundle items keep the order
/// given here after duplicate `(table, id, field)` entries are removed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FreezeProfile {
    /// Header generation. The same input and profile always write the same bytes.
    pub generation: u64,
    /// Compress cold string blocks with VLZ.
    pub compress_cold: bool,
    /// Compress hot string blocks. `from_static` then cannot borrow them.
    pub compress_hot: bool,
    /// Write the proof section.
    pub proof: bool,
    /// Live field used as the partition. Empty uses the dump scope.
    pub partition_field: String,
    /// `(table, partition)` pairs whose string blocks are cold.
    pub cold: Vec<(String, String)>,
    /// Tables left out of the pack.
    pub drop_tables: Vec<String>,
    /// When a table is listed, only ids that start with one of its prefixes stay.
    pub id_prefixes: Vec<(String, Vec<String>)>,
    /// Top-level fields omitted from the pack. Their commitments go in the proof.
    pub drop_fields: Vec<(String, Vec<String>)>,
    /// Bundles.
    pub bundles: Vec<BundleSpec>,
    /// Two-letter tables.
    pub letters: Vec<LetterSpec>,
    /// Weighted pools.
    pub pools: Vec<PoolSpec>,
    /// Digit tries.
    pub tries: Vec<TrieSpec>,
    /// Groups.
    pub groups: Vec<GroupSpec>,
}

impl Default for FreezeProfile {
    fn default() -> Self {
        Self {
            generation: 1,
            compress_cold: true,
            compress_hot: false,
            proof: true,
            partition_field: String::new(),
            cold: Vec::new(),
            drop_tables: Vec::new(),
            id_prefixes: Vec::new(),
            drop_fields: Vec::new(),
            bundles: Vec::new(),
            letters: Vec::new(),
            pools: Vec::new(),
            tries: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// Byte size of one section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionSize {
    /// Short section name.
    pub name: &'static str,
    /// Payload bytes, not counting the directory entry.
    pub bytes: u64,
}

/// Summary of one build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeReport {
    /// File length, trailer included.
    pub byte_len: u64,
    /// Records written.
    pub records: u64,
    /// Sliced database root.
    pub root: Hash,
    /// SHA-256 of the file without its trailer.
    pub pack_hash: Hash,
    /// Sections in file order.
    pub sections: Vec<SectionSize>,
}

/// Writes a pack into memory.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for a profile or a dump the builder cannot
/// represent, and [`Error::Limit`] when a block or a table is too large.
pub fn build_pack(src: &impl RecordSource, profile: &FreezeProfile) -> Result<Vec<u8>> {
    Ok(build_pack_report(src, profile)?.0)
}

/// Writes a pack and returns the file bytes together with a size report.
///
/// # Errors
///
/// Same as [`build_pack`].
pub fn build_pack_report(src: &impl RecordSource, profile: &FreezeProfile) -> Result<(Vec<u8>, FreezeReport)> {
    assemble(src, profile)
}

raw_pub! {
/// Writes a pack to `out`. Public with `raw` only: a caller-owned sink;
/// [`build_pack`] and [`build_pack_report`] return the bytes.
///
/// # Errors
///
/// Same as [`build_pack`], plus any error from `out`.
pub fn write_pack(src: &impl RecordSource, profile: &FreezeProfile, out: &mut dyn Write) -> Result<FreezeReport> {
    let (bytes, report) = assemble(src, profile)?;
    out.write_all(&bytes)?;
    Ok(report)
}
}

struct InField {
    name: String,
    nonce: [u8; 16],
    /// Set for a live field that stays in the pack.
    value: Option<Value>,
    /// Set for an omitted live field and for every masked field.
    commitment: Option<Hash>,
    omitted: bool,
}

struct Logical {
    id: String,
    part: String,
    masked: bool,
    fields: Vec<InField>,
    hash: Hash,
}

struct BlockBuild {
    part: u32,
    hot: bool,
    compress: bool,
    data: Vec<u8>,
    index: BTreeMap<Vec<u8>, (u32, u32)>,
}

struct OutRow {
    id: String,
    part: u32,
    masked: bool,
    hash: Hash,
    body: Vec<u8>,
    proof: Vec<u8>,
}

struct OutTable {
    name: String,
    rows: Vec<OutRow>,
}

fn assemble(src: &impl RecordSource, profile: &FreezeProfile) -> Result<(Vec<u8>, FreezeReport)> {
    let (profile, sections, root, record_count) = freeze_sections(src, profile)?;
    let profile_hash = Hash(sha256(&profile_bytes(&profile)));
    let flags = if profile.proof { FLAG_PROOF } else { 0 };
    let bytes = seal(flags, profile.generation, root, profile_hash, &sections);
    let pack_hash = Hash(sha256(&bytes[..bytes.len() - TRAILER]));
    let report = FreezeReport {
        byte_len: bytes.len() as u64,
        records: record_count,
        root,
        pack_hash,
        sections: sections
            .iter()
            .map(|section| SectionSize {
                name: section_name(section.kind),
                bytes: section.bytes.len() as u64,
            })
            .collect(),
    };
    Ok((bytes, report))
}

/// The normalized profile, the sections kinds 1 to 12 that apply to it, the
/// root of the kept rows, and the record count. A 1.0 pack seals them with
/// the profile hash; a formal body takes the sections only.
fn freeze_sections(src: &impl RecordSource, profile: &FreezeProfile) -> Result<(FreezeProfile, Vec<Section>, Hash, u64)> {
    let profile = normalize(profile)?;
    let logical = load_logical(src, &profile)?;
    let names = collect_names(&logical, &profile)?;
    let name_of = name_ids(&names);
    let parts = collect_parts(&logical);
    let part_of: BTreeMap<(String, String), u32> = parts
        .iter()
        .enumerate()
        .map(|(index, pair)| (pair.clone(), index as u32))
        .collect();

    let mut blocks: Vec<BlockBuild> = Vec::new();
    let mut tables: Vec<OutTable> = Vec::new();
    for (table, rows) in &logical {
        let mut encoded = Vec::with_capacity(rows.len());
        let mut by_part: BTreeMap<&str, Vec<&Logical>> = BTreeMap::new();
        for row in rows {
            by_part.entry(row.part.as_str()).or_default().push(row);
        }
        for (part, group) in by_part {
            let part_index = part_of[&(table.clone(), part.to_owned())];
            let hot = !profile.cold.iter().any(|(t, p)| t == table && p == part);
            let compress = if hot { profile.compress_hot } else { profile.compress_cold };
            encode_group(
                group,
                part_index,
                hot,
                compress,
                &name_of,
                &mut blocks,
                &mut encoded,
            )?;
        }
        encoded.sort_by(|left, right| left.id.as_bytes().cmp(right.id.as_bytes()));
        tables.push(OutTable {
            name: table.clone(),
            rows: encoded,
        });
    }

    let mut pairs = Vec::new();
    let mut record_count = 0u64;
    for table in &tables {
        record_count += table.rows.len() as u64;
        if table.rows.is_empty() {
            continue;
        }
        let mut entries: Vec<(Vec<u8>, Hash)> = table
            .rows
            .iter()
            .map(|row| (row.id.as_bytes().to_vec(), row.hash))
            .collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        let update = prolly::build(&entries)?;
        pairs.push((table.name.as_str(), update.root));
    }
    let root = db_root(&pairs)?;

    let mut sections = vec![
        Section { kind: SEC_NAME, bytes: write_names(&names) },
        Section { kind: SEC_PART, bytes: write_parts(&parts, &name_of)? },
        Section { kind: SEC_STRB, bytes: write_blocks(&blocks)? },
        Section { kind: SEC_RECS, bytes: write_records(&tables, &name_of)? },
        Section { kind: SEC_HIDX, bytes: write_hashes(&tables)? },
    ];
    if let Some(bytes) = write_bundles(&profile, &tables, &logical, &name_of)? {
        sections.push(Section { kind: SEC_BNDL, bytes });
    }
    if profile.proof {
        sections.push(Section { kind: SEC_PROOF, bytes: write_proof(&tables) });
    }
    if let Some(bytes) = write_letters(&profile, &logical, &name_of)? {
        sections.push(Section { kind: SEC_LTR2, bytes });
    }
    if let Some(bytes) = write_pools(&profile, &logical, &name_of)? {
        sections.push(Section { kind: SEC_POOL, bytes });
    }
    if let Some(bytes) = write_tries(&profile, &logical, &name_of)? {
        sections.push(Section { kind: SEC_TRIE, bytes });
    }
    if let Some(bytes) = write_groups(&profile, &logical, &name_of)? {
        sections.push(Section { kind: SEC_GRP, bytes });
    }
    sections.push(Section {
        kind: SEC_SELFTEST,
        bytes: write_selftest(&tables, &profile)?,
    });
    Ok((profile, sections, root, record_count))
}

fn normalize(profile: &FreezeProfile) -> Result<FreezeProfile> {
    let mut out = profile.clone();
    out.cold.sort();
    out.cold.dedup();
    out.drop_tables.sort();
    out.drop_tables.dedup();
    out.id_prefixes.sort_by(|left, right| left.0.cmp(&right.0));
    out.drop_fields.sort_by(|left, right| left.0.cmp(&right.0));
    for (_, names) in &mut out.drop_fields {
        names.sort();
        names.dedup();
    }
    for (_, prefixes) in &mut out.id_prefixes {
        prefixes.sort();
        prefixes.dedup();
    }
    dup_key(&out.id_prefixes, "id prefix rule")?;
    dup_key(&out.drop_fields, "dropped field rule")?;
    out.bundles.sort_by(|left, right| left.name.cmp(&right.name));
    dup_names(out.bundles.iter().map(|item| item.name.as_str()), "bundle")?;
    for bundle in &mut out.bundles {
        for key in &mut bundle.keys {
            let mut seen = BTreeSet::new();
            key.items.retain(|item| seen.insert((item.table.clone(), item.id.clone(), item.field.clone())));
        }
        bundle.keys.sort_by(|left, right| left.key.as_bytes().cmp(right.key.as_bytes()));
        for pair in bundle.keys.windows(2) {
            if pair[0].key == pair[1].key {
                return Err(Error::invalid("duplicate bundle key"));
            }
        }
    }
    out.letters.sort_by(|left, right| left.name.cmp(&right.name));
    out.pools.sort_by(|left, right| left.name.cmp(&right.name));
    out.tries.sort_by(|left, right| left.name.cmp(&right.name));
    out.groups.sort_by(|left, right| left.name.cmp(&right.name));
    dup_names(out.letters.iter().map(|item| item.name.as_str()), "letter table")?;
    dup_names(out.pools.iter().map(|item| item.name.as_str()), "pool")?;
    dup_names(out.tries.iter().map(|item| item.name.as_str()), "digit trie")?;
    dup_names(out.groups.iter().map(|item| item.name.as_str()), "group")?;
    if !out.partition_field.is_empty() {
        check_ident(&out.partition_field, "partition field")?;
    }
    Ok(out)
}

fn dup_key(rows: &[(String, Vec<String>)], what: &str) -> Result<()> {
    for pair in rows.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(Error::invalid(&format!("duplicate {what}")));
        }
    }
    Ok(())
}

fn dup_names<'a>(names: impl Iterator<Item = &'a str>, what: &str) -> Result<()> {
    let mut prev: Option<&str> = None;
    for name in names {
        if prev == Some(name) {
            return Err(Error::invalid(&format!("duplicate {what} name")));
        }
        prev = Some(name);
    }
    Ok(())
}

fn profile_bytes(profile: &FreezeProfile) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(b"vpk-profile-1\0");
    w.u64(profile.generation);
    w.u8(u8::from(profile.compress_cold));
    w.u8(u8::from(profile.compress_hot));
    w.u8(u8::from(profile.proof));
    push_str(&mut w, &profile.partition_field);
    w.u32(profile.cold.len() as u32);
    for (table, part) in &profile.cold {
        push_str(&mut w, table);
        push_str(&mut w, part);
    }
    push_list(&mut w, &profile.drop_tables);
    w.u32(profile.id_prefixes.len() as u32);
    for (table, prefixes) in &profile.id_prefixes {
        push_str(&mut w, table);
        push_list(&mut w, prefixes);
    }
    w.u32(profile.drop_fields.len() as u32);
    for (table, names) in &profile.drop_fields {
        push_str(&mut w, table);
        push_list(&mut w, names);
    }
    w.u32(profile.bundles.len() as u32);
    for bundle in &profile.bundles {
        push_str(&mut w, &bundle.name);
        w.u32(bundle.keys.len() as u32);
        for key in &bundle.keys {
            push_str(&mut w, &key.key);
            w.u32(key.items.len() as u32);
            for item in &key.items {
                push_str(&mut w, &item.table);
                push_str(&mut w, &item.id);
                push_str(&mut w, &item.field);
            }
        }
    }
    w.u32(profile.letters.len() as u32);
    for spec in &profile.letters {
        push_str(&mut w, &spec.name);
        push_str(&mut w, &spec.table);
        push_str(&mut w, &spec.field);
    }
    w.u32(profile.pools.len() as u32);
    for spec in &profile.pools {
        push_str(&mut w, &spec.name);
        push_str(&mut w, &spec.table);
        push_str(&mut w, &spec.key_field);
        push_str(&mut w, &spec.weight_field);
    }
    w.u32(profile.tries.len() as u32);
    for spec in &profile.tries {
        push_str(&mut w, &spec.name);
        push_str(&mut w, &spec.table);
        push_str(&mut w, &spec.field);
    }
    w.u32(profile.groups.len() as u32);
    for spec in &profile.groups {
        push_str(&mut w, &spec.name);
        push_str(&mut w, &spec.table);
        push_str(&mut w, &spec.field);
    }
    w.buf
}

fn push_str(w: &mut Writer, text: &str) {
    w.u32(text.len() as u32);
    w.bytes(text.as_bytes());
}

fn push_list(w: &mut Writer, texts: &[String]) {
    w.u32(texts.len() as u32);
    for text in texts {
        push_str(w, text);
    }
}

fn load_logical(src: &impl RecordSource, profile: &FreezeProfile) -> Result<BTreeMap<String, Vec<Logical>>> {
    let mut tables = BTreeMap::new();
    let mut names = src.table_names();
    names.sort();
    names.dedup();
    for table in names {
        if profile.drop_tables.iter().any(|name| name == &table) {
            continue;
        }
        if !record::table_name_ok(&table) {
            return Err(Error::invalid("table name must be 1 to 128 bytes without NUL"));
        }
        let mut rows = Vec::new();
        for (scope, rec) in src.records_of(&table)? {
            if !keep_id(rec.id(), &profile.id_prefixes, &table) {
                continue;
            }
            let part = partition_of(&scope, &rec, &profile.partition_field, !is_dropped(&profile.drop_fields, &table, &profile.partition_field))?;
            check_ident(&part, "partition")?;
            rows.push(to_logical(&table, part, rec, profile)?);
        }
        rows.sort_by(|left, right| left.id.as_bytes().cmp(right.id.as_bytes()));
        for pair in rows.windows(2) {
            if pair[0].id == pair[1].id {
                return Err(Error::invalid("duplicate record id"));
            }
        }
        if rows.len() > MAX_ROWS {
            return Err(Error::Limit { what: "pack rows", max: MAX_ROWS as u64 });
        }
        tables.insert(table, rows);
    }
    Ok(tables)
}

fn keep_id(id: &str, rules: &[(String, Vec<String>)], table: &str) -> bool {
    match rules.iter().find(|(name, _)| name == table) {
        None => true,
        Some((_, prefixes)) => prefixes.iter().any(|prefix| id.starts_with(prefix.as_str())),
    }
}

/// The partition of a row: the dump scope, or the string value of `field`
/// when `usable`. A field the pack drops is never usable: its value would
/// travel into the name table and the partition table in the clear.
fn partition_of(scope: &str, rec: &Record, field: &str, usable: bool) -> Result<String> {
    if field.is_empty() || !usable {
        return Ok(scope.to_owned());
    }
    if let Record::Live { fields, .. } = rec
        && let Some(found) = fields.iter().find(|item| item.name == field)
        && let Value::Str(text) = &found.value
    {
        return Ok(text.clone());
    }
    Ok(scope.to_owned())
}

fn to_logical(table: &str, part: String, rec: Record, profile: &FreezeProfile) -> Result<Logical> {
    match rec {
        Record::Live { id, fields } => {
            let mut kept = Vec::new();
            let mut inputs = Vec::new();
            for field in fields {
                check_ident(&field.name, "field")?;
                let omit = is_dropped(&profile.drop_fields, table, &field.name);
                if omit {
                    let commitment = hashing::vcommit_value(&field.nonce, &field.value)?;
                    inputs.push(InField {
                        name: field.name,
                        nonce: field.nonce,
                        value: None,
                        commitment: Some(commitment),
                        omitted: true,
                    });
                } else {
                    kept.push(Field {
                        name: field.name.clone(),
                        nonce: field.nonce,
                        value: field.value.clone(),
                    });
                    inputs.push(InField {
                        name: field.name,
                        nonce: field.nonce,
                        value: Some(field.value),
                        commitment: None,
                        omitted: false,
                    });
                }
            }
            let hash = record::Record {
                table: table.to_owned(),
                id: id.clone(),
                fields: kept,
            }
            .hash()?;
            Ok(Logical { id, part, masked: false, fields: inputs, hash })
        }
        Record::Masked { id, leaves, .. } => {
            let mut inputs = Vec::new();
            let mut hash_leaves = Vec::new();
            for leaf in leaves {
                check_ident(&leaf.name, "field")?;
                let commitment = parse_hash(&leaf.hash)?;
                let omit = is_dropped(&profile.drop_fields, table, &leaf.name);
                if !omit {
                    hash_leaves.push(hashing::field_leaf(&leaf.name, &commitment));
                }
                inputs.push(InField {
                    name: leaf.name,
                    nonce: [0; 16],
                    value: None,
                    commitment: Some(commitment),
                    omitted: omit,
                });
            }
            let hash = hashing::record_hash(table, &id, &hash_leaves);
            Ok(Logical { id, part, masked: true, fields: inputs, hash })
        }
    }
}

fn is_dropped(rules: &[(String, Vec<String>)], table: &str, field: &str) -> bool {
    rules
        .iter()
        .find(|(name, _)| name == table)
        .is_some_and(|(_, names)| names.iter().any(|name| name == field))
}

fn parse_hash(text: &str) -> Result<Hash> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()) {
        return Err(Error::invalid("commitment is not 64 lowercase hex digits"));
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for index in 0..32 {
        out[index] = (hex_val(bytes[index * 2]) << 4) | hex_val(bytes[index * 2 + 1]);
    }
    Ok(Hash(out))
}

fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

fn check_ident(text: &str, what: &str) -> Result<()> {
    if text.is_empty() || text.len() > 255 || text.as_bytes().contains(&0) {
        return Err(Error::invalid(&format!("{what} must be 1 to 255 bytes without NUL")));
    }
    Ok(())
}

fn collect_names(logical: &BTreeMap<String, Vec<Logical>>, profile: &FreezeProfile) -> Result<Vec<String>> {
    let mut names = BTreeSet::new();
    for (table, rows) in logical {
        check_ident(table, "table")?;
        names.insert(table.clone());
        for row in rows {
            check_ident(&row.part, "partition")?;
            names.insert(row.part.clone());
            for field in &row.fields {
                names.insert(field.name.clone());
                if let Some(value) = &field.value {
                    collect_value_names(value, &mut names)?;
                }
            }
        }
    }
    for bundle in &profile.bundles {
        check_ident(&bundle.name, "bundle")?;
        names.insert(bundle.name.clone());
        for key in &bundle.keys {
            for item in &key.items {
                if !item.field.is_empty() {
                    check_ident(&item.field, "bundle field")?;
                    names.insert(item.field.clone());
                }
            }
        }
    }
    for spec in &profile.letters {
        check_ident(&spec.name, "letter table")?;
        names.insert(spec.name.clone());
    }
    for spec in &profile.pools {
        check_ident(&spec.name, "pool")?;
        names.insert(spec.name.clone());
    }
    for spec in &profile.tries {
        check_ident(&spec.name, "digit trie")?;
        names.insert(spec.name.clone());
    }
    for spec in &profile.groups {
        check_ident(&spec.name, "group")?;
        names.insert(spec.name.clone());
    }
    Ok(names.into_iter().collect())
}

fn collect_value_names(value: &Value, names: &mut BTreeSet<String>) -> Result<()> {
    match value {
        Value::Map(pairs) => {
            for (key, child) in pairs {
                check_ident(key, "map key")?;
                names.insert(key.clone());
                collect_value_names(child, names)?;
            }
        }
        Value::List(items) => {
            for item in items {
                collect_value_names(item, names)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn name_ids(names: &[String]) -> BTreeMap<String, u32> {
    names.iter().enumerate().map(|(index, name)| (name.clone(), index as u32)).collect()
}

fn collect_parts(logical: &BTreeMap<String, Vec<Logical>>) -> Vec<(String, String)> {
    let mut parts = BTreeSet::new();
    for (table, rows) in logical {
        for row in rows {
            parts.insert((table.clone(), row.part.clone()));
        }
    }
    parts.into_iter().collect()
}

fn encode_group(
    group: Vec<&Logical>,
    part: u32,
    hot: bool,
    compress: bool,
    names: &BTreeMap<String, u32>,
    blocks: &mut Vec<BlockBuild>,
    out: &mut Vec<OutRow>,
) -> Result<()> {
    let mut current: Option<BlockBuild> = None;
    for row in group {
        let strings = collect_strings(row);
        let overflow = current.as_ref().is_some_and(|block| {
            !block.data.is_empty() && block.data.len() + extra_len(block, &strings) > BLOCK_SOFT_MAX
        });
        if overflow && let Some(block) = current.take() {
            blocks.push(block);
        }
        if current.is_none() && !strings.is_empty() {
            current = Some(BlockBuild {
                part,
                hot,
                compress,
                data: Vec::new(),
                index: BTreeMap::new(),
            });
        }
        let block_index = blocks.len() as u32;
        let body = encode_body(row, block_index, current.as_mut(), names)?;
        if let Some(block) = current.as_ref() && block.data.len() > (16 << 20) {
            return Err(Error::Limit { what: "string block", max: 16 << 20 });
        }
        let proof = proof_bytes(row, names)?;
        out.push(OutRow {
            id: row.id.clone(),
            part,
            masked: row.masked,
            hash: row.hash,
            body,
            proof,
        });
    }
    if let Some(block) = current && !block.data.is_empty() {
        blocks.push(block);
    }
    Ok(())
}

fn collect_strings(row: &Logical) -> Vec<String> {
    let mut out = Vec::new();
    for field in &row.fields {
        if let Some(value) = &field.value {
            walk_strings(value, &mut out);
        }
    }
    out
}

fn walk_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Str(text) | Value::Num(text) | Value::Ref(text) => out.push(text.clone()),
        Value::List(items) => {
            for item in items {
                walk_strings(item, out);
            }
        }
        Value::Map(pairs) => {
            for (_, child) in pairs {
                walk_strings(child, out);
            }
        }
        _ => {}
    }
}

fn extra_len(block: &BlockBuild, strings: &[String]) -> usize {
    let mut seen = BTreeSet::new();
    let mut add = 0usize;
    for text in strings {
        let bytes = text.as_bytes();
        if block.index.contains_key(bytes) || !seen.insert(bytes.to_vec()) {
            continue;
        }
        add += bytes.len();
    }
    add
}

fn encode_body(
    row: &Logical,
    block_index: u32,
    mut block: Option<&mut BlockBuild>,
    names: &BTreeMap<String, u32>,
) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    let kept: Vec<&InField> = row.fields.iter().filter(|field| !field.omitted).collect();
    w.u32(kept.len() as u32);
    if row.masked {
        for field in kept {
            w.u32(id_of(names, &field.name)?);
            let commitment = field.commitment.ok_or_else(|| Error::invalid("masked field has no commitment"))?;
            w.bytes(&commitment.0);
        }
    } else {
        for field in kept {
            w.u32(id_of(names, &field.name)?);
            w.bytes(&field.nonce);
            let value = field.value.as_ref().ok_or_else(|| Error::invalid("kept field has no value"))?;
            write_value(&mut w, value, block_index, block.as_deref_mut(), names, 0)?;
        }
    }
    Ok(w.buf)
}

fn write_value(
    w: &mut Writer,
    value: &Value,
    block_index: u32,
    block: Option<&mut BlockBuild>,
    names: &BTreeMap<String, u32>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::Limit { what: "value depth", max: MAX_DEPTH as u64 });
    }
    match value {
        Value::Null => w.u8(V_NULL),
        Value::Bool(bit) => {
            w.u8(V_BOOL);
            w.u8(u8::from(*bit));
        }
        Value::Int(number) => {
            w.u8(V_INT);
            w.bytes(&number.to_le_bytes());
        }
        Value::Num(text) => write_text(w, V_NUM, text, block_index, block)?,
        Value::Str(text) => write_text(w, V_STR, text, block_index, block)?,
        Value::Ref(text) => write_text(w, V_REF, text, block_index, block)?,
        Value::Bytes(bytes) => {
            w.u8(V_BYTES);
            w.u32(bytes.len() as u32);
            w.bytes(bytes);
        }
        Value::List(items) => {
            w.u8(V_LIST);
            w.u32(items.len() as u32);
            let mut block = block;
            for item in items {
                write_value(w, item, block_index, block.as_deref_mut(), names, depth + 1)?;
            }
        }
        Value::Map(pairs) => {
            let mut seen = BTreeSet::new();
            for (key, _) in pairs {
                if !seen.insert(key.as_str()) {
                    return Err(Error::invalid("duplicate map key"));
                }
            }
            w.u8(V_MAP);
            w.u32(pairs.len() as u32);
            let mut block = block;
            for (key, child) in pairs {
                w.u32(id_of(names, key)?);
                write_value(w, child, block_index, block.as_deref_mut(), names, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn write_text(
    w: &mut Writer,
    tag: u8,
    text: &str,
    block_index: u32,
    block: Option<&mut BlockBuild>,
) -> Result<()> {
    let Some(block) = block else {
        return Err(Error::invalid("string value has no string block"));
    };
    let (off, len) = intern(block, text)?;
    w.u8(tag);
    w.u32(block_index);
    w.u32(off);
    w.u32(len);
    Ok(())
}

fn intern(block: &mut BlockBuild, text: &str) -> Result<(u32, u32)> {
    let bytes = text.as_bytes();
    if let Some((off, len)) = block.index.get(bytes) {
        return Ok((*off, *len));
    }
    let off = u32::try_from(block.data.len()).map_err(|_| Error::Limit { what: "string block", max: u32::MAX as u64 })?;
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Limit { what: "string", max: u32::MAX as u64 })?;
    block.data.extend_from_slice(bytes);
    block.index.insert(bytes.to_vec(), (off, len));
    Ok((off, len))
}

fn proof_bytes(row: &Logical, names: &BTreeMap<String, u32>) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.bytes(&row.hash.0);
    w.u32(row.fields.len() as u32);
    for field in &row.fields {
        let name = id_of(names, &field.name)?;
        if !field.omitted && field.value.is_some() {
            w.u8(0);
            w.bytes(&[0, 0, 0]);
            w.u32(name);
            w.bytes(&field.nonce);
        } else {
            let commitment = field.commitment.ok_or_else(|| Error::invalid("proof field has no commitment"))?;
            w.u8(1);
            w.bytes(&[0, 0, 0]);
            w.u32(name);
            w.bytes(&commitment.0);
        }
    }
    Ok(w.buf)
}

fn id_of(names: &BTreeMap<String, u32>, name: &str) -> Result<u32> {
    names.get(name).copied().ok_or_else(|| Error::invalid("name is missing from the dictionary"))
}

fn write_names(names: &[String]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u32(names.len() as u32);
    for name in names {
        w.u32(name.len() as u32);
        w.bytes(name.as_bytes());
    }
    w.buf
}

fn write_parts(parts: &[(String, String)], names: &BTreeMap<String, u32>) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u32(parts.len() as u32);
    for (table, part) in parts {
        w.u32(id_of(names, table)?);
        w.u32(id_of(names, part)?);
    }
    Ok(w.buf)
}

fn write_blocks(blocks: &[BlockBuild]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u32(blocks.len() as u32);
    for block in blocks {
        let stored = if block.compress { vlz::compress(&block.data) } else { block.data.clone() };
        let mut flags = if block.hot { BLOCK_HOT } else { 0 };
        if block.compress {
            flags |= BLOCK_COMPRESSED;
        }
        w.u32(block.part);
        w.u8(flags);
        w.bytes(&[0, 0, 0]);
        w.u32(u32::try_from(block.data.len()).map_err(|_| Error::Limit { what: "string block", max: u32::MAX as u64 })?);
        w.u32(u32::try_from(stored.len()).map_err(|_| Error::Limit { what: "string block", max: u32::MAX as u64 })?);
        w.bytes(&stored);
    }
    Ok(w.buf)
}

fn write_records(tables: &[OutTable], names: &BTreeMap<String, u32>) -> Result<Vec<u8>> {
    let header = 12 + tables.len() * 12;
    let rows_len: usize = tables.iter().map(|table| table.rows.len() * 24).sum();
    let ids_len: usize = tables.iter().flat_map(|table| table.rows.iter().map(|row| row.id.len())).sum();
    let id_blob = header + rows_len;
    let body_blob = id_blob + ids_len;
    let mut w = Writer::new();
    w.u32(tables.len() as u32);
    w.u32(id_blob as u32);
    w.u32(body_blob as u32);
    let mut rows_off = header;
    for table in tables {
        w.u32(id_of(names, &table.name)?);
        w.u32(table.rows.len() as u32);
        w.u32(rows_off as u32);
        rows_off += table.rows.len() * 24;
    }
    let mut id_at = id_blob;
    let mut body_at = body_blob;
    for table in tables {
        for row in &table.rows {
            w.u32(id_at as u32);
            w.u32(row.id.len() as u32);
            w.u32(body_at as u32);
            w.u32(row.body.len() as u32);
            w.u32(row.part);
            w.u32(if row.masked { ROW_MASKED } else { 0 });
            id_at += row.id.len();
            body_at += row.body.len();
        }
    }
    for table in tables {
        for row in &table.rows {
            w.bytes(row.id.as_bytes());
        }
    }
    for table in tables {
        for row in &table.rows {
            w.bytes(&row.body);
        }
    }
    Ok(w.buf)
}

fn write_hashes(tables: &[OutTable]) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.u32(tables.len() as u32);
    for table in tables {
        let capacity = slot_capacity(table.rows.len());
        w.u32(capacity as u32);
        let mut slots = vec![EMPTY; capacity];
        for (index, row) in table.rows.iter().enumerate() {
            if capacity == 0 {
                break;
            }
            insert_slot(&mut slots, hash_key(row.id.as_bytes()), index as u32)?;
        }
        for slot in slots {
            w.u32(slot);
        }
    }
    Ok(w.buf)
}

fn write_proof(tables: &[OutTable]) -> Vec<u8> {
    let rows: Vec<&OutRow> = tables.iter().flat_map(|table| table.rows.iter()).collect();
    let index_bytes = 4 + (rows.len() + 1) * 4;
    let mut payloads = Vec::new();
    let mut offs = Vec::with_capacity(rows.len() + 1);
    for row in &rows {
        offs.push((index_bytes + payloads.len()) as u32);
        payloads.extend_from_slice(&row.proof);
    }
    offs.push((index_bytes + payloads.len()) as u32);
    let mut w = Writer::new();
    w.u32(offs.len() as u32);
    for off in offs {
        w.u32(off);
    }
    w.bytes(&payloads);
    w.buf
}

struct Located {
    table: usize,
    row: usize,
}

fn locate(tables: &[OutTable]) -> BTreeMap<(String, String), Located> {
    let mut map = BTreeMap::new();
    for (table_index, table) in tables.iter().enumerate() {
        for (row_index, row) in table.rows.iter().enumerate() {
            map.insert(
                (table.name.clone(), row.id.clone()),
                Located { table: table_index, row: row_index },
            );
        }
    }
    map
}

fn write_bundles(
    profile: &FreezeProfile,
    tables: &[OutTable],
    logical: &BTreeMap<String, Vec<Logical>>,
    names: &BTreeMap<String, u32>,
) -> Result<Option<Vec<u8>>> {
    if profile.bundles.is_empty() {
        return Ok(None);
    }
    let located = locate(tables);
    let mut w = Writer::new();
    w.u32(profile.bundles.len() as u32);
    for bundle in &profile.bundles {
        w.u32(id_of(names, &bundle.name)?);
        w.u32(bundle.keys.len() as u32);
        let capacity = slot_capacity(bundle.keys.len());
        w.u32(capacity as u32);
        let mut slots = vec![EMPTY; capacity];
        for (index, key) in bundle.keys.iter().enumerate() {
            if key.key.len() > 64 {
                return Err(Error::invalid("bundle key is longer than 64 bytes"));
            }
            if capacity > 0 {
                insert_slot(&mut slots, hash_key(key.key.as_bytes()), index as u32)?;
            }
        }
        for slot in slots {
            w.u32(slot);
        }
        for key in &bundle.keys {
            w.u32(key.key.len() as u32);
            w.bytes(key.key.as_bytes());
            w.u32(key.items.len() as u32);
            for item in &key.items {
                let found = located
                    .get(&(item.table.clone(), item.id.clone()))
                    .ok_or_else(|| Error::invalid("bundle item does not name a packed record"))?;
                let field = if item.field.is_empty() {
                    EMPTY
                } else {
                    id_of(names, &item.field)?
                };
                if !item.field.is_empty() {
                    let source_rows = logical
                        .get(&item.table)
                        .ok_or_else(|| Error::invalid("bundle item does not name a packed record"))?;
                    let source_at = source_rows
                        .binary_search_by(|row| row.id.as_bytes().cmp(item.id.as_bytes()))
                        .map_err(|_| Error::invalid("bundle item does not name a packed record"))?;
                    let source = &source_rows[source_at];
                    if field_value(source, &item.field)?.is_none() {
                        return Err(Error::invalid("bundle field is missing"));
                    }
                }
                w.u32(found.table as u32);
                w.u32(found.row as u32);
                w.u32(field);
            }
        }
    }
    Ok(Some(w.buf))
}

fn field_value<'a>(row: &'a Logical, name: &str) -> Result<Option<&'a Value>> {
    let Some(field) = row.fields.iter().find(|field| field.name == name) else {
        return Ok(None);
    };
    if field.omitted {
        return Err(Error::invalid("accelerator field was omitted"));
    }
    if field.value.is_none() {
        return Err(Error::invalid("accelerator field has no value"));
    }
    Ok(field.value.as_ref())
}

fn rows_of<'a>(logical: &'a BTreeMap<String, Vec<Logical>>, table: &str) -> Result<&'a [Logical]> {
    logical
        .get(table)
        .map(Vec::as_slice)
        .ok_or_else(|| Error::invalid("accelerator table is missing"))
}

fn write_letters(
    profile: &FreezeProfile,
    logical: &BTreeMap<String, Vec<Logical>>,
    names: &BTreeMap<String, u32>,
) -> Result<Option<Vec<u8>>> {
    if profile.letters.is_empty() {
        return Ok(None);
    }
    let mut w = Writer::new();
    w.u32(profile.letters.len() as u32);
    for spec in &profile.letters {
        w.u32(id_of(names, &spec.name)?);
        let mut slots = vec![EMPTY; 676];
        for (row_index, row) in rows_of(logical, &spec.table)?.iter().enumerate() {
            let Some(value) = field_value(row, &spec.field)? else {
                continue;
            };
            let Value::Str(text) = value else {
                return Err(Error::invalid("letter field is not text"));
            };
            let bytes = text.as_bytes();
            if bytes.len() != 2 || !bytes.iter().all(|byte| byte.is_ascii_lowercase()) {
                return Err(Error::invalid("letter field must be two lowercase letters"));
            }
            let index = usize::from(bytes[0] - b'a') * 26 + usize::from(bytes[1] - b'a');
            if slots[index] != EMPTY {
                return Err(Error::invalid("duplicate letter key"));
            }
            slots[index] = row_index as u32;
        }
        for slot in slots {
            w.u32(slot);
        }
    }
    Ok(Some(w.buf))
}

fn write_pools(
    profile: &FreezeProfile,
    logical: &BTreeMap<String, Vec<Logical>>,
    names: &BTreeMap<String, u32>,
) -> Result<Option<Vec<u8>>> {
    if profile.pools.is_empty() {
        return Ok(None);
    }
    let mut w = Writer::new();
    w.u32(profile.pools.len() as u32);
    for spec in &profile.pools {
        w.u32(id_of(names, &spec.name)?);
        let mut grouped: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        for (row_index, row) in rows_of(logical, &spec.table)?.iter().enumerate() {
            let Some(key_value) = field_value(row, &spec.key_field)? else {
                continue;
            };
            let Value::Str(key) = key_value else {
                return Err(Error::invalid("pool key is not text"));
            };
            if key.len() > 64 {
                return Err(Error::invalid("pool key is longer than 64 bytes"));
            }
            let Some(weight_value) = field_value(row, &spec.weight_field)? else {
                continue;
            };
            let Value::Int(weight) = weight_value else {
                return Err(Error::invalid("pool weight is not an integer"));
            };
            if *weight < 0 {
                return Err(Error::invalid("pool weight is negative"));
            }
            if *weight == 0 {
                continue;
            }
            let weight = u32::try_from(*weight).map_err(|_| Error::Limit { what: "pool weight", max: u32::MAX as u64 })?;
            grouped.entry(key.clone()).or_default().push((row_index as u32, weight));
        }
        let keys: Vec<(String, Vec<(u32, u32)>)> = grouped.into_iter().collect();
        w.u32(keys.len() as u32);
        let capacity = slot_capacity(keys.len());
        w.u32(capacity as u32);
        let mut slots = vec![EMPTY; capacity];
        for (index, (key, _)) in keys.iter().enumerate() {
            if capacity > 0 {
                insert_slot(&mut slots, hash_key(key.as_bytes()), index as u32)?;
            }
        }
        for slot in slots {
            w.u32(slot);
        }
        for (key, entries) in &keys {
            w.u32(key.len() as u32);
            w.bytes(key.as_bytes());
            let mut total = 0u64;
            let mut prefixed = Vec::with_capacity(entries.len());
            for (row, weight) in entries {
                total = total
                    .checked_add(u64::from(*weight))
                    .ok_or(Error::Limit { what: "pool total", max: u64::MAX })?;
                prefixed.push((*row, *weight, total));
            }
            w.u64(total);
            w.u32(prefixed.len() as u32);
            for (row, weight, prefix) in prefixed {
                w.u32(row);
                w.u32(weight);
                w.u64(prefix);
            }
        }
    }
    Ok(Some(w.buf))
}

fn write_tries(
    profile: &FreezeProfile,
    logical: &BTreeMap<String, Vec<Logical>>,
    names: &BTreeMap<String, u32>,
) -> Result<Option<Vec<u8>>> {
    if profile.tries.is_empty() {
        return Ok(None);
    }
    let mut w = Writer::new();
    w.u32(profile.tries.len() as u32);
    for spec in &profile.tries {
        w.u32(id_of(names, &spec.name)?);
        let mut nodes = vec![TrieBuild { child: [EMPTY; 10], value: EMPTY }];
        for (row_index, row) in rows_of(logical, &spec.table)?.iter().enumerate() {
            let Some(value) = field_value(row, &spec.field)? else {
                continue;
            };
            let Value::Str(text) = value else {
                return Err(Error::invalid("trie field is not text"));
            };
            if text.len() > 64 {
                return Err(Error::invalid("trie key is longer than 64 bytes"));
            }
            let mut node = 0usize;
            for byte in text.bytes() {
                if !byte.is_ascii_digit() {
                    return Err(Error::invalid("trie field must be ascii digits"));
                }
                let digit = usize::from(byte - b'0');
                if nodes[node].child[digit] == EMPTY {
                    let next = nodes.len() as u32;
                    nodes[node].child[digit] = next;
                    nodes.push(TrieBuild { child: [EMPTY; 10], value: EMPTY });
                }
                node = nodes[node].child[digit] as usize;
            }
            if nodes[node].value != EMPTY {
                return Err(Error::invalid("duplicate trie key"));
            }
            nodes[node].value = row_index as u32;
        }
        w.u32(nodes.len() as u32);
        for node in &nodes {
            for child in node.child {
                w.u32(child);
            }
            w.u32(node.value);
        }
    }
    Ok(Some(w.buf))
}

struct TrieBuild {
    child: [u32; 10],
    value: u32,
}

fn write_groups(
    profile: &FreezeProfile,
    logical: &BTreeMap<String, Vec<Logical>>,
    names: &BTreeMap<String, u32>,
) -> Result<Option<Vec<u8>>> {
    if profile.groups.is_empty() {
        return Ok(None);
    }
    let mut w = Writer::new();
    w.u32(profile.groups.len() as u32);
    for spec in &profile.groups {
        w.u32(id_of(names, &spec.name)?);
        let mut grouped: BTreeMap<String, Vec<u32>> = BTreeMap::new();
        for (row_index, row) in rows_of(logical, &spec.table)?.iter().enumerate() {
            let Some(value) = field_value(row, &spec.field)? else {
                continue;
            };
            let Value::Str(key) = value else {
                return Err(Error::invalid("group field is not text"));
            };
            if key.len() > 64 {
                return Err(Error::invalid("group key is longer than 64 bytes"));
            }
            grouped.entry(key.clone()).or_default().push(row_index as u32);
        }
        let keys: Vec<(String, Vec<u32>)> = grouped.into_iter().collect();
        w.u32(keys.len() as u32);
        let capacity = slot_capacity(keys.len());
        w.u32(capacity as u32);
        let mut slots = vec![EMPTY; capacity];
        for (index, (key, _)) in keys.iter().enumerate() {
            if capacity > 0 {
                insert_slot(&mut slots, hash_key(key.as_bytes()), index as u32)?;
            }
        }
        for slot in slots {
            w.u32(slot);
        }
        for (key, rows) in &keys {
            w.u32(key.len() as u32);
            w.bytes(key.as_bytes());
            w.u32(rows.len() as u32);
            for row in rows {
                w.u32(*row);
            }
        }
    }
    Ok(Some(w.buf))
}

fn push_lp(w: &mut Writer, text: &str) {
    w.u32(text.len() as u32);
    w.bytes(text.as_bytes());
}

/// Queries are the first, middle, and last id of each table, one id that
/// cannot exist, and the first bundle key. The digest is SHA-256 of
/// `G`, table, 0, id, 0, record hash for each hit, then `M`, table, 0, id, 0
/// for the miss, then `B`, name, 0, key, 0, item count for the bundle.
fn write_selftest(tables: &[OutTable], profile: &FreezeProfile) -> Result<Vec<u8>> {
    let mut gets: Vec<(&str, &str, Hash)> = Vec::new();
    for table in tables {
        let n = table.rows.len();
        if n == 0 {
            continue;
        }
        let mut idxs = [0usize, n / 2, n - 1];
        idxs.sort_unstable();
        let mut prev = usize::MAX;
        for idx in idxs {
            if idx == prev {
                continue;
            }
            prev = idx;
            let row = &table.rows[idx];
            gets.push((table.name.as_str(), row.id.as_str(), row.hash));
        }
    }
    let miss_table = tables.first().map(|table| table.name.as_str()).unwrap_or("");
    let miss_id = "\0";
    let bundle = profile.bundles.first().and_then(|bundle| {
        bundle.keys.first().filter(|key| key.key.len() <= 64).map(|key| {
            (bundle.name.as_str(), key.key.as_str(), key.items.len() as u32)
        })
    });
    let mut transcript = Vec::new();
    for (table, id, hash) in &gets {
        transcript.push(b'G');
        transcript.extend(table.as_bytes());
        transcript.push(0);
        transcript.extend(id.as_bytes());
        transcript.push(0);
        transcript.extend(&hash.0);
    }
    transcript.push(b'M');
    transcript.extend(miss_table.as_bytes());
    transcript.push(0);
    transcript.extend(miss_id.as_bytes());
    transcript.push(0);
    if let Some((name, key, len)) = bundle {
        transcript.push(b'B');
        transcript.extend(name.as_bytes());
        transcript.push(0);
        transcript.extend(key.as_bytes());
        transcript.push(0);
        transcript.extend(&len.to_le_bytes());
    }
    let digest = sha256(&transcript);
    let mut w = Writer::new();
    w.u32(1);
    w.u32(gets.len() as u32);
    for (table, id, _) in &gets {
        push_lp(&mut w, table);
        push_lp(&mut w, id);
    }
    w.u32(1);
    push_lp(&mut w, miss_table);
    push_lp(&mut w, miss_id);
    if let Some((name, key, _)) = bundle {
        w.u32(1);
        push_lp(&mut w, name);
        push_lp(&mut w, key);
    } else {
        w.u32(0);
    }
    w.bytes(&digest);
    Ok(w.buf)
}

fn seal(flags: u32, generation: u64, root: Hash, profile: Hash, sections: &[Section]) -> Vec<u8> {
    let dir_len = sections.len() * DIR_ENTRY;
    let mut body = vec![0u8; HEADER_LEN + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = HEADER_LEN + index * DIR_ENTRY;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, DIR_REQUIRED);
        put_u32(&mut body, at + 4, 0);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, section.bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c_of(&section.bytes));
        put_u32(&mut body, at + 28, 0);
        cursor += section.bytes.len();
    }
    for section in sections {
        body.extend_from_slice(&section.bytes);
    }
    body[0..4].copy_from_slice(MAGIC);
    put_u16(&mut body, 4, MAJOR);
    put_u16(&mut body, 6, MINOR);
    put_u32(&mut body, 8, flags);
    put_u64(&mut body, 12, generation);
    body[20..52].copy_from_slice(&root.0);
    body[52..84].copy_from_slice(&profile.0);
    put_u32(&mut body, 84, sections.len() as u32);
    let crc = crc32c_of(&body[..88]);
    put_u32(&mut body, 88, crc);
    put_u32(&mut body, 92, 0);
    let hash = sha256(&body);
    body.extend_from_slice(&hash);
    body
}

fn crc32c_of(bytes: &[u8]) -> u32 {
    crate::crc32c::crc32c(bytes)
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// `REQM` and `SLCW` prepared for a formal body. Not a pack write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseParts {
    /// Canonical CE of the caller's profile.
    pub reqm: Vec<u8>,
    /// Direct skeleton of `slice`.
    pub slcw: Vec<u8>,
    /// Profile hash of the caller's profile.
    pub profile_hash: Hash,
}

/// Screens a slice and encodes `REQM` and `SLCW`.
///
/// The formal write stays closed. This does not call [`write_formal_frame`]
/// and does not emit a 1.1 file. An opened field that is not in `columns`
/// is refused. A kept table that is only a residual root is refused.
/// `kept` is screened with the same held-or-masked rule as the reader.
///
/// # Errors
///
/// [`Error::Invalid`] when the profile, a column, a cut, or a kept row fails.
/// [`Error::Limit`] when the skeleton is over the SLCW fixture cap.
pub fn prepare_release(profile: &ReleaseProfile, slice: &Slice, kept: &[KeptRow]) -> Result<ReleaseParts> {
    let reqm = profile.to_ce()?;
    frozen_profile::screen_kept(profile, kept)?;
    screen_release(profile, slice)?;
    let slcw = Skeleton::from_slice(slice).encode()?;
    let profile_hash = profile.profile_hash()?;
    Ok(ReleaseParts { reqm, slcw, profile_hash })
}

fn screen_release(profile: &ReleaseProfile, slice: &Slice) -> Result<()> {
    for table in &slice.tables {
        match table {
            SliceTable::Cut { name, .. } => {
                if profile.tables.iter().any(|kept| kept.name == *name) {
                    return Err(Error::invalid("a kept table is only a residual root"));
                }
            }
            SliceTable::Kept { name, cut_fields, tree, .. } => {
                let spec = profile
                    .tables
                    .iter()
                    .find(|kept| kept.name == *name)
                    .ok_or_else(|| Error::invalid("a cut table was kept"))?;
                if &spec.cut_fields != cut_fields {
                    return Err(Error::invalid("skeleton cuts differ from the profile"));
                }
                screen_node(spec, tree)?;
            }
        }
    }
    Ok(())
}

fn screen_node(spec: &frozen_profile::TableProfile, node: &crate::proof::SliceNode) -> Result<()> {
    let decoded = prolly::Node::decode(&node.bytes)?;
    if decoded.entries.len() != node.children.len() {
        return Err(Error::Corrupt { page: None, what: "skeleton children" });
    }
    for child in &node.children {
        match child {
            SliceChild::Node(inner) => screen_node(spec, inner)?,
            SliceChild::Record(parts) => screen_parts(spec, parts)?,
            SliceChild::Cut => {}
        }
    }
    Ok(())
}

fn screen_parts(spec: &frozen_profile::TableProfile, parts: &[FieldPart]) -> Result<()> {
    for part in parts {
        let cut = spec.cut_fields.binary_search_by(|name| name.as_str().cmp(part.name())).is_ok();
        match (cut, part) {
            (false, FieldPart::Open { name, .. }) => {
                if spec.columns.binary_search_by(|column| column.as_str().cmp(name)).is_err() {
                    return Err(Error::invalid("RECS has a field that is not in columns"));
                }
            }
            (true, FieldPart::Sealed { .. }) => {}
            (true, FieldPart::Open { .. }) => return Err(Error::invalid("RECS opens a cut field")),
            (false, FieldPart::Sealed { .. }) => return Err(Error::invalid("RECS omits a column")),
        }
    }
    Ok(())
}

/// The formal write without a ticket: always refused. A formal pack is
/// written only through [`build_formal_body`] (or [`build_from_git`]) and
/// [`attach_seals`], which take the production `replay::PublishTicket`;
/// the 1.0 builder does not call them and cannot emit minor 1.
///
/// # Errors
///
/// Always [`Error::Invalid`].
pub fn write_formal_frame() -> Result<Vec<u8>> {
    Err(Error::invalid("formal write is closed until a publish ticket is issued"))
}

/// One body section the formal builder takes from the replayed store (kinds
/// 1 to 12 and the optional ones). `SRCS`, `SLCW`, and `REQM` come from the
/// source and the release parts, never from here. Private to this module:
/// nothing outside [`build_formal_body`] can write a formal body, give it
/// sections of its own, or tell it how many held versions are open.
#[cfg(feature = "store")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct BodySection {
    kind: u16,
    bytes: Vec<u8>,
}

/// A formal body waiting for its two seals: the body, its `pack_hash`
/// (the Release seal signs it), and the state hash (the Snapshot seal signs
/// it). It is built only by [`build_formal_body`] and carries the credential
/// it was built under: the digest and canonical bytes of the whole publish
/// ticket and the approved release profile. [`handoff::side_of`](super::handoff::side_of) refuses a body
/// whose credential is not exactly the ticket and profile it is given.
#[cfg(feature = "store")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalBody {
    body: Vec<u8>,
    pack_hash: Hash,
    state_hash: Hash,
    root: Hash,
    profile_hash: Hash,
    ticket_bytes: Vec<u8>,
    ticket_digest: Hash,
    profile: ReleaseProfile,
    view: crate::evidence::AnchorView,
    previous: Option<super::source::PreviousRelease>,
}

#[cfg(feature = "store")]
impl FormalBody {
    /// The last release this body continues from, as the trusted publish
    /// record verified it (seq, seal id, pack hash, source); `None` for the
    /// first publish. The signing input carries it to the device check
    /// ([`Signable::unsigned_release`](super::handoff::Signable::unsigned_release)).
    #[must_use]
    pub fn previous(&self) -> Option<&super::source::PreviousRelease> {
        self.previous.as_ref()
    }

    /// The effective anchor view of the replayed store this body was built
    /// from: the keys that may sign its seals.
    #[must_use]
    pub fn view(&self) -> &crate::evidence::AnchorView {
        &self.view
    }

    /// SHA-256 of the canonical bytes of the ticket this body was built under.
    #[must_use]
    pub fn ticket_digest(&self) -> Hash {
        self.ticket_digest
    }

    /// The canonical bytes of the ticket this body was built under.
    #[must_use]
    pub fn ticket_bytes(&self) -> &[u8] {
        &self.ticket_bytes
    }

    /// The approved release profile this body was built under.
    #[must_use]
    pub fn approved_profile(&self) -> &ReleaseProfile {
        &self.profile
    }

    /// The profile hash in the header (`SHA256` of the domain and `REQM`).
    #[must_use]
    pub fn profile_hash(&self) -> Hash {
        self.profile_hash
    }

    /// The body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// `SHA256(body)`.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.pack_hash
    }

    /// The state hash the Snapshot seal signs.
    #[must_use]
    pub fn state_hash(&self) -> Hash {
        self.state_hash
    }

    /// The header root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root
    }
}

/// What a formal body's header and two sections say, read back from the
/// bytes: the header root and profile hash, `SRCS`, and `REQM`. Frame
/// checks only (magic, 1.1 flags, header and section checksums, ranges,
/// order, the required kinds); the semantic checks are the caller's.
#[cfg(feature = "store")]
pub(crate) struct BodyFacts {
    pub root: Hash,
    pub profile_hash: Hash,
    pub srcs: Vec<u8>,
    pub reqm: Vec<u8>,
}

/// Reads [`BodyFacts`] out of a bare formal body (no hash copy, no trailer).
///
/// # Errors
///
/// [`Error::Corrupt`] for a short or damaged frame, [`Error::Unsupported`]
/// for another version, [`Error::Limit`] over the caps, [`Error::Invalid`]
/// for a missing required section.
#[cfg(feature = "store")]
pub(crate) fn body_facts(body: &[u8]) -> Result<BodyFacts> {
    let bad = |what: &'static str| Error::Corrupt { page: None, what };
    if (body.len() as u64) > BODY_MAX {
        return Err(Error::Limit { what: "pack body", max: BODY_MAX });
    }
    if body.len() < HEADER_LEN || &body[0..4] != MAGIC {
        return Err(bad("formal body header"));
    }
    let u16_at = |at: usize| u16::from_le_bytes([body[at], body[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
    let u64_at = |at: usize| {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&body[at..at + 8]);
        u64::from_le_bytes(raw)
    };
    if u16_at(4) != MAJOR || u16_at(6) != FORMAL_MINOR || u32_at(8) != FORMAL_FLAGS {
        return Err(Error::Unsupported { found: (u16_at(4), u16_at(6)), supported: (MAJOR, FORMAL_MINOR) });
    }
    if crc32c_of(&body[..88]) != u32_at(88) || u64::from(u32_at(92)) != body.len() as u64 {
        return Err(bad("formal body header checksum"));
    }
    let count = u32_at(84) as usize;
    if count > MAX_SECTIONS {
        return Err(Error::Limit { what: "pack sections", max: MAX_SECTIONS as u64 });
    }
    let dir_end = HEADER_LEN + count * DIR_ENTRY;
    if body.len() < dir_end {
        return Err(bad("formal body directory"));
    }
    let mut prev: Option<u16> = None;
    let mut seen = Vec::new();
    let (mut srcs, mut reqm) = (None, None);
    for index in 0..count {
        let at = HEADER_LEN + index * DIR_ENTRY;
        let kind = u16_at(at);
        let off = usize::try_from(u64_at(at + 8)).map_err(|_| bad("formal section offset"))?;
        let len = usize::try_from(u64_at(at + 16)).map_err(|_| bad("formal section length"))?;
        let end = off.checked_add(len).ok_or_else(|| bad("formal section length"))?;
        if off < dir_end || end > body.len() || prev.is_some_and(|p| kind <= p) {
            return Err(bad("formal section range"));
        }
        if crc32c_of(&body[off..end]) != u32_at(at + 24) {
            return Err(bad("formal section checksum"));
        }
        prev = Some(kind);
        seen.push(kind);
        match kind {
            SEC_SRCS => srcs = Some(body[off..end].to_vec()),
            SEC_REQM => reqm = Some(body[off..end].to_vec()),
            _ => {}
        }
    }
    if !FORMAL_REQUIRED.iter().all(|kind| seen.contains(kind)) {
        return Err(Error::invalid("formal pack is missing a required section"));
    }
    let (Some(srcs), Some(reqm)) = (srcs, reqm) else {
        return Err(Error::invalid("formal pack is missing a required section"));
    };
    let mut root = [0u8; 32];
    root.copy_from_slice(&body[20..52]);
    let mut profile = [0u8; 32];
    profile.copy_from_slice(&body[52..84]);
    Ok(BodyFacts { root: Hash(root), profile_hash: Hash(profile), srcs, reqm })
}

#[cfg(feature = "store")]
pub use formal::{ACCEL_PATH, FORMAL_GENERATION, FormalSpec, PROFILE_PATH, TrustedGit, accel_file};
#[cfg(feature = "admin")]
pub use formal::{FormalRequest, build_from_git, line_file, record_delivery, with_baseline};
#[cfg(feature = "store")]
admin_raw_pub! {
    /// Plants the pair of files of a publish line that began with a record and
    /// has built nothing. Public with `admin` and `raw` only (fixtures).
    pub use formal::plant_publish_pair;
}
#[cfg(feature = "store")]
admin_raw_pub! {
    /// Builds a formal body from an opened store. Public with `admin` and
    /// `raw` only (fixtures): the formal builder is [`build_from_git`].
    pub use formal::build_formal_body;
}

/// The body sections built from the store a fresh root replay wrote.
#[cfg(feature = "store")]
mod formal {
    // `build_from_git` (and so the publish, the reopen, and the ticket
    // mint) is in `admin` builds only.
    #![cfg_attr(not(feature = "admin"), allow(unused_imports, dead_code))]

    use std::collections::BTreeMap;
    use std::ops::ControlFlow;

    use super::super::source::{self, HeldSet, OwnerPoint, PreviousRelease, PublishedRecord, Source, Tree};
    use crate::evidence::trust_bundle::TrustFloor;
    use super::{
        BodySection, FORMAL_REQUIRED, FormalBody, FormalSection, FormalTicket, FreezeProfile, ReleaseParts, RecordSource, SEC_BNDL, SEC_GRP,
        SEC_LTR2, SEC_POOL, SEC_REQM, SEC_SLCW, SEC_SRCS, SEC_TRIE, SHADOW_GENERATION, bounded_body, check_formal_sections, formal_body,
        freeze_sections, prepare_release, sha256,
    };
    use crate::ce::{self, Value};
    use crate::commit::{self, DbRoot, State};
    use crate::digest::Hash;
    use crate::evidence::AnchorView;
    use crate::error::{Error, Result};
    use crate::frozen_profile::{self, KeptRow, ProfileTree, ReleaseProfile, RowVis};
    use crate::grade::RowGrade;
    use crate::grade::store::{SliceTree, slice_source, state_for_seal};
    use crate::hashing::StoreNodes;
    use crate::j1_ci::{self, PublishRequest, RefreshError};
    use crate::prolly::{self, NodeSource};
    use crate::proof::{self, AnchorSpec, RecordVersion, StoreRecords};
    use crate::replay::{self, PublishTicket};
    use crate::storage::vfs::OsVfs;
    use crate::storage::{BackendRead, open_snapshot};
    use crate::vtx;

    /// Partition the formal rows are written under. The partition is a
    /// pack-internal grouping and no field of the profile, the slice, or the
    /// source.
    const SCOPE: &str = "all";

    /// Generation of the formal pack header when the target commit has no
    /// accelerator file: the program constant.
    pub const FORMAL_GENERATION: u64 = 1;

    /// Path of the accelerator file in the target commit's tree. A file here
    /// is the accelerator source and is always used; the program constants
    /// are the source only when the commit has no file at this path. No
    /// caller chooses the source or the path.
    pub const ACCEL_PATH: &str = "release/accel.ce";

    /// Path of the approved release profile in the target commit's tree: the
    /// canonical [`ReleaseProfile::to_ce`] bytes. The profile of a formal
    /// build is read from here and from nowhere else. The target
    /// commit is checked to be on the trusted main's first-parent chain, and
    /// the device compares the profile of the pack with the one its app
    /// compiled in ([`TrustedInputs`](super::super::verified::TrustedInputs))
    /// when [`attach_seals`](super::attach_seals) verifies the candidate and
    /// again on install.
    pub const PROFILE_PATH: &str = "release/profile.ce";

    /// Largest accelerator file or profile file, in bytes.
    const FILE_MAX: usize = 1 << 20;

    #[cfg(unix)]
    const NULL_DEVICE: &str = "/dev/null";
    #[cfg(not(unix))]
    const NULL_DEVICE: &str = "NUL";

    /// Environment variables removed before running `git`: they would point
    /// it at another repository, object store, or configuration (the list of
    /// `gitsrc`).
    const REMOVED_ENV: [&str; 14] = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_GRAFT_FILE",
        "GIT_EXTERNAL_DIFF",
    ];

    /// A `git` command with the settings of the engine's Git reader
    /// (`gitsrc`): replacement objects off, no lazy fetch, no user or system
    /// configuration, literal pathspecs, and no variable that redirects the
    /// repository.
    fn git_command(repo: &std::path::Path) -> std::process::Command {
        let mut command = std::process::Command::new("git");
        command.arg("--no-replace-objects").arg("-C").arg(repo);
        for key in REMOVED_ENV {
            command.env_remove(key);
        }
        command
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null());
        command
    }

    fn git_out(repo: &std::path::Path, args: &[&str], what: &'static str) -> Result<Vec<u8>> {
        let out = git_command(repo).args(args).output().map_err(|_| Error::invalid(what))?;
        if !out.status.success() {
            return Err(Error::invalid(what));
        }
        Ok(out.stdout)
    }

    /// The bytes of the regular file `path` in the tree of commit `oid`, read
    /// with the settings of [`git_command`]; `None` when the tree has no entry
    /// at that path.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when Git fails, the entry is not a regular file
    /// (a directory, a link, a submodule), or the file is over `max` bytes.
    fn commit_file(repo: &std::path::Path, oid: &[u8], path: &'static str, max: usize) -> Result<Option<Vec<u8>>> {
        let hex = crate::gitsrc::Oid::from_bytes(oid).ok_or_else(|| Error::invalid("the target Git id is not an object id"))?.to_hex();
        let listing = git_out(repo, &["ls-tree", "-z", "--full-tree", &hex, "--", path], "the target commit could not be listed")?;
        let Some(entry) = listing.split(|b| *b == 0).find(|entry| entry.split(|b| *b == b'\t').nth(1) == Some(path.as_bytes())) else {
            return Ok(None);
        };
        let head = entry.split(|b| *b == b'\t').next().unwrap_or_default();
        let head = std::str::from_utf8(head).map_err(|_| Error::invalid("the target commit could not be listed"))?;
        let mut fields = head.split(' ');
        let (mode, kind, blob) = (fields.next(), fields.next(), fields.next());
        let (Some(mode), Some(kind), Some(blob)) = (mode, kind, blob) else {
            return Err(Error::invalid("the target commit could not be listed"));
        };
        if kind != "blob" || !matches!(mode, "100644" | "100755") {
            return Err(Error::invalid("a release file of the target commit is not a regular file"));
        }
        let size = git_out(repo, &["cat-file", "-s", blob], "a release file of the target commit could not be read")?;
        let size = String::from_utf8(size).ok().and_then(|text| text.trim().parse::<usize>().ok());
        let Some(size) = size.filter(|size| *size <= max) else {
            return Err(Error::invalid("a release file of the target commit is over 1 MiB"));
        };
        let bytes = git_out(repo, &["cat-file", "blob", blob], "a release file of the target commit could not be read")?;
        if bytes.len() != size {
            return Err(Error::invalid("a release file of the target commit could not be read"));
        }
        Ok(Some(bytes))
    }

    /// The accelerator settings of the target commit: its [`ACCEL_PATH`] file
    /// when it has one (canonical, or the build is refused), otherwise the
    /// program constants.
    fn accel_of(repo: &std::path::Path, oid: &[u8]) -> Result<FreezeProfile> {
        match commit_file(repo, oid, ACCEL_PATH, FILE_MAX)? {
            Some(bytes) => decode_accel(&bytes),
            None => Ok(FreezeProfile { generation: FORMAL_GENERATION, ..FreezeProfile::default() }),
        }
    }

    /// The approved release profile of the target commit: its
    /// [`PROFILE_PATH`] file, in the canonical encoding.
    fn profile_of(repo: &std::path::Path, oid: &[u8]) -> Result<ReleaseProfile> {
        let Some(bytes) = commit_file(repo, oid, PROFILE_PATH, FILE_MAX)? else {
            return Err(Error::invalid("the target commit has no release profile file"));
        };
        ReleaseProfile::from_ce(&bytes)
    }

    fn accel_err() -> Error {
        Error::invalid("the accelerator file is not the canonical encoding")
    }

    fn texts(list: &[&str]) -> Value {
        Value::List(list.iter().map(|s| Value::Str((*s).to_owned())).collect())
    }

    /// The canonical accelerator file for `freeze`: a CE map of `version`
    /// (1), `generation`, `partition_field`, `bundles`, `letters`, `pools`,
    /// `tries`, `groups`. Only those settings are carried; anything else of
    /// the profile is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `freeze` sets a cut, turns the proof off, or
    /// changes the compression, or the value is not encodable.
    pub fn accel_file(freeze: &FreezeProfile) -> Result<Vec<u8>> {
        let plain = FreezeProfile { generation: freeze.generation, ..FreezeProfile::default() };
        let rest = FreezeProfile {
            partition_field: String::new(),
            bundles: Vec::new(),
            letters: Vec::new(),
            pools: Vec::new(),
            tries: Vec::new(),
            groups: Vec::new(),
            ..freeze.clone()
        };
        if rest != plain {
            return Err(Error::invalid("an accelerator file carries only the generation, the partition field, and the accelerators"));
        }
        let bundles = freeze
            .bundles
            .iter()
            .map(|b| {
                Value::List(vec![
                    Value::Str(b.name.clone()),
                    Value::List(
                        b.keys
                            .iter()
                            .map(|k| {
                                Value::List(vec![
                                    Value::Str(k.key.clone()),
                                    Value::List(k.items.iter().map(|i| texts(&[i.table.as_str(), i.id.as_str(), i.field.as_str()])).collect()),
                                ])
                            })
                            .collect(),
                    ),
                ])
            })
            .collect();
        let triples = |rows: Vec<[&str; 3]>| Value::List(rows.iter().map(|r| texts(r)).collect());
        let letters = triples(freeze.letters.iter().map(|s| [s.name.as_str(), s.table.as_str(), s.field.as_str()]).collect());
        let tries = triples(freeze.tries.iter().map(|s| [s.name.as_str(), s.table.as_str(), s.field.as_str()]).collect());
        let groups = triples(freeze.groups.iter().map(|s| [s.name.as_str(), s.table.as_str(), s.field.as_str()]).collect());
        let pools = Value::List(
            freeze
                .pools
                .iter()
                .map(|s| texts(&[s.name.as_str(), s.table.as_str(), s.key_field.as_str(), s.weight_field.as_str()]))
                .collect(),
        );
        let generation = i64::try_from(freeze.generation).map_err(|_| Error::invalid("generation is over the encodable range"))?;
        ce::encode(&Value::Map(vec![
            ("version".to_owned(), Value::Int(1)),
            ("generation".to_owned(), Value::Int(generation)),
            ("partition_field".to_owned(), Value::Str(freeze.partition_field.clone())),
            ("bundles".to_owned(), Value::List(bundles)),
            ("letters".to_owned(), letters),
            ("pools".to_owned(), pools),
            ("tries".to_owned(), tries),
            ("groups".to_owned(), groups),
        ]))
        .map_err(|_| accel_err())
    }

    fn strings<const N: usize>(value: &Value) -> Result<[String; N]> {
        let Value::List(items) = value else { return Err(accel_err()) };
        if items.len() != N {
            return Err(accel_err());
        }
        let mut out: [String; N] = std::array::from_fn(|_| String::new());
        for (slot, item) in out.iter_mut().zip(items) {
            let Value::Str(text) = item else { return Err(accel_err()) };
            *slot = text.clone();
        }
        Ok(out)
    }

    fn rows(value: &Value) -> Result<&[Value]> {
        match value {
            Value::List(items) => Ok(items),
            _ => Err(accel_err()),
        }
    }

    fn decode_accel(bytes: &[u8]) -> Result<FreezeProfile> {
        let Value::Map(pairs) = ce::decode(bytes).map_err(|_| accel_err())? else { return Err(accel_err()) };
        const KEYS: [&str; 8] = ["version", "generation", "partition_field", "bundles", "letters", "pools", "tries", "groups"];
        if pairs.len() != KEYS.len() || pairs.iter().zip(KEYS).any(|(pair, key)| pair.0 != key) {
            return Err(accel_err());
        }
        let (Value::Int(1), Value::Int(generation), Value::Str(partition)) = (&pairs[0].1, &pairs[1].1, &pairs[2].1) else {
            return Err(accel_err());
        };
        let mut freeze = FreezeProfile {
            generation: u64::try_from(*generation).map_err(|_| accel_err())?,
            partition_field: partition.clone(),
            ..FreezeProfile::default()
        };
        for bundle in rows(&pairs[3].1)? {
            let [name, keys] = rows(bundle)? else { return Err(accel_err()) };
            let Value::Str(name) = name else { return Err(accel_err()) };
            let mut spec = super::BundleSpec { name: name.clone(), keys: Vec::new() };
            for key in rows(keys)? {
                let [text, items] = rows(key)? else { return Err(accel_err()) };
                let Value::Str(text) = text else { return Err(accel_err()) };
                let mut one = super::BundleKey { key: text.clone(), items: Vec::new() };
                for item in rows(items)? {
                    let [table, id, field] = strings::<3>(item)?;
                    one.items.push(super::BundlePick { table, id, field });
                }
                spec.keys.push(one);
            }
            freeze.bundles.push(spec);
        }
        for row in rows(&pairs[4].1)? {
            let [name, table, field] = strings::<3>(row)?;
            freeze.letters.push(super::LetterSpec { name, table, field });
        }
        for row in rows(&pairs[5].1)? {
            let [name, table, key_field, weight_field] = strings::<4>(row)?;
            freeze.pools.push(super::PoolSpec { name, table, key_field, weight_field });
        }
        for row in rows(&pairs[6].1)? {
            let [name, table, field] = strings::<3>(row)?;
            freeze.tries.push(super::TrieSpec { name, table, field });
        }
        for row in rows(&pairs[7].1)? {
            let [name, table, field] = strings::<3>(row)?;
            freeze.groups.push(super::GroupSpec { name, table, field });
        }
        if accel_file(&freeze)? != bytes {
            return Err(accel_err());
        }
        Ok(freeze)
    }

    /// What a formal body is built for. Nothing here comes from the pack
    /// being built, and no setting is chosen by the caller: the approved
    /// release profile and the accelerator settings are files of the target
    /// commit at fixed paths ([`PROFILE_PATH`], [`ACCEL_PATH`]), read with the
    /// Git reader's settings (no replacement objects), and the previous
    /// release is the trusted publish record's ([`FormalRequest::record`]).
    pub struct FormalSpec<'a> {
        /// The tree the pack is of. It must be the tree of the commit's
        /// release profile.
        pub tree: Tree,
        /// The owner's signed correspondence point after a history rewrite.
        pub owner_point: Option<&'a OwnerPoint>,
    }

    /// What [`build_from_git`] runs on. The previous published position, the
    /// release head the ticket binds, and the pack of the last release all
    /// come from `record`, which the engine verified in full; the caller
    /// names none of them.
    pub struct FormalRequest<'a> {
        /// Git work tree.
        pub repo: &'a std::path::Path,
        /// The full target Git id.
        pub oid: &'a crate::gitsrc::Oid,
        /// The trusted `main` ([`TrustedGit::main`]).
        pub main: &'a crate::gitsrc::Oid,
        /// The trusted publish record: the last issued trust file and its
        /// release's pack. Its genesis is the build's.
        pub record: &'a PublishedRecord,
        /// The publish floor file: the highest record a published formal
        /// build ran on (anti-rollback). A record behind it or beside it is
        /// refused before anything is built. Only the first publish (a
        /// record with no release) may run without the file; once a release
        /// exists, a missing or unreadable file stops the build (resetting it
        /// needs the owner's signature). The file moves up to the
        /// record only after the output is published (the same commit point,
        /// [`build_from_git`]), and never down. Builds on one floor publish
        /// one at a time: each holds the lock file `<floor>.lock` from its
        /// last check until its output and the floor are on the disk, and a
        /// build that finds the lock taken publishes nothing (`Busy`).
        ///
        /// The line file `<floor>.line` is the line's second record:
        /// that a first publish began (its target and anchor head) and the
        /// highest release head a build ran on or [`record_delivery`]
        /// recorded. Once it exists, a missing floor file, a first-publish
        /// record after a delivery, a first publish of another target, and a
        /// record behind the delivered head are all refused; one first
        /// publish may be replayed (the same target, the same record) for
        /// comparison. Only the pair deleted together, which a build cannot
        /// tell from a line that never published, resets it: that is the
        /// owner's act, outside this engine.
        pub floor: &'a std::path::Path,
        /// The output directory: must not exist. It appears with both files
        /// or not at all (`mainline.vlog`, [`j1_ci::BODY_FILE`]).
        pub out: &'a std::path::Path,
        /// `--now-ms` (names an archive only).
        pub now_ms: i64,
    }

    const FLOOR_MAGIC: &[u8; 4] = b"DDPF";
    const FLOOR_LEN: usize = 4 + 2 + 2 * (1 + 8 + 32) + 32 + 4;

    fn floor_damaged() -> Error {
        Error::Tampered { what: "publish floor file" }
    }

    /// Version 2 of the floor file carries the SHA-256 of the line file it
    /// stands beside, so that a line file that was deleted, swapped, or
    /// forged, and a floor file written back from an older state, do not
    /// agree with each other. Version 1 (no line hash) is no floor.
    fn encode_floor(floor: &TrustFloor, line_hash: &Hash) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLOOR_LEN);
        out.extend_from_slice(FLOOR_MAGIC);
        out.extend_from_slice(&2u16.to_le_bytes());
        for part in [floor.anchor, floor.release] {
            let (flag, (seq, id)) = part.map_or((0u8, (0, Hash([0; 32]))), |p| (1, p));
            out.push(flag);
            out.extend_from_slice(&seq.to_le_bytes());
            out.extend_from_slice(&id.0);
        }
        out.extend_from_slice(&line_hash.0);
        let crc = crate::crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    fn decode_floor(bytes: &[u8]) -> Result<(TrustFloor, Hash)> {
        if bytes.len() != FLOOR_LEN || &bytes[..4] != FLOOR_MAGIC || bytes[4..6] != 2u16.to_le_bytes() {
            return Err(floor_damaged());
        }
        let (body, crc) = bytes.split_at(FLOOR_LEN - 4);
        if crate::crc32c::crc32c(body).to_le_bytes() != crc {
            return Err(floor_damaged());
        }
        let part = |at: usize| -> Result<Option<(u64, Hash)>> {
            let mut seq = [0u8; 8];
            seq.copy_from_slice(&body[at + 1..at + 9]);
            let mut id = [0u8; 32];
            id.copy_from_slice(&body[at + 9..at + 41]);
            match body[at] {
                0 if seq == [0; 8] && id == [0; 32] => Ok(None),
                1 => Ok(Some((u64::from_le_bytes(seq), Hash(id)))),
                _ => Err(floor_damaged()),
            }
        };
        let mut line_hash = [0u8; 32];
        line_hash.copy_from_slice(&body[6 + 82..6 + 82 + 32]);
        Ok((TrustFloor { anchor: part(6)?, release: part(6 + 41)? }, Hash(line_hash)))
    }

    /// What [`read_floor`] gives: the floor, and (when the file is there) the line
    /// hash it names with the file's bytes.
    type FloorRead = (TrustFloor, Option<(Hash, Vec<u8>)>);

    /// The floor a build on `record` runs against. The file is required once
    /// a release exists: only a first publish (no last release) may find it
    /// missing, which is an empty floor. Any other read failure or damaged
    /// content stops the build. The second value is the line hash the file
    /// carries; `None` for the missing file of a first publish.
    fn read_floor(path: &std::path::Path, record: &PublishedRecord) -> Result<FloorRead> {
        match std::fs::read(path) {
            Ok(bytes) => decode_floor(&bytes).map(|(floor, line_hash)| (floor, Some((line_hash, bytes)))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && record.last().is_none() => Ok((TrustFloor::default(), None)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::invalid(
                "the publish floor file is missing: a release exists, and resetting the floor needs the owner's signature",
            )),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Distinguishes the temporary floor files of one process.
    static FLOOR_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Replaces the floor file: a new file beside it under a name no other
    /// write uses (`.<floor>.tmp-<pid>-<n>`), synced, renamed over it, the
    /// directory synced. Only a temporary file this call created
    /// is this call's to remove: when it does not go, the error keeps both
    /// the write's failure and the removal's, with the file's path.
    fn write_floor(path: &std::path::Path, floor: &TrustFloor, line_hash: &Hash) -> Result<()> {
        let name = path.file_name().ok_or_else(|| Error::invalid("the publish floor path has no file name"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".tmp-{}-{}", std::process::id(), FLOOR_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let tmp = path.with_file_name(tmp_name);
        #[cfg(feature = "fault-injection")]
        if j1_ci::injected(j1_ci::LandFault::FloorWriteFails) {
            return Err(Error::Io(std::io::Error::other("injected floor write failure")));
        }
        let file = crate::fsperm::create_private_file(&tmp)?;
        if let Err(e) = fill_floor(file, &tmp, path, &encode_floor(floor, line_hash)) {
            #[cfg(feature = "fault-injection")]
            let removed =
                if j1_ci::injected(j1_ci::LandFault::FloorTmpCleanupFails) { Err(std::io::Error::other("injected")) } else { std::fs::remove_file(&tmp) };
            #[cfg(not(feature = "fault-injection"))]
            let removed = std::fs::remove_file(&tmp);
            return Err(match removed {
                Ok(()) => Error::Io(e),
                Err(gone) => Error::invalid(&format!("the publish floor did not write ({e}), and its temporary file {} did not go ({gone})", tmp.display())),
            });
        }
        j1_ci::sync_parent(path)?;
        Ok(())
    }

    /// Writes and syncs the floor into the created file `tmp`, then renames
    /// it over `path`.
    fn fill_floor(mut file: std::fs::File, tmp: &std::path::Path, path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(feature = "fault-injection")]
        if j1_ci::injected(j1_ci::LandFault::FloorRenameFails) {
            return Err(std::io::Error::other("injected floor rename failure"));
        }
        std::fs::rename(tmp, path)
    }

    /// The lock of one floor file: the file `<floor>.lock`
    /// beside it, made with `create_new`, and never renamed. A build holds
    /// it from the check just before publishing until the output and the
    /// floor are on the disk. A lock a crashed build left is not cleared by
    /// the engine.
    struct FloorLock(std::path::PathBuf);

    impl FloorLock {
        fn take(floor: &std::path::Path) -> Result<FloorLock> {
            use std::io::Write as _;
            let name = floor.file_name().ok_or_else(|| Error::invalid("the publish floor path has no file name"))?;
            let mut lock_name = name.to_os_string();
            lock_name.push(".lock");
            let at = floor.with_file_name(lock_name);
            match crate::fsperm::create_private_file(&at) {
                Ok(mut file) => {
                    let lock = FloorLock(at);
                    if let Err(e) = writeln!(file, "pid {}", std::process::id()).and_then(|()| file.sync_all()) {
                        drop(file);
                        return Err(match lock.release() {
                            Ok(()) => Error::Io(e),
                            Err(gone) => Error::invalid(&format!("the floor lock did not write ({e}) and did not go ({gone}): delete it by hand")),
                        });
                    }
                    Ok(lock)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Busy {
                    what: "the publish floor is locked (<floor>.lock): another build is publishing, or a crashed one left the lock; confirm no build is running, then delete it by hand",
                }),
                Err(e) => Err(Error::Io(e)),
            }
        }

        fn release(self) -> std::io::Result<()> {
            #[cfg(feature = "fault-injection")]
            if j1_ci::injected(j1_ci::LandFault::FloorUnlockFails) {
                return Err(std::io::Error::other("injected floor unlock failure"));
            }
            std::fs::remove_file(&self.0)
        }
    }

    // The publish line's persistent state.
    //
    // The floor file alone cannot tell a line that never published from one
    // whose floor file was lost: a first-publish record is valid input
    // either way. The line file `<floor>.line` is the second, separate
    // record of the same line: that a first publish began (its target and
    // the anchor head it ran on) and the highest release head a build ran on
    // or a delivery recorded. A build reads both, and the pair is judged
    // together.

    const LINE_MAGIC: &[u8; 4] = b"DDPL";
    const LINE_LEN: usize = 4 + 2 + 32 + (1 + 1 + 32 + 8 + 32) + (1 + 8 + 32) + 4;

    /// The line file beside a floor file: `<floor file name>.line`.
    #[must_use]
    pub fn line_file(floor: &std::path::Path) -> Option<std::path::PathBuf> {
        let mut name = floor.file_name()?.to_os_string();
        name.push(".line");
        Some(floor.with_file_name(name))
    }

    fn line_path(floor: &std::path::Path) -> Result<std::path::PathBuf> {
        line_file(floor).ok_or_else(|| Error::invalid("the publish floor path has no file name"))
    }

    /// The first publish this line began: the target it was for and the
    /// anchor head of the record it ran on.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FirstFlow {
        oid: Vec<u8>,
        anchor: (u64, Hash),
    }

    /// What a line file says.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct LineState {
        genesis: Hash,
        /// Set only when the line began with a first publish.
        first: Option<FirstFlow>,
        /// The highest release head a build ran on or a delivery recorded.
        delivered: Option<(u64, Hash)>,
    }

    fn line_damaged() -> Error {
        Error::Tampered { what: "publish line state" }
    }

    fn encode_line(line: &LineState) -> Vec<u8> {
        let mut out = Vec::with_capacity(LINE_LEN);
        out.extend_from_slice(LINE_MAGIC);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&line.genesis.0);
        match &line.first {
            Some(first) => {
                out.push(1);
                out.push(u8::try_from(first.oid.len()).unwrap_or(0));
                let mut oid = [0u8; 32];
                oid[..first.oid.len().min(32)].copy_from_slice(&first.oid[..first.oid.len().min(32)]);
                out.extend_from_slice(&oid);
                out.extend_from_slice(&first.anchor.0.to_le_bytes());
                out.extend_from_slice(&first.anchor.1.0);
            }
            None => {
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&[0u8; 32 + 8 + 32]);
            }
        }
        match line.delivered {
            Some((seq, id)) => {
                out.push(1);
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&id.0);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&[0u8; 8 + 32]);
            }
        }
        let crc = crate::crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    fn decode_line(bytes: &[u8]) -> Result<LineState> {
        if bytes.len() != LINE_LEN || &bytes[..4] != LINE_MAGIC || bytes[4..6] != 1u16.to_le_bytes() {
            return Err(line_damaged());
        }
        let (body, crc) = bytes.split_at(LINE_LEN - 4);
        if crate::crc32c::crc32c(body).to_le_bytes() != crc {
            return Err(line_damaged());
        }
        let take32 = |at: usize| {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&body[at..at + 32]);
            raw
        };
        let take64 = |at: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&body[at..at + 8]);
            u64::from_le_bytes(raw)
        };
        let genesis = Hash(take32(6));
        let first = match (body[38], usize::from(body[39])) {
            (0, 0) if body[40..112].iter().all(|b| *b == 0) => None,
            (1, len @ (20 | 32)) if body[40 + len..72].iter().all(|b| *b == 0) => {
                Some(FirstFlow { oid: body[40..40 + len].to_vec(), anchor: (take64(72), Hash(take32(80))) })
            }
            _ => return Err(line_damaged()),
        };
        let delivered = match body[112] {
            0 if body[113..153].iter().all(|b| *b == 0) => None,
            1 => Some((take64(113), Hash(take32(121)))),
            _ => return Err(line_damaged()),
        };
        Ok(LineState { genesis, first, delivered })
    }

    fn read_line_raw(floor: &std::path::Path) -> Result<Option<Vec<u8>>> {
        read_beside(&line_path(floor)?)
    }

    /// The line file a commit stages before it writes the floor:
    /// `<floor file name>.line.next`. The floor is the commit point; once it
    /// names this file's bytes, moving the file onto the line file finishes
    /// the commit, whoever does it.
    fn next_line_path(floor: &std::path::Path) -> Result<std::path::PathBuf> {
        let mut name = floor.file_name().ok_or_else(|| Error::invalid("the publish floor path has no file name"))?.to_os_string();
        name.push(".line.next");
        Ok(floor.with_file_name(name))
    }

    fn read_beside(path: &std::path::Path) -> Result<Option<Vec<u8>>> {
        // The file the rename replaces is the one read.
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(Error::Tampered { what: "publish line is a symbolic link" });
        }
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// A commit stopped after its floor and before its line: the floor names
    /// the staged line (`.line.next`), not the one in place. Moves the staged
    /// file onto the line file and returns its bytes; `None` when there is
    /// no such staged file, and then nothing is touched. A staged file the
    /// floor does not name is left alone (a commit not yet at its floor).
    fn finish_line(floor: &std::path::Path, line_hash: &Hash) -> Result<Option<Vec<u8>>> {
        let next = next_line_path(floor)?;
        let Some(staged) = read_beside(&next)? else {
            return Ok(None);
        };
        if Hash(sha256(&staged)) != *line_hash {
            return Ok(None);
        }
        let line = line_path(floor)?;
        match std::fs::rename(&next, &line) {
            Ok(()) => {}
            // Another process finished it first: what is in place now is read.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return read_beside(&line),
            Err(e) => return Err(Error::Io(e)),
        }
        j1_ci::sync_parent(&line)?;
        Ok(Some(staged))
    }

    /// Stages the next line file ([`next_line_path`]), written the way
    /// [`write_floor`] replaces the floor.
    fn stage_line_bytes(floor: &std::path::Path, bytes: &[u8]) -> Result<()> {
        write_beside(&next_line_path(floor)?, bytes)
    }

    fn write_beside(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
        use std::io::Write as _;
        let path = path.to_path_buf();
        let name = path.file_name().ok_or_else(|| Error::invalid("the publish line path has no file name"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".tmp-{}-{}", std::process::id(), FLOOR_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let tmp = path.with_file_name(tmp_name);
        let mut file = crate::fsperm::create_private_file(&tmp)?;
        let put = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)
        })();
        if let Err(e) = put {
            return Err(match std::fs::remove_file(&tmp) {
                Ok(()) => Error::Io(e),
                Err(gone) => Error::invalid(&format!("the publish line did not write ({e}), and its temporary file {} did not go ({gone})", tmp.display())),
            });
        }
        j1_ci::sync_parent(&path)?;
        Ok(())
    }

    /// The floor file and the line file as they were read and judged
    /// together.
    struct Pair {
        floor_raw: Option<Vec<u8>>,
        line: Option<LineState>,
        line_raw: Option<Vec<u8>>,
    }

    /// Judges the pair of files against the record about to be built on.
    ///
    /// The pair is written as: the new line file staged at
    /// `<floor>.line.next`, then the floor file (the commit), which carries
    /// the SHA-256 of that line, then the staged line moved into place. So
    /// at any moment "the floor file is there" means "the line it names is
    /// there, in place or staged". A staged line the floor names is moved
    /// into place here (a commit that stopped after its floor); nothing else
    /// is repaired or filled in:
    ///
    /// 1. neither file: a line that never published; only a first-publish
    ///    record gets this far ([`read_floor`] refuses the rest);
    /// 2. the floor file without its line file, the line file without its
    ///    floor file, or a line file other than the one the floor file names
    ///    (deleted, swapped, forged, or a floor file written back from an
    ///    older state): refused, and the owner resets it, never a build;
    /// 3. with both: the genesis is the record's; a record with no release is
    ///    a first publish, never after a release was delivered on the line,
    ///    and only the flow the line began (the same target, on a record that
    ///    reaches the same anchor head), which is what lets one first publish
    ///    be replayed and compared; a record with a release reaches the
    ///    highest release the line knows delivered.
    fn judge(floor: &std::path::Path, record: &PublishedRecord, oid: Option<&crate::gitsrc::Oid>) -> Result<Pair> {
        let (current, bound) = read_floor(floor, record)?;
        record.check_floor(&current)?;
        let mut line_raw = read_line_raw(floor)?;
        // A commit that stopped between its floor and its line left the
        // line it staged, which the floor names: finish it.
        if let Some((line_hash, _)) = &bound
            && line_raw.as_ref().is_none_or(|raw| Hash(sha256(raw)) != *line_hash)
            && let Some(finished) = finish_line(floor, line_hash)?
        {
            line_raw = Some(finished);
        }
        let (line_hash, line_raw, floor_raw) = match (bound, line_raw) {
            (None, None) => return Ok(Pair { floor_raw: None, line: None, line_raw: None }),
            (Some(_), None) => {
                return Err(Error::invalid(
                    "the publish floor file has no line file beside it: nothing is filled in; resetting the pair needs the owner's authorization, never a build",
                ));
            }
            (None, Some(_)) => {
                return Err(Error::invalid(
                    "the publish line was started but its floor file is missing: the pair resets only with the owner's authorization, never by a build",
                ));
            }
            (Some((line_hash, floor_raw)), Some(line_raw)) => (line_hash, line_raw, floor_raw),
        };
        if Hash(sha256(&line_raw)) != line_hash {
            return Err(Error::Tampered { what: "publish line binding" });
        }
        let line = decode_line(&line_raw)?;
        if line.genesis != record.genesis() {
            return Err(Error::Tampered { what: "publish line genesis" });
        }
        match (record.last(), line.delivered) {
            (None, Some(_)) => Err(Error::invalid(
                "a release was delivered on this line: a record with no release is behind it and returns only with the owner's authorization",
            )),
            (None, None) => match (&line.first, oid) {
                // A line begun with no target yet (planted for a fixture) binds
                // the first build's; one that has a target keeps it.
                (None, _) => Ok(()),
                (Some(first), Some(oid))
                    if first.oid == oid.as_bytes()
                        && record.check_floor(&TrustFloor { anchor: Some(first.anchor), release: None }).is_ok() =>
                {
                    Ok(())
                }
                _ => Err(Error::invalid(
                    "this line began a first publish of another target or record: a first publish replays only with the same target and record",
                )),
            },
            (Some(_), Some(delivered)) => record.check_floor(&TrustFloor { anchor: None, release: Some(delivered) }),
            (Some(_), None) => Ok(()),
        }?;
        Ok(Pair { floor_raw: Some(floor_raw), line: Some(line), line_raw: Some(line_raw) })
    }

    /// After the output is published (or a delivery confirmed): judges the
    /// pair again, then writes the line file and, once that is down, the
    /// floor file that names it. `first` (the target of a first publish) is
    /// written once, when the line begins, and never again; the delivered
    /// head only goes up (the larger of what the line has and what the
    /// record holds); the floor moves up to the record, never down. A pair
    /// whose files do not agree, or that the record no longer reaches (it
    /// moved past the record meanwhile, went missing, or was damaged), is
    /// left as it is and is an error.
    fn commit_pair(floor: &std::path::Path, record: &PublishedRecord, first: Option<&crate::gitsrc::Oid>) -> Result<()> {
        #[cfg(feature = "fault-injection")]
        j1_ci::before_floor_advance(floor);
        let pair = judge(floor, record, first)?;
        let mut next = pair.line.clone().unwrap_or(LineState { genesis: record.genesis(), first: None, delivered: None });
        // The first target is bound once, when the line begins; a bound one is never written again.
        if next.first.is_none()
            && record.last().is_none()
            && let Some(oid) = first
        {
            if !matches!(oid.as_bytes().len(), 20 | 32) {
                return Err(Error::invalid("a first-publish target is a 20- or 32-byte object id"));
            }
            next.first = Some(FirstFlow { oid: oid.as_bytes().to_vec(), anchor: record.bundle().anchor_head() });
        }
        if let Some(head) = record.release_head() {
            match next.delivered {
                Some(have) if have.0 == head.0 && have.1 != head.1 => {
                    return Err(Error::Tampered { what: "publish line delivered head" });
                }
                Some(have) if have.0 >= head.0 => {}
                _ => next.delivered = Some(head),
            }
        }
        let line_bytes = encode_line(&next);
        let floor_bytes = encode_floor(&record.floor(), &Hash(sha256(&line_bytes)));
        // The new line is staged, the floor that names it is the commit,
        // and moving the staged line into place finishes it. A stop between
        // any two steps leaves a pair `judge` reads or finishes.
        let line_changes = pair.line_raw.as_deref() != Some(line_bytes.as_slice());
        if line_changes {
            stage_line_bytes(floor, &line_bytes)?;
        }
        if pair.floor_raw.as_deref() != Some(floor_bytes.as_slice()) {
            write_floor(floor, &record.floor(), &Hash(sha256(&line_bytes)))?;
        }
        if line_changes {
            let line_hash = Hash(sha256(&line_bytes));
            if finish_line(floor, &line_hash)?.is_none() {
                return Err(Error::Tampered { what: "publish line binding" });
            }
        }
        // A rerun after a crash between a rename and its directory sync
        // finds the bytes in place and still makes them durable.
        j1_ci::sync_parent(&line_path(floor)?)?;
        Ok(())
    }

    /// Plants the pair of a line that began with `record` and has built
    /// nothing: the line file (no first target yet, the record's release head
    /// delivered) and the floor file that names it. Public with `admin` and
    /// `raw` only (fixtures: the floor a publisher has before its first
    /// build). Neither file may exist.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] starting `unsupported-platform` off Unix, before
    /// anything is read or written; [`Error::Io`] when a file exists or does
    /// not write.
    #[cfg_attr(not(feature = "raw"), allow(dead_code))]
    pub fn plant_publish_pair(floor: &std::path::Path, record: &PublishedRecord) -> Result<()> {
        if !j1_ci::WRITES_STORES {
            return Err(Error::invalid("unsupported-platform: formal builds and publishing run on Unix only"));
        }
        let lock = FloorLock::take(floor)?;
        let planted = (|| -> Result<()> {
            for path in [floor.to_path_buf(), line_path(floor)?] {
                if std::fs::symlink_metadata(&path).is_ok() {
                    return Err(Error::Io(std::io::Error::from(std::io::ErrorKind::AlreadyExists)));
                }
            }
            let line = LineState { genesis: record.genesis(), first: None, delivered: record.release_head() };
            let line_bytes = encode_line(&line);
            let line_hash = Hash(sha256(&line_bytes));
            stage_line_bytes(floor, &line_bytes)?;
            write_floor(floor, &record.floor(), &line_hash)?;
            finish_line(floor, &line_hash)?.map(|_| ()).ok_or(Error::Tampered { what: "publish line binding" })
        })();
        let released = lock.release();
        planted?;
        released.map_err(Error::Io)
    }

    /// The publish workflow's step after the release is out and reachable
    /// (the new trust file and its pack): `record` is the issued record that
    /// now includes it. The floor and the line file move up to it, under the
    /// floor's lock, and never down. From here a first-publish record, or a
    /// record behind this release, is refused. Nothing a build or a signing
    /// run makes (a staged output, a signed tail, a verified carrier)
    /// reaches this: only the caller that has confirmed the delivery.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] starting `unsupported-platform` off Unix, and for
    /// a record with no release; [`Error::Busy`] when the floor is locked;
    /// the refusals of a build on a pair that does not agree; [`Error::Invalid`]
    /// starting `undetermined` when a file did not move.
    #[cfg(feature = "admin")]
    pub fn record_delivery(floor: &std::path::Path, record: &PublishedRecord) -> Result<()> {
        if !j1_ci::WRITES_STORES {
            return Err(Error::invalid("unsupported-platform: formal builds and publishing run on Unix only"));
        }
        if record.release_head().is_none() {
            return Err(Error::invalid("a record with no release delivers nothing"));
        }
        let lock = FloorLock::take(floor)?;
        let moved = (|| -> Result<()> {
            judge(floor, record, None)?;
            commit_pair(floor, record, None).map_err(|e| Error::invalid(&format!("undetermined: the delivery is recorded in part: {e}")))
        })();
        match (moved, lock.release()) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e), Ok(())) => Err(e),
            (Ok(()), Err(gone)) => Err(Error::invalid(&format!("the delivery is recorded, but the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"))),
            (Err(e), Err(gone)) => Err(Error::invalid(&format!("{e}; and the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"))),
        }
    }

    /// Runs `then` while this process holds the publish line's lock and the
    /// pair of files still stands where `record` (the baseline a build, a
    /// signing, or a receiving was made on) reaches it: the floor has not
    /// moved past it, no release was delivered beyond it, and a first publish
    /// is still the line's own. A flow that was built before another one
    /// confirmed a delivery on the same line stops here; nothing is changed
    /// by this call itself. `oid` is
    /// the target of the flow (it is judged as a first publish's).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] starting `unsupported-platform` off Unix;
    /// [`Error::Busy`] when the floor is locked; the refusals of a build on a
    /// pair the record no longer reaches or whose files do not agree; an
    /// [`Error::Invalid`] when the lock does not go after `then` ran (its
    /// result is lost; the lock is to be deleted by hand).
    #[cfg(feature = "admin")]
    pub fn with_baseline<T>(floor: &std::path::Path, record: &PublishedRecord, oid: &crate::gitsrc::Oid, then: impl FnOnce() -> T) -> Result<T> {
        if !j1_ci::WRITES_STORES {
            return Err(Error::invalid("unsupported-platform: formal builds and publishing run on Unix only"));
        }
        let lock = FloorLock::take(floor)?;
        let kept = judge(floor, record, Some(oid)).map(|_| then());
        match (kept, lock.release()) {
            (Ok(kept), Ok(())) => Ok(kept),
            (Err(e), Ok(())) => Err(e),
            (Ok(_), Err(gone)) => Err(Error::invalid(&format!("the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"))),
            (Err(e), Err(gone)) => Err(Error::invalid(&format!("{e}; and the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"))),
        }
    }

    /// The Git side of a formal build: the work tree and the trusted `main`.
    /// `main` is the full id the caller fixed from a trusted source
    /// (`git/ref/heads/main` of the hosting side), never read from the
    /// work tree of a candidate; the target must be on its first-parent chain
    /// and the history-rewrite decision is made on that chain.
    #[derive(Clone, Copy)]
    pub struct TrustedGit<'a> {
        /// Git work tree.
        pub repo: &'a std::path::Path,
        /// The trusted main.
        pub main: &'a crate::gitsrc::Oid,
    }

    struct Chosen<'a> {
        db: DbRoot,
        nodes: &'a dyn NodeSource,
        records: &'a dyn proof::RecordSource,
        unreadable: Vec<(String, String)>,
    }

    struct TreeRows {
        tables: BTreeMap<String, Vec<(String, vtx::Record)>>,
    }

    impl RecordSource for TreeRows {
        fn table_names(&self) -> Vec<String> {
            self.tables.keys().cloned().collect()
        }

        fn records_of(&self, table: &str) -> Result<Vec<(String, vtx::Record)>> {
            Ok(self.tables.get(table).cloned().unwrap_or_default())
        }
    }

    /// The effective anchor view of the replayed store: the chain from the
    /// ticket's genesis, whose last statement is the ticket's anchor.
    fn effective_view(r: &dyn BackendRead, ticket: &PublishTicket) -> Result<AnchorView> {
        let genesis = ticket.genesis();
        let input = crate::j1_anchor::grading_input(r, Some(&genesis), true)?
            .ok_or(Error::Tampered { what: "the head has no effective anchor chain" })?;
        let parts: Vec<&[u8]> = input.statements.iter().map(Vec::as_slice).collect();
        let view = crate::evidence::decode_anchor_chain(&parts, &genesis, None).map_err(Error::from)?.latest();
        if view.anchor_id() != ticket.anchor() {
            return Err(Error::Tampered { what: "the effective anchor is not the ticket's" });
        }
        Ok(view)
    }

    /// What the private body writer takes: all of it from the store.
    #[derive(Clone, Copy)]
    struct WriteIn<'a> {
        source: &'a Source,
        generation: u64,
        parts: &'a ReleaseParts,
        profile: &'a ReleaseProfile,
        sections: &'a [BodySection],
        held: HeldSet,
        view: &'a AnchorView,
        previous: Option<&'a PreviousRelease>,
    }

    /// Writes the body of the formal pack under `ticket` from sections the
    /// store gave. Private: only [`build_formal_body`] calls it, with the
    /// held count read from the store.
    ///
    /// The source must bind to the ticket's state (header root the selected
    /// root, snapshot root the state hash) and name the ticket's target Git id
    /// and policy; no held version may be open
    /// ([`source::check_build`]). Every known kind is written required.
    fn write_formal_body(ticket: &PublishTicket, input: &WriteIn<'_>) -> Result<FormalBody> {
        let WriteIn { source, generation, parts, profile, sections: store_sections, held, view, previous } = *input;
        let header_root = source.selected_root()?;
        let bound = source::bind(source, header_root, ticket.state_hash())?;
        source::check_build(Some(ticket), &bound, held)?;
        if store_sections.iter().any(|s| matches!(s.kind, SEC_SRCS | SEC_SLCW | SEC_REQM)) {
            return Err(Error::invalid("SRCS, SLCW, and REQM come from the source and the release parts"));
        }
        let mut sections: Vec<FormalSection> = store_sections
            .iter()
            .map(|s| FormalSection {
                kind: s.kind,
                required: FORMAL_REQUIRED.contains(&s.kind) || matches!(s.kind, SEC_BNDL | SEC_LTR2 | SEC_POOL | SEC_TRIE | SEC_GRP),
                bytes: s.bytes.clone(),
            })
            .collect();
        for (kind, bytes) in [(SEC_SRCS, source.encode()?), (SEC_SLCW, parts.slcw.clone()), (SEC_REQM, parts.reqm.clone())] {
            sections.push(FormalSection { kind, required: true, bytes });
        }
        sections.sort_by_key(|s| s.kind);
        let head = FormalTicket { generation, root: header_root, profile_hash: parts.profile_hash };
        if head.generation == SHADOW_GENERATION {
            return Err(Error::invalid("formal pack refuses the shadow generation"));
        }
        check_formal_sections(&sections)?;
        bounded_body(&sections)?;
        let body = formal_body(&head, &sections)?;
        let pack_hash = Hash(sha256(&body));
        Ok(FormalBody {
            body,
            pack_hash,
            state_hash: bound.state_hash(),
            root: header_root,
            profile_hash: parts.profile_hash,
            ticket_bytes: ticket.encode(),
            ticket_digest: Hash(sha256(&ticket.encode())),
            profile: profile.clone(),
            view: view.clone(),
            previous: previous.cloned(),
        })
    }

    /// Builds the formal body of `ticket` from the store `r` it describes.
    /// `last` is the last release of the trusted publish record
    /// ([`PublishedRecord::last`]); [`build_from_git`] passes it.
    ///
    /// Every binding of the ticket is checked against `r` first
    /// ([`state_for_seal`]); the previous published position is matched to
    /// the last formal release ([`source::check_previous`]: the previous
    /// point on the target's replayed chain; the last release's own id judged
    /// on the trusted main's first-parent chain: an ancestor of the target is
    /// a normal continuation, an id on main that the target does not descend
    /// from is a step back and refused, an id off main is a rewrite that
    /// needs an owner-signed point); no held version may be open (counted
    /// here, from the store). The target must be on the trusted main's chain
    /// ([`TrustedGit`]). The selected tree's rows come from the store (a
    /// table the profile cuts is absent, rows under a cut prefix are absent,
    /// cut fields stay as commitments), the slice is taken from the same tree
    /// under the state, and `REQM`, `SLCW`, and the header profile hash come
    /// from the approved profile, which is the file [`PROFILE_PATH`] of the
    /// target commit. The accelerator settings are the file [`ACCEL_PATH`] of
    /// the target commit when it has one, otherwise the program constants.
    /// Both files are read through the Git reader's settings (replacement
    /// objects off). The same ticket and store give the same bytes in any
    /// process, and the body carries the ticket and the profile it was built
    /// under.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] when `r` is not the store the ticket describes or
    /// the target is not on the trusted main; [`Error::Pending`] for a held
    /// version; [`Error::Invalid`] for a missing or non-canonical profile or
    /// accelerator file, a profile that does not fit, a partition field that
    /// is not a kept column, a masked or held row in a kept range, a field
    /// that is not in `columns`, a target older than the last release, or a
    /// rewritten history without the owner's signed point; [`Error::Limit`]
    /// over a frame cap.
    pub fn build_formal_body(
        ticket: &PublishTicket,
        r: &dyn BackendRead,
        git: &TrustedGit<'_>,
        spec: &FormalSpec<'_>,
        last: Option<&PreviousRelease>,
    ) -> Result<FormalBody> {
        let state = state_for_seal(ticket, r)?;
        let target = crate::gitsrc::Oid::from_bytes(ticket.git()).ok_or_else(|| Error::invalid("the target Git id is not an object id"))?;
        if !j1_ci::on_main_first_parent(git.repo, git.main, &target)? {
            return Err(Error::Tampered { what: "the target is not on the trusted main" });
        }
        let profile = profile_of(git.repo, ticket.git())?;
        let freeze = accel_of(git.repo, ticket.git())?;
        let steps = crate::rebuild::chain_steps(r)?;
        let view = effective_view(r, ticket)?;
        let main_chain = |id: &[u8]| -> Result<bool> {
            let id = crate::gitsrc::Oid::from_bytes(id).ok_or_else(|| Error::invalid("the previous Git id is not an object id"))?;
            j1_ci::on_main_first_parent(git.repo, git.main, &id)
        };
        let target_chain = |id: &[u8]| steps.iter().any(|step| step.git.as_slice() == id);
        source::check_previous(ticket, last, spec.owner_point, &source::Lineage { on_main: &main_chain, on_target: &target_chain }, &view)?;
        let held = HeldSet::from_count(replay::held_versions(r)?.len() as u64);
        let grade = crate::grade::grade_head(r)?;
        if grade.state().as_ref() != Some(&state) {
            return Err(Error::Tampered { what: "grade state" });
        }
        let source = source::source_of(ticket, spec.tree)?;
        let records = StoreRecords(r);
        let (parts, sections) = match spec.tree {
            Tree::Db => {
                let unreadable = grade
                    .rows
                    .iter()
                    .filter(|(_, g)| matches!(g, RowGrade::Unreadable { .. }))
                    .map(|((table, id), _)| (table.clone(), id.clone()))
                    .collect();
                let nodes = StoreNodes(r);
                let db = commit::read_db(r, &state.db_root)?;
                formal_parts(&state, spec.tree, &profile, &freeze, &Chosen { db, nodes: &nodes, records: &records, unreadable })?
            }
            Tree::Level(level) => {
                let chosen = slice_source(&grade, SliceTree::Level(level), None)?;
                formal_parts(&state, spec.tree, &profile, &freeze, &Chosen { db: chosen.db, nodes: &chosen.nodes, records: &records, unreadable: chosen.unreadable })?
            }
        };
        write_formal_body(
            ticket,
            &WriteIn { source: &source, generation: freeze.generation, parts: &parts, profile: &profile, sections: &sections, held, view: &view, previous: last },
        )
    }

    /// The formal builder, and the only public way to a formal publish ticket.
    ///
    /// 1. The trusted publish record (`req.record`, verified in full when it
    ///    was opened) is held to the publish floor (`req.floor`): a record
    ///    behind the floor, or with another release at the floor's `seq`, is
    ///    a rollback and stops here. Once a release exists the floor file
    ///    must be there: a missing or unreadable file stops the build, and
    ///    resetting it needs the owner's signature (this builder does not reset it).
    ///    Only a first publish (a record with no release) runs without it.
    /// 2. The previous published position is the record's: none for the
    ///    first publish, the Git id of the last release's `SRCS`, or, after a
    ///    history rewrite, the point of the owner's signed
    ///    [`OwnerPoint`] (`spec.owner_point`). The ticket binds the record's
    ///    release head.
    /// 3. `req.oid` is replayed from the Git root into a new store (the
    ///    publish replay of [`j1_ci`]), the ticket issued from it, and the
    ///    formal body built from that store ([`build_formal_body`], with the
    ///    record's last release).
    /// 4. The store and the body land together as the directory `req.out`
    ///    (one commit point; `mainline.vlog` and [`j1_ci::BODY_FILE`]): both
    ///    files are written and synced in a staging directory, the body is
    ///    read back from the disk, and the returned body is those bytes
    ///    read back (its `pack_hash` hashed again from them), so the handoff
    ///    and anything signed later hash what is on the disk.
    /// 5. The build takes the floor's lock (`<floor>.lock`, made with
    ///    `create_new`; taken already is [`Error::Busy`] and nothing is
    ///    published), reads the floor again and checks the record against
    ///    it, and only then publishes. A build whose record another build
    ///    passed meanwhile stops here, with no output. A lock a
    ///    crashed build left stays: confirm no build is running, then delete
    ///    it by hand.
    /// 6. Only after the output is published (renamed into place and its
    ///    directory synced) does the floor move up to the record: the file is
    ///    read again, the record must still reach it, and it is replaced
    ///    (synced) only when the record is ahead. A build that fails before
    ///    that leaves the floor file as it was. A floor that does not advance
    ///    after the output is published is `undetermined`, never a success.
    ///    Then the lock goes; a lock that does not go is an error too.
    ///
    /// What the floor does not cover: the file is not signed on this
    /// machine. Someone who can write the signing machine's disk can put
    /// older floor bytes with a valid checksum in its place (or delete it
    /// and run a first publish, which starts a new file), and a build on an
    /// older record then passes here. That is defence in depth, not the
    /// last line: a device still refuses the result, because the new
    /// Release seal would not be past the release the device already holds
    /// (`release-behind` in the device's verification).
    ///
    /// Two processes that run this for the same id, record, and spec get the
    /// same ticket bytes and the same body bytes. Not in an `agent` build.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] starting `unsupported-platform` off Unix
    /// ([`j1_ci::WRITES_STORES`]), before anything is read or written;
    /// [`Error::Io`] with `AlreadyExists` when `req.out` exists, and the
    /// floor and landing I/O errors; [`Error::Busy`] when the floor's lock
    /// is taken; the floor faults of
    /// [`PublishedRecord::check_floor`]; [`Error::Invalid`] when the replay,
    /// the reopen, or a check of the publish replay fails, when the floor file
    /// is missing after a release, or (`undetermined`) when the output is in
    /// place but its directory did not sync or the floor did not advance;
    /// [`Error::Tampered`] when the body reads back as other bytes; the
    /// errors of [`build_formal_body`]. Before the commit point nothing is
    /// left at `req.out` and the floor file is untouched.
    #[cfg(feature = "admin")]
    pub fn build_from_git(req: &FormalRequest<'_>, spec: &FormalSpec<'_>) -> Result<(PublishTicket, FormalBody)> {
        if !j1_ci::WRITES_STORES {
            return Err(Error::invalid(
                "unsupported-platform: formal builds and publishing are supported on Unix only (this platform cannot write stores)",
            ));
        }
        if std::fs::symlink_metadata(req.out).is_ok() {
            return Err(Error::Io(std::io::Error::from(std::io::ErrorKind::AlreadyExists)));
        }
        let refused = |e| {
            Error::invalid(match e {
                RefreshError::Replay => "the publish replay did not finish",
                RefreshError::Verify => "the replayed store did not verify",
                RefreshError::Publish | RefreshError::Undetermined => "the publish store could not be placed",
                RefreshError::Ticket => "the publish gate refused the ticket",
            })
        };
        let record = req.record;
        judge(req.floor, record, Some(req.oid))?;
        let last = record.last();
        let previous = match (last, spec.owner_point) {
            (None, _) => None,
            (Some(last), None) => {
                let id = crate::gitsrc::Oid::from_bytes(last.git().as_bytes()).ok_or_else(|| Error::invalid("the previous Git id is not an object id"))?;
                if !j1_ci::on_main_first_parent(req.repo, req.main, &id)? {
                    return Err(Error::invalid("the last release is not on the chain: a history rewrite needs the owner's correspondence point"));
                }
                if !j1_ci::on_main_first_parent(req.repo, req.oid, &id)? {
                    return Err(Error::invalid("the target is older than the last release: a release never steps back"));
                }
                Some(id)
            }
            (Some(_), Some(owner)) => {
                Some(crate::gitsrc::Oid::from_bytes(owner.point().as_bytes()).ok_or_else(|| Error::invalid("the owner's point is not an object id"))?)
            }
        };
        let publish = PublishRequest {
            repo: req.repo,
            oid: req.oid,
            main: req.main,
            trust: record.bundle(),
            previous: previous.as_ref(),
            out: req.out,
            now_ms: req.now_ms,
            genesis: record.genesis(),
        };
        let (staged, ticket) = j1_ci::publish_staged(&publish).map_err(refused)?;
        let built = {
            let snap = open_snapshot(OsVfs, staged.dir(), j1_ci::STORE_NAME, j1_ci::backend_config(record.genesis()))
                .map_err(|_| Error::invalid("the published store did not reopen"))?;
            build_formal_body(&ticket, &snap, &TrustedGit { repo: req.repo, main: req.main }, spec, last)?
        };
        #[cfg(feature = "fault-injection")]
        j1_ci::before_floor_lock(req.floor);
        // From the check just before publishing until the output
        // and the floor are on the disk, this build holds the floor's lock;
        // another build on the same floor waits its turn (`Busy`).
        let lock = FloorLock::take(req.floor)?;
        let committed = (|| -> Result<Vec<u8>> {
            judge(req.floor, record, Some(req.oid))?;
            let read = staged.land_pair(req.out, &built.body)?;
            // The output is published: the floor and the line file move with
            // it, never before.
            if let Err(e) = commit_pair(req.floor, record, Some(req.oid)) {
                return Err(Error::invalid(&format!("undetermined: the output is in place but the publish floor did not advance: {e}")));
            }
            Ok(read)
        })();
        let read = match (committed, lock.release()) {
            (Ok(read), Ok(())) => read,
            (Err(e), Ok(())) => return Err(e),
            (Ok(_), Err(gone)) => {
                return Err(Error::invalid(&format!(
                    "the output and the floor are in place, but the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"
                )));
            }
            (Err(e), Err(gone)) => {
                return Err(Error::invalid(&format!(
                    "{e}; and the floor lock did not go ({gone}): confirm no build is running, then delete it by hand"
                )));
            }
        };
        let pack_hash = Hash(sha256(&read));
        Ok((ticket, FormalBody { body: read, pack_hash, ..built }))
    }

    fn formal_parts(state: &State, tree: Tree, profile: &ReleaseProfile, freeze: &FreezeProfile, chosen: &Chosen<'_>) -> Result<(ReleaseParts, Vec<BodySection>)> {
        let (profile_tree, proof_tree) = match tree {
            Tree::Db => (ProfileTree::Db, proof::Tree::Db),
            Tree::Level(level) => (ProfileTree::Level(level), proof::Tree::Level(level)),
        };
        if profile.tree != profile_tree {
            return Err(Error::invalid("the release profile is of another tree"));
        }
        if !freeze.drop_tables.is_empty() || !freeze.id_prefixes.is_empty() || !freeze.drop_fields.is_empty() || !freeze.proof {
            return Err(Error::invalid("the cuts of a formal pack come from the release profile"));
        }
        let part = freeze.partition_field.as_str();
        if !part.is_empty() {
            let cut = profile.tables.iter().any(|table| table.cut_fields.iter().any(|name| name == part));
            let kept_column = profile.tables.iter().any(|table| table.columns.iter().any(|name| name == part));
            if cut || !kept_column {
                return Err(Error::invalid("the partition field must be a kept column and never a cut field"));
            }
        }
        let (rows, mut kept) = tree_rows(profile, chosen)?;
        for (table, id) in &chosen.unreadable {
            kept.push(KeptRow { table: table.clone(), id: id.clone(), vis: RowVis::Held });
        }
        frozen_profile::screen_kept(profile, &kept)?;
        let slice = proof::make_slice(
            chosen.nodes,
            chosen.records,
            &chosen.db,
            &AnchorSpec::State { state, tree: proof_tree },
            &frozen_profile::slice_spec(profile),
        )?;
        let parts = prepare_release(profile, &slice, &kept)?;
        let mut cuts = freeze.clone();
        cuts.drop_fields = profile
            .tables
            .iter()
            .filter(|table| !table.cut_fields.is_empty())
            .map(|table| (table.name.clone(), table.cut_fields.clone()))
            .collect();
        let (_, sections, _, _) = freeze_sections(&rows, &cuts)?;
        let sections = sections.into_iter().map(|s| BodySection { kind: s.kind, bytes: s.bytes }).collect();
        Ok((parts, sections))
    }

    /// The rows the pack carries and every row of a kept range the profile
    /// screens: a table the profile does not keep and a row under a cut
    /// prefix are in neither.
    fn tree_rows(profile: &ReleaseProfile, chosen: &Chosen<'_>) -> Result<(TreeRows, Vec<KeptRow>)> {
        let mut tables = BTreeMap::new();
        let mut kept = Vec::new();
        for (name, root) in &chosen.db.tables {
            let Some(spec) = profile.tables.iter().find(|table| &table.name == name) else {
                continue;
            };
            let mut rows = Vec::new();
            let mut failed = None;
            prolly::scan(chosen.nodes, root, None, &mut |key, hash| {
                let Ok(id) = std::str::from_utf8(key) else {
                    failed = Some(Error::Corrupt { page: None, what: "record id is not text" });
                    return ControlFlow::Break(());
                };
                if frozen_profile::under_cut(&spec.cut_prefixes, id) {
                    return ControlFlow::Continue(());
                }
                match chosen.records.record(hash) {
                    Ok(RecordVersion::Full(rec)) => {
                        kept.push(KeptRow { table: name.clone(), id: id.to_owned(), vis: RowVis::Open });
                        rows.push((SCOPE.to_owned(), vtx::Record::Live { id: id.to_owned(), fields: rec.fields }));
                        ControlFlow::Continue(())
                    }
                    Ok(RecordVersion::Masked(_)) => {
                        kept.push(KeptRow { table: name.clone(), id: id.to_owned(), vis: RowVis::Masked });
                        ControlFlow::Continue(())
                    }
                    Err(e) => {
                        failed = Some(e);
                        ControlFlow::Break(())
                    }
                }
            })?;
            if let Some(e) = failed {
                return Err(e);
            }
            if !rows.is_empty() {
                tables.insert(name.clone(), rows);
            }
        }
        Ok((TreeRows { tables }, kept))
    }

    #[cfg(all(test, unix))]
    #[allow(clippy::expect_used)]
    mod scratch_tests {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::atomic::Ordering;

        use super::*;

        fn mode(p: &std::path::Path) -> u32 {
            std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
        }

        /// Puts a link to `victim` at each of the next temporary names of
        /// the file `target`.
        fn take_the_next_names(target: &std::path::Path, victim: &std::path::Path) -> Vec<std::path::PathBuf> {
            let name = target.file_name().expect("name");
            let first = FLOOR_TMP.load(Ordering::Relaxed);
            (first..first + 256)
                .map(|n| {
                    let mut tmp = std::ffi::OsString::from(".");
                    tmp.push(name);
                    tmp.push(format!(".tmp-{}-{n}", std::process::id()));
                    let at = target.with_file_name(tmp);
                    symlink(victim, &at).expect("link");
                    at
                })
                .collect()
        }

        fn is_taken(r: Result<()>) -> bool {
            matches!(r, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
        }

        /// The temporary files of the floor and of the line file, and the
        /// floor lock: a symbolic link put at a name beforehand is neither
        /// followed nor written through (the victim keeps its bytes), and
        /// what is made is the owner's alone.
        #[test]
        fn the_floor_files_never_use_a_path_taken_beforehand() {
            let dir = std::env::temp_dir().join(format!("cretula-floor-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            crate::fsperm::create_private_dir(&dir).expect("dir");
            let victim = dir.join("victim");
            std::fs::write(&victim, b"someone's file").expect("victim");
            let floor = dir.join("floor");
            let no_floor = TrustFloor { anchor: None, release: None };
            let line_hash = Hash([1; 32]);

            let links = take_the_next_names(&floor, &victim);
            assert!(is_taken(write_floor(&floor, &no_floor, &line_hash)), "the floor temporary");
            assert!(!floor.exists());
            let line = next_line_path(&floor).expect("staged line file");
            let line_links = take_the_next_names(&line, &victim);
            assert!(is_taken(stage_line_bytes(&floor, b"line")), "the line temporary");
            assert!(!line.exists());
            assert_eq!(std::fs::read(&victim).expect("victim"), b"someone's file", "nothing written through a link");
            for at in links.iter().chain(&line_links) {
                std::fs::remove_file(at).expect("unlink");
            }

            write_floor(&floor, &no_floor, &line_hash).expect("floor");
            stage_line_bytes(&floor, b"line").expect("line");
            assert_eq!(mode(&floor), 0o600);
            assert_eq!(mode(&line), 0o600);

            let mut lock_name = floor.file_name().expect("name").to_os_string();
            lock_name.push(".lock");
            let lock = floor.with_file_name(lock_name);
            symlink(&victim, &lock).expect("link");
            assert!(matches!(FloorLock::take(&floor), Err(Error::Busy { .. })), "a link at the lock name");
            assert_eq!(std::fs::read(&victim).expect("victim"), b"someone's file");
            std::fs::remove_file(&lock).expect("unlink");
            let taken = FloorLock::take(&floor).expect("lock");
            assert_eq!(mode(&lock), 0o600);
            taken.release().expect("release");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[cfg(test)]
    mod tests {
        use std::collections::HashMap;

        use super::*;
        use crate::ce::Value;
        use crate::digest::Hash;
        use crate::frozen_profile::{Skeleton, TableProfile};
        use crate::prolly::MemNodes;
        use crate::record::{Field, Masked, Record};

        struct Recs(HashMap<Hash, RecordVersion>);

        impl proof::RecordSource for Recs {
            fn record(&self, h: &Hash) -> Result<RecordVersion> {
                self.0.get(h).cloned().ok_or(Error::NotFound)
            }
        }

        struct Bag {
            nodes: MemNodes,
            recs: Recs,
            db: DbRoot,
        }

        fn full(id: &str, w: i64) -> RecordVersion {
            RecordVersion::Full(Record {
                table: "notes".to_owned(),
                id: id.to_owned(),
                fields: vec![Field { name: "w".to_owned(), nonce: [7; 16], value: Value::Int(w) }],
            })
        }

        fn masked(id: &str) -> RecordVersion {
            RecordVersion::Masked(Masked {
                table: "notes".to_owned(),
                id: id.to_owned(),
                fields: vec![("w".to_owned(), Hash([9; 32]))],
            })
        }

        fn id_of(row: &RecordVersion) -> String {
            match row {
                RecordVersion::Full(r) => r.id.clone(),
                RecordVersion::Masked(m) => m.id.clone(),
            }
        }

        fn hash_of(row: &RecordVersion) -> Hash {
            match row {
                RecordVersion::Full(r) => r.hash().expect("hash"),
                RecordVersion::Masked(m) => m.hash(),
            }
        }

        fn bag(rows: &[RecordVersion]) -> Bag {
            let mut entries: Vec<(Vec<u8>, Hash)> = rows.iter().map(|row| (id_of(row).into_bytes(), hash_of(row))).collect();
            entries.sort();
            let update = prolly::build(&entries).expect("tree");
            let mut nodes = MemNodes::new();
            nodes.insert(&update);
            let recs = Recs(rows.iter().map(|row| (hash_of(row), row.clone())).collect());
            let db = DbRoot::new(&[("notes", update.root)]).expect("db");
            Bag { nodes, recs, db }
        }

        fn release(tree: ProfileTree, cut_prefixes: &[&str]) -> ReleaseProfile {
            ReleaseProfile {
                tree,
                tables: vec![TableProfile {
                    name: "notes".to_owned(),
                    schema_version: 1,
                    columns: vec!["w".to_owned()],
                    cut_prefixes: cut_prefixes.iter().map(|s| (*s).to_owned()).collect(),
                    cut_fields: Vec::new(),
                }],
            }
        }

        fn run(tree: Tree, profile: &ReleaseProfile, rows: &[RecordVersion], unreadable: Vec<(String, String)>) -> Result<(State, ReleaseParts, Vec<BodySection>)> {
            let bag = bag(rows);
            let object = bag.db.hash().expect("object");
            let state = match tree {
                Tree::Db => State { db_root: object, level_roots: Vec::new() },
                Tree::Level(level) => State { db_root: Hash([0x44; 32]), level_roots: vec![(level, object)] },
            };
            let freeze = FreezeProfile { generation: FORMAL_GENERATION, ..FreezeProfile::default() };
            let chosen = Chosen { db: bag.db.clone(), nodes: &bag.nodes, records: &bag.recs, unreadable };
            let (parts, sections) = formal_parts(&state, tree, profile, &freeze, &chosen)?;
            Ok((state, parts, sections))
        }

        fn invalid_text(err: Error) -> String {
            match err {
                Error::Invalid { what } => what,
                other => panic!("expected invalid, got {other:?}"),
            }
        }

        #[test]
        fn a_level_tree_gives_every_part_under_the_state() {
            let profile = release(ProfileTree::Level(1), &["z"]);
            let rows = [full("k1", 1), full("k2", 2), masked("z1")];
            let (state, parts, sections) = run(Tree::Level(1), &profile, &rows, Vec::new()).expect("level parts");
            assert_eq!(parts.profile_hash, profile.profile_hash().expect("hash"));
            assert_eq!(parts.reqm, profile.to_ce().expect("ce"));
            assert_eq!(sections.iter().map(|s| s.kind).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 7, 12]);
            let skeleton = Skeleton::decode(&parts.slcw).expect("slcw");
            assert_eq!(skeleton.root, state.hash().expect("state hash"), "the slice is anchored at the state");
        }

        #[test]
        fn a_database_tree_gives_every_part() {
            let profile = release(ProfileTree::Db, &[]);
            let (state, parts, _) = run(Tree::Db, &profile, &[full("k1", 1)], Vec::new()).expect("db parts");
            assert_eq!(Skeleton::decode(&parts.slcw).expect("slcw").root, state.hash().expect("state hash"));
        }

        #[test]
        fn a_masked_or_held_row_in_a_kept_range_is_refused() {
            let profile = release(ProfileTree::Level(1), &["z"]);
            let err = run(Tree::Level(1), &profile, &[full("k1", 1), masked("k2")], Vec::new()).expect_err("masked");
            assert!(invalid_text(err).contains("masked or held record in a kept range: notes/k2"));
            let err = run(Tree::Level(1), &profile, &[full("k1", 1)], vec![("notes".to_owned(), "k1".to_owned())]).expect_err("held");
            assert!(invalid_text(err).contains("masked or held record in a kept range: notes/k1"));
            run(Tree::Level(1), &profile, &[full("k1", 1)], vec![("notes".to_owned(), "z9".to_owned())]).expect("an unreadable row under a cut prefix is outside the range");
        }

        #[test]
        fn the_profile_tree_is_the_trees() {
            let profile = release(ProfileTree::Db, &[]);
            let err = run(Tree::Level(1), &profile, &[full("k1", 1)], Vec::new()).expect_err("tree");
            assert!(invalid_text(err).contains("another tree"));
        }
    }
}

/// What a sealed pack is checked against before it leaves
/// [`attach_seals`]: the trust file that will be issued, the device the
/// signing process models, and what the app trusts.
#[cfg(feature = "store")]
#[derive(Clone, Copy)]
pub struct Issue<'a> {
    /// The signing process's device: its release path decides the place of
    /// the new Release seal ([`Signable::unsigned_release`](super::handoff::Signable::unsigned_release))
    /// and is what the candidate is verified against.
    pub device: &'a crate::frozen_state::Device,
    /// The trust file that will be issued with the pack: the chain of the
    /// device's path plus the new Release seal, and the anchor chain.
    pub trust: &'a [u8],
    /// What the app compiles in: the trusted release profile and the
    /// required list.
    pub inputs: &'a super::verified::TrustedInputs,
}

/// A seal of a scope outside the closed table (batch, snapshot,
/// release, carry) is [`Error::Unsupported`], never a malformed or tampered
/// one, so that an older verifier can say what it did not understand. A seal
/// that does not decode, or whose first field is not its scope, is left to
/// the codec that follows. A scope has no version number: `found` is
/// `(0, 0)`.
#[cfg(feature = "store")]
fn seal_scope_supported(bytes: &[u8]) -> Result<()> {
    if let Ok(Value::Map(pairs)) = crate::ce::decode(bytes)
        && let Some((key, Value::Str(scope))) = pairs.first()
        && key == "scope"
        && !matches!(scope.as_str(), "batch" | "snapshot" | "release" | "carry")
    {
        return Err(Error::Unsupported { found: (0, 0), supported: (1, 0) });
    }
    Ok(())
}

#[cfg(feature = "store")]
admin_raw_pub! {
/// Seals the formal body two independent builds agreed on.
/// Public with `admin` and `raw` only (fixtures; the signer's narrow entry
/// is not wired yet). The
/// credential is the signed handoff itself ([`super::handoff::Signable`]):
/// it is re-derived from its own ticket bytes, body bytes, and approved
/// profile first, so the body, the ticket, and the profile are the ones the
/// two builds compared. The Release seal must sign the body's `pack_hash`
/// and take the place after the device's release head (`seq` and `prev`
/// are the engine's, [`Signable::unsigned_release`](super::handoff::Signable::unsigned_release)),
/// the Snapshot seal the agreed state hash and state, and both signatures
/// must verify. Returns the whole file `body ‖ pack_hash ‖ trailer`. The
/// file is opened again as a formal candidate, its `SELFTEST` runs on the
/// sealed bytes, and then the sealed pack and the trust file that will be
/// issued go through the device's full candidate verification
/// ([`Device::verify_candidate`](crate::frozen_state::Device::verify_candidate):
/// the trust file against the device path and floors, the pack's admission,
/// the slice rebuilt against the trusted profile, the delivered rows, the
/// required list, the self-test) before the file leaves this function.
/// After writing the file, the writer reads it back and calls
/// [`Signable::check_written`](super::handoff::Signable::check_written).
///
/// # Errors
///
/// [`Error::Tampered`] for a credential that no longer matches, a seal of
/// another root, state, scope, or chain position, a signature that does not
/// verify, a `SELFTEST` that does not match the pack, or a candidate the
/// device's verification refuses (`what` is its fault code); frame errors as
/// [`build_formal_body`].
pub fn attach_seals(signed: &super::handoff::Signable, release_seal: &[u8], snapshot_seal: &[u8], issue: &Issue<'_>) -> Result<Vec<u8>> {
    use crate::evidence::Scope;
    signed.recheck()?;
    seal_scope_supported(release_seal)?;
    seal_scope_supported(snapshot_seal)?;
    let list = signed.list();
    let release = crate::evidence::trust_bundle::seal_from_bytes(release_seal)?;
    let snapshot = crate::evidence::trust_bundle::seal_from_bytes(snapshot_seal)?;
    if release.scope != Scope::Release || release.root != list.pack_hash {
        return Err(Error::Tampered { what: "release seal root" });
    }
    let (seq, prev) = signed.next_release(issue.device)?;
    if release.seq != seq || release.prev != Some(prev) {
        return Err(Error::Tampered { what: "release seal chain position" });
    }
    if snapshot.scope != Scope::Snapshot || snapshot.root != list.state_hash || snapshot.state.as_ref() != Some(&list.state) {
        return Err(Error::Tampered { what: "snapshot seal state" });
    }
    if release.verify_sig().is_err() || snapshot.verify_sig().is_err() {
        return Err(Error::Tampered { what: "seal signature" });
    }
    let view = signed.view();
    if release.actor != "release" || !view.may_sign(crate::evidence::Role::Release, release.sig.key()) {
        return Err(Error::Tampered { what: "release seal key role" });
    }
    let snapshot_role = match snapshot.actor.as_str() {
        crate::evidence::OWNER => crate::evidence::Role::Owner,
        crate::evidence::MAINTAINER => crate::evidence::Role::Maintainer,
        _ => return Err(Error::Tampered { what: "snapshot seal key role" }),
    };
    if !view.may_sign(snapshot_role, snapshot.sig.key()) {
        return Err(Error::Tampered { what: "snapshot seal key role" });
    }
    if let Err(what) = super::pack::seal_fault(release_seal, "release") {
        return Err(Error::invalid(what));
    }
    if let Err(what) = super::pack::seal_fault(snapshot_seal, "snapshot") {
        return Err(Error::invalid(what));
    }
    let trailer = formal_trailer(release_seal, snapshot_seal)?;
    let mut file = signed.body().to_vec();
    file.extend_from_slice(&list.pack_hash.0);
    file.extend_from_slice(&trailer);
    let candidate = super::pack::Candidate::open(&file)?;
    if candidate.pack_hash() != list.pack_hash || candidate.profile_hash() != list.profile_hash {
        return Err(Error::Tampered { what: "the sealed file is not the agreed body" });
    }
    super::pack::selftest_formal(&file, &candidate)?;
    let verified = issue
        .device
        .verify_candidate(file.clone(), issue.trust.to_vec(), issue.inputs)
        .map_err(|fault| Error::Tampered { what: fault.code() })?;
    if verified.pack_hash() != list.pack_hash || verified.profile_hash() != list.profile_hash {
        return Err(Error::Tampered { what: "the verified pack is not the agreed body" });
    }
    Ok(file)
}
}

#[cfg(feature = "admin")]
pub use release::{IssuedRelease, ReleasePlan, SigningDevice, issue_release, plan_release, receive_release, sign_release};

/// The narrow `admin` entries of the signing and receiving steps.
/// The CLI holds no `Device` and no `raw` access: it gives
/// the trusted record, the device configuration, and what the app trusts,
/// and gets back values only these entries can make. Everything that decides
/// what is signed or issued is judged here: the Release seal's place follows
/// the device that stands on the record's last pack, the keys are checked
/// for their roles before any signer call, and the sealed pack and the trust
/// file that will be issued with it go through the device's full candidate
/// verification (the pure half of the production install,
/// [`Device::verify_candidate`](crate::frozen_state::Device::verify_candidate))
/// before anything is handed out.
#[cfg(feature = "admin")]
mod release {
    use super::super::handoff::Signable;
    use super::super::pack::Candidate;
    use super::super::source::PublishedRecord;
    use super::super::verified::TrustedInputs;
    use super::{Issue, attach_seals};
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::evidence::trust_bundle::{TrustBundle, build_trust_bundle, seal_bytes, seal_from_bytes};
    use crate::evidence::{PublicKey, Seal, Sig};
    use crate::frozen_state::{Device, DeviceConfig, MemDir};

    /// The signing process's model of the device: the built-in seal, then
    /// the release path of the trusted record's last pack, installed through
    /// the same bytes-only entry a device uses.
    pub struct SigningDevice {
        device: Device,
        head: (u64, Hash),
    }

    impl SigningDevice {
        /// Stands a device on `record`: its genesis, built-in seal, and anchor
        /// floor from `cfg`, the record's pack (when it has one) installed
        /// under `inputs`. The path must end at exactly the record's release
        /// head (with no release: the built-in seal alone).
        ///
        /// # Errors
        ///
        /// [`Error::Tampered`] when `cfg` is another genesis than the record's,
        /// when the pack does not install, or when the path does not end at the
        /// record's head.
        pub fn of(record: &PublishedRecord, cfg: &DeviceConfig, inputs: &TrustedInputs) -> Result<SigningDevice> {
            if cfg.genesis != record.genesis() {
                return Err(Error::Tampered { what: "signing device genesis" });
            }
            let mut mem = MemDir::new();
            let mut device = Device::boot(&mem, cfg.clone());
            if let Some(pack) = record.pack() {
                device
                    .install_bytes(&mut mem, pack.to_vec(), record.trust().to_vec(), inputs)
                    .map_err(|fault| Error::Tampered { what: fault.code() })?;
            }
            let last = device.path().last().ok_or(Error::Tampered { what: "signing device path" })?;
            let head = (last.seq, last.id()?);
            match record.release_head() {
                Some(want) if want == head => {}
                None if device.path().len() == 1 => {}
                _ => return Err(Error::Tampered { what: "signing device head" }),
            }
            Ok(SigningDevice { device, head })
        }

        /// `(seq, seal_id)` of the release the next one follows.
        #[must_use]
        pub fn head(&self) -> (u64, Hash) {
            self.head
        }
    }

    /// Where the new Release seal goes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReleasePlan {
        /// The release it follows: `(seq, seal_id)`.
        pub prev: (u64, Hash),
        /// The new Release seal's `seq`.
        pub seq: u64,
    }

    /// The checks that come before any signer call and need no key: the
    /// agreed body's anchor view is the record's (a newer anchor chain than
    /// the issued record's has to be issued first), and the Release
    /// seal's place follows the record's head on the signing device.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] with `release anchor view` or
    /// `handoff-release-chain`; the errors of the credential check.
    pub fn plan_release(signable: &Signable, device: &SigningDevice, record: &PublishedRecord) -> Result<ReleasePlan> {
        signable.recheck()?;
        if signable.view() != &record.bundle().view() {
            return Err(Error::Tampered { what: "release anchor view" });
        }
        let (seq, _) = signable.next_release(&device.device)?;
        Ok(ReleasePlan { prev: device.head, seq })
    }

    /// The narrow signing step ([`Signable::sign_seals`]) on the signing
    /// device. Everything that can be judged before a signature exists is
    /// judged first, with `signer` at zero calls: the agreement and the
    /// release's place ([`plan_release`]), both keys for their roles, both
    /// unsigned seals against their shape rules, and the sealed file that
    /// would result (with the two seals still unsigned) against what the
    /// app trusts (`inputs`: the profile, the required list, the slice, the
    /// self-test). Then `signer` is called once for the Release seal's
    /// message and once for the Snapshot seal's. `keys` are the Release key
    /// and the Snapshot key. The signed result is verified again, with the
    /// trust file, by [`issue_release`].
    ///
    /// # Errors
    ///
    /// As [`Signable::sign_seals`] and [`plan_release`]; the refusals of the
    /// device's content rules for the unsigned file; every refusal before
    /// `signer` is called.
    pub fn sign_release(
        signable: &Signable,
        device: &SigningDevice,
        record: &PublishedRecord,
        inputs: &TrustedInputs,
        keys: (&PublicKey, &PublicKey),
        time_ms: i64,
        signer: &mut dyn FnMut(&PublicKey, &[u8]) -> Result<Sig>,
    ) -> Result<(Seal, Seal)> {
        plan_release(signable, device, record)?;
        signable.sign_seals_after(
            &device.device,
            keys.0,
            keys.1,
            time_ms,
            &|release, snapshot| unsigned_content(signable, inputs, release, snapshot),
            signer,
        )
    }

    /// The content rules of the device on the file the two unsigned seals
    /// would make: the frame, the self-test, and the verification of the
    /// formal sections against the trusted inputs. Signatures and the trust
    /// file are not here; [`attach_seals`] runs them after signing.
    fn unsigned_content(signable: &Signable, inputs: &TrustedInputs, release: &Seal, snapshot: &Seal) -> Result<()> {
        use super::super::trust::Adopted;
        let list = signable.list();
        let mut file = signable.body().to_vec();
        file.extend_from_slice(&list.pack_hash.0);
        file.extend_from_slice(&super::formal_trailer(&seal_bytes(release)?, &seal_bytes(snapshot)?)?);
        let candidate = Candidate::open(&file)?;
        if candidate.pack_hash() != list.pack_hash || candidate.profile_hash() != list.profile_hash {
            return Err(Error::Tampered { what: "the unsealed file is not the agreed body" });
        }
        super::super::pack::selftest_formal(&file, &candidate)?;
        let adopted = Adopted { seq: release.seq, seal_id: release.id()?, pack_hash: list.pack_hash };
        super::super::verified::verify_formal(&file, inputs, &adopted)?;
        Ok(())
    }

    /// A sealed pack and the trust file issued with it, after the device's
    /// full verification.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct IssuedRelease {
        file: Vec<u8>,
        trust: Vec<u8>,
        trailer: Vec<u8>,
        seq: u64,
        seal_id: Hash,
        pack_hash: Hash,
        root: Hash,
    }

    impl IssuedRelease {
        /// The whole pack file: `body ‖ pack_hash ‖ trailer`.
        #[must_use]
        pub fn pack(&self) -> &[u8] {
            &self.file
        }

        /// The trust file issued with the pack.
        #[must_use]
        pub fn trust(&self) -> &[u8] {
            &self.trust
        }

        /// The tail: the trailer with both seals.
        #[must_use]
        pub fn trailer(&self) -> &[u8] {
            &self.trailer
        }

        /// The Release seal's `seq`.
        #[must_use]
        pub fn seq(&self) -> u64 {
            self.seq
        }

        /// The Release seal's id.
        #[must_use]
        pub fn seal_id(&self) -> Hash {
            self.seal_id
        }

        /// `SHA256(body)`.
        #[must_use]
        pub fn pack_hash(&self) -> Hash {
            self.pack_hash
        }

        /// The header root.
        #[must_use]
        pub fn root(&self) -> Hash {
            self.root
        }
    }

    /// The trust file that will be issued with the new Release: the anchor
    /// chain of the record, the device's release path and the new seal,
    /// checked against the record's own floor (the last trust file actually
    /// issued).
    fn issued_trust(record: &PublishedRecord, device: &SigningDevice, release: &Seal) -> Result<Vec<u8>> {
        let bundle = TrustBundle::decode(record.trust())?;
        let mut seals = device.device.path().to_vec();
        seals.push(release.clone());
        Ok(build_trust_bundle(bundle.anchors(), &seals, &record.genesis(), &record.floor())?)
    }

    /// Attaches the two seals to the agreed body and runs the device's full
    /// candidate verification on the sealed pack with the trust file that
    /// will be issued with it, in the order `attach_seals` documents.
    /// Nothing is written and no state moves.
    ///
    /// # Errors
    ///
    /// [`plan_release`]'s, then `attach_seals`' (`what` is a device fault
    /// code for a refused candidate).
    pub fn issue_release(
        signable: &Signable,
        device: &SigningDevice,
        record: &PublishedRecord,
        inputs: &TrustedInputs,
        release: &Seal,
        snapshot: &Seal,
    ) -> Result<IssuedRelease> {
        plan_release(signable, device, record)?;
        let trust = issued_trust(record, device, release)?;
        let file = attach_seals(signable, &seal_bytes(release)?, &seal_bytes(snapshot)?, &Issue { device: &device.device, trust: &trust, inputs })?;
        signable.check_written(&file)?;
        let candidate = Candidate::open(&file)?;
        let tail = signable.body().len().checked_add(32).ok_or(Error::Tampered { what: "handoff-written" })?;
        let trailer = file.get(tail..).ok_or(Error::Tampered { what: "handoff-written" })?.to_vec();
        Ok(IssuedRelease { file, trust, trailer, seq: release.seq, seal_id: release.id()?, pack_hash: signable.pack_hash(), root: candidate.root() })
    }

    /// The receiving side of the same step: the tail and the trust file a
    /// signing process handed over are put on this process's own agreed body
    /// (never on a body that came with them), the seals are read out of the
    /// tail, and [`issue_release`] runs. The trust file this process
    /// derives, and the tail, must be the very bytes handed over.
    ///
    /// # Errors
    ///
    /// [`issue_release`]'s; [`Error::Tampered`] with `release trust file` or
    /// `release tail` when what was handed over is not what this process
    /// derives.
    pub fn receive_release(
        signable: &Signable,
        device: &SigningDevice,
        record: &PublishedRecord,
        inputs: &TrustedInputs,
        trailer: &[u8],
        trust: &[u8],
    ) -> Result<IssuedRelease> {
        let mut file = signable.body().to_vec();
        file.extend_from_slice(&signable.pack_hash().0);
        file.extend_from_slice(trailer);
        let candidate = Candidate::open(&file)?;
        let release = seal_from_bytes(candidate.release_seal())?;
        let snapshot = seal_from_bytes(candidate.snapshot_seal())?;
        let issued = issue_release(signable, device, record, inputs, &release, &snapshot)?;
        if issued.trust != trust {
            return Err(Error::Tampered { what: "release trust file" });
        }
        if issued.trailer != trailer {
            return Err(Error::Tampered { what: "release tail" });
        }
        Ok(issued)
    }
}

/// Header fields the test assembler copies. Not a publish ticket.
#[cfg(any(test, feature = "store"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FormalTicket {
    generation: u64,
    root: Hash,
    profile_hash: Hash,
}

/// One body section the test assembler stores. SLCW and REQM stay opaque.
#[cfg(any(test, feature = "store"))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct FormalSection {
    kind: u16,
    required: bool,
    bytes: Vec<u8>,
}

/// Lengths and the one body digest from the test assembler.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FormalReport {
    byte_len: u64,
    body_len: u32,
    pack_hash: Hash,
    trailer_len: u32,
}

/// Assembles a formal 1.1 frame for tests. Not a publish path.
///
/// Body length and the SRCS budget run before any CE decode. The hash is
/// SHA-256 of the body, computed once, then copied after the body.
#[cfg(test)]
fn assemble_formal_frame(ticket: &FormalTicket, sections: &[FormalSection], release_seal: &[u8], snapshot_seal: &[u8]) -> Result<(Vec<u8>, FormalReport)> {
    if ticket.generation == SHADOW_GENERATION {
        return Err(Error::invalid("formal pack refuses the shadow generation"));
    }
    check_formal_sections(sections)?;
    bounded_body(sections)?;
    if let Some(srcs) = sections.iter().find(|section| section.kind == SEC_SRCS) {
        super::pack::srcs_budget(&srcs.bytes)?;
        if let Err(what) = super::pack::srcs_fault(&srcs.bytes, &ticket.root.0) {
            return Err(Error::invalid(what));
        }
    }
    if release_seal.len() as u64 > SEAL_MAX || snapshot_seal.len() as u64 > SEAL_MAX {
        return Err(Error::Limit { what: "seal", max: SEAL_MAX });
    }
    let trailer_len = 12 + 6 + release_seal.len() + 6 + snapshot_seal.len() + 4;
    if trailer_len as u64 > TRAILER_MAX {
        return Err(Error::Limit {
            what: "pack trailer",
            max: TRAILER_MAX,
        });
    }
    if let Err(what) = super::pack::seal_fault(release_seal, "release") {
        return Err(Error::invalid(what));
    }
    if let Err(what) = super::pack::seal_fault(snapshot_seal, "snapshot") {
        return Err(Error::invalid(what));
    }
    let body = formal_body(ticket, sections)?;
    let trailer = formal_trailer(release_seal, snapshot_seal)?;
    let pack_hash = Hash(sha256(&body));
    let body_len = u32::try_from(body.len()).map_err(|_| Error::Limit {
        what: "pack body",
        max: BODY_MAX,
    })?;
    let mut file = body;
    file.extend_from_slice(&pack_hash.0);
    file.extend_from_slice(&trailer);
    let byte_len = file.len() as u64;
    Ok((
        file,
        FormalReport {
            byte_len,
            body_len,
            pack_hash,
            trailer_len: u32::try_from(trailer.len()).unwrap_or(u32::MAX),
        },
    ))
}

#[cfg(any(test, feature = "store"))]
fn bounded_body(sections: &[FormalSection]) -> Result<()> {
    let mut total = HEADER_LEN.saturating_add(sections.len().saturating_mul(DIR_ENTRY));
    for section in sections {
        total = total.checked_add(section.bytes.len()).ok_or(Error::Limit {
            what: "pack body",
            max: BODY_MAX,
        })?;
    }
    if total as u64 > BODY_MAX {
        return Err(Error::Limit { what: "pack body", max: BODY_MAX });
    }
    Ok(())
}

#[cfg(any(test, feature = "store"))]
fn check_formal_sections(sections: &[FormalSection]) -> Result<()> {
    if sections.len() > MAX_SECTIONS {
        return Err(Error::Limit {
            what: "pack sections",
            max: MAX_SECTIONS as u64,
        });
    }
    let mut prev: Option<u16> = None;
    for section in sections {
        if prev.is_some_and(|prev| section.kind <= prev) {
            return Err(Error::invalid("formal sections must strictly ascend"));
        }
        prev = Some(section.kind);
        let known_optional = matches!(section.kind, SEC_BNDL | SEC_LTR2 | SEC_POOL | SEC_TRIE | SEC_GRP);
        let required_kind = FORMAL_REQUIRED.contains(&section.kind);
        if required_kind && !section.required {
            return Err(Error::invalid("a required formal section must set the required flag"));
        }
        if known_optional && !section.required {
            return Err(Error::invalid("a known section is required when it is present"));
        }
        if !required_kind && !known_optional && section.required {
            return Err(Error::invalid("an unknown section cannot be required"));
        }
    }
    for kind in FORMAL_REQUIRED {
        if !sections.iter().any(|section| section.kind == kind) {
            return Err(Error::invalid("formal pack is missing a required section"));
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "store"))]
fn formal_body(ticket: &FormalTicket, sections: &[FormalSection]) -> Result<Vec<u8>> {
    let mut total = HEADER_LEN.saturating_add(sections.len().saturating_mul(DIR_ENTRY));
    for section in sections {
        total = total.checked_add(section.bytes.len()).ok_or(Error::Limit {
            what: "pack body",
            max: BODY_MAX,
        })?;
    }
    if total as u64 > BODY_MAX {
        return Err(Error::Limit { what: "pack body", max: BODY_MAX });
    }
    let dir_len = sections.len() * DIR_ENTRY;
    let mut body = vec![0u8; HEADER_LEN + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = HEADER_LEN + index * DIR_ENTRY;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, if section.required { DIR_REQUIRED } else { 0 });
        put_u32(&mut body, at + 4, 0);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, section.bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c_of(&section.bytes));
        put_u32(&mut body, at + 28, 0);
        cursor = cursor.saturating_add(section.bytes.len());
    }
    for section in sections {
        body.extend_from_slice(&section.bytes);
    }
    if body.len() as u64 > BODY_MAX || cursor != body.len() {
        return Err(Error::Limit { what: "pack body", max: BODY_MAX });
    }
    body[0..4].copy_from_slice(MAGIC);
    put_u16(&mut body, 4, MAJOR);
    put_u16(&mut body, 6, FORMAL_MINOR);
    put_u32(&mut body, 8, FORMAL_FLAGS);
    put_u64(&mut body, 12, ticket.generation);
    body[20..52].copy_from_slice(&ticket.root.0);
    body[52..84].copy_from_slice(&ticket.profile_hash.0);
    put_u32(&mut body, 84, sections.len() as u32);
    let crc = crc32c_of(&body[..88]);
    put_u32(&mut body, 88, crc);
    let body_len = u32::try_from(body.len()).map_err(|_| Error::Limit {
        what: "pack body",
        max: BODY_MAX,
    })?;
    put_u32(&mut body, 92, body_len);
    Ok(body)
}

#[cfg(any(test, feature = "store"))]
fn formal_trailer(release: &[u8], snapshot: &[u8]) -> Result<Vec<u8>> {
    if release.len() as u64 > SEAL_MAX || snapshot.len() as u64 > SEAL_MAX {
        return Err(Error::Limit { what: "seal", max: SEAL_MAX });
    }
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    if total as u64 > TRAILER_MAX {
        return Err(Error::Limit {
            what: "pack trailer",
            max: TRAILER_MAX,
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(VTRL_MAGIC);
    out.extend_from_slice(&VTRL_VERSION.to_le_bytes());
    out.extend_from_slice(&VTRL_COUNT.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    push_seal(&mut out, SEAL_RELEASE, release);
    push_seal(&mut out, SEAL_SNAPSHOT, snapshot);
    let crc = crc32c_of(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

#[cfg(any(test, feature = "store"))]
fn push_seal(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod formal_frame {
    use super::{FormalSection, FormalTicket, assemble_formal_frame, write_formal_frame};
    use crate::ce::{self, Value};
    use crate::error::Error;
    use crate::frozen::pack::Candidate;
    use crate::hash::sha256::sha256;

    #[test]
    fn assembler_opens_and_hash_excludes_the_copy() {
        let (ticket, sections, release, snapshot) = db_pack();
        let (file, report) = assemble_formal_frame(&ticket, &sections, &release, &snapshot).expect("assemble");
        assert_eq!(file[6], 1);
        assert_eq!(file[8], 3);
        let body_len = report.body_len as usize;
        assert_eq!(report.pack_hash.0, sha256(&file[..body_len]));
        assert_ne!(report.pack_hash.0, sha256(&file[..body_len + 32]));
        assert_eq!(&file[body_len..body_len + 32], &report.pack_hash.0);
        assert_eq!(report.byte_len, file.len() as u64);
        assert_eq!(report.trailer_len as usize, file.len() - body_len - 32);
        let got = Candidate::open(&file).expect("open");
        assert!(got.sections().iter().all(|section| section.required));
        assert_eq!(got.release_scope(), "release");
        assert_eq!(got.snapshot_scope(), "snapshot");
        let err = write_formal_frame().expect_err("closed");
        assert_eq!(invalid(&err), "formal write is closed until a publish ticket is issued");
    }

    #[test]
    fn assembler_rejects_shape_before_it_writes() {
        let (ticket, mut sections, release, snapshot) = db_pack();
        let mut wrong = ticket;
        wrong.root = crate::digest::Hash([0x55; 32]);
        let err = assemble_formal_frame(&wrong, &sections, &release, &snapshot).expect_err("root");
        assert_eq!(invalid(&err), "header root");

        let err = assemble_formal_frame(&ticket, &sections, &vec![0; 4097], &snapshot).expect_err("seal");
        assert_eq!(limit(&err), ("seal", 4096));
        let err = assemble_formal_frame(&ticket, &sections, &vec![0; 4096], &vec![0; 4096]).expect_err("trailer");
        assert_eq!(limit(&err), ("pack trailer", 8192));

        sections.retain(|section| section.kind != 7);
        let err = assemble_formal_frame(&ticket, &sections, &release, &snapshot).expect_err("missing");
        assert_eq!(invalid(&err), "formal pack is missing a required section");

        let (mut shadow, sections, release, snapshot) = db_pack();
        shadow.generation = 0x5348_4144_4f57;
        let err = assemble_formal_frame(&shadow, &sections, &release, &snapshot).expect_err("shadow");
        assert_eq!(invalid(&err), "formal pack refuses the shadow generation");

        let err = assemble_formal_frame(&ticket, &sections, &seal("batch", 0x09), &snapshot).expect_err("scope");
        assert_eq!(invalid(&err), "seal scope");

        let mut pairs = seal_pairs("release", 0x09);
        pairs.sort_by(|left, right| left.0.cmp(&right.0));
        let sorted = ce::encode(&Value::Map(pairs)).expect("sorted");
        let err = assemble_formal_frame(&ticket, &required_sections(srcs_of_db()), &sorted, &snapshot).expect_err("order");
        assert_eq!(invalid(&err), "seal encoding");

        let (_, mut extra, release, snapshot) = db_pack();
        extra.push(FormalSection { kind: 16, required: true, bytes: vec![0xee] });
        let err = assemble_formal_frame(&ticket, &extra, &release, &snapshot).expect_err("unknown");
        assert_eq!(invalid(&err), "an unknown section cannot be required");

        extra.last_mut().expect("extra").required = false;
        assemble_formal_frame(&ticket, &extra, &release, &snapshot).expect("optional");

        let (_, mut bundle, release, snapshot) = db_pack();
        bundle.insert(5, FormalSection { kind: 6, required: false, bytes: vec![0x11] });
        let err = assemble_formal_frame(&ticket, &bundle, &release, &snapshot).expect_err("bundle");
        assert_eq!(invalid(&err), "a known section is required when it is present");
    }

    #[test]
    fn assembler_caps_srcs_before_decode() {
        let (ticket, _, release, snapshot) = db_pack();
        let err = assemble_formal_frame(&ticket, &required_sections(vec![0; 12_289]), &release, &snapshot).expect_err("len");
        assert_eq!(limit(&err), ("source section", 12_288));
        let err = assemble_formal_frame(&ticket, &required_sections(vec![0x08, 0x81, 0x02]), &release, &snapshot).expect_err("count");
        assert_eq!(limit(&err), ("source section", 256));
        let nested = vec![0x08, 0x01, 0x01, b'k', 0x08, 0x81, 0x02];
        let err = assemble_formal_frame(&ticket, &required_sections(nested), &release, &snapshot).expect_err("nested");
        assert_eq!(limit(&err), ("source section", 256));

        let mut pairs = srcs_pairs(db_tree(), state_map([0; 32], &[]), 20);
        pairs.push(("as_of_ms".to_owned(), Value::Int(1)));
        let srcs = ce::encode(&Value::Map(pairs)).expect("extra");
        let err = assemble_formal_frame(&ticket, &required_sections(srcs), &release, &snapshot).expect_err("timing");
        assert_eq!(invalid(&err), "source section");
    }

    #[test]
    fn two_hundred_fifty_six_levels_fit_under_the_cap() {
        let root = [0x44; 32];
        let levels: Vec<Value> = (0..256_i64).map(|level| Value::List(vec![Value::Int(level), Value::Bytes(root.to_vec())])).collect();
        let state = Value::Map(vec![
            ("db_root".to_owned(), Value::Bytes(vec![0x33; 32])),
            ("level_roots".to_owned(), Value::List(levels)),
        ]);
        let tree = Value::List(vec![Value::Str("level".to_owned()), Value::Int(255)]);
        let srcs = srcs_bytes(tree, state, 32);
        assert!(srcs.len() <= 12_288, "srcs {}", srcs.len());
        let ticket = FormalTicket { generation: 9, root: crate::digest::Hash(root), profile_hash: crate::digest::Hash([0x52; 32]) };
        let (file, _) = assemble_formal_frame(&ticket, &required_sections(srcs), &seal("release", 0x09), &seal("snapshot", 0x0a)).expect("wide");
        let got = Candidate::open(&file).expect("open wide");
        assert_eq!(got.root().0, root);
    }

    fn db_pack() -> (FormalTicket, Vec<FormalSection>, Vec<u8>, Vec<u8>) {
        let ticket = FormalTicket { generation: 7, root: crate::digest::Hash([0; 32]), profile_hash: crate::digest::Hash([0x51; 32]) };
        (ticket, required_sections(srcs_of_db()), seal("release", 0x09), seal("snapshot", 0x0a))
    }

    fn srcs_of_db() -> Vec<u8> {
        srcs_bytes(db_tree(), state_map([0; 32], &[]), 20)
    }

    fn required_sections(srcs: Vec<u8>) -> Vec<FormalSection> {
        let specs = [
            (1u16, b"N".to_vec()),
            (2, b"P".to_vec()),
            (3, b"S".to_vec()),
            (4, b"R".to_vec()),
            (5, b"H".to_vec()),
            (7, b"F".to_vec()),
            (12, b"T".to_vec()),
            (13, srcs),
            (14, vec![0xff]),
            (15, vec![0xff]),
        ];
        specs.into_iter().map(|(kind, bytes)| FormalSection { kind, required: true, bytes }).collect()
    }

    fn seal(scope: &str, sig: u8) -> Vec<u8> {
        ce::encode(&Value::Map(seal_pairs(scope, sig))).expect("seal")
    }

    fn seal_pairs(scope: &str, sig: u8) -> Vec<(String, Value)> {
        vec![
            ("scope".to_owned(), Value::Str(scope.to_owned())),
            ("root".to_owned(), Value::Bytes(vec![0x11; 32])),
            ("state".to_owned(), Value::Null),
            ("chain".to_owned(), Value::Str("cretula/v1/seal".to_owned())),
            ("prev".to_owned(), Value::Null),
            ("seq".to_owned(), Value::Int(1)),
            ("actor".to_owned(), Value::Str("owner".to_owned())),
            ("time_ms".to_owned(), Value::Int(1)),
            ("alg".to_owned(), Value::Str("ed25519".to_owned())),
            ("public_key".to_owned(), Value::Bytes(vec![0x22; 32])),
            ("signature".to_owned(), Value::Bytes(vec![sig; 64])),
        ]
    }

    fn srcs_bytes(tree: Value, state: Value, git_len: usize) -> Vec<u8> {
        ce::encode(&Value::Map(srcs_pairs(tree, state, git_len))).expect("srcs")
    }

    fn srcs_pairs(tree: Value, state: Value, git_len: usize) -> Vec<(String, Value)> {
        vec![
            ("version".to_owned(), Value::Int(1)),
            ("tree".to_owned(), tree),
            ("state".to_owned(), state),
            ("git".to_owned(), Value::Bytes(vec![0x33; git_len])),
            ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
        ]
    }

    fn db_tree() -> Value {
        Value::List(vec![Value::Str("db".to_owned())])
    }

    fn state_map(db: [u8; 32], levels: &[(i64, [u8; 32])]) -> Value {
        Value::Map(vec![
            ("db_root".to_owned(), Value::Bytes(db.to_vec())),
            (
                "level_roots".to_owned(),
                Value::List(levels.iter().map(|(level, hash)| Value::List(vec![Value::Int(*level), Value::Bytes(hash.to_vec())])).collect()),
            ),
        ])
    }

    fn invalid(err: &Error) -> &str {
        match err {
            Error::Invalid { what } => what,
            other => panic!("expected Invalid, got {other} ({})", other.code()),
        }
    }

    fn limit(err: &Error) -> (&str, u64) {
        match err {
            Error::Limit { what, max } => (*what, *max),
            other => panic!("expected Limit, got {other} ({})", other.code()),
        }
    }
}
