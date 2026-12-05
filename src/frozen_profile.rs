// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal [`ReleaseProfile`] and the direct SLCW skeleton.
//!
//! `schema_version` is the publisher's declaration. It is not a source
//! witness. `columns` is the full list of fields that profile opens for
//! that table. A field that shows up in `RECS` and is not in `columns` is
//! refused.
//!
//! This module does not write a pack and does not open one. The builder
//! prepares `REQM` and `SLCW` with `frozen::build::prepare_release`. The
//! reader decodes them with `frozen::pack::bind_release` after
//! `Candidate::open`. The claim checked there is the caller's profile.
//!
//! # Profile bytes
//!
//! `REQM` is `CE` of the profile map. The map keys, in order, are
//! `version`, `tree`, `tables`, exactly three keys. Each kept table
//! is a map, keys `name`, `schema_version`, `columns`, `cut_prefixes`,
//! `cut_fields`. The reader rejects any other key (a fourth key such as
//! `accel` included), a missing key, any other order, and any byte after the
//! value. Version 1 carries no accelerator build parameters; adding them
//! means `PROFILE_VERSION` 2.
//!
//! `profile_hash = SHA256("cretula/v1/release-profile\0" || CE(profile))`.
//!
//! `tree` is `["db"]` or `["level", L]`. `Level(0)` is a grade level. It
//! is not `Db`.
//!
//! # SLCW
//!
//! The skeleton keeps node bytes, residual cuts, and the declared cuts.
//! Field nonces and value commitments come back from `PROOF`. Opened
//! values come back from `RECS`. Decode rejects a trailing byte. Encode
//! and decode share [`SLCW_MAX`].

use crate::ce::{self, Value};
use crate::error::{Error, Result};
use crate::hash::sha256::sha256;
use crate::proof::{Anchor, FieldPart, Slice, SliceChild, SliceClaim, SliceContents, SliceNode, SliceTable, TableClaim, Tree, check_slice_claim};
use crate::varint;
use crate::Hash;

/// Domain mixed into [`profile_hash`]. The trailing NUL is part of the domain.
pub const DOMAIN_RELEASE_PROFILE: &[u8] = b"cretula/v1/release-profile\0";

/// Profile map version. Other versions are refused.
pub const PROFILE_VERSION: i64 = 1;

/// The only minor a formal reader accepts.
pub const FORMAL_MINOR: u16 = 1;

/// Formal major. Paired with [`FORMAL_MINOR`].
pub const FORMAL_MAJOR: u16 = 1;

/// Largest SLCW payload, in bytes. Encode and decode use this same cap.
///
/// No representative pack has been measured yet (that measurement
/// waits on the shipping corpus). 64 KiB is a fixture cap, not a shipping
/// limit, until that measurement replaces it. A stream decoder is not this type.
pub const SLCW_MAX: u64 = 64 * 1024;

const SLCW_MAGIC: &[u8; 4] = b"SLC1";
const SLCW_VERSION: u8 = 1;
const MAX_TEXT: usize = 128;
const MAX_ID: usize = 512;
const MAX_NODE_ENTRIES: usize = 512;
const MAX_KEY_LEN: usize = 1024;
const MAX_HEIGHT: u8 = 64;

/// Which tree the profile slices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileTree {
    /// The database root.
    Db,
    /// Grade level `L`. Zero is a level, not [`ProfileTree::Db`].
    Level(u8),
}

/// One kept table. Tables that are absent from the profile are cut whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableProfile {
    /// Table name.
    pub name: String,
    /// Publisher-declared schema version. At least 1. Not a source witness.
    pub schema_version: u64,
    /// Fields this profile opens, ascending. A `RECS` field outside this list is refused.
    pub columns: Vec<String>,
    /// Id prefixes that are cut, ascending. None is a prefix of another.
    ///
    /// This is a cut list. It is not the 1.0 keep-list (`FreezeProfile.id_prefixes`).
    pub cut_prefixes: Vec<String>,
    /// Field names that are cut, ascending.
    pub cut_fields: Vec<String>,
}

/// Formal release profile, version 1. It has no accelerator part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseProfile {
    /// Tree the slice is of.
    pub tree: ProfileTree,
    /// Kept tables, names ascending.
    pub tables: Vec<TableProfile>,
}

/// Level roots a state actually lists. An empty list is "no policy".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelList {
    /// Database root of the state.
    pub db_root: Hash,
    /// `(level, root)`, strictly ascending. Empty when the state has no policy.
    pub levels: Vec<(u8, Hash)>,
}

/// How one source row meets the kept range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowVis {
    /// Ordinary row.
    Open,
    /// Masked shell.
    Masked,
    /// Held by an open purge. The bytes may still be the full record.
    Held,
}

/// One source row the kept-range screen looks at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptRow {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Whether the row is masked or held.
    pub vis: RowVis,
}

/// One field as `PROOF` and `RECS` deliver it, in field order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedField {
    /// Field name.
    pub name: String,
    /// Nonce from `PROOF`.
    pub nonce: [u8; 16],
    /// Value commitment from `PROOF`.
    pub commitment: Hash,
    /// Canonical value from `RECS` when the field is opened. `None` when it is cut.
    pub value_ce: Option<Vec<u8>>,
}

/// One record `RECS` and `PROOF` together describe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedRow {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// The row is a masked shell.
    pub masked: bool,
    /// The row is held.
    pub held: bool,
    /// Every field, in field order.
    pub fields: Vec<PackedField>,
}

/// A node of the skeleton. Children line up with the node's entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkelNode {
    /// Node bytes, in full.
    pub bytes: Vec<u8>,
    /// One child per node entry.
    pub children: Vec<SkelChild>,
}

/// What the skeleton keeps under one node entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkelChild {
    /// Cut. The residual hash stays inside the node entry.
    Cut,
    /// A kept inner node.
    Node(SkelNode),
    /// A kept record. Nonce and value come from `PROOF` and `RECS`.
    Record,
}

/// One table in the skeleton.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkelTable {
    /// The whole table is cut. `root` is the residual table root.
    Cut {
        /// Table name.
        name: String,
        /// Table root.
        root: Hash,
    },
    /// The table is kept, apart from its declared cuts.
    Kept {
        /// Table name.
        name: String,
        /// Cut prefixes, ascending.
        cut_prefixes: Vec<String>,
        /// Cut fields, ascending.
        cut_fields: Vec<String>,
        /// Table tree.
        tree: SkelNode,
    },
}

/// Direct SLCW skeleton.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skeleton {
    /// Root the slice claims.
    pub root: Hash,
    /// How that root sits in the state.
    pub anchor: Anchor,
    /// Every table of the database root object, names ascending.
    pub tables: Vec<SkelTable>,
}

/// What a formal reader does with one directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionPolicy {
    /// Kind 1 through 15, required bit set.
    Known,
    /// Kind 16 or above, required bit clear. Check bounds and CRC, then skip.
    Skip,
}

impl ReleaseProfile {
    /// Canonical `REQM` bytes. The map key order is fixed; see the module docs.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a name, a version, a prefix, or an order rule fails.
    pub fn to_ce(&self) -> Result<Vec<u8>> {
        self.check()?;
        let value = self.value();
        ce::encode(&value).map_err(|e| Error::invalid(&e.to_string()))
    }

    /// Decodes `REQM` bytes. Rejects a wrong key, a wrong order, and trailing bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] or [`Error::Tampered`] for bytes that are not the map.
    /// [`Error::Invalid`] for a map that breaks a profile rule.
    /// [`Error::Unsupported`] for a `version` other than 1.
    pub fn from_ce(bytes: &[u8]) -> Result<Self> {
        let value = ce::decode(bytes).map_err(ce_err)?;
        let profile = profile_from_value(&value)?;
        profile.check()?;
        let again = profile.to_ce()?;
        if again != bytes {
            return Err(Error::Tampered { what: "profile is not canonical" });
        }
        Ok(profile)
    }

    /// `SHA256(domain || CE(profile))`.
    ///
    /// # Errors
    ///
    /// Same as [`ReleaseProfile::to_ce`].
    pub fn profile_hash(&self) -> Result<Hash> {
        let ce = self.to_ce()?;
        let mut body = Vec::with_capacity(DOMAIN_RELEASE_PROFILE.len() + ce.len());
        body.extend_from_slice(DOMAIN_RELEASE_PROFILE);
        body.extend_from_slice(&ce);
        Ok(Hash(sha256(&body)))
    }

    /// The slice claim this profile is. `Level(0)` stays a level.
    #[must_use]
    pub fn slice_claim(&self) -> SliceClaim {
        SliceClaim {
            tree: match self.tree {
                ProfileTree::Db => Tree::Db,
                ProfileTree::Level(level) => Tree::Level(level),
            },
            kept: self
                .tables
                .iter()
                .map(|table| TableClaim {
                    name: table.name.clone(),
                    cut_prefixes: table.cut_prefixes.clone(),
                    cut_fields: table.cut_fields.clone(),
                })
                .collect(),
        }
    }

    /// Ties a verified slice to this profile.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] when the slice is another tree, keeps a cut table,
    /// or cuts a kept table (including a kept table replaced by its residual root).
    pub fn bind(&self, contents: &SliceContents) -> Result<()> {
        check_slice_claim(contents, &self.slice_claim())
    }

    fn check(&self) -> Result<()> {
        check_names_asc(&self.tables.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), "table")?;
        for table in &self.tables {
            check_name(&table.name, "table name")?;
            if table.schema_version < 1 || i64::try_from(table.schema_version).is_err() {
                return Err(Error::invalid("schema_version is below 1"));
            }
            check_names_asc(&table.columns.iter().map(String::as_str).collect::<Vec<_>>(), "column")?;
            check_names_asc(&table.cut_fields.iter().map(String::as_str).collect::<Vec<_>>(), "cut field")?;
            for name in table.columns.iter().chain(table.cut_fields.iter()) {
                check_name(name, "field name")?;
            }
            if table.columns.iter().any(|name| table.cut_fields.iter().any(|cut| cut == name)) {
                return Err(Error::invalid("a column is also a cut field"));
            }
            check_prefixes(&table.cut_prefixes)?;
        }
        Ok(())
    }

    fn value(&self) -> Value {
        Value::Map(vec![
            ("version".to_owned(), Value::Int(PROFILE_VERSION)),
            ("tree".to_owned(), tree_value(self.tree)),
            ("tables".to_owned(), Value::List(self.tables.iter().map(table_value).collect())),
        ])
    }
}

/// The only formal minor is 1. Any other minor is [`Error::Unsupported`].
///
/// # Errors
///
/// [`Error::Unsupported`] when `major` is not 1 or `minor` is not 1.
pub fn accept_formal_minor(major: u16, minor: u16) -> Result<()> {
    if major != FORMAL_MAJOR || minor != FORMAL_MINOR {
        return Err(Error::Unsupported {
            found: (major, minor),
            supported: (FORMAL_MAJOR, FORMAL_MINOR),
        });
    }
    Ok(())
}

/// Known kinds are 1 through 15 and must set the required bit. A new required
/// kind is [`Error::Unsupported`]. A new optional kind is skipped after the
/// caller has checked its bounds and CRC.
///
/// # Errors
///
/// [`Error::Corrupt`] for kind 0 or a known kind with the required bit clear.
/// [`Error::Unsupported`] for an unknown kind with the required bit set.
pub fn formal_section(kind: u16, required: bool) -> Result<SectionPolicy> {
    if kind == 0 {
        return Err(Error::Corrupt { page: None, what: "section kind" });
    }
    if (1..=15).contains(&kind) {
        if !required {
            return Err(Error::Corrupt { page: None, what: "section flag" });
        }
        return Ok(SectionPolicy::Known);
    }
    if required {
        return Err(Error::Unsupported {
            found: (kind, 0),
            supported: (FORMAL_MAJOR, FORMAL_MINOR),
        });
    }
    Ok(SectionPolicy::Skip)
}

/// Root of level `level` from the state's own list.
///
/// An empty list (no policy) does not invent `Level(0)` and does not invent
/// the empty-database root. A listed root of all zeros is refused.
///
/// # Errors
///
/// [`Error::Invalid`] when the level is absent or its root is zero.
pub fn level_root(list: &LevelList, level: u8) -> Result<Hash> {
    if list.levels.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(Error::invalid("state levels must strictly ascend"));
    }
    match list.levels.iter().find(|(have, _)| *have == level) {
        Some((_, root)) if *root == Hash::ZERO => Err(Error::invalid("level root must not be zero")),
        Some((_, root)) => Ok(*root),
        None => Err(Error::invalid("state has no level list; a level root is not invented")),
    }
}

/// Refuses a masked or held row that sits in a kept range of `profile`.
///
/// A row under a cut prefix, or in a table the profile cuts whole, is outside
/// that range. `Level` uses the same rule: a masked business row is not in a
/// level tree, and one that shows up in the kept range is still refused.
///
/// # Errors
///
/// [`Error::Invalid`] naming `table/id` when a kept row is masked or held.
pub fn screen_kept(profile: &ReleaseProfile, rows: &[KeptRow]) -> Result<()> {
    for row in rows {
        let Some(table) = profile.tables.iter().find(|table| table.name == row.table) else {
            continue;
        };
        if under_cut(&table.cut_prefixes, &row.id) {
            continue;
        }
        if row.vis != RowVis::Open {
            return Err(Error::invalid(&format!(
                "masked or held record in a kept range: {}/{}",
                row.table, row.id
            )));
        }
    }
    Ok(())
}

/// The stored profile and the caller's profile name the same tree, tables,
/// schema versions, columns, and cuts, and they hash equal.
///
/// Schema version is the publisher's declaration. A match does not make the
/// stored profile the claim. The caller still passes its own profile to
/// [`ReleaseProfile::slice_claim`].
///
/// # Errors
///
/// [`Error::Invalid`] when a table, a schema version, a column list, or a cut differs.
/// [`Error::Tampered`] when the two profiles encode to different hashes.
pub fn same_release(trusted: &ReleaseProfile, reported: &ReleaseProfile) -> Result<()> {
    if trusted.tree != reported.tree || trusted.tables.len() != reported.tables.len() {
        return Err(Error::invalid("profile tree differs from the trusted profile"));
    }
    for (trusted_table, reported_table) in trusted.tables.iter().zip(&reported.tables) {
        if trusted_table.name != reported_table.name
            || trusted_table.schema_version != reported_table.schema_version
            || trusted_table.columns != reported_table.columns
            || trusted_table.cut_prefixes != reported_table.cut_prefixes
            || trusted_table.cut_fields != reported_table.cut_fields
        {
            return Err(Error::invalid("profile schema differs from the trusted profile"));
        }
    }
    if trusted.profile_hash()? != reported.profile_hash()? {
        return Err(Error::Tampered { what: "profile hash" });
    }
    Ok(())
}

/// Whether `id` lies under one of `prefixes`. `prefixes` ascend and none covers another.
#[must_use]
pub fn under_cut(prefixes: &[String], id: &str) -> bool {
    let key = id.as_bytes();
    let at = prefixes.partition_point(|prefix| prefix.as_bytes() <= key);
    match at.checked_sub(1).and_then(|index| prefixes.get(index)) {
        Some(prefix) => key.starts_with(prefix.as_bytes()),
        None => false,
    }
}

/// Empty level root: `hashing::db_root(&[])`. Not the all-zero hash.
///
/// # Errors
///
/// Same as `hashing::db_root`.
#[cfg(feature = "build")]
pub fn empty_level_root() -> Result<Hash> {
    crate::hashing::db_root(&[])
}

/// Slice spec of `profile`. Prefixes are cuts, not a keep-list.
#[cfg(feature = "build")]
#[must_use]
pub fn slice_spec(profile: &ReleaseProfile) -> crate::proof::SliceSpec {
    crate::proof::SliceSpec {
        tables: profile
            .tables
            .iter()
            .map(|table| crate::proof::TableSpec {
                name: table.name.clone(),
                cut_prefixes: table.cut_prefixes.clone(),
                cut_fields: table.cut_fields.clone(),
            })
            .collect(),
    }
}

impl Skeleton {
    /// Skeleton of a slice. Field bodies are dropped; `PROOF` and `RECS` put them back.
    #[must_use]
    pub fn from_slice(slice: &Slice) -> Self {
        Self {
            root: slice.root,
            anchor: slice.anchor.clone(),
            tables: slice.tables.iter().map(skel_table).collect(),
        }
    }

    /// SLCW bytes. A payload longer than [`SLCW_MAX`] is [`Error::Limit`].
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when the bytes exceed [`SLCW_MAX`].
    /// [`Error::Invalid`] when a node and its children disagree.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(SLCW_MAGIC);
        out.push(SLCW_VERSION);
        out.extend_from_slice(&self.root.0);
        put_anchor(&mut out, &self.anchor)?;
        put_len(&mut out, self.tables.len());
        for table in &self.tables {
            match table {
                SkelTable::Cut { name, root } => {
                    put_text(&mut out, name);
                    out.push(0);
                    out.extend_from_slice(&root.0);
                }
                SkelTable::Kept {
                    name,
                    cut_prefixes,
                    cut_fields,
                    tree,
                } => {
                    put_text(&mut out, name);
                    out.push(1);
                    put_len(&mut out, cut_prefixes.len());
                    for prefix in cut_prefixes {
                        put_text(&mut out, prefix);
                    }
                    put_len(&mut out, cut_fields.len());
                    for field in cut_fields {
                        put_text(&mut out, field);
                    }
                    put_node(&mut out, tree)?;
                }
            }
        }
        if out.len() as u64 > SLCW_MAX {
            return Err(Error::Limit { what: "slcw", max: SLCW_MAX });
        }
        Ok(out)
    }

    /// Decodes SLCW bytes. One trailing byte is [`Error::Tampered`].
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] above [`SLCW_MAX`]. [`Error::Corrupt`] or
    /// [`Error::Tampered`] for a bad skeleton. [`Error::Unsupported`] for
    /// another version.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > SLCW_MAX {
            return Err(Error::Limit { what: "slcw", max: SLCW_MAX });
        }
        let mut r = Rd { b: bytes };
        let magic = r.take(4)?;
        if magic != SLCW_MAGIC {
            return Err(corrupt("slcw magic"));
        }
        let version = r.byte()?;
        if version != SLCW_VERSION {
            return Err(Error::Unsupported {
                found: (FORMAL_MAJOR, u16::from(version)),
                supported: (FORMAL_MAJOR, u16::from(SLCW_VERSION)),
            });
        }
        let root = r.hash()?;
        let anchor = r.anchor()?;
        let n = r.count()?;
        let mut tables = Vec::with_capacity(n);
        for _ in 0..n {
            let name = r.text()?;
            tables.push(match r.byte()? {
                0 => SkelTable::Cut { name, root: r.hash()? },
                1 => {
                    let pn = r.count()?;
                    let mut cut_prefixes = Vec::with_capacity(pn);
                    for _ in 0..pn {
                        cut_prefixes.push(r.text()?);
                    }
                    let fn_ = r.count()?;
                    let mut cut_fields = Vec::with_capacity(fn_);
                    for _ in 0..fn_ {
                        cut_fields.push(r.text()?);
                    }
                    SkelTable::Kept {
                        name,
                        cut_prefixes,
                        cut_fields,
                        tree: r.node(0)?,
                    }
                }
                _ => return Err(corrupt("slcw table tag")),
            });
        }
        if !r.b.is_empty() {
            return Err(Error::Tampered { what: "slcw has trailing bytes" });
        }
        Ok(Self { root, anchor, tables })
    }
}

/// Rebuilds the slice from the skeleton plus the `RECS` and `PROOF` rows.
///
/// A kept table that arrives as only a residual root is refused. An opened
/// field that is not in the table's `columns` is refused. A masked or held
/// row in the kept range is refused.
///
/// # Errors
///
/// [`Error::Invalid`] for a profile or delivery rule. [`Error::Corrupt`] or
/// [`Error::Tampered`] for a skeleton that does not match its nodes.
pub fn reconstruct(profile: &ReleaseProfile, skel: &Skeleton, rows: &[PackedRow]) -> Result<Slice> {
    profile.check()?;
    for table in &skel.tables {
        match table {
            SkelTable::Cut { name, .. } => {
                if profile.tables.iter().any(|kept| kept.name == *name) {
                    return Err(Error::invalid("a kept table is only a residual root"));
                }
            }
            SkelTable::Kept { name, cut_prefixes, cut_fields, .. } => {
                let spec = profile
                    .tables
                    .iter()
                    .find(|kept| kept.name == *name)
                    .ok_or_else(|| Error::invalid("a cut table was kept"))?;
                if &spec.cut_prefixes != cut_prefixes || &spec.cut_fields != cut_fields {
                    return Err(Error::invalid("skeleton cuts differ from the profile"));
                }
            }
        }
    }
    let mut used = vec![false; rows.len()];
    let mut tables = Vec::with_capacity(skel.tables.len());
    for table in &skel.tables {
        match table {
            SkelTable::Cut { name, root } => {
                tables.push(SliceTable::Cut { name: name.clone(), root: *root });
            }
            SkelTable::Kept {
                name,
                cut_prefixes,
                cut_fields,
                tree,
            } => {
                let spec = profile
                    .tables
                    .iter()
                    .find(|kept| kept.name == *name)
                    .ok_or_else(|| Error::invalid("a cut table was kept"))?;
                if &spec.cut_prefixes != cut_prefixes || &spec.cut_fields != cut_fields {
                    return Err(Error::invalid("skeleton cuts differ from the profile"));
                }
                let node = fill_node(spec, tree, rows, &mut used)?;
                tables.push(SliceTable::Kept {
                    name: name.clone(),
                    cut_prefixes: cut_prefixes.clone(),
                    cut_fields: cut_fields.clone(),
                    tree: node,
                });
            }
        }
    }
    if used.iter().any(|bit| !bit) {
        return Err(Error::invalid("the pack has a record the slice does not keep"));
    }
    Ok(Slice {
        root: skel.root,
        anchor: skel.anchor.clone(),
        tables,
    })
}

fn fill_node(spec: &TableProfile, node: &SkelNode, rows: &[PackedRow], used: &mut [bool]) -> Result<SliceNode> {
    let (height, entries) = node_entries(&node.bytes)?;
    if entries.len() != node.children.len() {
        return Err(corrupt("skeleton children"));
    }
    let mut children = Vec::with_capacity(entries.len());
    for (index, child) in node.children.iter().enumerate() {
        let key = entries[index].0.as_slice();
        children.push(match (height, child) {
            (_, SkelChild::Cut) => SliceChild::Cut,
            (1.., SkelChild::Node(inner)) => SliceChild::Node(fill_node(spec, inner, rows, used)?),
            (0, SkelChild::Record) => {
                let id = std::str::from_utf8(key).map_err(|_| corrupt("record id is not utf-8"))?;
                SliceChild::Record(field_parts(spec, id, rows, used)?)
            }
            _ => return Err(corrupt("skeleton child does not fit its node")),
        });
    }
    Ok(SliceNode { bytes: node.bytes.clone(), children })
}

/// Finds the kept record by a linear search over every packed row. That is
/// linear in the pack only while [`SLCW_MAX`] keeps the skeleton to about
/// 1,800 records (Mythos final F, N-4). Before that cap is raised, this must
/// become a binary search (`bind_release` sorts `rows` by table and id), or
/// an honest pack takes time that grows with the square of its rows.
fn field_parts(spec: &TableProfile, id: &str, rows: &[PackedRow], used: &mut [bool]) -> Result<Vec<FieldPart>> {
    let at = rows
        .iter()
        .position(|row| row.table == spec.name && row.id == id)
        .ok_or_else(|| Error::invalid("the pack lacks a record the slice keeps"))?;
    if used[at] {
        return Err(Error::invalid("the pack repeats a record"));
    }
    used[at] = true;
    let row = &rows[at];
    if row.masked || row.held {
        return Err(Error::invalid(&format!(
            "masked or held record in a kept range: {}/{id}",
            spec.name
        )));
    }
    let mut parts = Vec::with_capacity(row.fields.len());
    for field in &row.fields {
        let cut = spec.cut_fields.binary_search(&field.name).is_ok();
        if !cut && spec.columns.binary_search(&field.name).is_err() {
            return Err(Error::invalid("RECS has a field that is not in columns"));
        }
        match (cut, &field.value_ce) {
            (true, None) => parts.push(FieldPart::Sealed {
                name: field.name.clone(),
                commit: field.commitment,
            }),
            (false, Some(ce)) => parts.push(FieldPart::Open {
                name: field.name.clone(),
                nonce: field.nonce,
                ce: ce.clone(),
            }),
            (true, Some(_)) => return Err(Error::invalid("RECS opens a cut field")),
            (false, None) => return Err(Error::invalid("RECS omits a column")),
        }
    }
    Ok(parts)
}

fn skel_table(table: &SliceTable) -> SkelTable {
    match table {
        SliceTable::Cut { name, root } => SkelTable::Cut { name: name.clone(), root: *root },
        SliceTable::Kept {
            name,
            cut_prefixes,
            cut_fields,
            tree,
        } => SkelTable::Kept {
            name: name.clone(),
            cut_prefixes: cut_prefixes.clone(),
            cut_fields: cut_fields.clone(),
            tree: skel_node(tree),
        },
    }
}

fn skel_node(node: &SliceNode) -> SkelNode {
    SkelNode {
        bytes: node.bytes.clone(),
        children: node
            .children
            .iter()
            .map(|child| match child {
                SliceChild::Cut => SkelChild::Cut,
                SliceChild::Node(inner) => SkelChild::Node(skel_node(inner)),
                SliceChild::Record(_) => SkelChild::Record,
            })
            .collect(),
    }
}

fn profile_from_value(value: &Value) -> Result<ReleaseProfile> {
    let pairs = expect_map(value)?;
    expect_keys(pairs, &["version", "tree", "tables"])?;
    let version = expect_int(&pairs[0].1, "version")?;
    if version != PROFILE_VERSION {
        return Err(Error::Unsupported { found: (u16::try_from(version).unwrap_or(u16::MAX), 0), supported: (1, 0) });
    }
    Ok(ReleaseProfile {
        tree: tree_from(&pairs[1].1)?,
        tables: tables_from(&pairs[2].1)?,
    })
}

fn tree_from(value: &Value) -> Result<ProfileTree> {
    let items = expect_list(value)?;
    match items {
        [Value::Str(kind)] if kind == "db" => Ok(ProfileTree::Db),
        [Value::Str(kind), Value::Int(level)] if kind == "level" => {
            if (0..=255).contains(level) {
                Ok(ProfileTree::Level(*level as u8))
            } else {
                Err(Error::invalid("level is outside 0..=255"))
            }
        }
        _ => Err(Error::invalid("tree is not db or level")),
    }
}

fn tables_from(value: &Value) -> Result<Vec<TableProfile>> {
    let items = expect_list(value)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let pairs = expect_map(item)?;
        expect_keys(pairs, &["name", "schema_version", "columns", "cut_prefixes", "cut_fields"])?;
        let schema = expect_int(&pairs[1].1, "schema_version")?;
        if schema < 1 {
            return Err(Error::invalid("schema_version is below 1"));
        }
        out.push(TableProfile {
            name: expect_str(&pairs[0].1, "name")?,
            schema_version: u64::try_from(schema).map_err(|_| Error::invalid("schema_version is below 1"))?,
            columns: str_list(&pairs[2].1)?,
            cut_prefixes: str_list(&pairs[3].1)?,
            cut_fields: str_list(&pairs[4].1)?,
        });
    }
    Ok(out)
}

fn tree_value(tree: ProfileTree) -> Value {
    match tree {
        ProfileTree::Db => Value::List(vec![Value::Str("db".to_owned())]),
        ProfileTree::Level(level) => Value::List(vec![Value::Str("level".to_owned()), Value::Int(i64::from(level))]),
    }
}

fn table_value(table: &TableProfile) -> Value {
    Value::Map(vec![
        ("name".to_owned(), Value::Str(table.name.clone())),
        ("schema_version".to_owned(), Value::Int(i64::try_from(table.schema_version).unwrap_or(0))),
        ("columns".to_owned(), strs(&table.columns)),
        ("cut_prefixes".to_owned(), strs(&table.cut_prefixes)),
        ("cut_fields".to_owned(), strs(&table.cut_fields)),
    ])
}

fn strs(items: &[String]) -> Value {
    Value::List(items.iter().cloned().map(Value::Str).collect())
}

fn expect_map(value: &Value) -> Result<&[(String, Value)]> {
    match value {
        Value::Map(pairs) => Ok(pairs),
        _ => Err(Error::Tampered { what: "profile map" }),
    }
}

fn expect_list(value: &Value) -> Result<&[Value]> {
    match value {
        Value::List(items) => Ok(items),
        _ => Err(Error::Tampered { what: "profile list" }),
    }
}

fn expect_keys(pairs: &[(String, Value)], keys: &[&str]) -> Result<()> {
    if pairs.len() != keys.len() || pairs.iter().zip(keys).any(|(pair, key)| pair.0 != *key) {
        return Err(Error::invalid("profile keys are missing, extra, or out of order"));
    }
    Ok(())
}

fn expect_int(value: &Value, what: &str) -> Result<i64> {
    match value {
        Value::Int(n) => Ok(*n),
        _ => Err(Error::invalid(&format!("{what} is not an int"))),
    }
}

fn expect_str(value: &Value, what: &str) -> Result<String> {
    match value {
        Value::Str(text) => Ok(text.clone()),
        _ => Err(Error::invalid(&format!("{what} is not a string"))),
    }
}

fn str_list(value: &Value) -> Result<Vec<String>> {
    let items = expect_list(value)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(item, "list item")?);
    }
    Ok(out)
}

fn check_name(name: &str, what: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_TEXT || name.as_bytes().contains(&0) || name == "_k" {
        return Err(Error::invalid(&format!("{what} breaks the name rule")));
    }
    Ok(())
}

fn check_names_asc(names: &[&str], what: &str) -> Result<()> {
    for pair in names.windows(2) {
        if pair[0].as_bytes() >= pair[1].as_bytes() {
            return Err(Error::invalid(&format!("{what} names do not strictly ascend")));
        }
    }
    Ok(())
}

fn check_prefixes(prefixes: &[String]) -> Result<()> {
    for (index, prefix) in prefixes.iter().enumerate() {
        if prefix.is_empty() || prefix.len() > MAX_ID || prefix.as_bytes().contains(&0) {
            return Err(Error::invalid("cut prefix breaks the id rule"));
        }
        if index > 0 && prefixes[index - 1].as_bytes() >= prefix.as_bytes() {
            return Err(Error::invalid("cut prefixes do not ascend"));
        }
        if index > 0 && prefix.starts_with(&prefixes[index - 1]) {
            return Err(Error::invalid("a cut prefix covers another"));
        }
    }
    Ok(())
}

fn ce_err(err: ce::Error) -> Error {
    match err {
        ce::Error::TrailingBytes => Error::Tampered { what: "profile has trailing bytes" },
        _ => corrupt("profile bytes"),
    }
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    put_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn put_anchor(out: &mut Vec<u8>, anchor: &Anchor) -> Result<()> {
    match anchor {
        Anchor::Db => out.push(0),
        Anchor::State { tree, db_root, levels } => {
            out.push(1);
            match (tree, db_root) {
                (Tree::Db, None) => out.push(0),
                (Tree::Level(level), Some(db)) => {
                    out.push(1);
                    out.push(*level);
                    out.extend_from_slice(&db.0);
                }
                _ => return Err(Error::invalid("state anchor carries a database root only for a level")),
            }
            put_len(out, levels.len());
            for (level, hash) in levels {
                out.push(*level);
                out.extend_from_slice(&hash.0);
            }
        }
    }
    Ok(())
}

fn put_node(out: &mut Vec<u8>, node: &SkelNode) -> Result<()> {
    let (height, entries) = node_entries(&node.bytes)?;
    if entries.len() != node.children.len() {
        return Err(Error::invalid("skeleton node has the wrong number of children"));
    }
    put_len(out, node.bytes.len());
    out.extend_from_slice(&node.bytes);
    for child in &node.children {
        match (height, child) {
            (_, SkelChild::Cut) => out.push(0),
            (1.., SkelChild::Node(inner)) => {
                out.push(1);
                put_node(out, inner)?;
            }
            (0, SkelChild::Record) => out.push(2),
            _ => return Err(Error::invalid("skeleton child does not fit its node")),
        }
    }
    Ok(())
}

struct Rd<'a> {
    b: &'a [u8],
}

impl<'a> Rd<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (&x, rest) = self.b.split_first().ok_or(corrupt("slcw is truncated"))?;
        self.b = rest;
        Ok(x)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (x, rest) = self.b.split_at_checked(n).ok_or(corrupt("slcw is truncated"))?;
        self.b = rest;
        Ok(x)
    }

    fn len_of(&mut self) -> Result<usize> {
        let (n, used) = varint::decode_u64(self.b).map_err(|_| corrupt("slcw varint"))?;
        self.b = &self.b[used..];
        usize::try_from(n).map_err(|_| corrupt("slcw varint"))
    }

    fn count(&mut self) -> Result<usize> {
        let n = self.len_of()?;
        if n > self.b.len() {
            return Err(corrupt("slcw count exceeds its bytes"));
        }
        Ok(n)
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(Hash(a))
    }

    fn text(&mut self) -> Result<String> {
        let n = self.len_of()?;
        let bytes = self.take(n)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| corrupt("slcw text is not utf-8"))
    }

    fn anchor(&mut self) -> Result<Anchor> {
        match self.byte()? {
            0 => Ok(Anchor::Db),
            1 => {
                let (tree, db_root) = match self.byte()? {
                    0 => (Tree::Db, None),
                    1 => (Tree::Level(self.byte()?), Some(self.hash()?)),
                    _ => return Err(corrupt("slcw tree tag")),
                };
                let n = self.count()?;
                let mut levels = Vec::with_capacity(n);
                for _ in 0..n {
                    levels.push((self.byte()?, self.hash()?));
                }
                Ok(Anchor::State { tree, db_root, levels })
            }
            _ => Err(corrupt("slcw anchor tag")),
        }
    }

    fn node(&mut self, depth: u8) -> Result<SkelNode> {
        if depth > MAX_HEIGHT {
            return Err(corrupt("slcw is too deep"));
        }
        let n = self.len_of()?;
        let bytes = self.take(n)?.to_vec();
        let (height, entries) = node_entries(&bytes)?;
        let mut children = Vec::with_capacity(entries.len());
        for _ in 0..entries.len() {
            children.push(match (self.byte()?, height) {
                (0, _) => SkelChild::Cut,
                (1, 1..) => SkelChild::Node(self.node(depth + 1)?),
                (2, 0) => SkelChild::Record,
                _ => return Err(corrupt("slcw child tag")),
            });
        }
        Ok(SkelNode { bytes, children })
    }
}

type NodeEntry = (Vec<u8>, Hash);

fn node_entries(bytes: &[u8]) -> Result<(u8, Vec<NodeEntry>)> {
    let (&height, mut rest) = bytes.split_first().ok_or(corrupt("node is empty"))?;
    if height > MAX_HEIGHT {
        return Err(corrupt("node height is too large"));
    }
    let mut entries = Vec::new();
    while !rest.is_empty() {
        if entries.len() == MAX_NODE_ENTRIES {
            return Err(corrupt("node has too many entries"));
        }
        let (shared, used) = read_len(rest)?;
        rest = &rest[used..];
        let (suffix_len, used) = read_len(rest)?;
        rest = &rest[used..];
        if suffix_len > rest.len() || shared.saturating_add(suffix_len) > MAX_KEY_LEN {
            return Err(corrupt("node key is too long or truncated"));
        }
        let (suffix, tail) = rest.split_at(suffix_len);
        let prev: &[u8] = entries.last().map_or(&[], |entry: &NodeEntry| entry.0.as_slice());
        if shared > prev.len() || (shared < prev.len() && suffix.first().is_none_or(|&c| c == prev[shared])) {
            return Err(corrupt("node key prefix is not canonical"));
        }
        let mut key = Vec::with_capacity(shared + suffix_len);
        key.extend_from_slice(&prev[..shared]);
        key.extend_from_slice(suffix);
        if key.is_empty() || (!entries.is_empty() && key.as_slice() <= prev) {
            return Err(corrupt("node keys are not ascending"));
        }
        let (hash, tail) = tail.split_at_checked(32).ok_or(corrupt("node is truncated"))?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(hash);
        entries.push((key, Hash(digest)));
        rest = tail;
    }
    if entries.is_empty() && height != 0 {
        return Err(corrupt("inner node has no entries"));
    }
    Ok((height, entries))
}

fn read_len(input: &[u8]) -> Result<(usize, usize)> {
    let (n, used) = varint::decode_u64(input).map_err(|_| corrupt("bad node varint"))?;
    Ok((usize::try_from(n).map_err(|_| corrupt("bad node varint"))?, used))
}
