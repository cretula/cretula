// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal admission for a 1.1 pack.
//!
//! [`Candidate`](super::pack::Candidate) has no table, record, or proof query.
//! [`Verified`] is the only [`PackQuery`]. Its fields are private and its
//! constructor is private. [`verify`] returns one only after every gate in
//! [`GATE_ORDER`], and the self-test is the last gate. No earlier value is queryable.
//!
//! [`verify`] and [`Admission`] are public only with feature `raw` (tests and
//! fixtures): an [`Admission`] is conclusions its filler asserts, so a build
//! without `raw` cannot mint a [`Verified`] from them. Outside `raw` the only
//! way in is the crate's formal admission (`verify_formal`), which fills the
//! admission itself from a sealed pack's bytes and the trust admission of
//! exactly that pack.
//!
//! The required list is the caller's [`RequiredManifest`]. The pack's `REQM`
//! section is not that list. [`Admission::self_reported`] holds the decoded
//! claim so a reader can show it; [`verify`] does not enforce it.
//!
//! This module does not open a pack and does not call the 1.0 reader.
//! [`EvidenceSource::E6aFrozen`] and [`EvidenceSource::E6aFull`] are refused.
//! `OpenCheck::Full` recomputes the pack's own cut root. That is not source proof.
//!
//! A schema version inside the caller's range does not replace the id, prefix,
//! column, or index checks. Those read the observed rows. A table the list does
//! not name may be present. Its version is not compared with a required range.
//! Every observed `schema_version` is still at least 1.
//!
//! An empty kept table is legal. A prefix minimum, which is at least one row
//! and comes only from the caller's list, is what rejects it.
//!
//! # Not wired
//!
//! `pack.rs` still stops at [`Candidate`](super::pack::Candidate). The formal
//! admission fills an [`Admission`] from the formal sections for the
//! device installer and the check the signer runs; no engine entry serves queries
//! from an installed pack yet. Do not turn a candidate into
//! [`Frozen`](super::pack::Frozen) to get a [`Verified`].

use super::format::{self, corrupt, tampered};
use crate::digest::Hash;
use crate::error::{Error, Result};

/// Longest table, column, index, or prefix name. Same cap as a pack table name.
pub const MAX_NAME: usize = 128;

/// Longest record id or index key. Same cap as a pack index key.
pub const MAX_ID: usize = 1024;

/// Gates [`verify`] runs, in order. The self-test is last.
///
/// A caller may time the same steps. Only the finished [`Verified`] is readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gate {
    /// Refuse a 1.0 pack or `OpenCheck::Full` offered as the source.
    Source,
    /// Lengths, NULs, duplicates, and the shared row cap.
    Bounds,
    /// Header profile hash equals the trusted profile.
    Profile,
    /// Snapshot binds the state hash. Release binds the pack hash.
    Seals,
    /// Header root equals the state-selected tree root.
    TreeRoot,
    /// Slice claim held.
    Slice,
    /// `position_status` was `Valid`.
    Position,
    /// `is_withdrawn` was false. This is not the position check.
    Withdrawal,
    /// Delivered bytes matched the kept rows.
    Delivery,
    /// Each required id is an observed row.
    RequiredId,
    /// Each required prefix has its minimum row count.
    PrefixRows,
    /// Each required column is opened on the observed rows.
    Columns,
    /// Each required table's schema version is inside the caller's range.
    Schema,
    /// Each index link names a real row, and the link key is that row's id.
    IndexKeys,
    /// Claimed and recomputed self-test digests match.
    Selftest,
}

/// [`verify`] runs these in order. [`Gate::Selftest`] is last.
pub const GATE_ORDER: [Gate; 15] = [
    Gate::Source,
    Gate::Bounds,
    Gate::Profile,
    Gate::Seals,
    Gate::TreeRoot,
    Gate::Slice,
    Gate::Position,
    Gate::Withdrawal,
    Gate::Delivery,
    Gate::RequiredId,
    Gate::PrefixRows,
    Gate::Columns,
    Gate::Schema,
    Gate::IndexKeys,
    Gate::Selftest,
];

/// Where the observed rows came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceSource {
    /// Formal sections, after the frame checks. This is the only accepted source.
    Formal,
    /// An opened 1.0 [`Frozen`](super::pack::Frozen), offered as a verified pack.
    E6aFrozen,
    /// `OpenCheck::Full` offered as source proof.
    E6aFull,
}

/// Formal-verify view of `position_status`.
///
/// `Voided` carries no `last_good`. A last-good value does not admit the pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Position {
    /// No cut touches the path.
    Valid,
    /// A cut voids the path.
    Voided,
}

/// One required id prefix and the least number of rows whose id starts with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixNeed {
    prefix: String,
    min_rows: u64,
}

impl PrefixNeed {
    /// Builds a prefix minimum.
    ///
    /// `min_rows` is at least 1. An empty table is legal until a list sets one of these.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the prefix is empty or contains a NUL, or `min_rows` is 0.
    /// [`Error::Limit`] when the prefix is longer than [`MAX_NAME`].
    pub fn try_new(prefix: impl Into<String>, min_rows: u64) -> Result<Self> {
        let prefix = prefix.into();
        fit_token(&prefix, "prefix rows", MAX_NAME)?;
        if min_rows < 1 {
            return Err(Error::invalid("prefix rows"));
        }
        Ok(Self { prefix, min_rows })
    }
}

/// What one required table must actually contain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableNeed {
    name: String,
    schema_min: u64,
    schema_max: u64,
    ids: Vec<String>,
    prefixes: Vec<PrefixNeed>,
    columns: Vec<String>,
}

impl TableNeed {
    /// Builds one table's required ids, prefixes, opened columns, and schema range.
    ///
    /// Ids, prefixes, and columns are strictly ascending. The schema range starts at 1.
    /// A version inside the range does not excuse a missing id, prefix count, or column.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a name is empty, a range starts below 1, or an order rule fails.
    /// [`Error::Limit`] when a name or id is over its cap.
    pub fn try_new(
        name: impl Into<String>,
        schema_min: u64,
        schema_max: u64,
        ids: Vec<String>,
        prefixes: Vec<PrefixNeed>,
        columns: Vec<String>,
    ) -> Result<Self> {
        let name = name.into();
        fit_token(&name, "table name", MAX_NAME)?;
        if schema_min < 1 || schema_max < schema_min {
            return Err(Error::invalid("schema range"));
        }
        if !strict_ascending(&ids) || !strict_ascending(&columns) || !prefix_ascending(&prefixes) {
            return Err(Error::invalid("order"));
        }
        for id in &ids {
            fit_token(id, "required id", MAX_ID)?;
        }
        for column in &columns {
            fit_token(column, "column name", MAX_NAME)?;
        }
        Ok(Self {
            name,
            schema_min,
            schema_max,
            ids,
            prefixes,
            columns,
        })
    }
}

/// An index name the list requires to appear.
///
/// The name is not the key check. Every observed link is checked against a row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexNeed {
    name: String,
}

impl IndexNeed {
    /// Builds a required index name.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the name is empty or contains a NUL.
    /// [`Error::Limit`] when it is longer than [`MAX_NAME`].
    pub fn try_new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        fit_token(&name, "index name", MAX_NAME)?;
        Ok(Self { name })
    }
}

/// Trusted required list. The caller supplies it. The pack's `REQM` does not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredManifest {
    tables: Vec<TableNeed>,
    indexes: Vec<IndexNeed>,
}

impl RequiredManifest {
    /// Builds a list. Table names and index names are strictly ascending.
    ///
    /// An empty list requires nothing. Shipping still needs the caller's real list:
    /// this type has no built-in manifest.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the names are not strictly ascending.
    pub fn try_new(tables: Vec<TableNeed>, indexes: Vec<IndexNeed>) -> Result<Self> {
        if !name_ascending(tables.iter().map(|table| table.name.as_str())) {
            return Err(Error::invalid("order"));
        }
        if !name_ascending(indexes.iter().map(|index| index.name.as_str())) {
            return Err(Error::invalid("order"));
        }
        Ok(Self { tables, indexes })
    }
}

/// One observed row. `has_proof` is only a query after [`verify`] succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRow {
    /// Record id.
    pub id: String,
    /// The formal `PROOF` section had a note for this row.
    pub has_proof: bool,
}

/// One observed table. Columns the profile merely declares are not opened columns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedTable {
    /// Table name.
    pub name: String,
    /// Publisher-declared schema version. Not a source witness.
    pub schema_version: u64,
    /// Columns the profile lists. [`verify`] does not treat these as opened.
    pub declared_columns: Vec<String>,
    /// Columns `RECS` actually opens.
    pub opened_columns: Vec<String>,
    /// Rows `RECS` actually contains.
    pub rows: Vec<ObservedRow>,
}

/// One index link. `key` has to equal the id of `row_id` in `table`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedIndex {
    /// Index name.
    pub name: String,
    /// Key stored in the index.
    pub key: String,
    /// Table the link cites.
    pub table: String,
    /// Row id the link cites.
    pub row_id: String,
}

/// Rows and links observed from the formal sections, not from `REQM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedPack {
    /// Tables in the kept set, names unique.
    pub tables: Vec<ObservedTable>,
    /// Index links. Each key is checked against the cited row.
    pub indexes: Vec<ObservedIndex>,
}

raw_pub! {
/// Everything [`verify`] needs. The caller fills it. This type has no queries.
/// Public with `raw`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    /// Where the rows came from.
    pub source: EvidenceSource,
    /// Profile hash the caller trusts.
    pub trusted_profile: Hash,
    /// Profile hash on the pack header.
    pub observed_profile: Hash,
    /// State hash the snapshot has to bind.
    pub state_hash: Hash,
    /// Hash bound by the snapshot seal.
    pub snapshot_binds: Hash,
    /// Pack hash the release seal has to bind.
    pub pack_hash: Hash,
    /// Hash bound by the release seal.
    pub release_binds: Hash,
    /// Root stored in the pack header.
    pub header_root: Hash,
    /// Tree root the state selected.
    pub state_root: Hash,
    /// The slice claim held.
    pub slice_ok: bool,
    /// Result of `position_status`, with no `last_good`.
    pub position: Position,
    /// Result of `is_withdrawn`, checked apart from [`Self::position`].
    pub withdrawn: bool,
    /// Full delivery check held.
    pub delivered: bool,
    /// Caller's required list.
    pub trusted: RequiredManifest,
    /// `REQM` decoded as a list, if the caller has it. Not enforced.
    pub self_reported: Option<RequiredManifest>,
    /// Observed rows and links.
    pub pack: ObservedPack,
    /// Digest the self-test section claims.
    pub selftest_claimed: Hash,
    /// Digest recomputed from the observed rows.
    pub selftest_recomputed: Hash,
}
}

/// A row that survived every gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRow {
    id: String,
    has_proof: bool,
}

impl VerifiedRow {
    /// Record id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether the formal proof note was present.
    #[must_use]
    pub fn has_proof(&self) -> bool {
        self.has_proof
    }
}

/// A table that survived every gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTable {
    name: String,
    rows: Vec<VerifiedRow>,
}

impl VerifiedTable {
    /// Table name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether the table has no rows. An empty table can be verified.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The row `id`, if it is in this table.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&VerifiedRow> {
        self.rows.iter().find(|row| row.id == id)
    }

    /// How many row ids start with `prefix`.
    #[must_use]
    pub fn rows_with_prefix(&self, prefix: &str) -> usize {
        self.rows.iter().filter(|row| row.id.starts_with(prefix)).count()
    }

    fn from_observed(table: ObservedTable) -> Self {
        Self {
            name: table.name,
            rows: table
                .rows
                .into_iter()
                .map(|row| VerifiedRow {
                    id: row.id,
                    has_proof: row.has_proof,
                })
                .collect(),
        }
    }
}

/// A pack that passed every gate, including the self-test.
///
/// There is no public conversion from [`Candidate`](super::pack::Candidate) or
/// [`Frozen`](super::pack::Frozen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    root: Hash,
    profile: Hash,
    pack_hash: Hash,
    tables: Vec<VerifiedTable>,
}

impl Verified {
    /// Header root. It matched the state-selected tree root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root
    }

    /// Trusted profile hash. It matched the header.
    #[must_use]
    pub fn profile_hash(&self) -> Hash {
        self.profile
    }

    /// Pack hash bound by the release seal.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.pack_hash
    }

    /// The named table, including a table the required list did not name.
    #[must_use]
    pub fn table(&self, name: &str) -> Option<&VerifiedTable> {
        self.tables.iter().find(|table| table.name == name)
    }

    /// The row `id` in `table`.
    #[must_use]
    pub fn get(&self, table: &str, id: &str) -> Option<&VerifiedRow> {
        self.table(table)?.get(id)
    }

    /// The row when a proof note was present.
    #[must_use]
    pub fn proof(&self, table: &str, id: &str) -> Option<&VerifiedRow> {
        self.get(table, id).filter(|row| row.has_proof)
    }

    fn seal(admission: Admission) -> Self {
        Self {
            root: admission.header_root,
            profile: admission.trusted_profile,
            pack_hash: admission.pack_hash,
            tables: admission.pack.tables.into_iter().map(VerifiedTable::from_observed).collect(),
        }
    }
}

mod sealed {
    pub trait Seal {}
}

/// Table, record, and proof queries. Only [`Verified`] implements this.
pub trait PackQuery: sealed::Seal {
    /// The named table.
    fn table(&self, name: &str) -> Option<&VerifiedTable>;
    /// The row `id` in `table`.
    fn get(&self, table: &str, id: &str) -> Option<&VerifiedRow>;
    /// The row when a proof note was present.
    fn proof(&self, table: &str, id: &str) -> Option<&VerifiedRow>;
}

impl sealed::Seal for Verified {}

impl PackQuery for Verified {
    fn table(&self, name: &str) -> Option<&VerifiedTable> {
        Verified::table(self, name)
    }

    fn get(&self, table: &str, id: &str) -> Option<&VerifiedRow> {
        Verified::get(self, table, id)
    }

    fn proof(&self, table: &str, id: &str) -> Option<&VerifiedRow> {
        Verified::proof(self, table, id)
    }
}

raw_pub! {
/// Runs [`GATE_ORDER`] and returns a [`Verified`] only after the self-test.
/// Public with `raw`: the admission is the caller's own conclusions.
///
/// # Errors
///
/// [`Error::Invalid`] when the source, the list, the position, or the withdrawal fails.
/// [`Error::Tampered`] when a hash, an index link, or the self-test does not match.
/// [`Error::Corrupt`] when an observed name is empty, contains a NUL, or is repeated.
/// [`Error::Limit`] when a name or a count is over its cap.
pub fn verify(admission: Admission) -> Result<Verified> {
    admit_source(admission.source)?;
    bound_pack(&admission.pack)?;
    admit_profile(&admission)?;
    admit_seals(&admission)?;
    admit_root(&admission)?;
    admit_slice(&admission)?;
    admit_position(&admission)?;
    admit_withdrawal(&admission)?;
    admit_delivery(&admission)?;
    let manifest = trusted_manifest(&admission);
    check_ids(manifest, &admission.pack)?;
    check_prefixes(manifest, &admission.pack)?;
    check_columns(manifest, &admission.pack)?;
    check_schema(manifest, &admission.pack)?;
    check_indexes(manifest, &admission.pack)?;
    check_selftest(&admission)?;
    Ok(Verified::seal(admission))
}
}

/// What the app compiles in and the engine trusts on a device: the
/// release profile the pack must deliver and the required list. Neither is
/// read from the pack.
#[cfg(feature = "build")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedInputs {
    /// The trusted release profile (`REQM` is not this).
    pub profile: crate::frozen_profile::ReleaseProfile,
    /// The trusted required list.
    pub manifest: RequiredManifest,
}

/// Fills an [`Admission`] from the formal sections of a sealed pack, and
/// runs [`verify`] on it. Every conclusion is the engine's own:
/// `slice_ok` and `delivered` are [`bind_release`](super::pack::bind_release)
/// against the trusted profile (the slice rebuilt from `RECS` and `PROOF`,
/// the delivered rows checked field by field), the observed tables, opened
/// columns, and rows are what that rebuilt slice shows, the two seal roots
/// are the roots of the trailer's seals, the source and the header root are
/// the `SRCS` and the header, and the self-test digests are computed from the
/// pack's own bytes ([`selftest_digests`](super::pack::selftest_digests)).
///
/// `adopted` is the trust admission of exactly this pack
/// ([`trust::adopt`](super::trust::adopt)): the release is the chain
/// endpoint, not withdrawn, not cut, and the Snapshot is in scope. Only
/// code of this crate holds one, so a caller cannot assert `position` or
/// `withdrawn` itself. No index link is observed yet: a required list that
/// names an index is refused until the sections are wired to links.
///
/// # Errors
///
/// As [`verify`]; a pack that does not deliver what the trusted profile
/// claims fails the slice gate.
#[cfg(feature = "build")]
pub(crate) fn verify_formal(file: &[u8], trusted: &TrustedInputs, adopted: &super::trust::Adopted) -> Result<Verified> {
    use super::pack::{Candidate, bind_release, selftest_digests};
    use super::source::Source;
    use crate::evidence::trust_bundle::seal_from_bytes;
    use crate::proof::FieldPart;

    let candidate = Candidate::open(file)?;
    if candidate.pack_hash() != adopted.pack_hash {
        return Err(tampered("pack hash"));
    }
    let release = seal_from_bytes(candidate.release_seal())?;
    let snapshot = seal_from_bytes(candidate.snapshot_seal())?;
    let entry = candidate
        .sections()
        .iter()
        .find(|section| section.kind == format::SEC_SRCS)
        .ok_or_else(|| tampered("source section"))?;
    let start = usize::try_from(entry.offset).map_err(|_| corrupt("source section"))?;
    let end = start.checked_add(usize::try_from(entry.length).map_err(|_| corrupt("source section"))?).ok_or_else(|| corrupt("source section"))?;
    let source = Source::decode(file.get(start..end).ok_or_else(|| corrupt("source section"))?)?;
    let state_hash = source.state().hash()?;
    let state_root = source.selected_root()?;
    let bound = match bind_release(file, &candidate, &trusted.profile) {
        // A size cap is not a slice mismatch: stop before the self-test
        // decodes the same pack again.
        Err(err @ Error::Limit { .. }) => return Err(err),
        other => other,
    };
    if let Ok(bound) = &bound {
        bind_tree(source.tree(), &trusted.profile, &bound.slice, &state_hash)?;
    }
    let (slice_ok, delivered) = (bound.is_ok(), bound.is_ok());
    let mut tables = Vec::new();
    if let Ok(bound) = &bound {
        for table in &bound.contents.tables {
            let Some(spec) = trusted.profile.tables.iter().find(|kept| kept.name == table.name) else {
                continue;
            };
            let mut opened: Vec<String> = table
                .records
                .iter()
                .flat_map(|row| row.fields.iter())
                .filter(|part| matches!(part, FieldPart::Open { .. }))
                .map(|part| part.name().to_owned())
                .collect();
            opened.sort();
            opened.dedup();
            tables.push(ObservedTable {
                name: table.name.clone(),
                schema_version: spec.schema_version,
                declared_columns: spec.columns.clone(),
                opened_columns: opened,
                rows: table.records.iter().map(|row| ObservedRow { id: row.id.clone(), has_proof: true }).collect(),
            });
        }
    }
    // A slice that did not rebuild fails the slice gate, which `verify`
    // checks before the self-test: running the self-test then is work for
    // nothing, so its digests stand in as equal.
    drop(bound);
    let (selftest_claimed, selftest_recomputed) =
        if slice_ok { selftest_digests(file, &candidate)? } else { (Hash::ZERO, Hash::ZERO) };
    verify(Admission {
        source: EvidenceSource::Formal,
        trusted_profile: trusted.profile.profile_hash()?,
        observed_profile: candidate.profile_hash(),
        state_hash,
        snapshot_binds: snapshot.root,
        pack_hash: candidate.pack_hash(),
        release_binds: release.root,
        header_root: candidate.root(),
        state_root,
        slice_ok,
        position: Position::Valid,
        withdrawn: false,
        delivered,
        trusted: trusted.manifest.clone(),
        self_reported: None,
        pack: ObservedPack { tables, indexes: Vec::new() },
        selftest_claimed,
        selftest_recomputed,
    })
}

/// The tree a sealed pack delivers is the tree the trusted profile names,
/// on every path that admits a pack. Called once `bind_release` held, so the
/// slice already matches the profile's claim. `SRCS.tree` must be the
/// profile's tree (as the signer checks it), the slice must climb to a
/// state, and that state must be the `SRCS` state, which `admit_seals` ties
/// to the Snapshot seal. A slice anchored at its own root, or at a state it
/// made up, is refused: only a release key signed that, not the Snapshot.
#[cfg(feature = "build")]
fn bind_tree(
    source: super::source::Tree,
    profile: &crate::frozen_profile::ReleaseProfile,
    slice: &crate::proof::Slice,
    state_hash: &Hash,
) -> Result<()> {
    use super::source::Tree as SourceTree;
    use crate::frozen_profile::ProfileTree;
    use crate::proof::{Anchor, Tree};

    let same_source = match (source, profile.tree) {
        (SourceTree::Db, ProfileTree::Db) => true,
        (SourceTree::Level(a), ProfileTree::Level(b)) => a == b,
        _ => false,
    };
    if !same_source {
        return Err(tampered("source tree"));
    }
    let Anchor::State { tree, .. } = &slice.anchor else {
        return Err(tampered("slice anchor"));
    };
    let same_slice = match (*tree, profile.tree) {
        (Tree::Db, ProfileTree::Db) => true,
        (Tree::Level(a), ProfileTree::Level(b)) => a == b,
        _ => false,
    };
    if !same_slice {
        return Err(tampered("slice anchor"));
    }
    if slice.root != *state_hash {
        return Err(tampered("slice root"));
    }
    Ok(())
}

fn admit_source(source: EvidenceSource) -> Result<()> {
    match source {
        EvidenceSource::Formal => Ok(()),
        EvidenceSource::E6aFrozen => Err(Error::invalid("public frozen is not verified")),
        EvidenceSource::E6aFull => Err(Error::invalid("e6a full is not source proof")),
    }
}

fn bound_pack(pack: &ObservedPack) -> Result<()> {
    let cap = format::MAX_ROWS as u64;
    if pack.tables.len() > format::MAX_ROWS {
        return Err(Error::Limit { what: "tables", max: cap });
    }
    if pack.indexes.len() > format::MAX_ROWS {
        return Err(Error::Limit { what: "index keys", max: cap });
    }
    let mut table_names = Vec::with_capacity(pack.tables.len());
    for table in &pack.tables {
        screen_table(table)?;
        table_names.push(table.name.as_str());
    }
    reject_dupes(table_names, "table name")?;
    let mut links = Vec::with_capacity(pack.indexes.len());
    for link in &pack.indexes {
        screen_text(&link.name, "index name", MAX_NAME)?;
        screen_text(&link.key, "index key", MAX_ID)?;
        screen_text(&link.table, "table name", MAX_NAME)?;
        screen_text(&link.row_id, "row id", MAX_ID)?;
        links.push((link.name.as_str(), link.key.as_str()));
    }
    reject_link_dupes(links)
}

fn screen_table(table: &ObservedTable) -> Result<()> {
    screen_text(&table.name, "table name", MAX_NAME)?;
    let cap = format::MAX_ROWS as u64;
    if table.rows.len() > format::MAX_ROWS {
        return Err(Error::Limit { what: "table rows", max: cap });
    }
    if table.opened_columns.len() > format::MAX_ROWS {
        return Err(Error::Limit { what: "columns", max: cap });
    }
    if table.declared_columns.len() > format::MAX_ROWS {
        return Err(Error::Limit { what: "columns", max: cap });
    }
    screen_list(&table.declared_columns, "column name", MAX_NAME)?;
    screen_list(&table.opened_columns, "column name", MAX_NAME)?;
    let mut ids = Vec::with_capacity(table.rows.len());
    for row in &table.rows {
        screen_text(&row.id, "row id", MAX_ID)?;
        ids.push(row.id.as_str());
    }
    reject_dupes(ids, "row id")
}

fn admit_profile(admission: &Admission) -> Result<()> {
    if admission.trusted_profile != admission.observed_profile {
        return Err(tampered("profile hash"));
    }
    Ok(())
}

fn admit_seals(admission: &Admission) -> Result<()> {
    if admission.snapshot_binds != admission.state_hash {
        return Err(tampered("snapshot seal"));
    }
    if admission.release_binds != admission.pack_hash {
        return Err(tampered("release seal"));
    }
    Ok(())
}

fn admit_root(admission: &Admission) -> Result<()> {
    if admission.header_root != admission.state_root {
        return Err(tampered("tree root"));
    }
    Ok(())
}

fn admit_slice(admission: &Admission) -> Result<()> {
    if admission.slice_ok {
        Ok(())
    } else {
        Err(Error::invalid("slice claim"))
    }
}

fn admit_position(admission: &Admission) -> Result<()> {
    match admission.position {
        Position::Valid => Ok(()),
        Position::Voided => Err(Error::invalid("position")),
    }
}

fn admit_withdrawal(admission: &Admission) -> Result<()> {
    if admission.withdrawn {
        return Err(Error::invalid("withdrawn"));
    }
    Ok(())
}

fn admit_delivery(admission: &Admission) -> Result<()> {
    if admission.delivered {
        Ok(())
    } else {
        Err(Error::invalid("delivery"))
    }
}

fn trusted_manifest(admission: &Admission) -> &RequiredManifest {
    let _reported = admission.self_reported.as_ref();
    &admission.trusted
}

fn check_ids(manifest: &RequiredManifest, pack: &ObservedPack) -> Result<()> {
    for need in &manifest.tables {
        for id in &need.ids {
            let Some(table) = find_table(pack, &need.name) else {
                return Err(Error::invalid("required id"));
            };
            if table.rows.iter().all(|row| row.id != *id) {
                return Err(Error::invalid("required id"));
            }
        }
    }
    Ok(())
}

fn check_prefixes(manifest: &RequiredManifest, pack: &ObservedPack) -> Result<()> {
    for need in &manifest.tables {
        for prefix in &need.prefixes {
            let Some(table) = find_table(pack, &need.name) else {
                return Err(Error::invalid("prefix rows"));
            };
            let count = table.rows.iter().filter(|row| row.id.starts_with(&prefix.prefix)).count() as u64;
            if count < prefix.min_rows {
                return Err(Error::invalid("prefix rows"));
            }
        }
    }
    Ok(())
}

fn check_columns(manifest: &RequiredManifest, pack: &ObservedPack) -> Result<()> {
    for need in &manifest.tables {
        for column in &need.columns {
            let Some(table) = find_table(pack, &need.name) else {
                return Err(Error::invalid("opened column"));
            };
            let opened = &table.opened_columns;
            if !opened.iter().any(|got| got == column) {
                return Err(Error::invalid("opened column"));
            }
        }
    }
    Ok(())
}

fn check_schema(manifest: &RequiredManifest, pack: &ObservedPack) -> Result<()> {
    for table in &pack.tables {
        if table.schema_version < 1 {
            return Err(Error::invalid("schema version"));
        }
    }
    for need in &manifest.tables {
        let Some(table) = find_table(pack, &need.name) else {
            return Err(Error::invalid("schema version"));
        };
        if table.schema_version < need.schema_min || table.schema_version > need.schema_max {
            return Err(Error::invalid("schema version"));
        }
    }
    Ok(())
}

fn check_indexes(manifest: &RequiredManifest, pack: &ObservedPack) -> Result<()> {
    for link in &pack.indexes {
        let Some(table) = find_table(pack, &link.table) else {
            return Err(tampered("index row"));
        };
        let Some(row) = table.rows.iter().find(|row| row.id == link.row_id) else {
            return Err(tampered("index row"));
        };
        if link.key != row.id {
            return Err(tampered("index key"));
        }
    }
    for need in &manifest.indexes {
        if !pack.indexes.iter().any(|link| link.name == need.name) {
            return Err(Error::invalid("index key"));
        }
    }
    Ok(())
}

fn check_selftest(admission: &Admission) -> Result<()> {
    if admission.selftest_claimed != admission.selftest_recomputed {
        return Err(tampered("selftest"));
    }
    Ok(())
}

fn find_table<'a>(pack: &'a ObservedPack, name: &str) -> Option<&'a ObservedTable> {
    pack.tables.iter().find(|table| table.name == name)
}

fn fit_token(text: &str, what: &'static str, max: usize) -> Result<()> {
    if text.len() > max {
        return Err(Error::Limit { what, max: max as u64 });
    }
    if text.is_empty() || text.as_bytes().contains(&0) {
        return Err(Error::invalid(what));
    }
    Ok(())
}

fn screen_text(text: &str, what: &'static str, max: usize) -> Result<()> {
    if text.is_empty() || text.as_bytes().contains(&0) {
        return Err(corrupt(what));
    }
    if text.len() > max {
        return Err(Error::Limit { what, max: max as u64 });
    }
    Ok(())
}

fn screen_list(items: &[String], what: &'static str, max: usize) -> Result<()> {
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        screen_text(item, what, max)?;
        names.push(item.as_str());
    }
    reject_dupes(names, what)
}

fn reject_dupes(mut items: Vec<&str>, what: &'static str) -> Result<()> {
    items.sort_unstable();
    if items.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(corrupt(what));
    }
    Ok(())
}

fn reject_link_dupes(mut items: Vec<(&str, &str)>) -> Result<()> {
    items.sort_unstable();
    if items.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(corrupt("index key"));
    }
    Ok(())
}

fn strict_ascending(items: &[String]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn prefix_ascending(items: &[PrefixNeed]) -> bool {
    items.windows(2).all(|pair| pair[0].prefix < pair[1].prefix)
}

fn name_ascending<'a>(items: impl Iterator<Item = &'a str>) -> bool {
    let names: Vec<&str> = items.collect();
    names.windows(2).all(|pair| pair[0] < pair[1])
}

/// Each condition of [`bind_tree`] on its own: a pack can break one and
/// keep the others, so each needs its own refusal.
#[cfg(all(test, feature = "build"))]
mod bind_tree_tests {
    use super::bind_tree;
    use crate::digest::Hash;
    use crate::error::Error;
    use crate::frozen::source::Tree as SourceTree;
    use crate::frozen_profile::{ProfileTree, ReleaseProfile};
    use crate::proof::{Anchor, Slice, Tree};

    const STATE: Hash = Hash([7; 32]);

    fn profile(tree: ProfileTree) -> ReleaseProfile {
        ReleaseProfile { tree, tables: Vec::new() }
    }

    fn slice(root: Hash, anchor: Anchor) -> Slice {
        Slice { root, anchor, tables: Vec::new() }
    }

    fn state_of(tree: Tree) -> Anchor {
        let db_root = match tree {
            Tree::Db => None,
            Tree::Level(_) => Some(Hash([9; 32])),
        };
        Anchor::State { tree, db_root, levels: Vec::new() }
    }

    fn refused(got: crate::error::Result<()>) -> &'static str {
        match got {
            Err(Error::Tampered { what }) => what,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn all_three_held_is_accepted() {
        let level = profile(ProfileTree::Level(1));
        assert!(bind_tree(SourceTree::Level(1), &level, &slice(STATE, state_of(Tree::Level(1))), &STATE).is_ok());
        let db = profile(ProfileTree::Db);
        assert!(bind_tree(SourceTree::Db, &db, &slice(STATE, state_of(Tree::Db)), &STATE).is_ok());
    }

    #[test]
    fn only_the_source_tree_differs() {
        let level = profile(ProfileTree::Level(1));
        let good = slice(STATE, state_of(Tree::Level(1)));
        assert_eq!(refused(bind_tree(SourceTree::Db, &level, &good, &STATE)), "source tree");
        assert_eq!(refused(bind_tree(SourceTree::Level(2), &level, &good, &STATE)), "source tree");
    }

    #[test]
    fn only_the_slice_anchor_differs() {
        let db = profile(ProfileTree::Db);
        assert_eq!(refused(bind_tree(SourceTree::Db, &db, &slice(STATE, Anchor::Db), &STATE)), "slice anchor");
        let level = profile(ProfileTree::Level(1));
        assert_eq!(refused(bind_tree(SourceTree::Level(1), &level, &slice(STATE, state_of(Tree::Level(2))), &STATE)), "slice anchor");
        assert_eq!(refused(bind_tree(SourceTree::Level(1), &level, &slice(STATE, state_of(Tree::Db)), &STATE)), "slice anchor");
    }

    #[test]
    fn only_the_slice_root_differs() {
        let level = profile(ProfileTree::Level(1));
        let other = slice(Hash([8; 32]), state_of(Tree::Level(1)));
        assert_eq!(refused(bind_tree(SourceTree::Level(1), &level, &other, &STATE)), "slice root");
    }
}