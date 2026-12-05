// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline recompute of one record's grade from a bounded container.
//!
//! The container carries a database slice of the nine grading tables, the
//! target, and its upstreams. It has no `as_of_ms`, no first-seen map, and no
//! grade. [`recompute`] checks that slice against the caller's signed root,
//! turns the rows into [`crate::rules::RecordView`], [`crate::rules::ClaimsView`],
//! and [`crate::rules::UpstreamView`], and calls [`crate::rules::grade`].
//! An exact level is returned only when `timed` and `seen_missing` are both
//! zero, the nine tables and the pins are fully delivered, and every writer
//! family resolves. Anything else is [`Verdict::Insufficient`] or, for a
//! masked target, [`Verdict::Unknown`]. A missing table is not an empty one:
//! absence from a slice that rebuilds the signed root is empty; a cut root or
//! an unreadable control row is not.
//!
//! `as_of_ms` is accepted and ignored. Version 1 has no clock and no seen
//! evidence, so a confirmation with an expiry and an automation confirmation
//! are both insufficient, at every judgement time.
//!
//! Who counts is the structural stand-in this module can see without a store:
//! a readable claim whose session is not in `_reverts`. Signature, seal, and
//! supersede judgements stay with the grade owner; this file does not invent
//! a second condition language. Because no claim signature is judged, a
//! container with any `_claims` row is [`Verdict::Insufficient`]
//! (`claims unsigned`), whatever its columns: an exact level comes only from
//! a slice whose grade needs no claim. A batch that lists claims, and any control
//! row that is cut or sealed, is incomplete: version 1 has no seal judge on
//! the `frozen` feature. Writer families are the version-1 superset documented
//! on [`crate::rules`]: touching sessions that are not reverted, plus every
//! adoption's `to` actor.
//!
//! The container has no erasure holds: those live in the replay state, not
//! under the database root. A version an open erasure holds is read here as
//! an ordinary row while its bytes are in the slice, where the engine treats
//! it as unreadable, so the result can differ from the engine's (an exact
//! level where the engine has none). A writer family of `unattributed` also
//! counts as a named family here. Binding the container to a state with its
//! holds is planned for 0.3.

use std::collections::{BTreeMap, BTreeSet};

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::proof::{self, Anchor, FieldPart, Slice, SliceChild, SliceNode, SliceTable, TableContents};
use crate::rules::{
    self, ActorFamily, ClaimFact, ClaimsView, Outcome, Pin, RecordView, Slot, Subject, Target, UpstreamView, View,
    Writers,
};
use crate::varint;

/// Largest container, in bytes. Same cap as [`proof::MAX_SLICE_LEN`].
pub const MAX_CONTAINER_LEN: usize = proof::MAX_SLICE_LEN;

/// Container version this module reads and writes.
pub const CONTAINER_VERSION: u8 = 1;

/// The nine tables a recompute must account for, in name order.
pub const TABLES: [&str; 9] = [
    "_actors", "_adopts", "_batches", "_claims", "_policy", "_reverts", "_schema", "_seals", "_sessions",
];

const MAGIC: &[u8] = b"cretula/v1/recomputed\0";
const DOMAIN_CONTENT: &[u8] = b"cretula/v1/content\0";
const DOMAIN_FIELD: &[u8] = b"cretula/v1/field\0";
const DOMAIN_MERKLE: &[u8] = b"cretula/v1/merkle\0";
const DOMAIN_NODE: &[u8] = b"cretula/v1/node\0";
const DOMAIN_DB: &[u8] = b"cretula/v1/db\0";
const DOMAIN_LEVEL: &[u8] = b"cretula/v1/level\0";
const DOMAIN_CLAIM: &[u8] = b"cretula/v1/claim\0";
const DOMAIN_NONCE: &[u8] = b"cretula/v1/recomputed-nonce\0";
const CONFIRM_EXPIRES: &str = "expires_ms";
const AUTOMATION: &str = "automation";
const MAX_NODE_ENTRIES: usize = 512;
/// Fixture nonces are one byte of field index. A stored slice brings its own nonces.
const MAX_FIELDS: usize = 255;

const POLICY_COLS: &[&str] = &["policy"];
const SCHEMA_COLS: &[&str] = &["profiles"];
const ACTOR_COLS: &[&str] = &["keys", "revoked", "family", "role"];
const CLAIM_COLS: &[&str] = &["kind", "subject", "actor", "valid_ms", "body", "session", "supersedes"];
const BATCH_COLS: &[&str] = &["actor", "items", "claims", "sessions"];
const SEAL_COLS: &[&str] = &[
    "scope", "root", "state", "chain", "prev", "seq", "actor", "time_ms", "alg", "public_key", "signature",
];
const SESSION_COLS: &[&str] = &[
    "actor",
    "parent",
    "kind",
    "grant",
    "instruction_ref",
    "instruction_hash",
    "tool",
    "proposal_hash",
    "scope",
    "touched",
    "deletes",
    "started_ms",
];
const REVERT_COLS: &[&str] = &["session", "by_session", "reason"];
const ADOPT_COLS: &[&str] = &["from", "kind", "table", "id", "field", "to", "by", "reason", "supersedes"];

/// What [`recompute`] decided. The bytes of [`Verdict::encode`] do not contain
/// the judgement time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Rules returned this level. `timed` and `seen_missing` were both zero.
    Exact {
        /// Achieved level.
        level: u8,
        /// Level name.
        name: String,
        /// [`Outcome::canon`] of the graded outcome.
        why: Vec<u8>,
    },
    /// Materials, a count, the anchor, or the signed root do not support an exact level.
    Insufficient(&'static str),
    /// The target row is in the root and its values are masked.
    Unknown,
}

impl Verdict {
    /// Bytes compared across judgement times. Equal inputs produce equal bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Exact { level, name, why } => {
                out.push(1);
                out.push(*level);
                push_str(&mut out, name);
                push_bytes(&mut out, why);
            }
            Self::Insufficient(reason) => {
                out.push(2);
                push_str(&mut out, reason);
            }
            Self::Unknown => out.push(3),
        }
        out
    }
}

/// One call of [`recompute`].
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Container bytes. No time, seen map, or grade is read from them.
    pub container: &'a [u8],
    /// Database root the caller trusts. The slice must rebuild it.
    pub signed_root: &'a Hash,
    /// Anchor id the caller has already verified. It must equal the container's id.
    pub anchor_id: &'a Hash,
    /// Business table of the record.
    pub table: &'a str,
    /// Record id.
    pub id: &'a str,
    /// Judgement time. Version 1 does not consult it.
    pub as_of_ms: i64,
}

/// One row of a container built by [`build_container`].
#[derive(Clone, Debug)]
pub struct RowIn {
    /// Record id.
    pub id: String,
    /// Fields in storage order.
    pub fields: Vec<(String, Value)>,
    /// Seal every field. The row stays in the tree and its values are hidden.
    pub masked: bool,
}

/// One table of a container built by [`build_container`].
#[derive(Clone, Debug)]
pub struct TableIn {
    /// Table name.
    pub name: String,
    /// Rows. Empty and `residual == false` omits the table (an empty table).
    pub rows: Vec<RowIn>,
    /// Keep only the table root. The rows are not delivered.
    pub residual: bool,
}

/// A container and the root it rebuilds.
#[derive(Clone, Debug)]
pub struct Built {
    /// Container bytes.
    pub bytes: Vec<u8>,
    /// Signed database root.
    pub root: Hash,
    /// Anchor id stored in the header.
    pub anchor_id: Hash,
}

/// Grades `input.table` / `input.id`.
///
/// # Errors
///
/// [`Error::Limit`] when the container is longer than [`MAX_CONTAINER_LEN`].
/// [`Error::Invalid`] when the frame, the slice bytes, or the request is not readable.
/// A readable container that fails a grade gate returns [`Ok`] with
/// [`Verdict::Insufficient`] or [`Verdict::Unknown`].
pub fn recompute(input: &Input<'_>) -> Result<Verdict> {
    if input.container.len() > MAX_CONTAINER_LEN {
        return Err(too_long());
    }
    if input.table.is_empty() || input.table.starts_with('_') || input.id.is_empty() {
        return Err(Error::invalid("recompute target must be one business record"));
    }
    if *input.signed_root == Hash::ZERO || *input.anchor_id == Hash::ZERO {
        return Err(Error::invalid("recompute root and anchor must be non-zero"));
    }
    let frame = decode_frame(input.container)?;
    if frame.anchor != *input.anchor_id {
        return Ok(Verdict::Insufficient("anchor"));
    }
    let slice = Slice::decode(frame.slice).map_err(|_| Error::invalid("recomputed slice"))?;
    let contents = match proof::verify_slice(&slice, input.signed_root) {
        Ok(c) => c,
        Err(_) => return Ok(Verdict::Insufficient("signed root")),
    };
    let mut mat = match materialize(&contents) {
        Ok(m) => m,
        Err(reason) => return Ok(Verdict::Insufficient(reason)),
    };
    let Some(target) = mat.records.get(&(input.table.to_owned(), input.id.to_owned())).cloned() else {
        return Ok(Verdict::Insufficient("target"));
    };
    if !target.readable {
        return Ok(Verdict::Unknown);
    }
    if let Some(reason) = time_gate(input.as_of_ms, mat.timed, mat.seen_missing) {
        return Ok(Verdict::Insufficient(reason));
    }
    if let Err(reason) = mat.bind(&target) {
        return Ok(Verdict::Insufficient(reason));
    }
    let Some(policy) = mat.policy.as_ref() else {
        return Ok(Verdict::Insufficient("policy"));
    };
    // No claim signature is judged here, so a claim this module would count
    // may be one the grade owner refuses. Until it is judged, any claim row
    // makes the grade insufficient (not only a row whose columns differ).
    if !mat.claims.is_empty() {
        return Ok(Verdict::Insufficient("claims unsigned"));
    }
    let outcome = rules::grade(&target, &mat, &mat, Some(policy));
    Ok(verdict_of(outcome))
}

/// Content hash of a full row, using the same field nonces as [`build_container`].
///
/// # Errors
///
/// [`Error::Invalid`] when a value does not encode or the row has too many fields.
pub fn content_hash(table: &str, id: &str, fields: &[(String, Value)]) -> Result<Hash> {
    let parts = open_parts(table, id, fields, false, &BTreeSet::new())?;
    hash_content(table, id, &parts)
}

/// Claim id over the seven claim values, in storage order.
///
/// # Errors
///
/// [`Error::Invalid`] when the values do not encode.
pub fn claim_id(values: &[Value]) -> Result<Hash> {
    if values.len() != CLAIM_COLS.len() {
        return Err(Error::invalid("a claim id covers seven values"));
    }
    let ce = ce::encode(&Value::List(values.to_vec())).map_err(|_| Error::invalid("claim does not encode"))?;
    Ok(digest(&[DOMAIN_CLAIM, &ce]))
}

/// Builds a container. The slice is checked before it is returned.
///
/// Test fixture only: field nonces are derived from the table, id and
/// position, not drawn from the operating system, so a container built here
/// must never be published. A real container copies the stored records with
/// their own nonces.
///
/// # Errors
///
/// [`Error::Invalid`] or [`Error::Limit`] when the tables cannot form a slice
/// this module would accept.
#[doc(hidden)]
pub fn build_container(anchor_id: Hash, tables: &[TableIn]) -> Result<Built> {
    if anchor_id == Hash::ZERO {
        return Err(Error::invalid("recompute anchor must be non-zero"));
    }
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut slice_tables = Vec::new();
    let mut roots: Vec<(&str, Hash)> = Vec::new();
    let mut owned_names: Vec<String> = tables.iter().map(|t| t.name.clone()).collect();
    owned_names.sort();
    owned_names.dedup();
    if owned_names.len() != tables.len() {
        return Err(Error::invalid("table name appears twice"));
    }
    let mut ordered: Vec<&TableIn> = tables.iter().collect();
    ordered.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for table in ordered {
        if table.rows.is_empty() {
            if table.residual {
                return Err(Error::invalid("a residual table needs a root"));
            }
            continue;
        }
        if !names.insert(table.name.as_str()) {
            return Err(Error::invalid("table name appears twice"));
        }
        // A sealed field is accepted only when its name is a cut field.
        let cuts = masked_fields(table);
        let (root, node) = build_table(table, &cuts)?;
        roots.push((table.name.as_str(), root));
        if table.residual {
            slice_tables.push(SliceTable::Cut { name: table.name.clone(), root });
        } else {
            slice_tables.push(SliceTable::Kept {
                name: table.name.clone(),
                cut_prefixes: Vec::new(),
                cut_fields: cuts.into_iter().collect(),
                tree: node,
            });
        }
    }
    let root = db_root(&roots)?;
    let slice = Slice { root, anchor: Anchor::Db, tables: slice_tables };
    proof::verify_slice(&slice, &root).map_err(|_| Error::invalid("built slice does not verify"))?;
    let bytes = encode_frame(&anchor_id, &slice)?;
    Ok(Built { bytes, root, anchor_id })
}

fn verdict_of(outcome: Outcome) -> Verdict {
    match outcome {
        Outcome::Graded(why) => Verdict::Exact {
            level: why.level,
            name: why.name.clone(),
            why: Outcome::Graded(why).canon(),
        },
        Outcome::Unreadable => Verdict::Unknown,
        Outcome::Off => Verdict::Insufficient("policy"),
    }
}

/// Version 1 never reads `as_of_ms`. A non-zero count is insufficient at every time.
fn time_gate(as_of_ms: i64, timed: usize, seen_missing: usize) -> Option<&'static str> {
    let _ = as_of_ms;
    if timed != 0 {
        return Some("timed");
    }
    if seen_missing != 0 {
        return Some("seen");
    }
    None
}

fn too_long() -> Error {
    Error::Limit { what: "recomputed container", max: MAX_CONTAINER_LEN as u64 }
}

struct Frame<'a> {
    anchor: Hash,
    slice: &'a [u8],
}

fn decode_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    if bytes.len() < MAGIC.len() + 1 + 32 {
        return Err(Error::invalid("recomputed container is short"));
    }
    if !bytes.starts_with(MAGIC) {
        return Err(Error::invalid("recomputed container magic"));
    }
    let mut i = MAGIC.len();
    let version = bytes[i];
    i += 1;
    if version != CONTAINER_VERSION {
        return Err(Error::Unsupported { found: (1, u16::from(version)), supported: (1, 1) });
    }
    let mut anchor = [0u8; 32];
    anchor.copy_from_slice(&bytes[i..i + 32]);
    i += 32;
    let (n, used) = varint::decode_u64(&bytes[i..]).map_err(|_| Error::invalid("recomputed length"))?;
    i += used;
    if n > MAX_CONTAINER_LEN as u64 {
        return Err(too_long());
    }
    let n = usize::try_from(n).map_err(|_| Error::invalid("recomputed length"))?;
    let rest = bytes.get(i..).ok_or_else(|| Error::invalid("recomputed container is short"))?;
    if rest.len() != n {
        return Err(Error::invalid("recomputed container is not one slice"));
    }
    Ok(Frame { anchor: Hash(anchor), slice: rest })
}

fn encode_frame(anchor: &Hash, slice: &Slice) -> Result<Vec<u8>> {
    let body = slice.encode()?;
    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 32 + 8 + body.len());
    out.extend_from_slice(MAGIC);
    out.push(CONTAINER_VERSION);
    out.extend_from_slice(&anchor.0);
    varint::encode_u64(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    if out.len() > MAX_CONTAINER_LEN {
        return Err(too_long());
    }
    Ok(out)
}

#[derive(Clone)]
struct Rec {
    table: String,
    id: String,
    content: Hash,
    fields: Vec<(String, Value)>,
    readable: bool,
    refs: View<BTreeMap<String, Vec<String>>>,
    pins: View<Vec<Pin>>,
}

struct SessionRow {
    actor: String,
    touched: Vec<(String, String)>,
}

struct AdoptRow {
    table: String,
    id: String,
    to: Hash,
}

struct Mat {
    records: BTreeMap<(String, String), Rec>,
    claims: Vec<ClaimFact>,
    reverted: BTreeSet<Hash>,
    sessions: BTreeMap<Hash, SessionRow>,
    adopts: Vec<AdoptRow>,
    families: BTreeMap<String, String>,
    roles: BTreeMap<String, String>,
    schema: BTreeMap<String, Vec<String>>,
    policy: Option<rules::Policy>,
    /// Session of each claim, parallel to [`Self::claims`].
    claim_sessions: Vec<Hash>,
    timed: usize,
    seen_missing: usize,
    writers: View<Writers>,
    target_key: (String, String),
}

impl Mat {
    fn bind(&mut self, target: &Rec) -> std::result::Result<(), &'static str> {
        self.check_schema(target)?;
        self.check_pins(target)?;
        self.writers = self.writer_view(&target.table, &target.id)?;
        for claim in &self.claims {
            if claim.counts && !matches!(self.actor_kind(&claim.actor), ActorKind::Named(_)) {
                return Err("family");
            }
        }
        self.target_key = (target.table.clone(), target.id.clone());
        Ok(())
    }

    fn check_schema(&self, target: &Rec) -> std::result::Result<(), &'static str> {
        let Some(cols) = self.schema.get(&target.table) else {
            return Err("schema");
        };
        let got: Vec<&str> = target.fields.iter().map(|(n, _)| n.as_str()).collect();
        if cols.iter().map(String::as_str).ne(got.iter().copied()) {
            return Err("columns");
        }
        Ok(())
    }

    fn check_pins(&self, target: &Rec) -> std::result::Result<(), &'static str> {
        let View::Ready(pins) = &target.pins else {
            return Err("upstream");
        };
        for pin in pins {
            let Some(row) = self.records.get(&(pin.table.clone(), pin.id.clone())) else {
                return Err("upstream");
            };
            if !row.readable {
                return Err("upstream");
            }
            let Some(cols) = self.schema.get(&pin.table) else {
                return Err("schema");
            };
            let got: Vec<&str> = row.fields.iter().map(|(n, _)| n.as_str()).collect();
            if cols.iter().map(String::as_str).ne(got.iter().copied()) {
                return Err("columns");
            }
        }
        Ok(())
    }

    fn writer_view(&self, table: &str, id: &str) -> std::result::Result<View<Writers>, &'static str> {
        let mut actors = BTreeSet::new();
        for (sid, session) in &self.sessions {
            if session.touched.iter().any(|(t, i)| t == table && i == id) && !self.reverted.contains(sid) {
                actors.insert(session.actor.clone());
            }
        }
        for adopt in &self.adopts {
            if adopt.table != table || adopt.id != id {
                continue;
            }
            // Version 1 writer set is a superset: the `to` actor stays even
            // when that session is reverted. A missing session is not a family.
            let Some(session) = self.sessions.get(&adopt.to) else {
                return Err("family");
            };
            actors.insert(session.actor.clone());
        }
        let mut families = BTreeSet::new();
        for actor in &actors {
            match self.actor_kind(actor) {
                ActorKind::Named(ref name) => {
                    families.insert(name.clone());
                }
                ActorKind::Missing => return Err("family"),
            }
        }
        Ok(View::Ready(Writers::Families(families)))
    }

    fn actor_kind(&self, actor: &str) -> ActorKind {
        match self.families.get(actor) {
            Some(name) if !name.is_empty() => ActorKind::Named(name.clone()),
            _ => ActorKind::Missing,
        }
    }
}

enum ActorKind {
    Named(String),
    Missing,
}

impl RecordView for Rec {
    fn table(&self) -> &str {
        &self.table
    }
    fn id(&self) -> &str {
        &self.id
    }
    fn content_hash(&self) -> Hash {
        self.content
    }
    fn readable(&self) -> bool {
        self.readable
    }
    fn field(&self, name: &str) -> Slot {
        match self.fields.iter().find(|(n, _)| n == name) {
            Some((_, v)) => Slot::Value(v.clone()),
            None => Slot::Missing,
        }
    }
    fn refs(&self, ns: &str) -> View<Vec<String>> {
        match &self.refs {
            View::Ready(map) => View::Ready(map.get(ns).cloned().unwrap_or_default()),
            View::Unreadable => View::Unreadable,
        }
    }
    fn pins(&self) -> View<Vec<Pin>> {
        self.pins.clone()
    }
}

impl ClaimsView for Mat {
    fn load(&self) -> View<Vec<ClaimFact>> {
        View::Ready(self.claims.clone())
    }
    fn writers(&self, table: &str, id: &str) -> View<Writers> {
        if (table, id) != (self.target_key.0.as_str(), self.target_key.1.as_str()) {
            return View::Unreadable;
        }
        self.writers.clone()
    }
    fn family(&self, actor: &str) -> ActorFamily {
        match self.actor_kind(actor) {
            ActorKind::Named(name) => ActorFamily::Named(name),
            ActorKind::Missing => ActorFamily::Missing,
        }
    }
    fn role(&self, actor: &str) -> Option<String> {
        self.roles.get(actor).cloned()
    }
}

impl UpstreamView for Mat {
    fn content_hash(&self, table: &str, id: &str) -> Target {
        match self.records.get(&(table.to_owned(), id.to_owned())) {
            None => Target::Absent,
            Some(row) if !row.readable => Target::Unreadable,
            Some(row) => Target::Hash(row.content),
        }
    }
}

fn materialize(contents: &proof::SliceContents) -> std::result::Result<Mat, &'static str> {
    let mut by_name: BTreeMap<&str, &TableContents> = BTreeMap::new();
    for table in &contents.tables {
        if by_name.insert(table.name.as_str(), table).is_some() {
            return Err("residual");
        }
    }
    for name in TABLES {
        match by_name.get(name) {
            None => {}
            Some(table) if table.cut || !table.cut_prefixes.is_empty() || !table.cut_fields.is_empty() => {
                return Err(residual_reason(name));
            }
            Some(_) => {}
        }
    }
    let mut mat = Mat {
        records: BTreeMap::new(),
        claims: Vec::new(),
        reverted: BTreeSet::new(),
        sessions: BTreeMap::new(),
        adopts: Vec::new(),
        families: BTreeMap::new(),
        roles: BTreeMap::new(),
        schema: BTreeMap::new(),
        policy: None,
        claim_sessions: Vec::new(),
        timed: 0,
        seen_missing: 0,
        writers: View::Ready(Writers::Families(BTreeSet::new())),
        target_key: (String::new(), String::new()),
    };
    let mut policy_rows = 0usize;
    for table in &contents.tables {
        let structural = table.cut || !table.cut_prefixes.is_empty();
        let fields_cut = !table.cut_fields.is_empty();
        if structural || fields_cut {
            if TABLES.contains(&table.name.as_str()) {
                return Err(residual_reason(&table.name));
            }
            // A business table may hide fields. A cut root or a cut id prefix
            // does not deliver the rows, so it is not a masked record.
            if structural {
                return Err("residual");
            }
        }
        for row in &table.records {
            let sealed = row.fields.iter().any(|p| matches!(p, FieldPart::Sealed { .. }));
            if TABLES.contains(&table.name.as_str()) && sealed {
                return Err(unreadable_reason(&table.name));
            }
            let values = if sealed { Vec::new() } else { open_values(&row.fields)? };
            if !sealed && !columns_ok(&table.name, &values) {
                return Err("columns");
            }
            let content = hash_content(&table.name, &row.id, &row.fields).map_err(|_| "columns")?;
            if table.name == "_policy" {
                policy_rows += 1;
                if policy_rows > 1 {
                    return Err("policy");
                }
                mat.policy = Some(read_policy(&values)?);
            } else if table.name == "_schema" && !sealed {
                read_schema(&row.id, &values, &mut mat.schema)?;
            } else if table.name == "_actors" && !sealed {
                read_actor(&row.id, &values, &mut mat)?;
            } else if table.name == "_claims" && !sealed {
                let read = read_claim(&row.id, &values)?;
                mat.claim_sessions.push(read.session);
                mat.timed += usize::from(read.timed);
                mat.seen_missing += usize::from(read.seen_missing);
                mat.claims.push(read.fact);
            } else if table.name == "_reverts" && !sealed {
                mat.reverted.insert(read_revert(&values)?);
            } else if table.name == "_sessions" && !sealed {
                let (id, session) = read_session(&row.id, &values)?;
                mat.sessions.insert(id, session);
            } else if table.name == "_adopts" && !sealed {
                mat.adopts.push(read_adopt(&values)?);
            } else if table.name == "_batches" && !sealed {
                // A batch that lists claims can change who counts. Version 1
                // does not judge seals, so a non-empty list is not "no batch".
                if !read_batch(&values)?.is_empty() {
                    return Err("control unreadable");
                }
            } else if table.name == "_seals" && !sealed {
                read_seal(&values)?;
            }
            if !table.name.starts_with('_') || table.name == "_policy" {
                let rec = Rec {
                    table: table.name.clone(),
                    id: row.id.clone(),
                    content,
                    fields: values,
                    readable: !sealed,
                    refs: View::Ready(BTreeMap::new()),
                    pins: View::Ready(Vec::new()),
                };
                mat.records.insert((table.name.clone(), row.id.clone()), rec);
            }
        }
    }
    if mat.policy.is_none() {
        return Err("policy");
    }
    if mat.claim_sessions.len() != mat.claims.len() {
        return Err("claims residual");
    }
    for (claim, session) in mat.claims.iter_mut().zip(mat.claim_sessions.iter()) {
        claim.counts = !mat.reverted.contains(session);
    }
    for rec in mat.records.values_mut() {
        if rec.readable {
            rec.refs = refs_of(&rec.fields);
            rec.pins = pins_of(&rec.fields);
        }
    }
    Ok(mat)
}

fn residual_reason(name: &str) -> &'static str {
    if name == "_claims" {
        "claims residual"
    } else if name == "_reverts" {
        "reverts unreadable"
    } else {
        "residual"
    }
}

fn unreadable_reason(name: &str) -> &'static str {
    if name == "_reverts" {
        "reverts unreadable"
    } else if name == "_claims" {
        "claims residual"
    } else {
        "control unreadable"
    }
}

fn columns_ok(table: &str, fields: &[(String, Value)]) -> bool {
    let expect: &[&str] = match table {
        "_policy" => POLICY_COLS,
        "_schema" => SCHEMA_COLS,
        "_actors" => ACTOR_COLS,
        "_claims" => CLAIM_COLS,
        "_batches" => BATCH_COLS,
        "_seals" => SEAL_COLS,
        "_sessions" => SESSION_COLS,
        "_reverts" => REVERT_COLS,
        "_adopts" => ADOPT_COLS,
        _ => return true,
    };
    fields.len() == expect.len() && fields.iter().zip(expect).all(|((n, _), e)| n == e)
}

fn open_values(parts: &[FieldPart]) -> std::result::Result<Vec<(String, Value)>, &'static str> {
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let FieldPart::Open { name, ce, .. } = part else {
            return Err("control unreadable");
        };
        let value = ce::decode(ce).map_err(|_| "columns")?;
        out.push((name.clone(), value));
    }
    Ok(out)
}

fn read_policy(fields: &[(String, Value)]) -> std::result::Result<rules::Policy, &'static str> {
    let [(_, Value::Bytes(bytes))] = fields else {
        return Err("policy");
    };
    rules::Policy::decode(bytes).map_err(|_| "policy")
}

fn read_schema(id: &str, fields: &[(String, Value)], out: &mut BTreeMap<String, Vec<String>>) -> std::result::Result<(), &'static str> {
    if id.is_empty() || id.starts_with('_') {
        return Err("schema");
    }
    let [(_, Value::List(items))] = fields else {
        return Err("schema");
    };
    let mut cols = Vec::with_capacity(items.len());
    let mut prev: Option<&str> = None;
    for item in items {
        let Value::List(pair) = item else {
            return Err("schema");
        };
        let [Value::Str(name), Value::Str(profile)] = pair.as_slice() else {
            return Err("schema");
        };
        if profile != "raw" && profile != "technical" {
            return Err("schema");
        }
        if name.is_empty() || name.as_bytes().contains(&0) || prev.is_some_and(|p| p.as_bytes() >= name.as_bytes()) {
            return Err("schema");
        }
        prev = Some(name.as_str());
        cols.push(name.clone());
    }
    if out.insert(id.to_owned(), cols).is_some() {
        return Err("schema");
    }
    Ok(())
}

fn read_actor(id: &str, fields: &[(String, Value)], mat: &mut Mat) -> std::result::Result<(), &'static str> {
    if id.is_empty() {
        return Err("family");
    }
    let [_, _, family, role] = named4(fields, ACTOR_COLS)?;
    match family {
        Value::Str(s) if !s.is_empty() => {
            mat.families.insert(id.to_owned(), s.clone());
        }
        Value::Null => {}
        _ => return Err("family"),
    }
    match role {
        Value::Str(s) if !s.is_empty() => {
            mat.roles.insert(id.to_owned(), s.clone());
        }
        Value::Null => {}
        _ => return Err("columns"),
    }
    let Value::List(_) = &fields[0].1 else {
        return Err("columns");
    };
    let Value::List(_) = &fields[1].1 else {
        return Err("columns");
    };
    Ok(())
}

struct ClaimRead {
    fact: ClaimFact,
    session: Hash,
    timed: bool,
    seen_missing: bool,
}

fn read_claim(id: &str, fields: &[(String, Value)]) -> std::result::Result<ClaimRead, &'static str> {
    let values: Vec<Value> = fields.iter().map(|(_, v)| v.clone()).collect();
    let expect = claim_id(&values).map_err(|_| "claims residual")?;
    if id != expect.to_hex() {
        return Err("claims residual");
    }
    let kind = match &fields[0].1 {
        Value::Str(s) if !s.is_empty() => s.clone(),
        _ => return Err("columns"),
    };
    let subject = subject_of(&fields[1].1)?;
    let actor = match &fields[2].1 {
        Value::Str(s) if !s.is_empty() => s.clone(),
        _ => return Err("columns"),
    };
    let Value::Int(valid_ms) = fields[3].1 else {
        return Err("columns");
    };
    if valid_ms < 1 {
        return Err("columns");
    }
    let Value::Map(body) = &fields[4].1 else {
        return Err("columns");
    };
    if body.windows(2).any(|w| w[0].0.as_bytes() >= w[1].0.as_bytes()) {
        return Err("columns");
    }
    let session = hash_value(&fields[5].1).ok_or("columns")?;
    if session == Hash::ZERO {
        return Err("columns");
    }
    match &fields[6].1 {
        Value::Null => {}
        Value::Bytes(b) if b.len() == 32 && b.iter().any(|x| *x != 0) => {}
        _ => return Err("columns"),
    }
    let mut timed = false;
    let mut seen_missing = false;
    if kind == "confirm" {
        match body.iter().find(|(n, _)| n == CONFIRM_EXPIRES) {
            Some((_, Value::Int(ms))) if *ms >= 1 => timed = true,
            Some(_) => return Err("timed"),
            None => {}
        }
        if actor == AUTOMATION {
            seen_missing = true;
        }
    }
    let spec = body.iter().find_map(|(n, v)| match v {
        Value::Bytes(b) if n == "spec" => Some(b.clone()),
        _ => None,
    });
    Ok(ClaimRead {
        fact: ClaimFact {
            id: expect,
            kind: Some(kind),
            actor,
            valid_ms,
            subject,
            body: body.clone(),
            spec,
            counts: true,
            readable: true,
            batches: Vec::new(),
        },
        session,
        timed,
        seen_missing,
    })
}

fn subject_of(v: &Value) -> std::result::Result<Subject, &'static str> {
    let Value::List(items) = v else {
        return Err("columns");
    };
    let text = |v: &Value| match v {
        Value::Str(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    match items.as_slice() {
        [Value::Str(tag), a, b, c] if tag == "version" => Ok(Subject::Version {
            table: text(a).ok_or("columns")?,
            id: text(b).ok_or("columns")?,
            content_hash: hash_value(c).ok_or("columns")?,
        }),
        [Value::Str(tag), a, b] if tag == "key" => Ok(Subject::Key {
            ns: text(a).ok_or("columns")?,
            key: text(b).ok_or("columns")?,
        }),
        [Value::Str(tag), a] if tag == "claim" => Ok(Subject::Claim(hash_value(a).ok_or("columns")?)),
        [Value::Str(tag), a] if tag == "batch" => Ok(Subject::Batch(hash_value(a).ok_or("columns")?)),
        [Value::Str(tag), a] if tag == "change" => Ok(Subject::Change(hash_value(a).ok_or("columns")?)),
        _ => Err("columns"),
    }
}

fn read_revert(fields: &[(String, Value)]) -> std::result::Result<Hash, &'static str> {
    let session = hash_value(&fields[0].1).ok_or("reverts unreadable")?;
    let _by = hash_value(&fields[1].1).ok_or("reverts unreadable")?;
    let Value::Str(reason) = &fields[2].1 else {
        return Err("reverts unreadable");
    };
    if session == Hash::ZERO || reason.is_empty() {
        return Err("reverts unreadable");
    }
    Ok(session)
}

fn read_session(id: &str, fields: &[(String, Value)]) -> std::result::Result<(Hash, SessionRow), &'static str> {
    let sid = parse_hex(id).ok_or("control unreadable")?;
    let Value::Str(actor) = &fields[0].1 else {
        return Err("control unreadable");
    };
    let Value::List(touched) = &fields[9].1 else {
        return Err("control unreadable");
    };
    let mut pairs = Vec::with_capacity(touched.len());
    for item in touched {
        let Value::List(pair) = item else {
            return Err("control unreadable");
        };
        let [Value::Str(t), Value::Str(i)] = pair.as_slice() else {
            return Err("control unreadable");
        };
        pairs.push((t.clone(), i.clone()));
    }
    let Value::Int(started) = fields[11].1 else {
        return Err("control unreadable");
    };
    if actor.is_empty() || started < 1 {
        return Err("control unreadable");
    }
    Ok((sid, SessionRow { actor: actor.clone(), touched: pairs }))
}

fn read_adopt(fields: &[(String, Value)]) -> std::result::Result<AdoptRow, &'static str> {
    let Value::Str(table) = &fields[2].1 else {
        return Err("control unreadable");
    };
    let Value::Str(id) = &fields[3].1 else {
        return Err("control unreadable");
    };
    let to = hash_value(&fields[5].1).ok_or("control unreadable")?;
    if table.is_empty() || id.is_empty() || to == Hash::ZERO {
        return Err("control unreadable");
    }
    Ok(AdoptRow { table: table.clone(), id: id.clone(), to })
}

fn read_batch(fields: &[(String, Value)]) -> std::result::Result<Vec<Hash>, &'static str> {
    let Value::Str(actor) = &fields[0].1 else {
        return Err("control unreadable");
    };
    if actor.is_empty() {
        return Err("control unreadable");
    }
    let Value::List(_) = &fields[1].1 else {
        return Err("control unreadable");
    };
    let Value::List(claims) = &fields[2].1 else {
        return Err("control unreadable");
    };
    let Value::List(_) = &fields[3].1 else {
        return Err("control unreadable");
    };
    claims.iter().map(|v| hash_value(v).ok_or("control unreadable")).collect()
}

fn read_seal(fields: &[(String, Value)]) -> std::result::Result<(), &'static str> {
    let Value::Str(scope) = &fields[0].1 else {
        return Err("control unreadable");
    };
    let root = hash_value(&fields[1].1).ok_or("control unreadable")?;
    let Value::Str(actor) = &fields[6].1 else {
        return Err("control unreadable");
    };
    let Value::Int(seq) = fields[5].1 else {
        return Err("control unreadable");
    };
    if scope.is_empty() || actor.is_empty() || root == Hash::ZERO || seq < 0 {
        return Err("control unreadable");
    }
    Ok(())
}

fn refs_of(fields: &[(String, Value)]) -> View<BTreeMap<String, Vec<String>>> {
    let Some((_, value)) = fields.iter().find(|(n, _)| n == "_refs") else {
        return View::Ready(BTreeMap::new());
    };
    let Value::Map(map) = value else {
        return View::Unreadable;
    };
    let mut out = BTreeMap::new();
    for (ns, v) in map {
        let Value::List(items) = v else {
            return View::Unreadable;
        };
        let mut keys = Vec::with_capacity(items.len());
        for item in items {
            let Value::Str(k) = item else {
                return View::Unreadable;
            };
            keys.push(k.clone());
        }
        keys.sort();
        keys.dedup();
        out.insert(ns.clone(), keys);
    }
    View::Ready(out)
}

fn pins_of(fields: &[(String, Value)]) -> View<Vec<Pin>> {
    let Some((_, value)) = fields.iter().find(|(n, _)| n == "_pins") else {
        return View::Ready(Vec::new());
    };
    let Value::List(items) = value else {
        return View::Unreadable;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::List(parts) = item else {
            return View::Unreadable;
        };
        let [Value::Str(table), Value::Str(id), Value::Bytes(hash)] = parts.as_slice() else {
            return View::Unreadable;
        };
        let Ok(bytes) = <[u8; 32]>::try_from(hash.as_slice()) else {
            return View::Unreadable;
        };
        out.push(Pin { table: table.clone(), id: id.clone(), content_hash: Hash(bytes) });
    }
    View::Ready(out)
}

fn named4<'a>(
    fields: &'a [(String, Value)],
    names: &[&str],
) -> std::result::Result<[&'a Value; 4], &'static str> {
    if fields.len() != 4 || names.len() != 4 {
        return Err("columns");
    }
    Ok([&fields[0].1, &fields[1].1, &fields[2].1, &fields[3].1])
}

fn hash_value(v: &Value) -> Option<Hash> {
    let Value::Bytes(b) = v else {
        return None;
    };
    let bytes: [u8; 32] = b.as_slice().try_into().ok()?;
    let hash = Hash(bytes);
    (hash != Hash::ZERO).then_some(hash)
}

fn parse_hex(s: &str) -> Option<Hash> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        *slot = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(Hash(out))
}

// ---------------------------------------------------------------- tree build

struct BuiltNode {
    bytes: Vec<u8>,
    height: u8,
    entries: Vec<(Vec<u8>, Hash)>,
}

struct TreeBuild {
    pending: Vec<Vec<(Vec<u8>, Hash, u8)>>,
    made: Vec<u64>,
    last: Vec<Hash>,
    nodes: BTreeMap<Hash, BuiltNode>,
}

fn masked_fields(table: &TableIn) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for row in &table.rows {
        if row.masked {
            for (name, _) in &row.fields {
                names.insert(name.clone());
            }
        }
    }
    names
}

fn build_table(table: &TableIn, cuts: &BTreeSet<String>) -> Result<(Hash, SliceNode)> {
    let mut rows = table.rows.clone();
    rows.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    if rows.windows(2).any(|w| w[0].id == w[1].id) {
        return Err(Error::invalid("record id appears twice"));
    }
    let mut recs: BTreeMap<Vec<u8>, Vec<FieldPart>> = BTreeMap::new();
    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        let parts = open_parts(&table.name, &row.id, &row.fields, row.masked, cuts)?;
        let hash = proof::record_hash_of(&table.name, &row.id, &parts)?;
        recs.insert(row.id.as_bytes().to_vec(), parts);
        entries.push((row.id.as_bytes().to_vec(), hash));
    }
    let (root, nodes) = build_tree(&entries)?;
    let node = slice_node(&nodes, &recs, &root)?;
    Ok((root, node))
}

fn open_parts(
    table: &str,
    id: &str,
    fields: &[(String, Value)],
    masked: bool,
    cuts: &BTreeSet<String>,
) -> Result<Vec<FieldPart>> {
    if fields.len() > MAX_FIELDS {
        return Err(Error::invalid("record has too many fields"));
    }
    let mut names = BTreeSet::new();
    let mut parts = Vec::with_capacity(fields.len());
    for (i, (name, value)) in fields.iter().enumerate() {
        if !names.insert(name.clone()) {
            return Err(Error::invalid("field name appears twice"));
        }
        let ce = ce::encode(value).map_err(|_| Error::invalid("field value does not encode"))?;
        let nonce = field_nonce(table, id, u8::try_from(i).map_err(|_| Error::invalid("record has too many fields"))?);
        let open = FieldPart::Open { name: name.clone(), nonce, ce };
        if masked || cuts.contains(name) {
            parts.push(FieldPart::Sealed { name: name.clone(), commit: open.commit() });
        } else {
            parts.push(open);
        }
    }
    Ok(parts)
}

fn field_nonce(table: &str, id: &str, index: u8) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(DOMAIN_NONCE);
    h.update(table.as_bytes());
    h.update(&[0]);
    h.update(id.as_bytes());
    h.update(&[0, index]);
    let dig = h.finalize();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&dig[..16]);
    nonce
}

fn build_tree(entries: &[(Vec<u8>, Hash)]) -> Result<(Hash, BTreeMap<Hash, BuiltNode>)> {
    let mut b = TreeBuild {
        pending: Vec::new(),
        made: Vec::new(),
        last: Vec::new(),
        nodes: BTreeMap::new(),
    };
    for (key, hash) in entries {
        b.push(0, key.clone(), *hash, key_level(key));
    }
    let root = b.finish()?;
    Ok((root, b.nodes))
}

impl TreeBuild {
    fn grow(&mut self, h: usize) {
        while self.pending.len() <= h {
            self.pending.push(Vec::new());
            self.made.push(0);
            self.last.push(Hash::ZERO);
        }
    }

    fn push(&mut self, h: usize, key: Vec<u8>, hash: Hash, level: u8) {
        self.grow(h);
        self.pending[h].push((key, hash, level));
        if usize::from(level) > h || self.pending[h].len() >= MAX_NODE_ENTRIES {
            self.cut(h);
        }
    }

    fn cut(&mut self, h: usize) {
        let entries = std::mem::take(&mut self.pending[h]);
        let Some((last_key, _, last_level)) = entries.last() else {
            return;
        };
        let last_key = last_key.clone();
        let last_level = *last_level;
        let pairs: Vec<(Vec<u8>, Hash)> = entries.iter().map(|(k, hash, _)| (k.clone(), *hash)).collect();
        let bytes = encode_node(u8::try_from(h).unwrap_or(u8::MAX), &pairs);
        let hash = node_hash(&bytes);
        self.nodes.insert(hash, BuiltNode { bytes, height: u8::try_from(h).unwrap_or(u8::MAX), entries: pairs });
        self.emit(h, last_key, hash, last_level);
    }

    fn emit(&mut self, h: usize, key: Vec<u8>, hash: Hash, level: u8) {
        self.grow(h);
        self.made[h] += 1;
        self.last[h] = hash;
        self.push(h + 1, key, hash, level);
    }

    fn finish(&mut self) -> Result<Hash> {
        let mut h = 0usize;
        loop {
            self.grow(h);
            if !self.pending[h].is_empty() {
                self.cut(h);
            }
            if self.made[h] <= 1 {
                break;
            }
            h += 1;
            if h > 64 {
                return Err(Error::invalid("table tree is too tall"));
            }
        }
        if self.made[h] == 0 {
            return Err(Error::invalid("table tree is empty"));
        }
        let mut root = self.last[h];
        while h > 0 {
            let Some(node) = self.nodes.get(&root) else {
                return Err(Error::invalid("table tree is missing a node"));
            };
            if let [(_, only)] = node.entries.as_slice() {
                root = *only;
                h -= 1;
            } else {
                break;
            }
        }
        Ok(root)
    }
}

fn slice_node(
    nodes: &BTreeMap<Hash, BuiltNode>,
    recs: &BTreeMap<Vec<u8>, Vec<FieldPart>>,
    hash: &Hash,
) -> Result<SliceNode> {
    let node = nodes.get(hash).ok_or_else(|| Error::invalid("table tree is missing a node"))?;
    let mut children = Vec::with_capacity(node.entries.len());
    for (key, child) in &node.entries {
        if node.height == 0 {
            let parts = recs.get(key).ok_or_else(|| Error::invalid("table tree is missing a record"))?.clone();
            children.push(SliceChild::Record(parts));
        } else {
            children.push(SliceChild::Node(slice_node(nodes, recs, child)?));
        }
    }
    Ok(SliceNode { bytes: node.bytes.clone(), children })
}

fn encode_node(height: u8, entries: &[(Vec<u8>, Hash)]) -> Vec<u8> {
    let mut out = vec![height];
    let mut prev: &[u8] = &[];
    for (key, hash) in entries {
        let shared = prev.iter().zip(key).take_while(|(a, b)| a == b).count();
        varint::encode_u64(shared as u64, &mut out);
        varint::encode_u64((key.len() - shared) as u64, &mut out);
        out.extend_from_slice(&key[shared..]);
        out.extend_from_slice(&hash.0);
        prev = key;
    }
    out
}

fn key_level(key: &[u8]) -> u8 {
    let hash = digest(&[DOMAIN_LEVEL, key]);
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

fn node_hash(bytes: &[u8]) -> Hash {
    digest(&[DOMAIN_NODE, bytes])
}

fn db_root(tables: &[(&str, Hash)]) -> Result<Hash> {
    let empty = node_hash(&[0]);
    let mut sorted: Vec<(&str, Hash)> = tables.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut out = Vec::new();
    let mut prev: Option<&str> = None;
    for (name, root) in sorted {
        if prev == Some(name) {
            return Err(Error::invalid("table name appears twice"));
        }
        prev = Some(name);
        if root == empty {
            continue;
        }
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&root.0);
    }
    Ok(digest(&[DOMAIN_DB, &out]))
}

fn hash_content(table: &str, id: &str, parts: &[FieldPart]) -> Result<Hash> {
    let leaves: Vec<Hash> = parts.iter().map(|p| field_leaf(p.name(), &p.commit())).collect();
    let mut len = Vec::new();
    varint::encode_u64(leaves.len() as u64, &mut len);
    let root = merkle(&leaves);
    Ok(digest(&[DOMAIN_CONTENT, table.as_bytes(), &[0], id.as_bytes(), &[0], &len, &root.0]))
}

fn field_leaf(name: &str, commit: &Hash) -> Hash {
    let mut len = Vec::new();
    varint::encode_u64(name.len() as u64, &mut len);
    digest(&[DOMAIN_FIELD, &len, name.as_bytes(), &commit.0])
}

fn merkle(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => Hash::ZERO,
        [one] => *one,
        _ => {
            let k = split_point(leaves.len());
            digest(&[DOMAIN_MERKLE, &merkle(&leaves[..k]).0, &merkle(&leaves[k..]).0])
        }
    }
}

fn split_point(n: usize) -> usize {
    if n <= 2 {
        1
    } else {
        1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
    }
}

fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    Hash(h.finalize())
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    varint::encode_u64(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}
