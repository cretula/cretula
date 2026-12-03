// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Record history, as-of reads, the session index, and field write
//! attribution (candidate format 1).
//!
//! Six derived key-value tables describe the **first-parent chain of the
//! head**: sequence number `1` is the root commit of that chain and each
//! commit's number is its main parent's plus one. A commit's changes are
//! its database root minus its main parent's, so a merge commit carries
//! what it brought in. Commits only on other references (`proposal/*`,
//! `local-archive/*`) are not indexed; read them with
//! [`crate::commit::first_parents`] and the trees.
//!
//! The commit log decides the chain: every `Extend` record extends the
//! head (the engine's commit decoder makes the head the main parent), and
//! a `Switch` record replaces the chain from the fork point on. [`sync`]
//! applies exactly that change inside the writing transaction, and
//! [`HistoryBuilder`] rebuilds the same tables from the head alone.
//!
//! Every sequence number or time in a key is stored as
//! `u64::MAX - n`, big-endian, so one ascending scan from a bound meets the
//! newest entry at or before it first. `‖` is concatenation; table names
//! and ids contain no NUL.
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `SeqCommit` | `inv(seq)` | `commit[32] ‖ time u64` |
//! | `TimeSeq` | `inv(time)` | `seq u64` |
//! | `History` | `table ‖ 0 ‖ id ‖ 0 ‖ inv(seq)` | `opt(version) ‖ record session[32]` |
//! | `SessionIdx` | `session[32] ‖ inv(seq) ‖ table ‖ 0 ‖ id` | `opt(old version) ‖ opt(new version)` |
//! | `FieldWrites` | `table ‖ 0 ‖ id ‖ 0 ‖ path id[16] ‖ inv(seq)` | `session[32] ‖ opt(before) ‖ opt(after) ‖ path` |
//! | `Tombstones` | `table ‖ 0 ‖ id` | `seq ‖ time ‖ version[32] ‖ session[32]` |
//!
//! `opt(h)` is `0x00` or `0x01 ‖ h[32]`; integers are big-endian.
//!
//! A tombstone is a function of the `History` entries of its record: it
//! exists while the newest entry is a deletion, with that commit's sequence
//! number, time, and record session, and the version of the newest present
//! entry before it (see [`crate::trash`]).
//!
//! # Writes
//!
//! A write is a change a replay can see between a commit and its main
//! parent, at one of three kinds of [`Path`]:
//!
//! - [`Path::Exists`]: the record appeared or disappeared. Commitments are
//!   the record versions.
//! - [`Path::Field`]: a top-level field's value commitment differs
//!   (absent counts as a value). Nonces are kept while the value is kept,
//!   so this is a value change; a field that only got a new nonce (a merge
//!   picking one, a record created again) counts too. Commitments are the
//!   field's `vcommit`.
//! - [`Path::Element`]: an element of a top-level list field, identified
//!   by its element key `_k`, has a different canonical encoding (absent
//!   counts). Elements of nested lists are covered by their top-level
//!   field. Elements are compared only when every version present holds
//!   values: a masked version gives field entries only. The commitment is
//!   `H("cretula/v1/element\0" ‖ field nonce ‖ CE(element))`, keyed by the
//!   nonce like the field's own commitment.
//!
//! A field whose list changed gets a field entry as well as one entry per
//! changed element. A record whose only change is field order has a
//! `History` entry and no `FieldWrites` entry.
//!
//! The session of a write is [`Attribution::session_of`] of the commit's
//! session for the record (existence) or the top-level field (field and
//! its elements). `History` carries the record's session; `SessionIdx`
//! lists the record under every session that wrote one of its paths, or
//! under the record's session when no path changed.
//!
//! The path id is the first 16 bytes of
//! `H("cretula/v1/path\0" ‖ path bytes)` with path bytes `0x00` (exists),
//! `0x01 ‖ name` (field), or `0x02 ‖ len name ‖ name ‖ key` (element).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::ce::{self, Value};
use crate::commit::{self, Attribution, Commit, DbRoot};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::hashing::StoreNodes;
use crate::prolly;
use crate::record::{self, ELEMENT_KEY, Masked, Record};
use crate::storage::{
    BackendConfig, BackendRead, BackendTxn, DerivedBuilder, EmitKv, Head, KeyRange, Kv, ObjKind, Repr, ScanStep,
    prefix_end,
};
use crate::varint;

/// Domain of path ids.
pub const DOMAIN_PATH: &[u8] = b"cretula/v1/path\0";
/// Domain of element commitments.
pub const DOMAIN_ELEMENT: &[u8] = b"cretula/v1/element\0";
/// Bytes of a path id in `FieldWrites` keys.
pub const PATH_ID_LEN: usize = 16;
/// The six tables this module owns.
pub const TABLES: [Kv; 6] = [
    Kv::SeqCommit,
    Kv::TimeSeq,
    Kv::History,
    Kv::SessionIdx,
    Kv::FieldWrites,
    Kv::Tombstones,
];

fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

// ---------------------------------------------------------------- paths

/// What a write changed inside one record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Path {
    /// Whether the record exists.
    Exists,
    /// A top-level field.
    Field(String),
    /// An element of a top-level list field, by its element key.
    Element {
        /// Top-level field name.
        field: String,
        /// Element key (`_k`).
        key: String,
    },
}

impl Path {
    /// Path bytes (see the module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Path::Exists => vec![0],
            Path::Field(name) => {
                let mut out = vec![1];
                out.extend_from_slice(name.as_bytes());
                out
            }
            Path::Element { field, key } => {
                let mut out = vec![2];
                varint::encode_u64(field.len() as u64, &mut out);
                out.extend_from_slice(field.as_bytes());
                out.extend_from_slice(key.as_bytes());
                out
            }
        }
    }

    /// Decodes path bytes.
    pub fn decode(b: &[u8]) -> Result<Path> {
        let text = |s: &[u8]| String::from_utf8(s.to_vec()).map_err(|_| corrupt("path text is not utf-8"));
        match b.split_first() {
            Some((0, [])) => Ok(Path::Exists),
            Some((1, name)) if !name.is_empty() => Ok(Path::Field(text(name)?)),
            Some((2, rest)) => {
                let (n, used) = varint::decode_u64(rest).map_err(|_| corrupt("bad path varint"))?;
                let n = usize::try_from(n).map_err(|_| corrupt("bad path varint"))?;
                let body = rest.get(used..).ok_or(corrupt("path is truncated"))?;
                if n == 0 || n >= body.len() {
                    return Err(corrupt("element path is malformed"));
                }
                let (field, key) = body.split_at(n);
                Ok(Path::Element {
                    field: text(field)?,
                    key: text(key)?,
                })
            }
            _ => Err(corrupt("path is malformed")),
        }
    }

    /// Path id used in `FieldWrites` keys.
    #[must_use]
    pub fn id(&self) -> [u8; PATH_ID_LEN] {
        let h = digest(&[DOMAIN_PATH, &self.encode()]);
        let mut out = [0u8; PATH_ID_LEN];
        out.copy_from_slice(&h.0[..PATH_ID_LEN]);
        out
    }

    /// Top-level field the path belongs to; `""` for [`Path::Exists`].
    #[must_use]
    pub fn field(&self) -> &str {
        match self {
            Path::Exists => "",
            Path::Field(f) | Path::Element { field: f, .. } => f,
        }
    }
}

/// Commitment of an element: `H("cretula/v1/element\0" ‖ nonce ‖ CE)`.
#[must_use]
pub fn element_commit(nonce: &record::Nonce, ce: &[u8]) -> Hash {
    digest(&[DOMAIN_ELEMENT, nonce, ce])
}

// ---------------------------------------------------------------- keys and values

fn inv(n: u64) -> [u8; 8] {
    (u64::MAX - n).to_be_bytes()
}

fn read_u64(b: &[u8]) -> Result<u64> {
    let a: [u8; 8] = b.try_into().map_err(|_| corrupt("derived key or value has a bad integer"))?;
    Ok(u64::from_be_bytes(a))
}

fn uninv(b: &[u8]) -> Result<u64> {
    Ok(u64::MAX - read_u64(b)?)
}

fn time_key(time_ms: i64) -> Result<[u8; 8]> {
    if time_ms < 1 {
        return Err(Error::invalid("commit time must be at least 1"));
    }
    Ok(inv(time_ms.unsigned_abs()))
}

/// Sequence numbers start at 1; a stored 0 is damage.
fn stored_seq(seq: u64) -> Result<u64> {
    if seq == 0 {
        return Err(corrupt("derived table holds sequence number 0"));
    }
    Ok(seq)
}

fn record_prefix(table: &str, id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(table.len() + id.len() + 2);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k.push(0);
    k
}

fn history_key(table: &str, id: &str, seq: u64) -> Vec<u8> {
    let mut k = record_prefix(table, id);
    k.extend_from_slice(&inv(seq));
    k
}

fn writes_key(table: &str, id: &str, path: &Path, seq: u64) -> Vec<u8> {
    let mut k = record_prefix(table, id);
    k.extend_from_slice(&path.id());
    k.extend_from_slice(&inv(seq));
    k
}

fn session_key(session: &Hash, seq: u64, table: &str, id: &str) -> Vec<u8> {
    let mut k = session.0.to_vec();
    k.extend_from_slice(&inv(seq));
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k
}

fn put_opt(out: &mut Vec<u8>, h: Option<&Hash>) {
    match h {
        None => out.push(0),
        Some(h) => {
            out.push(1);
            out.extend_from_slice(&h.0);
        }
    }
}

fn take_hash(b: &[u8]) -> Result<(Hash, &[u8])> {
    let (h, rest) = b.split_at_checked(32).ok_or(corrupt("derived value is truncated"))?;
    let mut a = [0u8; 32];
    a.copy_from_slice(h);
    Ok((Hash(a), rest))
}

fn take_opt(b: &[u8]) -> Result<(Option<Hash>, &[u8])> {
    match b.split_first() {
        Some((0, rest)) => Ok((None, rest)),
        Some((1, rest)) => {
            let (h, rest) = take_hash(rest)?;
            Ok((Some(h), rest))
        }
        _ => Err(corrupt("derived value has a bad option flag")),
    }
}

// ---------------------------------------------------------------- public records

/// One indexed commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqEntry {
    /// Sequence number on the head's first-parent chain, from 1.
    pub seq: u64,
    /// The commit.
    pub commit: Hash,
    /// Its time.
    pub time_ms: i64,
}

/// A record version in the history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    /// Commit sequence number that wrote it.
    pub seq: u64,
    /// Record hash, or `None` when the commit deleted the record.
    pub version: Option<Hash>,
    /// Session of the record in that commit.
    pub session: Hash,
}

/// One record a session changed in one commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionChange {
    /// Commit sequence number.
    pub seq: u64,
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Version before (main parent), `None` if absent.
    pub old: Option<Hash>,
    /// Version after, `None` if absent.
    pub new: Option<Hash>,
}

/// One write of one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldWrite {
    /// Commit sequence number.
    pub seq: u64,
    /// The path written.
    pub path: Path,
    /// Session the write belongs to.
    pub session: Hash,
    /// Commitment before, `None` if absent.
    pub before: Option<Hash>,
    /// Commitment after, `None` if absent.
    pub after: Option<Hash>,
}

// ---------------------------------------------------------------- record versions

/// A stored record version as the index sees it.
pub(crate) struct Ver {
    hash: Hash,
    /// `(name, vcommit)` in field order.
    pub(crate) commits: Vec<(String, Hash)>,
    /// The full record, when stored in full.
    pub(crate) full: Option<Record>,
}

impl Ver {
    /// Field names in field order.
    pub(crate) fn field_names(&self) -> impl Iterator<Item = &str> {
        self.commits.iter().map(|(n, _)| n.as_str())
    }

    /// Whether the version has field `name`.
    pub(crate) fn has_field(&self, name: &str) -> bool {
        self.commits.iter().any(|(n, _)| n == name)
    }
}

pub(crate) fn load_ver(r: &dyn BackendRead, h: &Hash) -> Result<Ver> {
    let obj = r.object(h)?.ok_or(corrupt("indexed record version is missing"))?;
    if obj.kind != ObjKind::RECORD {
        return Err(corrupt("tree leaf does not name a record"));
    }
    match obj.repr {
        Repr::Full => {
            let rec = Record::decode(&obj.bytes)?;
            let m = Masked::decode(&record::mask_bytes(&obj.bytes)?)?;
            Ok(Ver {
                hash: *h,
                commits: m.fields,
                full: Some(rec),
            })
        }
        Repr::Masked => Ok(Ver {
            hash: *h,
            commits: Masked::decode(&obj.bytes)?.fields,
            full: None,
        }),
    }
}

/// Keyed elements of a top-level list value: key → (CE, commitment).
pub(crate) fn elements(field: &record::Field) -> Result<BTreeMap<String, (Vec<u8>, Hash)>> {
    let mut out = BTreeMap::new();
    if let Value::List(items) = &field.value {
        for item in items {
            let Value::Map(pairs) = item else { continue };
            let key = pairs.iter().find_map(|(k, v)| match v {
                Value::Str(s) if k == ELEMENT_KEY => Some(s.clone()),
                _ => None,
            });
            if let Some(key) = key {
                let bytes = ce::encode(item).map_err(|e| Error::invalid(&e.to_string()))?;
                let c = element_commit(&field.nonce, &bytes);
                out.insert(key, (bytes, c));
            }
        }
    }
    Ok(out)
}

/// Commitment of `path` in a record version; `None` when absent.
pub(crate) fn commitment_in(v: &Ver, path: &Path) -> Result<Option<Hash>> {
    match path {
        Path::Exists => Ok(Some(v.hash)),
        Path::Field(name) => Ok(v.commits.iter().find(|(n, _)| n == name).map(|(_, c)| *c)),
        Path::Element { field, key } => {
            let rec = v.full.as_ref().ok_or(Error::Purged)?;
            match rec.fields.iter().find(|f| &f.name == field) {
                Some(f) => Ok(elements(f)?.get(key).map(|(_, c)| *c)),
                None => Ok(None),
            }
        }
    }
}

/// Commitment of `path` in the record version `version` (see the module
/// docs). [`Error::Purged`] for an element of a masked version.
pub fn path_commitment(r: &dyn BackendRead, version: &Hash, path: &Path) -> Result<Option<Hash>> {
    commitment_in(&load_ver(r, version)?, path)
}

pub(crate) struct PathWrite {
    pub(crate) path: Path,
    session: Hash,
    pub(crate) before: Option<Hash>,
    pub(crate) after: Option<Hash>,
}

/// Writes of one record between `old` and `new`.
pub(crate) fn record_writes(
    old: Option<&Ver>,
    new: Option<&Ver>,
    session_of: &dyn Fn(&str) -> Hash,
) -> Result<Vec<PathWrite>> {
    let mut out = Vec::new();
    if old.is_some() != new.is_some() {
        out.push(PathWrite {
            path: Path::Exists,
            session: session_of(""),
            before: old.map(|v| v.hash),
            after: new.map(|v| v.hash),
        });
    }
    let commits = |v: Option<&Ver>| -> BTreeMap<String, Hash> {
        v.map(|v| v.commits.iter().cloned().collect()).unwrap_or_default()
    };
    let (oc, nc) = (commits(old), commits(new));
    let names: BTreeSet<&String> = oc.keys().chain(nc.keys()).collect();
    let values_known = old.is_none_or(|v| v.full.is_some()) && new.is_none_or(|v| v.full.is_some());
    for name in names {
        let (b, a) = (oc.get(name).copied(), nc.get(name).copied());
        if b == a {
            continue;
        }
        let session = session_of(name);
        out.push(PathWrite {
            path: Path::Field(name.clone()),
            session,
            before: b,
            after: a,
        });
        if !values_known {
            continue;
        }
        let elems = |v: Option<&Ver>| -> Result<BTreeMap<String, (Vec<u8>, Hash)>> {
            match v.and_then(|v| v.full.as_ref()).and_then(|r| r.fields.iter().find(|f| &f.name == name)) {
                Some(f) => elements(f),
                None => Ok(BTreeMap::new()),
            }
        };
        let (oe, ne) = (elems(old)?, elems(new)?);
        let keys: BTreeSet<&String> = oe.keys().chain(ne.keys()).collect();
        for key in keys {
            let (b, a) = (oe.get(key), ne.get(key));
            if b.map(|x| &x.0) == a.map(|x| &x.0) {
                continue;
            }
            out.push(PathWrite {
                path: Path::Element {
                    field: name.clone(),
                    key: key.clone(),
                },
                session,
                before: b.map(|x| x.1),
                after: a.map(|x| x.1),
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- tree difference

/// Changed keys between two trees: `(key, before, after)`, ascending.
/// Subtrees with the same hash at the same position are skipped
/// ([`crate::diff::diff_tree`]).
type Change = (Vec<u8>, Option<Hash>, Option<Hash>);

fn diff_tree(r: &dyn BackendRead, a: &Hash, b: &Hash) -> Result<Vec<Change>> {
    Ok(crate::diff::diff_tree(&StoreNodes(r), a, b)?
        .into_iter()
        .map(|k| (k.key, k.change.before(), k.change.after()))
        .collect())
}

// ---------------------------------------------------------------- entries of one commit

type Entry = (Kv, Vec<u8>, Vec<u8>);

/// Every derived entry of the commit `hash` at sequence number `seq`.
fn commit_entries(r: &dyn BackendRead, seq: u64, hash: &Hash) -> Result<Vec<Entry>> {
    let c = commit::read_commit(r, hash)?;
    let attrib = match &c.attribution {
        Some(a) => Some(commit::read_attribution(r, a)?),
        None => None,
    };
    let new_db = commit::read_db(r, &c.db_root)?;
    let old_db = match c.parents.first() {
        Some(p) => commit::read_db(r, &commit::read_commit(r, p)?.db_root)?,
        None => DbRoot::default(),
    };
    let mut out: Vec<Entry> = Vec::new();
    if c.time_ms < 1 {
        return Err(corrupt("commit time is out of range"));
    }
    let time = c.time_ms.unsigned_abs();
    let mut sc = hash.0.to_vec();
    sc.extend_from_slice(&time.to_be_bytes());
    out.push((Kv::SeqCommit, inv(seq).to_vec(), sc));
    out.push((Kv::TimeSeq, time_key(c.time_ms)?.to_vec(), seq.to_be_bytes().to_vec()));
    let tables: BTreeSet<&str> = old_db
        .tables
        .iter()
        .chain(new_db.tables.iter())
        .map(|(n, _)| n.as_str())
        .collect();
    let empty = prolly::empty_root();
    for table in tables {
        let a = old_db.get(table).unwrap_or(empty);
        let b = new_db.get(table).unwrap_or(empty);
        for (key, before, after) in diff_tree(r, &a, &b)? {
            let id = String::from_utf8(key).map_err(|_| corrupt("record id is not utf-8"))?;
            record_entries(r, &c, attrib.as_ref(), seq, table, &id, before, after, &mut out)?;
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn record_entries(
    r: &dyn BackendRead,
    c: &Commit,
    attrib: Option<&Attribution>,
    seq: u64,
    table: &str,
    id: &str,
    before: Option<Hash>,
    after: Option<Hash>,
    out: &mut Vec<Entry>,
) -> Result<()> {
    let session_of = |field: &str| match attrib {
        Some(a) => a.session_of(&c.session, table, id, field),
        None => c.session,
    };
    let old = before.map(|h| load_ver(r, &h)).transpose()?;
    let new = after.map(|h| load_ver(r, &h)).transpose()?;
    let rec_session = session_of("");
    let mut hv = Vec::with_capacity(65);
    put_opt(&mut hv, after.as_ref());
    hv.extend_from_slice(&rec_session.0);
    out.push((Kv::History, history_key(table, id, seq), hv));
    let writes = record_writes(old.as_ref(), new.as_ref(), &session_of)?;
    let mut sessions: BTreeSet<Hash> = writes.iter().map(|w| w.session).collect();
    if sessions.is_empty() {
        sessions.insert(rec_session);
    }
    for s in sessions {
        let mut v = Vec::with_capacity(66);
        put_opt(&mut v, before.as_ref());
        put_opt(&mut v, after.as_ref());
        out.push((Kv::SessionIdx, session_key(&s, seq, table, id), v));
    }
    for w in writes {
        let mut v = w.session.0.to_vec();
        put_opt(&mut v, w.before.as_ref());
        put_opt(&mut v, w.after.as_ref());
        v.extend_from_slice(&w.path.encode());
        out.push((Kv::FieldWrites, writes_key(table, id, &w.path, seq), v));
    }
    Ok(())
}

// ---------------------------------------------------------------- chain changes

/// What a [`sync`] changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Sequence number the old and new chains share up to.
    pub fork: u64,
    /// Commits taken off the index, newest first.
    pub removed: Vec<SeqEntry>,
    /// Commits added, oldest first.
    pub added: Vec<SeqEntry>,
}

fn decode_seq_value(seq: u64, v: &[u8]) -> Result<SeqEntry> {
    let seq = stored_seq(seq)?;
    let (commit, rest) = take_hash(v)?;
    let t = read_u64(rest)?;
    Ok(SeqEntry {
        seq,
        commit,
        time_ms: i64::try_from(t).map_err(|_| corrupt("indexed time is out of range"))?,
    })
}

/// The newest indexed commit (the head the tables describe), or `None`.
///
/// Sequence numbers are contiguous from 1, so the newest is found with
/// point reads (doubling, then halving); a key above it or a stored 0 is
/// damage. A backend whose scans copy the range they visit then pays
/// O(log n) per commit instead of O(n).
pub fn tip(r: &dyn BackendRead) -> Result<Option<SeqEntry>> {
    let has = |s: u64| -> Result<bool> { Ok(r.kv_get(Kv::SeqCommit, &inv(s))?.is_some()) };
    if has(0)? {
        return Err(corrupt("derived table holds sequence number 0"));
    }
    let above = |s: u64| -> Result<bool> {
        let mut any = false;
        let end = inv(s);
        let range = if s == 0 { KeyRange::all() } else { KeyRange::new(None, Some(&end)) };
        r.kv_scan(Kv::SeqCommit, range, &mut |_, _| {
            any = true;
            ScanStep::Stop
        })?;
        Ok(any)
    };
    if !has(1)? {
        if above(0)? {
            return Err(corrupt("sequence index has a gap"));
        }
        return Ok(None);
    }
    let (mut lo, mut hi) = (1u64, 2u64);
    while has(hi)? {
        lo = hi;
        hi = hi.checked_mul(2).ok_or(corrupt("sequence index is too long"))?;
    }
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if has(mid)? {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if above(lo)? {
        return Err(corrupt("sequence index has a gap"));
    }
    commit_at(r, lo)
}

/// The indexed commit with sequence number `seq`.
pub fn commit_at(r: &dyn BackendRead, seq: u64) -> Result<Option<SeqEntry>> {
    if seq == 0 {
        return Ok(None);
    }
    match r.kv_get(Kv::SeqCommit, &inv(seq))? {
        Some(v) => decode_seq_value(seq, &v).map(Some),
        None => Ok(None),
    }
}

/// Commits to take off (`old` side) and to add, given the indexed tip.
fn plan(r: &dyn BackendRead, tip: Option<SeqEntry>, target: &Hash) -> Result<SyncReport> {
    let mut old = tip;
    let mut new: Option<(Hash, Commit)> = if *target == Hash::ZERO {
        None
    } else {
        Some((*target, commit::read_commit(r, target)?))
    };
    let mut removed = Vec::new();
    let mut added: Vec<(Hash, i64)> = Vec::new();
    let older = |r: &dyn BackendRead, o: &SeqEntry| -> Result<Option<SeqEntry>> {
        let prev = commit_at(r, o.seq.checked_sub(1).ok_or(corrupt("derived table holds sequence number 0"))?)?;
        if prev.is_none() && o.seq > 1 {
            return Err(corrupt("sequence index has a gap"));
        }
        Ok(prev)
    };
    let parent = |r: &dyn BackendRead, c: &Commit| -> Result<Option<(Hash, Commit)>> {
        match c.parents.first() {
            Some(p) => {
                let pc = commit::read_commit(r, p)?;
                if pc.time_ms >= c.time_ms {
                    return Err(corrupt("commit time does not increase along the first-parent chain"));
                }
                Ok(Some((*p, pc)))
            }
            None => Ok(None),
        }
    };
    loop {
        let (step_old, step_new) = match (&old, &new) {
            (None, None) => break,
            (Some(o), Some((nh, _))) if o.commit == *nh => break,
            (Some(o), Some((_, nc))) => (o.time_ms >= nc.time_ms, nc.time_ms >= o.time_ms),
            (Some(_), None) => (true, false),
            (None, Some(_)) => (false, true),
        };
        if step_old && let Some(o) = old {
            removed.push(o);
            old = older(r, &o)?;
        }
        if step_new && let Some((nh, nc)) = new.take() {
            added.push((nh, nc.time_ms));
            new = parent(r, &nc)?;
        }
    }
    let fork = old.map_or(0, |o| o.seq);
    let added = added
        .into_iter()
        .rev()
        .zip(fork + 1..)
        .map(|((commit, time_ms), seq)| SeqEntry { seq, commit, time_ms })
        .collect();
    Ok(SyncReport { fork, removed, added })
}

raw_pub! {
/// Brings the five tables of a transaction in line with the chain that
/// ends at `target` (normally the head just stepped, switched to, or about
/// to be passed to `commit`). Takes off the commits of the old chain past
/// the fork point and adds the new ones; an unchanged head does nothing.
/// Public with `raw` only.
pub fn sync(txn: &mut dyn BackendTxn, target: &Hash) -> Result<SyncReport> {
    let report = plan(&*txn, tip(&*txn)?, target)?;
    let mut dels = Vec::new();
    for e in &report.removed {
        dels.extend(commit_entries(&*txn, e.seq, &e.commit)?);
    }
    let mut puts = Vec::new();
    for e in &report.added {
        puts.extend(commit_entries(&*txn, e.seq, &e.commit)?);
    }
    let mut touched: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (kv, k, _) in dels.iter().chain(puts.iter()) {
        if *kv == Kv::History {
            touched.insert(split_history_key(k)?.0.to_vec());
        }
    }
    for (kv, k, _) in dels {
        txn.kv_del(kv, &k)?;
    }
    for (kv, k, v) in puts {
        txn.kv_put(kv, &k, &v)?;
    }
    for prefix in touched {
        let key = tombstone_key_of(&prefix)?;
        match tombstone_from_history(&*txn, &prefix)? {
            Some(v) => txn.kv_put(Kv::Tombstones, key, &v)?,
            None => txn.kv_del(Kv::Tombstones, key)?,
        }
    }
    crate::grade::maintain(txn)?;
    Ok(report)
}
}

/// Splits a `History` key into its record prefix `table ‖ 0 ‖ id ‖ 0` and
/// sequence number.
fn split_history_key(key: &[u8]) -> Result<(&[u8], u64)> {
    let cut = key.len().checked_sub(8).ok_or(corrupt("history key is short"))?;
    let (prefix, seq) = key.split_at(cut);
    if prefix.last() != Some(&0) || !prefix.contains(&0) || prefix.len() < 3 {
        return Err(corrupt("history key has no record"));
    }
    Ok((prefix, stored_seq(uninv(seq)?)?))
}

/// Tombstone key `table ‖ 0 ‖ id` of a record prefix.
fn tombstone_key_of(prefix: &[u8]) -> Result<&[u8]> {
    prefix
        .split_last()
        .map(|(_, k)| k)
        .ok_or(corrupt("history key has no record"))
}

/// The tombstone value the `History` entries under `prefix` call for, or
/// `None` when the record is present at the tip or was never indexed.
fn tombstone_from_history(r: &dyn BackendRead, prefix: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut deleted: Option<Version> = None;
    let mut last: Option<Hash> = None;
    scan_prefix(r, Kv::History, prefix, prefix, &mut |k, v| {
        let s = uninv(k.get(prefix.len()..).ok_or(corrupt("history key is short"))?)?;
        let ver = decode_version(s, v)?;
        match (deleted.is_some(), ver.version) {
            (false, Some(_)) => Ok(false),
            (false, None) => {
                deleted = Some(ver);
                Ok(true)
            }
            (true, Some(h)) => {
                last = Some(h);
                Ok(false)
            }
            (true, None) => Err(corrupt("history deletes a record that is absent")),
        }
    })?;
    let Some(d) = deleted else { return Ok(None) };
    let version = last.ok_or(corrupt("deleted record has no earlier version"))?;
    let time = commit_at(r, d.seq)?.ok_or(corrupt("tombstone commit is not indexed"))?.time_ms;
    Ok(Some(crate::trash::tombstone_value(d.seq, time, &version, &d.session)?))
}

raw_pub! {
/// [`commit::publish_step`], then [`sync`]. Public with `raw` only.
pub fn step(txn: &mut dyn BackendTxn, head: Head) -> Result<SyncReport> {
    commit::publish_step(txn, head)?;
    sync(txn, &head.commit)
}
}

raw_pub! {
/// [`commit::write_step`], then [`sync`]: [`commit::write_commit`] and
/// [`step`] with the commit checked once. Returns the head as
/// [`commit::write_commit`] does. Public with `raw` only.
pub fn write_step(txn: &mut dyn BackendTxn, c: &Commit) -> Result<(Head, SyncReport)> {
    let head = commit::write_step(txn, c)?;
    let report = sync(txn, &head.commit)?;
    Ok((head, report))
}
}

raw_pub! {
/// [`commit::publish_switch`], then [`sync`]. Public with `raw` only.
pub fn switch(txn: &mut dyn BackendTxn, head: Head, archive: Option<&str>) -> Result<SyncReport> {
    commit::publish_switch(txn, head, archive)?;
    sync(txn, &head.commit)
}
}

/// Rebuilds the six tables from the head and the objects alone.
#[derive(Clone, Copy, Debug, Default)]
pub struct HistoryBuilder;

/// Per record while rebuilding: the newest present version, and the
/// newest deletion after it `(seq, time, session)`.
type TombState = (Option<Hash>, Option<(u64, i64, Hash)>);

impl DerivedBuilder for HistoryBuilder {
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()> {
        let report = plan(src, None, &src.head().commit)?;
        let mut tombs: BTreeMap<Vec<u8>, TombState> = BTreeMap::new();
        for e in &report.added {
            for (kv, k, v) in commit_entries(src, e.seq, &e.commit)? {
                if kv == Kv::History {
                    let (prefix, seq) = split_history_key(&k)?;
                    let ver = decode_version(seq, &v)?;
                    let slot = tombs.entry(prefix.to_vec()).or_default();
                    match ver.version {
                        Some(h) => *slot = (Some(h), None),
                        None => slot.1 = Some((seq, e.time_ms, ver.session)),
                    }
                }
                out(kv, &k, &v)?;
            }
        }
        for (prefix, (last, deleted)) in &tombs {
            if let Some((seq, time, session)) = deleted {
                let version = last.ok_or(corrupt("deleted record has no earlier version"))?;
                let v = crate::trash::tombstone_value(*seq, *time, &version, session)?;
                out(Kv::Tombstones, tombstone_key_of(prefix)?, &v)?;
            }
        }
        Ok(())
    }
}

raw_pub! {
/// [`commit::engine_config`] with [`HistoryBuilder`] as the derived-table
/// builder. Public with `raw` only.
#[must_use]
pub fn engine_config(store_uuid: [u8; 16], genesis_anchor: Hash) -> BackendConfig {
    let mut cfg = commit::engine_config(store_uuid, genesis_anchor);
    cfg.derived = Some(Arc::new(HistoryBuilder));
    cfg
}
}

// ---------------------------------------------------------------- queries

/// Called on each key and value; `Ok(false)` stops the scan.
type Visit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;

fn scan_prefix(r: &dyn BackendRead, kv: Kv, start: &[u8], prefix: &[u8], f: &mut Visit<'_>) -> Result<()> {
    let end = prefix_end(prefix);
    let mut err = None;
    r.kv_scan(kv, KeyRange::new(Some(start), end.as_deref()), &mut |k, v| match f(k, v) {
        Ok(true) => ScanStep::Continue,
        Ok(false) => ScanStep::Stop,
        Err(e) => {
            err = Some(e);
            ScanStep::Stop
        }
    })?;
    err.map_or(Ok(()), Err)
}

/// Sequence number of the newest indexed commit at or before `time_ms`.
pub fn seq_at_time(r: &dyn BackendRead, time_ms: i64) -> Result<Option<u64>> {
    if time_ms < 1 {
        return Ok(None);
    }
    let mut out = None;
    scan_prefix(r, Kv::TimeSeq, &time_key(time_ms)?, &[], &mut |_, v| {
        out = Some(read_u64(v)?);
        Ok(false)
    })?;
    Ok(out)
}

fn decode_version(seq: u64, v: &[u8]) -> Result<Version> {
    let seq = stored_seq(seq)?;
    let (version, rest) = take_opt(v)?;
    let (session, rest) = take_hash(rest)?;
    if !rest.is_empty() {
        return Err(corrupt("history value has trailing bytes"));
    }
    Ok(Version { seq, version, session })
}

/// The newest version of `(table, id)` written at or before `seq`, or
/// `None` when no indexed commit up to `seq` wrote it.
pub fn version_at(r: &dyn BackendRead, table: &str, id: &str, seq: u64) -> Result<Option<Version>> {
    let prefix = record_prefix(table, id);
    let mut out = None;
    scan_prefix(r, Kv::History, &history_key(table, id, seq), &prefix, &mut |k, v| {
        let s = uninv(k.get(prefix.len()..).ok_or(corrupt("history key is short"))?)?;
        out = Some(decode_version(s, v)?);
        Ok(false)
    })?;
    Ok(out)
}

/// The version of `(table, id)` in the head's chain at `time_ms` (the
/// newest commit at or before that time); `None` when absent then.
pub fn as_of(r: &dyn BackendRead, table: &str, id: &str, time_ms: i64) -> Result<Option<Hash>> {
    match seq_at_time(r, time_ms)? {
        Some(seq) => Ok(version_at(r, table, id, seq)?.and_then(|v| v.version)),
        None => Ok(None),
    }
}

/// Every version of `(table, id)` on the head's chain, oldest first.
pub fn history(r: &dyn BackendRead, table: &str, id: &str) -> Result<Vec<Version>> {
    let prefix = record_prefix(table, id);
    let mut out = Vec::new();
    scan_prefix(r, Kv::History, &prefix, &prefix, &mut |k, v| {
        let s = uninv(k.get(prefix.len()..).ok_or(corrupt("history key is short"))?)?;
        out.push(decode_version(s, v)?);
        Ok(true)
    })?;
    out.reverse();
    Ok(out)
}

/// Every record `session` changed, by commit sequence number ascending.
pub fn session_changes(r: &dyn BackendRead, session: &Hash) -> Result<Vec<SessionChange>> {
    let mut out = Vec::new();
    scan_prefix(r, Kv::SessionIdx, &session.0, &session.0, &mut |k, v| {
        let rest = k.get(32..).ok_or(corrupt("session key is short"))?;
        let (s, rest) = rest.split_at_checked(8).ok_or(corrupt("session key is short"))?;
        let mut parts = rest.splitn(2, |&b| b == 0);
        let (table, id) = match (parts.next(), parts.next()) {
            (Some(t), Some(i)) => (t, i),
            _ => return Err(corrupt("session key has no record")),
        };
        let (old, tail) = take_opt(v)?;
        let (new, tail) = take_opt(tail)?;
        if !tail.is_empty() {
            return Err(corrupt("session value has trailing bytes"));
        }
        out.push(SessionChange {
            seq: uninv(s)?,
            table: String::from_utf8(table.to_vec()).map_err(|_| corrupt("table is not utf-8"))?,
            id: String::from_utf8(id.to_vec()).map_err(|_| corrupt("id is not utf-8"))?,
            old,
            new,
        });
        Ok(true)
    })?;
    out.sort_by_key(|c| c.seq);
    Ok(out)
}

fn decode_write(seq: u64, v: &[u8]) -> Result<FieldWrite> {
    let seq = stored_seq(seq)?;
    let (session, rest) = take_hash(v)?;
    let (before, rest) = take_opt(rest)?;
    let (after, rest) = take_opt(rest)?;
    Ok(FieldWrite {
        seq,
        path: Path::decode(rest)?,
        session,
        before,
        after,
    })
}

fn writes_under(r: &dyn BackendRead, prefix: &[u8]) -> Result<Vec<FieldWrite>> {
    let mut out = Vec::new();
    scan_prefix(r, Kv::FieldWrites, prefix, prefix, &mut |k, v| {
        let s = k.get(k.len().saturating_sub(8)..).ok_or(corrupt("write key is short"))?;
        out.push(decode_write(uninv(s)?, v)?);
        Ok(true)
    })?;
    Ok(out)
}

/// Every write of `path` in `(table, id)`, oldest first.
pub fn path_writes(r: &dyn BackendRead, table: &str, id: &str, path: &Path) -> Result<Vec<FieldWrite>> {
    let mut prefix = record_prefix(table, id);
    prefix.extend_from_slice(&path.id());
    let mut out = writes_under(r, &prefix)?;
    out.retain(|w| &w.path == path);
    out.reverse();
    Ok(out)
}

/// Every write of every path in `(table, id)`, by path, then oldest first.
pub fn record_writes_of(r: &dyn BackendRead, table: &str, id: &str) -> Result<Vec<FieldWrite>> {
    let mut out = writes_under(r, &record_prefix(table, id))?;
    out.sort_by(|a, b| a.path.cmp(&b.path).then(a.seq.cmp(&b.seq)));
    Ok(out)
}

/// The newest write of `path` in `(table, id)` at or before `upto` whose
/// session is not `session` (the "last other write" a selective revert
/// keeps).
pub fn last_write_not_by(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    path: &Path,
    session: &Hash,
    upto: u64,
) -> Result<Option<FieldWrite>> {
    let mut prefix = record_prefix(table, id);
    prefix.extend_from_slice(&path.id());
    let mut start = prefix.clone();
    start.extend_from_slice(&inv(upto));
    let mut out = None;
    scan_prefix(r, Kv::FieldWrites, &start, &prefix, &mut |k, v| {
        let s = k.get(k.len().saturating_sub(8)..).ok_or(corrupt("write key is short"))?;
        let w = decode_write(uninv(s)?, v)?;
        if w.path == *path && w.session != *session {
            out = Some(w);
            return Ok(false);
        }
        Ok(true)
    })?;
    Ok(out)
}

/// The first write of any path of `(table, id)` after sequence number
/// `after` whose session is not `session`: the adoption point when a
/// revert's base is absent. Ties within one commit put existence first.
pub fn first_write_after_not_by(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    after: u64,
    session: &Hash,
) -> Result<Option<FieldWrite>> {
    let writes = writes_under(r, &record_prefix(table, id))?;
    Ok(writes
        .into_iter()
        .filter(|w| w.seq > after && w.session != *session)
        .min_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.path.cmp(&b.path))))
}

// ---------------------------------------------------------------- session sets

/// [`session_changes`] of every session in `set`: each changed record once
/// per commit, by `(seq, table, id)` ascending.
pub fn sessions_changes(r: &dyn BackendRead, set: &BTreeSet<Hash>) -> Result<Vec<SessionChange>> {
    let mut out = Vec::new();
    for s in set {
        out.extend(session_changes(r, s)?);
    }
    out.sort_by(|a, b| (a.seq, &a.table, &a.id).cmp(&(b.seq, &b.table, &b.id)));
    out.dedup_by(|a, b| a.seq == b.seq && a.table == b.table && a.id == b.id);
    Ok(out)
}

/// [`last_write_not_by`] for a set: the newest write of `path` in
/// `(table, id)` at or before `upto` whose session is in none of `set`.
pub fn last_write_not_in(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    path: &Path,
    set: &BTreeSet<Hash>,
    upto: u64,
) -> Result<Option<FieldWrite>> {
    let mut prefix = record_prefix(table, id);
    prefix.extend_from_slice(&path.id());
    let mut start = prefix.clone();
    start.extend_from_slice(&inv(upto));
    let mut out = None;
    scan_prefix(r, Kv::FieldWrites, &start, &prefix, &mut |k, v| {
        let s = k.get(k.len().saturating_sub(8)..).ok_or(corrupt("write key is short"))?;
        let w = decode_write(uninv(s)?, v)?;
        if w.path == *path && !set.contains(&w.session) {
            out = Some(w);
            return Ok(false);
        }
        Ok(true)
    })?;
    Ok(out)
}

/// An adoption point: a write and the record version its commit left, which
/// proves the record exists after that commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adoption {
    /// The first qualifying write (existence first within its commit).
    pub write: FieldWrite,
    /// The record version right after that commit.
    pub version: Hash,
}

/// [`first_write_after_not_by`] for a set, with the existence proof the
/// adoption rule needs: the first commit after `after` with a write of
/// `(table, id)` by a session in none of `set` *and* the record present
/// right after it. A commit where the record ends absent (a session of the
/// set deleted it while another session wrote another path) is skipped.
pub fn first_write_after_not_in(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    after: u64,
    set: &BTreeSet<Hash>,
) -> Result<Option<Adoption>> {
    let mut writes = writes_under(r, &record_prefix(table, id))?;
    writes.retain(|w| w.seq > after && !set.contains(&w.session));
    writes.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.path.cmp(&b.path)));
    let mut seen = BTreeSet::new();
    for w in writes {
        if !seen.insert(w.seq) {
            continue;
        }
        match version_at(r, table, id, w.seq)? {
            Some(v) if v.seq == w.seq => {
                if let Some(version) = v.version {
                    return Ok(Some(Adoption { write: w, version }));
                }
            }
            _ => return Err(corrupt("a field write has no history entry in its commit")),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_key_rejects_times_below_one() {
        assert!(time_key(0).is_err());
        assert!(time_key(-5).is_err());
        assert_eq!(time_key(1).ok(), Some(inv(1)));
    }

    #[test]
    fn stored_sequence_zero_is_corrupt() {
        assert_eq!(decode_seq_value(0, &[0; 40]).map_err(|e| e.code()), Err("Corrupt"));
        let mut v = vec![0u8];
        v.extend_from_slice(&[1; 32]);
        assert_eq!(decode_version(0, &v).map_err(|e| e.code()), Err("Corrupt"));
        assert!(decode_version(1, &v).is_ok());
    }
}
