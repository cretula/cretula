// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Text dump of a snapshot into the managed file table, and the
//! strict loader that reads a dump directory back into records.
//!
//! # Managed paths
//!
//! The `db/` directory belongs to the engine. Only three shapes are
//! managed:
//!
//! ```text
//! db/<table>.vtx                    header scope `_`
//! db/<table>/<scope>.vtx
//! db/<table>/<scope>/<file>.vtx
//! ```
//!
//! Every segment is 1 to [`MAX_SEGMENT_LEN`] bytes of `[a-z0-9_-]` and `.`
//! (not first, not last), and its part before the first `.` is not a
//! Windows reserved device name. The whole relative path is at most
//! [`MAX_PATH_LEN`] bytes. Lower case only, so two managed paths never
//! collide on a case-insensitive file system, and no segment is `..`.
//! `trust/anchor.vtx` is not under `db/` and is never written here.
//!
//! # Where a record goes
//!
//! | Table | Path |
//! |---|---|
//! | `_actors`, `_policy`, `_schema`, `_guard`, `_canary` | `db/<table>.vtx` |
//! | `_sessions` | `db/_sessions/<UTC yyyy-mm of started_ms>/<id[..12]>.vtx` |
//! | `_grants`, `_reverts`, `_suspends`, `_reports`, `_adopts`, `_batches`, `_seals` | `db/<table>/<id[..2]>/<id[..12]>.vtx` |
//! | `_claims` | `db/_claims/<session[..2]>/<session[..12]>.vtx` (the claim's `session` field) |
//! | any other table | its [`Partition`] from the [`Layout`] |
//!
//! The file name is a bucket, not a unique key: records that share it are
//! written in one file in id byte order. System record ids are 64
//! lower-case hex digits. A masked version has no values, so its scope
//! and `_origin` (or a claim's session) cannot be computed;
//! [`DumpOptions::masked_path`] supplies the path recorded when it was
//! masked (the replay state's candidate tree). The tables whose scope
//! comes from the id need no such path.
//!
//! # Dump
//!
//! [`plan`] computes every file in memory first. A record whose path breaks
//! the grammar, a masked version with no known path, a duplicate
//! `(table, id)`, or a file over [`MAX_FILE_BYTES`] ([`Error::Limit`],
//! symmetric with the parser's input limit) fails before any byte is
//! written. A version the caller holds as purged ([`DumpOptions::held`]) is
//! written as a `masked` block.
//!
//! [`write_dir`] then compares file by file and writes only the files whose
//! bytes differ: a temporary file in the same directory, synced, then
//! renamed. It deletes only managed files that parse strictly, whose header
//! matches their path, and that are not in the plan, and it removes the
//! directories that become empty. A managed path that does not parse, or
//! any symbolic link under the dump root, fails the dump before it writes;
//! a file under `db/` outside the grammar is left alone and reported. The
//! plan digest is
//!
//! ```text
//! SHA256("cretula/v1/dump-plan\0" || for each path ascending: len(path) || path || SHA256(file))
//! ```
//!
//! With the `store` feature, [`dump_store`] records `dumped = (head commit,
//! plan digest)` in the local state only after every file has landed. When
//! the store has a marker and the managed files on disk match neither it,
//! nor the new plan, nor (file by file) a mix of the marked plan and the
//! new plan left by an interrupted run, the dump is [`Error::Stale`]: the
//! dump directory was edited after the last dump. A failed dump is rerun
//! as is and writes the same bytes. Files are formatted, compared, and
//! written on up to eight scoped threads; each file is independent, so
//! the bytes do not depend on the thread count.
//!
//! # Strict load
//!
//! [`classify`] checks one file: managed path, size, strict canonical parse
//! ([`vtx::parse`]), header `table`/`scope` equal to the path, no id twice,
//! and every live system record decoding with its id equal to its content
//! id. It does not look at the partition settings: a record in a file
//! other than the one its partition names is a warning ([`load_dir`] with a
//! [`Layout`]), not an error, and the next dump moves it. [`load_dir`]
//! reads a whole dump directory into a [`Snapshot`].
//!
//! [`frozen::build::DumpSource`](crate::build::DumpSource) differs on
//! purpose: it parses loosely ([`vtx::parse_loose`]), ignores paths, and
//! fails on any duplicate id. A [`Snapshot`] keeps the record of the first
//! path in byte order and reports the other candidates, and it is a
//! [`RecordSource`](crate::build::RecordSource) whose partition is the
//! header scope, like `DumpSource`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::{Sha256, sha256};
use crate::record::{Masked, Record};
use crate::varint;
use crate::vtx;

/// Directory of the managed files, relative to the dump root.
pub const DB_DIR: &str = "db";
/// Path of the trust anchor chain, relative to the dump root. Not under
/// `db/`, never part of a root, never written by [`write_dir`].
pub const TRUST_ANCHOR: &str = "trust/anchor.vtx";
/// Longest path segment, in bytes.
pub const MAX_SEGMENT_LEN: usize = 100;
/// Longest relative path, in bytes.
pub const MAX_PATH_LEN: usize = 380;
/// Largest dump file, in bytes; equal to the parser's input limit.
pub const MAX_FILE_BYTES: usize = vtx::MAX_INPUT_BYTES;
/// Domain of the plan digest.
pub const DOMAIN_DUMP_PLAN: &[u8] = b"cretula/v1/dump-plan\0";
/// Header scope of the one-file tables.
pub const SINGLE_SCOPE: &str = "_";
/// Settings tables: one file each, `db/<table>.vtx`.
pub const CONFIG_TABLES: [&str; 5] = ["_actors", "_policy", "_schema", "_guard", "_canary"];
/// Table of session headers; scope is the UTC month of `started_ms`.
pub const SESSIONS_TABLE: &str = crate::commit::SESSIONS_TABLE;
/// Field the session scope is taken from.
pub const STARTED_FIELD: &str = "started_ms";
/// Field the origin file name is taken from.
pub const ORIGIN_FIELD: &str = "_origin";
/// Field of a claim whose first hex digits name its scope and file.
pub const CLAIM_SESSION_FIELD: &str = "session";

const SUFFIX: &str = ".vtx";
const TMP_SUFFIX: &str = ".dump-tmp";
const MAX_LISTED: usize = 20;

// ---------------------------------------------------------------- paths

fn is_reserved(stem: &str) -> bool {
    match stem.as_bytes() {
        b"con" | b"nul" | b"aux" | b"prn" => true,
        [b'c', b'o', b'm', d] | [b'l', b'p', b't', d] => (b'1'..=b'9').contains(d),
        _ => false,
    }
}

/// Whether `s` is a managed path segment.
#[must_use]
pub fn is_segment(s: &str) -> bool {
    let b = s.as_bytes();
    let (Some(first), Some(last)) = (b.first(), b.last()) else {
        return false;
    };
    if b.len() > MAX_SEGMENT_LEN || *first == b'.' || *last == b'.' {
        return false;
    }
    if !b.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.')) {
        return false;
    }
    !is_reserved(s.split('.').next().unwrap_or(s))
}

/// Shape of a managed path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shape {
    /// `db/<table>.vtx`, header scope `_`.
    Table,
    /// `db/<table>/<scope>.vtx`.
    Scope(String),
    /// `db/<table>/<scope>/<file>.vtx`.
    ScopeFile(String, String),
}

/// A managed path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManagedPath {
    /// Table segment; the header's `table`.
    pub table: String,
    /// Where under the table directory.
    pub shape: Shape,
}

impl ManagedPath {
    /// The header scope this path requires.
    #[must_use]
    pub fn scope(&self) -> &str {
        match &self.shape {
            Shape::Table => SINGLE_SCOPE,
            Shape::Scope(s) | Shape::ScopeFile(s, _) => s,
        }
    }

    /// The relative path, `/`-separated.
    #[must_use]
    pub fn render(&self) -> String {
        match &self.shape {
            Shape::Table => format!("{DB_DIR}/{}{SUFFIX}", self.table),
            Shape::Scope(s) => format!("{DB_DIR}/{}/{s}{SUFFIX}", self.table),
            Shape::ScopeFile(s, f) => format!("{DB_DIR}/{}/{s}/{f}{SUFFIX}", self.table),
        }
    }

    fn checked(self) -> Result<ManagedPath> {
        let text = self.render();
        if parse_path(&text).as_ref() != Some(&self) {
            return Err(Error::invalid(&format!("path {text:?} breaks the managed path grammar")));
        }
        Ok(self)
    }
}

/// Parses a relative `/`-separated path. `None` when it is not managed.
#[must_use]
pub fn parse_path(rel: &str) -> Option<ManagedPath> {
    if rel.len() > MAX_PATH_LEN {
        return None;
    }
    let rest = rel.strip_prefix(DB_DIR)?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').collect();
    let last = *parts.last()?;
    if !is_segment(last) {
        return None;
    }
    let stem = last.strip_suffix(SUFFIX)?;
    if !parts.iter().take(parts.len() - 1).all(|p| is_segment(p)) || !is_segment(stem) {
        return None;
    }
    let shape = match parts.as_slice() {
        [_] => Shape::Table,
        [_, _] => Shape::Scope(stem.to_owned()),
        [_, s, _] => Shape::ScopeFile((*s).to_owned(), stem.to_owned()),
        _ => return None,
    };
    let table = match parts.as_slice() {
        [_] => stem,
        [t, ..] => *t,
        [] => return None,
    };
    Some(ManagedPath {
        table: table.to_owned(),
        shape,
    })
}

// ---------------------------------------------------------------- layout

/// How a user table is split into files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Partition {
    /// One file, `db/<table>.vtx`.
    Single,
    /// `db/<table>/<scope>.vtx`; scope is the str value of `field`.
    ByScope {
        /// Field holding the scope.
        field: String,
    },
    /// `db/<table>/<scope>/<origin>.vtx`; origin is the 12-hex `_origin`.
    ByScopeAndOrigin {
        /// Field holding the scope.
        field: String,
    },
}

/// Partition settings of the user tables. The settings and system tables
/// (including `_claims`, `_batches`, `_seals`) have fixed paths and ignore
/// this.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    tables: BTreeMap<String, Partition>,
    default: Option<Partition>,
}

impl Layout {
    /// No table configured and no default: every user table is
    /// [`Error::Invalid`] until set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Partition of tables not set explicitly.
    #[must_use]
    pub fn with_default(mut self, p: Partition) -> Self {
        self.default = Some(p);
        self
    }

    /// Sets the partition of `table`.
    #[must_use]
    pub fn with(mut self, table: &str, p: Partition) -> Self {
        self.tables.insert(table.to_owned(), p);
        self
    }

    /// The partition `table` uses.
    #[must_use]
    pub fn partition(&self, table: &str) -> Option<&Partition> {
        self.tables.get(table).or(self.default.as_ref())
    }

    /// Where the full record `rec` belongs.
    pub fn path_of(&self, rec: &Record) -> Result<ManagedPath> {
        if let Some(p) = fixed_path(&rec.table, &rec.id, Some(rec))? {
            return Ok(p);
        }
        let shape = match self.partition(&rec.table) {
            None => return Err(Error::invalid("table has no partition setting")),
            Some(Partition::Single) => Shape::Table,
            Some(Partition::ByScope { field }) => Shape::Scope(str_field(rec, field)?),
            Some(Partition::ByScopeAndOrigin { field }) => {
                let origin = str_field(rec, ORIGIN_FIELD)?;
                if !is_hex(&origin, 12) {
                    return Err(Error::invalid("_origin must be 12 lower-case hex digits"));
                }
                Shape::ScopeFile(str_field(rec, field)?, origin)
            }
        };
        ManagedPath {
            table: rec.table.clone(),
            shape,
        }
        .checked()
    }
}

fn str_field(rec: &Record, name: &str) -> Result<String> {
    match rec.field(name) {
        Some(Value::Str(s)) => Ok(s.clone()),
        Some(_) => Err(Error::invalid(&format!("partition field {name:?} is not a str"))),
        None => Err(Error::invalid(&format!("partition field {name:?} is missing"))),
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Path of the tables whose path the engine fixes; `None` for tables the
/// layout decides. `rec` is `None` for a masked version, whose
/// `_sessions` path cannot be computed (an error).
fn fixed_path(table: &str, id: &str, rec: Option<&Record>) -> Result<Option<ManagedPath>> {
    if CONFIG_TABLES.contains(&table) {
        return ManagedPath {
            table: table.to_owned(),
            shape: Shape::Table,
        }
        .checked()
        .map(Some);
    }
    use crate::systables::{ScopeRule, id_scope, scope_rule};
    let Some(rule) = scope_rule(table) else {
        return Ok(None);
    };
    if !is_hex(id, 64) {
        return Err(Error::invalid("system record id must be 64 lower-case hex digits"));
    }
    let mut file = id.get(..12).unwrap_or(id).to_owned();
    let scope = if rule == ScopeRule::Session {
        // A masked claim has no session value: its recorded path decides.
        let Some(rec) = rec else {
            return Ok(None);
        };
        let session = match rec.field(CLAIM_SESSION_FIELD) {
            Some(v) => crate::systables::hash_of(v, CLAIM_SESSION_FIELD)?,
            None => return Err(Error::invalid("claim has no session")),
        };
        let (scope, bucket) = crate::systables::session_bucket(&session);
        file = bucket;
        scope
    } else if table == SESSIONS_TABLE {
        let Some(rec) = rec else {
            return Err(Error::invalid("masked session header has no recorded path"));
        };
        match rec.field(STARTED_FIELD) {
            Some(Value::Int(ms)) if *ms >= 1 => year_month(*ms),
            _ => return Err(Error::invalid("session header has no started_ms of at least 1")),
        }
    } else {
        id_scope(table, id)?
    };
    ManagedPath {
        table: table.to_owned(),
        shape: Shape::ScopeFile(scope, file),
    }
    .checked()
    .map(Some)
}

/// `yyyy-mm` of a UTC time in milliseconds.
#[must_use]
pub fn year_month(ms: i64) -> String {
    crate::systables::month_scope(ms)
}

// ---------------------------------------------------------------- plan

/// One record version of a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Full version with values.
    Full(Record),
    /// Masked version.
    Masked(Masked),
}

/// A record version and its record hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Record hash (equal for both forms).
    pub hash: Hash,
    /// The version.
    pub body: Body,
}

impl Item {
    /// A full version; computes its hash.
    pub fn full(rec: Record) -> Result<Item> {
        Ok(Item {
            hash: rec.hash()?,
            body: Body::Full(rec),
        })
    }

    /// A masked version.
    #[must_use]
    pub fn masked(m: Masked) -> Item {
        Item {
            hash: m.hash(),
            body: Body::Masked(m),
        }
    }

    /// Table name.
    #[must_use]
    pub fn table(&self) -> &str {
        match &self.body {
            Body::Full(r) => &r.table,
            Body::Masked(m) => &m.table,
        }
    }

    /// Record id.
    #[must_use]
    pub fn id(&self) -> &str {
        match &self.body {
            Body::Full(r) => &r.id,
            Body::Masked(m) => &m.id,
        }
    }
}

/// Presentation choices of one dump.
#[derive(Clone, Copy)]
pub struct DumpOptions<'a> {
    /// Partition settings.
    pub layout: &'a Layout,
    /// Versions to write as `masked` blocks although the store holds them
    /// in full (such as unfinalized purge testimony).
    pub held: Option<&'a dyn Fn(&Hash) -> bool>,
    /// Recorded path of a masked version whose path depends on values:
    /// `(table, id)` to a relative path.
    pub masked_path: Option<&'a MaskedPaths<'a>>,
}

/// Lookup of the recorded path of a masked version: `(table, id)` to a
/// relative path.
pub type MaskedPaths<'a> = dyn Fn(&str, &str) -> Option<String> + 'a;

/// Rebuilds the plan of the last completed dump, or `None` when it cannot.
pub type PreviousPlan<'a> = dyn Fn() -> Result<Option<Plan>> + 'a;

impl<'a> DumpOptions<'a> {
    /// Only a layout: nothing held, no recorded masked paths.
    #[must_use]
    pub fn new(layout: &'a Layout) -> Self {
        Self {
            layout,
            held: None,
            masked_path: None,
        }
    }
}

/// Every file of one dump, in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    files: BTreeMap<String, (Hash, Vec<u8>)>,
    digest: Hash,
}

impl Plan {
    /// Relative path to file bytes, paths ascending.
    pub fn files(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.files.iter().map(|(p, (_, b))| (p.as_str(), b.as_slice()))
    }

    /// Bytes of one file.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(|(_, b)| b.as_slice())
    }

    /// Number of files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether there are no files.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The plan digest.
    #[must_use]
    pub fn digest(&self) -> Hash {
        self.digest
    }

    fn file_hash(&self, path: &str) -> Option<Hash> {
        self.files.get(path).map(|(h, _)| *h)
    }
}

/// Plan digest of `(path, SHA256(file))` pairs in ascending path order.
#[must_use]
pub fn plan_digest<'p>(files: impl Iterator<Item = (&'p str, Hash)>) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN_DUMP_PLAN);
    let mut len = Vec::with_capacity(2);
    for (path, file) in files {
        len.clear();
        varint::encode_u64(path.len() as u64, &mut len);
        h.update(&len);
        h.update(path.as_bytes());
        h.update(&file.0);
    }
    Hash(h.finalize())
}

fn listed(what: &str, problems: &[String]) -> Error {
    let mut text = format!("{what}: {} problem(s)", problems.len());
    for p in problems.iter().take(MAX_LISTED) {
        text.push_str("; ");
        text.push_str(p);
    }
    if problems.len() > MAX_LISTED {
        text.push_str("; ...");
    }
    Error::Invalid { what: text }
}

fn masked_block(id: String, hash: &Hash, fields: Vec<(String, Hash)>) -> vtx::Record {
    vtx::Record::Masked {
        id,
        record_hash: hash.to_hex(),
        leaves: fields
            .into_iter()
            .map(|(name, c)| vtx::Leaf { name, hash: c.to_hex() })
            .collect(),
    }
}

/// Computes every file of a dump of `items`.
///
/// # Errors
///
/// [`Error::Invalid`] listing the records whose path cannot be made or that
/// appear twice, or a file `vtx::write` rejects; [`Error::Limit`] when a
/// file is over [`MAX_FILE_BYTES`]. Nothing is written either way.
pub fn plan(items: Vec<Item>, opts: &DumpOptions<'_>) -> Result<Plan> {
    let mut groups: BTreeMap<String, (ManagedPath, Vec<vtx::Record>)> = BTreeMap::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut problems = Vec::new();
    for item in items {
        let key = (item.table().to_owned(), item.id().to_owned());
        if !seen.insert(key.clone()) {
            problems.push(format!("{} {}: appears twice", key.0, key.1));
            continue;
        }
        let path = match &item.body {
            Body::Full(rec) => opts.layout.path_of(rec),
            Body::Masked(m) => masked_path_of(m, opts),
        };
        let path = match path {
            Ok(p) => p,
            Err(e) => {
                problems.push(format!("{} {}: {e}", key.0, key.1));
                continue;
            }
        };
        let held = opts.held.is_some_and(|f| f(&item.hash));
        let rec = match item.body {
            Body::Full(rec) if held => {
                let m = rec.mask()?;
                masked_block(m.id, &item.hash, m.fields)
            }
            Body::Full(rec) => vtx::Record::Live {
                id: rec.id,
                fields: rec.fields,
            },
            Body::Masked(m) => masked_block(m.id, &item.hash, m.fields),
        };
        groups
            .entry(path.render())
            .or_insert_with(|| (path, Vec::new()))
            .1
            .push(rec);
    }
    if !problems.is_empty() {
        return Err(listed("dump plan", &problems));
    }
    let groups: Vec<(String, vtx::Dump)> = groups
        .into_iter()
        .map(|(rel, (path, records))| {
            let scope = path.scope().to_owned();
            let dump = vtx::Dump {
                table: path.table,
                scope,
                records,
            };
            (rel, dump)
        })
        .collect();
    let written = par_map(&groups, |(rel, dump)| -> Result<(Hash, Vec<u8>)> {
        let text = vtx::write(dump).map_err(|e| Error::invalid(&format!("{rel}: {e}")))?;
        if text.len() > MAX_FILE_BYTES {
            return Err(Error::Limit {
                what: "dump file size",
                max: MAX_FILE_BYTES as u64,
            });
        }
        let bytes = text.into_bytes();
        Ok((Hash(sha256(&bytes)), bytes))
    });
    let mut files = BTreeMap::new();
    for ((rel, _), got) in groups.into_iter().zip(written) {
        files.insert(rel, got?);
    }
    let digest = plan_digest(files.iter().map(|(p, (h, _))| (p.as_str(), *h)));
    Ok(Plan { files, digest })
}

/// Most worker threads one dump uses.
const MAX_WORKERS: usize = 8;

/// `f` over `items` on up to [`MAX_WORKERS`] scoped threads; results in
/// input order. Files are independent, so the result does not depend on
/// the number of threads.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(items.len());
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let mut out: Vec<(usize, R)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else {
                            return mine;
                        };
                        mine.push((i, f(item)));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    out.sort_unstable_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

fn masked_path_of(m: &Masked, opts: &DumpOptions<'_>) -> Result<ManagedPath> {
    if m.table != SESSIONS_TABLE
        && let Some(p) = fixed_path(&m.table, &m.id, None)?
    {
        return Ok(p);
    }
    let recorded = opts.masked_path.and_then(|f| f(&m.table, &m.id));
    let Some(text) = recorded else {
        return Err(Error::invalid("masked version has no recorded path"));
    };
    match parse_path(&text) {
        Some(p) if p.table == m.table => Ok(p),
        _ => Err(Error::invalid("recorded path of a masked version is not a managed path of its table")),
    }
}

// ---------------------------------------------------------------- strict load

/// Why one file is not usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadReason {
    /// The path is not a managed path.
    Path,
    /// Larger than [`MAX_FILE_BYTES`].
    TooLarge,
    /// Not a regular file (Git mode other than `100644`/`100755`, or a
    /// symbolic link).
    Mode,
    /// The object is not a blob.
    NotBlob,
    /// Not canonical dump text.
    Syntax {
        /// 1-based line.
        line: u32,
        /// What is wrong.
        message: String,
    },
    /// Header `table`/`scope` differ from the path.
    Header,
    /// One id twice in the file.
    DuplicateId,
    /// A live system record that does not decode or whose id is not its
    /// content id.
    SystemRecord {
        /// Record id.
        id: String,
        /// What is wrong.
        message: String,
    },
    /// A record claiming the reserved `unattributed` actor that is not the
    /// synthetic header the engine rebuilds.
    ForgedHeader {
        /// Record id.
        id: String,
    },
}

impl BadReason {
    /// Short stable reason code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::TooLarge => "too-large",
            Self::Mode => "mode",
            Self::NotBlob => "not-blob",
            Self::Syntax { .. } => "syntax",
            Self::Header => "header",
            Self::DuplicateId => "duplicate-id",
            Self::SystemRecord { .. } => "system-record",
            Self::ForgedHeader { .. } => "forged-header",
        }
    }
}

/// A usable file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFile {
    /// Its managed path.
    pub path: ManagedPath,
    /// Its records.
    pub dump: vtx::Dump,
}

/// Checks one file by the strict rules (module docs). Paths outside the
/// grammar are rejected before the bytes are looked at.
///
/// # Errors
///
/// The reason the file is not usable.
pub fn classify(rel: &str, bytes: &[u8]) -> std::result::Result<ParsedFile, BadReason> {
    let path = parse_path(rel).ok_or(BadReason::Path)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(BadReason::TooLarge);
    }
    let dump = match vtx::parse_bytes(bytes) {
        Ok(d) => d,
        Err(e) => {
            let dup = e.message == "duplicate record id"
                || vtx::parse_loose_bytes(bytes).is_ok_and(|d| has_duplicate(&d));
            return Err(if dup {
                BadReason::DuplicateId
            } else {
                BadReason::Syntax {
                    line: e.line,
                    message: e.message,
                }
            });
        }
    };
    if dump.table != path.table || dump.scope != path.scope() {
        return Err(BadReason::Header);
    }
    if has_duplicate(&dump) {
        return Err(BadReason::DuplicateId);
    }
    // Grading reads exactly one policy row: the policy lives in
    // `db/_policy.vtx` alone, with one record at most, so no second row can
    // make the whole store's policy invalid.
    if dump.table == crate::grade::POLICY_TABLE {
        if path.shape != Shape::Table {
            return Err(BadReason::SystemRecord {
                id: dump.records.first().map(|r| r.id().to_owned()).unwrap_or_default(),
                message: "the policy lives in db/_policy.vtx only".to_owned(),
            });
        }
        if let Some(extra) = dump.records.get(1) {
            return Err(BadReason::SystemRecord {
                id: extra.id().to_owned(),
                message: "a second policy row".to_owned(),
            });
        }
    }
    for rec in &dump.records {
        if let Some(full) = rec.to_record(&dump.table)
            && let Err(message) = check_system(&full)
        {
            let forged = full.table == SESSIONS_TABLE
                && matches!(full.field("actor"), Some(Value::Str(a)) if a == crate::session::UNATTRIBUTED_ACTOR);
            return Err(if forged {
                BadReason::ForgedHeader { id: full.id }
            } else {
                BadReason::SystemRecord { id: full.id, message }
            });
        }
    }
    Ok(ParsedFile { path, dump })
}

fn has_duplicate(d: &vtx::Dump) -> bool {
    let mut ids: Vec<&str> = d.records.iter().map(vtx::Record::id).collect();
    ids.sort_unstable();
    ids.windows(2).any(|w| w.first() == w.get(1))
}

fn check_system(rec: &Record) -> std::result::Result<(), String> {
    use crate::evidence::{Batch, Seal, SignedClaim};
    use crate::session::Session;
    use crate::systables::{self, Adopt, Revert, SignedGrant, Suspension, SystemRecord};
    let got = match rec.table.as_str() {
        SESSIONS_TABLE => Session::from_record(rec).map(|_| ()),
        systables::ADOPTS_TABLE => Adopt::from_record(rec).map(|_| ()),
        systables::REVERTS_TABLE => Revert::from_record(rec).map(|_| ()),
        systables::SUSPENDS_TABLE => Suspension::from_record(rec).map(|_| ()),
        systables::GRANTS_TABLE => SignedGrant::from_record(rec).map(|_| ()),
        systables::REPORTS_TABLE => systables::Report::from_record(rec).map(|_| ()),
        systables::CLAIMS_TABLE => SignedClaim::from_record(rec).map(|_| ()),
        systables::BATCHES_TABLE => Batch::from_record(rec).map(|_| ()),
        systables::SEALS_TABLE => Seal::from_record(rec).map(|_| ()),
        // Validate the trust and rule rows that grading reads: an invalid
        // row would leave the store without a usable trust view or policy.
        crate::grade::ACTORS_TABLE => return crate::grade::check_actor_record(rec),
        crate::grade::POLICY_TABLE => return crate::grade::check_policy_record(rec),
        _ => Ok(()),
    };
    got.map_err(|e| e.to_string())
}

/// One record of a loaded dump directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// Relative path of the file it came from.
    pub path: String,
    /// Header scope of that file.
    pub scope: String,
    /// The record as written.
    pub record: vtx::Record,
}

/// A file that was not usable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadFile {
    /// Relative path.
    pub path: String,
    /// Why.
    pub reason: BadReason,
}

/// The same `(table, id)` in more than one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duplicate {
    /// Table.
    pub table: String,
    /// Id.
    pub id: String,
    /// Every path holding it, ascending; the first one wins.
    pub paths: Vec<String>,
}

/// Records of a dump directory read by the strict rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// `(table, id)` to the record of the first path in byte order.
    pub records: BTreeMap<(String, String), Loaded>,
    /// Files that were not usable; their records are not in `records`.
    pub bad: Vec<BadFile>,
    /// Ids found in more than one file.
    pub duplicates: Vec<Duplicate>,
    /// Paths under `db/` outside the grammar, and records in a file other
    /// than the one their partition names.
    pub warnings: Vec<String>,
}

impl Snapshot {
    /// [`Error::Invalid`] listing every bad file and duplicate, if any.
    pub fn check_strict(&self) -> Result<()> {
        let mut problems: Vec<String> = self
            .bad
            .iter()
            .map(|b| format!("{}: {}", b.path, b.reason.code()))
            .collect();
        problems.extend(
            self.duplicates
                .iter()
                .map(|d| format!("{} {}: in {}", d.table, d.id, d.paths.join(", "))),
        );
        if problems.is_empty() {
            Ok(())
        } else {
            Err(listed("dump directory", &problems))
        }
    }

    /// The winning records as dump items, `(table, id)` ascending.
    pub fn items(&self) -> Result<Vec<Item>> {
        let mut out = Vec::with_capacity(self.records.len());
        for ((table, _), l) in &self.records {
            out.push(match &l.record {
                vtx::Record::Live { id, fields } => Item::full(Record {
                    table: table.clone(),
                    id: id.clone(),
                    fields: fields.clone(),
                })?,
                vtx::Record::Masked { id, leaves, .. } => {
                    let mut fields = Vec::with_capacity(leaves.len());
                    for leaf in leaves {
                        fields.push((leaf.name.clone(), hash_from_hex(&leaf.hash)?));
                    }
                    Item::masked(Masked {
                        table: table.clone(),
                        id: id.clone(),
                        fields,
                    })
                }
            });
        }
        Ok(out)
    }

    fn add_file(&mut self, rel: &str, bytes: &[u8], layout: Option<&Layout>, cands: &mut BTreeMap<(String, String), Vec<String>>) {
        let parsed = match classify(rel, bytes) {
            Ok(p) => p,
            Err(reason) => {
                self.bad.push(BadFile {
                    path: rel.to_owned(),
                    reason,
                });
                return;
            }
        };
        let table = parsed.dump.table;
        let scope = parsed.dump.scope;
        for record in parsed.dump.records {
            let key = (table.clone(), record.id().to_owned());
            if let Some(layout) = layout
                && let Some(full) = record.to_record(&table)
                && layout.path_of(&full).is_ok_and(|p| p.render() != rel)
            {
                self.warnings.push(format!("{} {}: not in its partition's file", key.0, key.1));
            }
            let paths = cands.entry(key.clone()).or_default();
            paths.push(rel.to_owned());
            if paths.len() == 1 {
                self.records.insert(
                    key,
                    Loaded {
                        path: rel.to_owned(),
                        scope: scope.clone(),
                        record,
                    },
                );
            }
        }
    }
}

fn hash_from_hex(s: &str) -> Result<Hash> {
    if !is_hex(s, 64) {
        return Err(Error::invalid("hash must be 64 lower-case hex digits"));
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).map_err(|_| Error::invalid("hash is not hex"))?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| Error::invalid("hash is not hex"))?;
        if let Some(slot) = out.get_mut(i) {
            *slot = byte;
        }
    }
    Ok(Hash(out))
}

#[cfg(feature = "build")]
impl crate::build::RecordSource for Snapshot {
    fn table_names(&self) -> Vec<String> {
        let names: BTreeSet<&String> = self.records.keys().map(|(t, _)| t).collect();
        names.into_iter().cloned().collect()
    }

    fn records_of(&self, table: &str) -> Result<Vec<(String, vtx::Record)>> {
        Ok(self
            .records
            .iter()
            .filter(|((t, _), _)| t == table)
            .map(|(_, l)| (l.scope.clone(), l.record.clone()))
            .collect())
    }
}

/// Reads the dump directory at `root` (its `db/` subdirectory) by the
/// strict rules. Candidates are taken in ascending path order. With a
/// `layout`, records outside their partition's file are warnings.
///
/// # Errors
///
/// [`Error::Invalid`] for a symbolic link anywhere under `db/` or a root
/// that is not a directory; [`Error::Io`] when reading fails.
pub fn load_dir(root: &Path, layout: Option<&Layout>) -> Result<Snapshot> {
    let scan = scan_db(root)?;
    let mut snap = Snapshot {
        warnings: scan.foreign,
        ..Snapshot::default()
    };
    let mut cands = BTreeMap::new();
    for (rel, meta_len) in &scan.managed {
        if *meta_len > MAX_FILE_BYTES as u64 {
            snap.bad.push(BadFile {
                path: rel.clone(),
                reason: BadReason::TooLarge,
            });
            continue;
        }
        let bytes = fs::read(root.join(rel))?;
        snap.add_file(rel, &bytes, layout, &mut cands);
    }
    for ((table, id), paths) in cands {
        if paths.len() > 1 {
            snap.duplicates.push(Duplicate { table, id, paths });
        }
    }
    Ok(snap)
}

// ---------------------------------------------------------------- directory

struct Scan {
    /// Managed paths (grammar only) and their lengths, ascending.
    managed: BTreeMap<String, u64>,
    /// Our own leftover temporary files.
    temps: Vec<String>,
    /// Paths outside the grammar.
    foreign: Vec<String>,
    /// Directories under `db/`, deepest last.
    dirs: Vec<String>,
}

fn check_dir(p: &Path, create: bool) -> Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(Error::invalid(&format!("{} is a symbolic link", p.display()))),
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(Error::invalid(&format!("{} is not a directory", p.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if create {
                fs::create_dir_all(p)?;
                return check_dir(p, false);
            }
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

fn scan_db(root: &Path) -> Result<Scan> {
    if !check_dir(root, false)? {
        return Err(Error::invalid(&format!("{} does not exist", root.display())));
    }
    let mut scan = Scan {
        managed: BTreeMap::new(),
        temps: Vec::new(),
        foreign: Vec::new(),
        dirs: Vec::new(),
    };
    if !check_dir(&root.join(DB_DIR), false)? {
        return Ok(scan);
    }
    let mut links = Vec::new();
    let mut stack = vec![DB_DIR.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(root.join(&dir))? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                scan.foreign.push(format!("{dir}/{}", entry.file_name().to_string_lossy()));
                continue;
            };
            let rel = format!("{dir}/{name}");
            if ty.is_symlink() {
                links.push(rel);
            } else if ty.is_dir() {
                scan.dirs.push(rel.clone());
                stack.push(rel);
            } else if name.starts_with('.') && name.ends_with(TMP_SUFFIX) {
                scan.temps.push(rel);
            } else if parse_path(&rel).is_some() {
                scan.managed.insert(rel, entry.metadata()?.len());
            } else {
                scan.foreign.push(rel);
            }
        }
    }
    if !links.is_empty() {
        links.sort();
        return Err(listed("symbolic links under the dump directory", &links));
    }
    scan.foreign.sort();
    scan.dirs.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
    Ok(scan)
}

/// What a dump changed on disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriteReport {
    /// Files written, ascending.
    pub written: Vec<String>,
    /// Managed files deleted, ascending.
    pub deleted: Vec<String>,
    /// Files already equal to the plan.
    pub unchanged: usize,
    /// Paths under `db/` outside the grammar, left alone.
    pub warnings: Vec<String>,
    /// The plan digest.
    pub digest: Hash,
}

/// What the store remembers about the last dump, and how to rebuild the
/// plan of that dump.
#[derive(Clone, Copy, Default)]
pub struct Guard<'a> {
    /// Plan digest of the last completed dump.
    pub marker: Option<Hash>,
    /// The plan of the last completed dump, rebuilt on demand; asked only
    /// when the files match neither the marker nor the new plan.
    pub previous: Option<&'a PreviousPlan<'a>>,
}

raw_pub! {
/// Writes `plan` under `root` (module docs). Creates `root/db` when
/// missing. Public with `raw` only.
///
/// # Errors
///
/// [`Error::Invalid`] for a symbolic link, a managed file that does not
/// parse or whose header differs from its path; [`Error::Stale`] when the
/// files changed since the dump `guard` remembers; [`Error::Io`] when
/// writing fails (rerun to finish).
pub fn write_dir(root: &Path, plan: &Plan, guard: Guard<'_>) -> Result<WriteReport> {
    let scan = scan_db(root)?;
    let mut disk: BTreeMap<String, Hash> = BTreeMap::new();
    let mut problems = Vec::new();
    let managed: Vec<(&String, u64)> = scan.managed.iter().map(|(r, l)| (r, *l)).collect();
    let read = par_map(&managed, |&(rel, len)| -> Result<std::result::Result<Hash, String>> {
        if len > MAX_FILE_BYTES as u64 {
            return Ok(Err(format!("{rel}: too-large")));
        }
        let bytes = fs::read(root.join(rel))?;
        let h = Hash(sha256(&bytes));
        if plan.file_hash(rel) != Some(h)
            && let Err(reason) = classify(rel, &bytes)
        {
            return Ok(Err(format!("{rel}: {}", reason.code())));
        }
        Ok(Ok(h))
    });
    for (&(rel, _), got) in managed.iter().zip(read) {
        match got? {
            Ok(h) => {
                disk.insert(rel.clone(), h);
            }
            Err(p) => problems.push(p),
        }
    }
    if !problems.is_empty() {
        return Err(listed("managed files that do not parse", &problems));
    }
    check_stale(&disk, plan, &guard)?;
    check_dir(&root.join(DB_DIR), true)?;
    let mut report = WriteReport {
        warnings: scan.foreign.clone(),
        digest: plan.digest,
        ..WriteReport::default()
    };
    let mut touched_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for tmp in &scan.temps {
        fs::remove_file(root.join(tmp))?;
    }
    let todo: Vec<(&String, &Vec<u8>)> = plan
        .files
        .iter()
        .filter(|(rel, (h, _))| disk.get(*rel) != Some(h))
        .map(|(rel, (_, bytes))| (rel, bytes))
        .collect();
    report.unchanged = plan.files.len() - todo.len();
    for (rel, _) in &todo {
        if let Some(parent) = root.join(rel).parent() {
            fs::create_dir_all(parent)?;
            touched_dirs.insert(parent.to_path_buf());
        }
    }
    for got in par_map(&todo, |(rel, bytes)| write_atomic(&root.join(rel), bytes)) {
        got?;
    }
    report.written = todo.iter().map(|(rel, _)| (*rel).clone()).collect();
    for rel in disk.keys() {
        if !plan.files.contains_key(rel) {
            let target = root.join(rel);
            fs::remove_file(&target)?;
            if let Some(parent) = target.parent() {
                touched_dirs.insert(parent.to_path_buf());
            }
            report.deleted.push(rel.clone());
        }
    }
    for dir in &scan.dirs {
        let managed_dir = dir
            .strip_prefix(DB_DIR)
            .and_then(|d| d.strip_prefix('/'))
            .is_some_and(|d| d.split('/').all(is_segment));
        if !managed_dir {
            continue;
        }
        let p = root.join(dir);
        if fs::read_dir(&p).is_ok_and(|mut it| it.next().is_none()) {
            fs::remove_dir(&p)?;
            if let Some(parent) = p.parent() {
                touched_dirs.insert(parent.to_path_buf());
            }
        }
    }
    for dir in &touched_dirs {
        sync_dir(dir)?;
    }
    Ok(report)
}
}

fn check_stale(disk: &BTreeMap<String, Hash>, plan: &Plan, guard: &Guard<'_>) -> Result<()> {
    let Some(marker) = guard.marker else {
        return Ok(());
    };
    let now = plan_digest(disk.iter().map(|(p, h)| (p.as_str(), *h)));
    if now == marker || now == plan.digest {
        return Ok(());
    }
    let Some(prev) = guard.previous else {
        return Err(Error::Stale);
    };
    let Some(prev) = prev()? else {
        return Err(Error::Stale);
    };
    if prev.digest != marker {
        return Err(Error::Stale);
    }
    // Every run writes before it deletes, so an interrupted run never
    // leaves an empty directory behind a non-empty dump: someone emptied
    // it, even when the two plans share no path.
    if disk.is_empty() && !prev.files.is_empty() {
        return Err(Error::Stale);
    }
    let paths: BTreeSet<&str> = disk
        .keys()
        .map(String::as_str)
        .chain(prev.files.keys().map(String::as_str))
        .chain(plan.files.keys().map(String::as_str))
        .collect();
    for p in paths {
        let have = disk.get(p).copied();
        if have != prev.file_hash(p) && have != plan.file_hash(p) {
            return Err(Error::Stale);
        }
    }
    Ok(())
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::invalid("dump path has no file name"))?;
    let tmp = target.with_file_name(format!(".{name}{TMP_SUFFIX}"));
    match fs::symlink_metadata(&tmp) {
        Ok(_) => fs::remove_file(&tmp)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, target)?;
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    match fs::File::open(dir) {
        Ok(f) => Ok(f.sync_all()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

// ---------------------------------------------------------------- store

#[cfg(feature = "store")]
pub use store_glue::{DUMP_UPPER, DUMP_UPPER_ID, DumpMarker, commit_items, dumped, snapshot_items};
#[cfg(feature = "store")]
raw_pub! {
    pub use store_glue::{dump_snapshot, dump_store, set_dumped};
}

#[cfg(feature = "store")]
mod store_glue {
    use std::ops::ControlFlow;
    use std::path::Path;

    use super::{Body, DumpOptions, Guard, Item, Plan, PreviousPlan, WriteReport, plan, write_dir};
    use crate::commit;
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing::StoreNodes;
    use crate::prolly;
    use crate::record::{Masked, Record};
    use crate::storage::{
        Backend, BackendRead, BackendTxn, ChangeSize, Durability, LocalChange, ObjKind, Repr, UpperKind, UpperTable,
        WriteClass,
    };

    /// Id of the authoritative upper table holding the dump marker.
    pub const DUMP_UPPER_ID: u16 = 0x0E5B;
    /// The marker table. [`crate::commit::engine_config`] registers it;
    /// a config built otherwise must add it for [`dump_store`].
    pub const DUMP_UPPER: UpperTable = UpperTable {
        id: DUMP_UPPER_ID,
        name: "dumped",
        kind: UpperKind::Authoritative,
    };
    const MARKER_KEY: &[u8] = b"dumped";

    /// The last completed dump: the head commit it showed and its plan
    /// digest. Identifiers only; the marker keeps no object alive.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DumpMarker {
        /// Head commit dumped ([`Hash::ZERO`] for an empty store).
        pub commit: Hash,
        /// Plan digest written.
        pub digest: Hash,
    }

    /// The dump marker, if any.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the stored value is not 64 bytes.
    pub fn dumped(r: &dyn BackendRead) -> Result<Option<DumpMarker>> {
        let Some(v) = r.local().upper.get(&(DUMP_UPPER_ID, MARKER_KEY.to_vec())) else {
            return Ok(None);
        };
        let (Some(a), Some(b)) = (v.get(..32), v.get(32..)) else {
            return Err(Error::Corrupt {
                page: None,
                what: "dump marker length",
            });
        };
        let (Ok(commit), Ok(digest)) = (<[u8; 32]>::try_from(a), <[u8; 32]>::try_from(b)) else {
            return Err(Error::Corrupt {
                page: None,
                what: "dump marker length",
            });
        };
        Ok(Some(DumpMarker {
            commit: Hash(commit),
            digest: Hash(digest),
        }))
    }

    /// Records `m` as the last completed dump. [`DUMP_UPPER`] must be
    /// registered ([`Error::Invalid`] otherwise).
    pub fn set_dumped(txn: &mut dyn BackendTxn, m: &DumpMarker) -> Result<()> {
        let mut value = Vec::with_capacity(64);
        value.extend_from_slice(&m.commit.0);
        value.extend_from_slice(&m.digest.0);
        txn.set_local(LocalChange::PutUpper {
            table: DUMP_UPPER_ID,
            key: MARKER_KEY.to_vec(),
            value,
        })
    }

    /// Every record version of the database root object `db_root`, by
    /// table and id. Masked versions come back masked.
    pub fn snapshot_items(r: &dyn BackendRead, db_root: &Hash) -> Result<Vec<Item>> {
        let db = commit::read_db(r, db_root)?;
        let nodes = StoreNodes(r);
        let mut out = Vec::new();
        for (table, root) in &db.tables {
            let mut failed = None;
            prolly::scan(&nodes, root, None, &mut |key, h| match read_item(r, table, key, h) {
                Ok(item) => {
                    out.push(item);
                    ControlFlow::Continue(())
                }
                Err(e) => {
                    failed = Some(e);
                    ControlFlow::Break(())
                }
            })?;
            if let Some(e) = failed {
                return Err(e);
            }
        }
        Ok(out)
    }

    fn read_item(r: &dyn BackendRead, table: &str, key: &[u8], h: &Hash) -> Result<Item> {
        let damaged = |what| Error::Corrupt { page: None, what };
        let obj = r.object(h)?.ok_or_else(|| damaged("record of a table tree is missing"))?;
        if obj.kind != ObjKind::RECORD {
            return Err(damaged("table tree leaf is not a record"));
        }
        let body = match obj.repr {
            Repr::Full => Body::Full(Record::decode(&obj.bytes)?),
            Repr::Masked => Body::Masked(Masked::decode(&obj.bytes)?),
        };
        let item = Item { hash: *h, body };
        if item.table() != table || item.id().as_bytes() != key {
            return Err(damaged("record is not under its table and id"));
        }
        Ok(item)
    }

    /// [`snapshot_items`] of a commit; nothing for [`Hash::ZERO`].
    pub fn commit_items(r: &dyn BackendRead, commit_hash: &Hash) -> Result<Vec<Item>> {
        if *commit_hash == Hash::ZERO {
            return Ok(Vec::new());
        }
        let c = commit::read_commit(r, commit_hash)?;
        snapshot_items(r, &c.db_root)
    }

    /// Dumps the head of `r` into `root` and returns what changed and the
    /// marker to record. Does not record it: [`dump_store`] does, or the
    /// caller with [`set_dumped`] after this returns.
    pub fn dump_snapshot(r: &dyn BackendRead, root: &Path, opts: &DumpOptions<'_>) -> Result<(WriteReport, DumpMarker)> {
        let head = r.head().commit;
        let marker = dumped(r)?;
        let new = plan(commit_items(r, &head)?, opts)?;
        let previous = |m: DumpMarker| -> Result<Option<Plan>> {
            match commit_items(r, &m.commit) {
                Ok(items) => Ok(plan(items, opts).ok()),
                Err(Error::NotFound) => Ok(None),
                Err(e) => Err(e),
            }
        };
        let rebuild = marker.map(|m| move || previous(m));
        let guard = Guard {
            marker: marker.map(|m| m.digest),
            previous: rebuild.as_ref().map(|f| f as &PreviousPlan<'_>),
        };
        let report = write_dir(root, &new, guard)?;
        Ok((
            report,
            DumpMarker {
                commit: head,
                digest: new.digest(),
            },
        ))
    }

    /// Dumps the head into `root`, then records the marker in one
    /// transaction. [`Error::Stale`] when the head moved meanwhile.
    ///
    /// Before any file is touched, a transaction that is never committed
    /// writes the marker table once, so a backend without
    /// [`DUMP_UPPER`] registered fails ([`Error::Invalid`]) with the dump
    /// directory as it was.
    pub fn dump_store(b: &mut dyn Backend, root: &Path, opts: &DumpOptions<'_>) -> Result<WriteReport> {
        let budget = b.estimate(&ChangeSize {
            local_changes: true,
            ..ChangeSize::default()
        })?;
        {
            let mut probe = b.begin(WriteClass::Normal, budget)?;
            let current = dumped(&*probe)?.unwrap_or(DumpMarker {
                commit: probe.head().commit,
                digest: Hash::ZERO,
            });
            set_dumped(&mut *probe, &current)?;
        }
        let (report, marker) = {
            let s = b.snapshot()?;
            dump_snapshot(&*s, root, opts)?
        };
        let mut txn = b.begin(WriteClass::Normal, budget)?;
        let head = txn.head();
        if head.commit != marker.commit {
            return Err(Error::Stale);
        }
        if dumped(&*txn)? == Some(marker) {
            return Ok(report);
        }
        set_dumped(&mut *txn, &marker)?;
        txn.commit(head, Durability::Full)?;
        Ok(report)
    }
}
