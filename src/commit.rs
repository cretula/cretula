// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Commits, attribution objects, database root objects, state
//! commitments, and named references (candidate format 1).
//!
//! # Commit object (`ObjKind::COMMIT`)
//!
//! ```text
//! 0x01
//! | len p | p x parent[32]
//! | db_root[32]
//! | len l | l x (level u8 | root[32])
//! | time_ms
//! | session[32]
//! | attribution: 0x00 | 0x01 hash[32]
//! | proposal:    0x00 | 0x01 hash[32]
//! | impact:      0x00 | 0x01 hash[32]
//! | git:         0x00 | 0x01 | id_len u8 | commit[id_len] | len g | g x parent[id_len]
//! ```
//!
//! `len` and `time_ms` are the shortest unsigned LEB128. The encoder and the
//! decoder check the same rules, so a commit has exactly one encoding:
//!
//! - At most [`MAX_PARENTS`] parents, none zero, none repeated. Order is
//!   content: the first parent is the main parent.
//! - `db_root` and every level root name a database root object; none is
//!   zero. Levels strictly ascend.
//! - `time_ms` is `1..=i64::MAX`.
//! - `session` is not zero; `attribution`, `proposal`, and `impact`, when
//!   present, are not zero.
//! - `git` records where a replayed commit came from: the Git object id
//!   (20 bytes for SHA-1 repositories, 32 for SHA-256) and the Git parents
//!   in their original order, at most [`MAX_GIT_PARENTS`]. Ids are not all
//!   zero. Git parents may repeat, as Git allows.
//! - The whole object is at most [`MAX_COMMIT_LEN`] bytes.
//!
//! A commit carries no free text. Messages, tool versions, and anything
//! that might have to be purged live in maskable records (session headers
//! in `_sessions`, impact reports in `_reports`).
//!
//! ```text
//! commit_hash = H("cretula/v1/commit\0" || commit bytes)
//! state_hash  = H("cretula/v1/state\0"  || db_root || len l || l x (level u8 | root[32]))
//! attrib_hash = H("cretula/v1/attrib\0" || attribution bytes)
//! ```
//!
//! The state commitment ([`State`]) is what a snapshot seal signs: it binds
//! the database root and which root is which grade level, and it does not
//! change when a Git history is rewritten (the commit hash does, through
//! `git`).
//!
//! # Identifiers and where they are found
//!
//! The walker follows parents, the database root, level roots, and the
//! attribution object. `session`, `proposal`, and `impact` are identifiers:
//!
//! - every session named by the commit or its attribution has a record in
//!   the commit's own database root, table [`SESSIONS_TABLE`], id = the 64
//!   lower-case hex digits of the session id, and that record is a valid
//!   session header (`crate::session`) or masked;
//! - an impact report has a record in [`REPORTS_TABLE`], id = its hex hash;
//! - a proposal file is external (the pull request in Git) and is not
//!   looked up.
//!
//! Those records are reached through the root, kept by rewrites, and can be
//! masked; [`verify_commit`] checks they exist.
//!
//! # Attribution object (kind [`ATTRIB_KIND_BYTE`])
//!
//! ```text
//! 0x01 | len n | n x (len table | table | len id | id | len field | field | session[32])
//! ```
//!
//! One entry per record (`field` empty) or top-level field whose session is
//! not the one it would otherwise get: a field entry overrides its record's
//! entry, a record entry overrides the commit's `session`. Entries strictly
//! ascend by `(table, id, field)` bytes; at least one entry (a commit
//! without exceptions has no attribution object); at most
//! [`MAX_ATTRIB_LEN`] bytes.
//!
//! # Database root object (kind 8)
//!
//! The bytes are exactly what [`crate::hashing::encode_db`] produces:
//! `len name | name | table_root[32]` for each non-empty table, names unique
//! and ascending, no table whose root is the empty tree. Its hash is
//! [`crate::hashing::db_root`]. Level roots use the same object.
//!
//! # Named references
//!
//! `main`, `proposal/<name>`, `local-archive/<name>`, and `tag/<name>`
//! ([`ref_kind`]). `<name>` is one or more `/`-separated segments of
//! `[A-Za-z0-9._-]`, none empty and none starting with `.`; the whole name is
//! at most [`MAX_REF_LEN`] bytes. References are local state, not content.

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::hashing;
use crate::prolly;
use crate::record;
use crate::varint;

/// Domain of [`commit_hash`].
pub const DOMAIN_COMMIT: &[u8] = b"cretula/v1/commit\0";
/// Domain of [`State::hash`].
pub const DOMAIN_STATE: &[u8] = b"cretula/v1/state\0";
/// Domain of [`attribution_hash`].
pub const DOMAIN_ATTRIB: &[u8] = b"cretula/v1/attrib\0";
/// First byte of a commit object and of an attribution object.
pub const FORMAT: u8 = 0x01;
/// Largest commit object, in bytes. Equal to the storage limit for commits.
pub const MAX_COMMIT_LEN: usize = 1 << 20;
/// Most parents of one commit.
pub const MAX_PARENTS: usize = 64;
/// Most Git parents recorded in one commit.
pub const MAX_GIT_PARENTS: usize = 4096;
/// Object kind byte of database root objects (`ObjKind::DB_ROOT`).
pub const DB_KIND: u8 = 8;
/// Object kind byte of attribution objects. Reserved by the engine.
pub const ATTRIB_KIND_BYTE: u8 = 9;
/// Largest database root object, in bytes.
pub const MAX_DB_LEN: usize = 1 << 20;
/// Largest attribution object, in bytes.
pub const MAX_ATTRIB_LEN: usize = 16 << 20;
/// Table of session headers.
pub const SESSIONS_TABLE: &str = "_sessions";
/// Table of impact reports.
pub const REPORTS_TABLE: &str = "_reports";
/// Most a replayed commit's time moves past the previous one.
pub const MAX_REPLAY_STEP_MS: i64 = 30 * 24 * 3600 * 1000;

/// The `main` reference.
pub const MAIN: &str = "main";
/// Prefix of proposal references.
pub const PROPOSAL_PREFIX: &str = "proposal/";
/// Prefix of archive references (equal to the storage layer's prefix).
pub const ARCHIVE_PREFIX: &str = "local-archive/";
/// Prefix of tag references.
pub const TAG_PREFIX: &str = "tag/";
/// Longest reference name, in bytes (equal to the storage layer's limit).
pub const MAX_REF_LEN: usize = 255;
/// Most archive names tried for one millisecond by [`archive_name`].
pub const MAX_ARCHIVE_SUFFIX: u32 = 1000;

fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

/// Where a replayed commit came from in Git.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitSource {
    /// Git object id of the commit: 20 or 32 bytes.
    pub commit: Vec<u8>,
    /// Git parents in their original order, same length as `commit`.
    pub parents: Vec<Vec<u8>>,
}

/// A commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    /// Parent commits; the first is the main parent.
    pub parents: Vec<Hash>,
    /// Database root.
    pub db_root: Hash,
    /// One database root per grade level, levels ascending.
    pub level_roots: Vec<(u8, Hash)>,
    /// Commit time in milliseconds since the Unix epoch, at least 1.
    pub time_ms: i64,
    /// Session the commit's changes belong to unless `attribution` says
    /// otherwise.
    pub session: Hash,
    /// Attribution object, when some changes belong to other sessions.
    pub attribution: Option<Hash>,
    /// Proposal file this commit merged, if any (external).
    pub proposal: Option<Hash>,
    /// Impact report seen when committing, if any.
    pub impact: Option<Hash>,
    /// Git origin of a replayed commit.
    pub git: Option<GitSource>,
}

impl Commit {
    /// Commit object bytes. A commit that breaks a rule is
    /// [`Error::Invalid`] or [`Error::Limit`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let time = u64::try_from(self.time_ms).map_err(|_| Error::invalid("commit time must be at least 1"))?;
        let mut out = vec![FORMAT];
        put_len(&mut out, self.parents.len());
        for p in &self.parents {
            out.extend_from_slice(&p.0);
        }
        out.extend_from_slice(&self.db_root.0);
        put_len(&mut out, self.level_roots.len());
        for (level, root) in &self.level_roots {
            out.push(*level);
            out.extend_from_slice(&root.0);
        }
        varint::encode_u64(time, &mut out);
        out.extend_from_slice(&self.session.0);
        put_opt(&mut out, self.attribution.as_ref());
        put_opt(&mut out, self.proposal.as_ref());
        put_opt(&mut out, self.impact.as_ref());
        match &self.git {
            None => out.push(0),
            Some(g) => {
                out.push(1);
                let id_len = u8::try_from(g.commit.len()).map_err(|_| Error::invalid("git id must be 20 or 32 bytes"))?;
                out.push(id_len);
                out.extend_from_slice(&g.commit);
                put_len(&mut out, g.parents.len());
                for p in &g.parents {
                    if p.len() != g.commit.len() {
                        return Err(Error::invalid("git parent id length differs from the commit id"));
                    }
                    out.extend_from_slice(p);
                }
            }
        }
        parse_commit(&out).map_err(|f| f.into_error(false))?;
        Ok(out)
    }

    /// Decodes and checks commit object bytes.
    pub fn decode(bytes: &[u8]) -> Result<Commit> {
        parse_commit(bytes).map_err(|f| f.into_error(true))
    }

    /// Commit hash.
    pub fn hash(&self) -> Result<Hash> {
        Ok(digest(&[DOMAIN_COMMIT, &self.encode()?]))
    }

    /// Objects this commit refers to: parents, database root, level roots,
    /// attribution.
    #[must_use]
    pub fn children(&self) -> Vec<Hash> {
        let mut out = self.parents.clone();
        out.push(self.db_root);
        out.extend(self.level_roots.iter().map(|(_, h)| *h));
        out.extend(self.attribution);
        out
    }

    /// The state this commit names.
    #[must_use]
    pub fn state(&self) -> State {
        State {
            db_root: self.db_root,
            level_roots: self.level_roots.clone(),
        }
    }
}

/// Commit hash of commit object bytes. Rejects bytes that are not a
/// canonical commit.
pub fn commit_hash(bytes: &[u8]) -> Result<Hash> {
    parse_commit(bytes).map_err(|f| f.into_error(true))?;
    Ok(digest(&[DOMAIN_COMMIT, bytes]))
}

/// Objects commit object bytes refer to.
pub fn commit_children(bytes: &[u8]) -> Result<Vec<Hash>> {
    Ok(Commit::decode(bytes)?.children())
}

/// The state commitment a snapshot seal signs: the database root and the
/// root of each grade level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// Database root.
    pub db_root: Hash,
    /// `(level, root)`, levels strictly ascending.
    pub level_roots: Vec<(u8, Hash)>,
}

impl State {
    /// State hash. Levels must strictly ascend and no root may be zero.
    pub fn hash(&self) -> Result<Hash> {
        if self.db_root == Hash::ZERO || self.level_roots.iter().any(|(_, h)| *h == Hash::ZERO) {
            return Err(Error::invalid("state roots must not be zero"));
        }
        if self.level_roots.windows(2).any(|w| matches!(w, [a, b] if a.0 >= b.0)) {
            return Err(Error::invalid("state levels must strictly ascend"));
        }
        let mut out = Vec::with_capacity(33 + 33 * self.level_roots.len());
        out.extend_from_slice(&self.db_root.0);
        put_len(&mut out, self.level_roots.len());
        for (level, root) in &self.level_roots {
            out.push(*level);
            out.extend_from_slice(&root.0);
        }
        Ok(digest(&[DOMAIN_STATE, &out]))
    }

    /// Root of grade level `level`, from the signed table.
    #[must_use]
    pub fn level(&self, level: u8) -> Option<Hash> {
        self.level_roots.iter().find(|(l, _)| *l == level).map(|(_, h)| *h)
    }
}

/// One attribution entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttribEntry {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Top-level field name, or empty for the whole record.
    pub field: String,
    /// Session the change belongs to.
    pub session: Hash,
}

impl AttribEntry {
    fn key(&self) -> (&[u8], &[u8], &[u8]) {
        (self.table.as_bytes(), self.id.as_bytes(), self.field.as_bytes())
    }
}

/// Who changed what in one commit, beyond the commit's own session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attribution {
    /// Entries, ascending by `(table, id, field)`.
    pub entries: Vec<AttribEntry>,
}

impl Attribution {
    /// From entries in any order.
    pub fn new(mut entries: Vec<AttribEntry>) -> Result<Attribution> {
        entries.sort_by(|a, b| a.key().cmp(&b.key()));
        let a = Attribution { entries };
        a.encode()?;
        Ok(a)
    }

    /// Object bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![FORMAT];
        put_len(&mut out, self.entries.len());
        for e in &self.entries {
            put_bytes(&mut out, e.table.as_bytes());
            put_bytes(&mut out, e.id.as_bytes());
            put_bytes(&mut out, e.field.as_bytes());
            out.extend_from_slice(&e.session.0);
        }
        parse_attrib(&out).map_err(|f| f.into_error(false))?;
        Ok(out)
    }

    /// Decodes and checks object bytes.
    pub fn decode(bytes: &[u8]) -> Result<Attribution> {
        parse_attrib(bytes).map_err(|f| f.into_error(true))
    }

    /// Attribution hash.
    pub fn hash(&self) -> Result<Hash> {
        Ok(digest(&[DOMAIN_ATTRIB, &self.encode()?]))
    }

    fn find(&self, table: &str, id: &str, field: &str) -> Option<Hash> {
        let key = (table.as_bytes(), id.as_bytes(), field.as_bytes());
        self.entries
            .binary_search_by(|e| e.key().cmp(&key))
            .ok()
            .and_then(|i| self.entries.get(i))
            .map(|e| e.session)
    }

    /// Session of a change to `field` (empty: the whole record) of
    /// `(table, id)` in a commit whose own session is `default`.
    #[must_use]
    pub fn session_of(&self, default: &Hash, table: &str, id: &str, field: &str) -> Hash {
        let record = self.find(table, id, "").unwrap_or(*default);
        if field.is_empty() {
            return record;
        }
        self.find(table, id, field).unwrap_or(record)
    }

    /// Rejects entries that say nothing new for a commit whose session is
    /// `default`: a record entry naming `default`, or a field entry naming
    /// the session its record already has. With this rule each attribution
    /// has one canonical object.
    pub fn check_canonical(&self, default: &Hash) -> Result<()> {
        for e in &self.entries {
            let inherited = if e.field.is_empty() {
                *default
            } else {
                self.find(&e.table, &e.id, "").unwrap_or(*default)
            };
            if e.session == inherited {
                return Err(Error::invalid("attribution entry repeats the session it inherits"));
            }
        }
        Ok(())
    }

    /// Distinct `(table, id)` pairs the entries name, ascending.
    #[must_use]
    pub fn records(&self) -> Vec<(&str, &str)> {
        let mut out: Vec<(&str, &str)> = self.entries.iter().map(|e| (e.table.as_str(), e.id.as_str())).collect();
        out.dedup();
        out
    }

    /// Every session the entries name, ascending, without repeats.
    #[must_use]
    pub fn sessions(&self) -> Vec<Hash> {
        let mut out: Vec<Hash> = self.entries.iter().map(|e| e.session).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Attribution hash of object bytes. Rejects bytes that are not canonical.
pub fn attribution_hash(bytes: &[u8]) -> Result<Hash> {
    parse_attrib(bytes).map_err(|f| f.into_error(true))?;
    Ok(digest(&[DOMAIN_ATTRIB, bytes]))
}

/// A database root object: the roots of the non-empty tables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbRoot {
    /// `(table name, table root)`, names ascending, no empty tree.
    pub tables: Vec<(String, Hash)>,
}

impl DbRoot {
    /// From `(table name, table root)` pairs in any order; tables whose root
    /// is the empty tree are left out, as in [`hashing::db_root`].
    pub fn new(tables: &[(&str, Hash)]) -> Result<DbRoot> {
        let bytes = hashing::encode_db(tables)?;
        parse_db(&bytes).map_err(|f| f.into_error(false))
    }

    /// Object bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (name, root) in &self.tables {
            put_bytes(&mut out, name.as_bytes());
            out.extend_from_slice(&root.0);
        }
        parse_db(&out).map_err(|f| f.into_error(false))?;
        Ok(out)
    }

    /// Decodes and checks object bytes.
    pub fn decode(bytes: &[u8]) -> Result<DbRoot> {
        parse_db(bytes).map_err(|f| f.into_error(true))
    }

    /// The database root hash; equal to [`hashing::db_root`] of the same
    /// tables.
    pub fn hash(&self) -> Result<Hash> {
        Ok(digest(&[hashing::DOMAIN_DB, &self.encode()?]))
    }

    /// Root of `table`, or `None` when the table is empty or absent.
    #[must_use]
    pub fn get(&self, table: &str) -> Option<Hash> {
        self.tables
            .binary_search_by(|(n, _)| n.as_bytes().cmp(table.as_bytes()))
            .ok()
            .and_then(|i| self.tables.get(i))
            .map(|(_, h)| *h)
    }

    /// Table roots, in table order.
    #[must_use]
    pub fn children(&self) -> Vec<Hash> {
        self.tables.iter().map(|(_, h)| *h).collect()
    }
}

/// Database root hash of database root object bytes. Rejects bytes that
/// are not canonical.
pub fn db_object_hash(bytes: &[u8]) -> Result<Hash> {
    parse_db(bytes).map_err(|f| f.into_error(true))?;
    Ok(digest(&[hashing::DOMAIN_DB, bytes]))
}

/// Table roots database root object bytes refer to.
pub fn db_children(bytes: &[u8]) -> Result<Vec<Hash>> {
    Ok(DbRoot::decode(bytes)?.children())
}

// ---------------------------------------------------------------- time

/// Time of a replayed commit and whether the upper bound cut it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayTime {
    /// Engine commit time.
    pub time_ms: i64,
    /// The Git time was later than the bound allows (`TimeClamped`).
    pub clamped: bool,
}

/// Engine time of a replayed Git commit: `git_secs` is the Git
/// committer time in seconds; `prev_ms` the time of the previous replayed
/// commit, `None` for the first. The first commit takes the Git time (at
/// least 1 ms); later ones take `max(prev + 1, min(git, prev + 30 days))`.
/// `clamped` is set when the Git time was above the upper bound, or below
/// 1 ms for the first commit; a Git time at or before the previous commit
/// is moved to `prev + 1` without a flag (clock skew and merges do that).
pub fn replay_time(prev_ms: Option<i64>, git_secs: i64) -> Result<ReplayTime> {
    let git_ms = git_secs.saturating_mul(1000);
    let Some(prev) = prev_ms else {
        return Ok(ReplayTime {
            time_ms: git_ms.max(1),
            clamped: git_ms < 1,
        });
    };
    let low = next_after(prev)?;
    let high = prev.saturating_add(MAX_REPLAY_STEP_MS).max(low);
    Ok(ReplayTime {
        time_ms: git_ms.clamp(low, high),
        clamped: git_ms > high,
    })
}

/// Time of a local commit with parents at `parent_ms`, wanted at `now_ms`:
/// at least 1 and later than every parent.
pub fn local_time(parent_ms: &[i64], now_ms: i64) -> Result<i64> {
    let mut t = now_ms.max(1);
    for p in parent_ms {
        t = t.max(next_after(*p)?);
    }
    Ok(t)
}

fn next_after(t: i64) -> Result<i64> {
    t.checked_add(1).ok_or(Error::Limit {
        what: "commit time",
        max: i64::MAX as u64,
    })
}

// ---------------------------------------------------------------- references

/// What a reference name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefKind {
    /// `main`.
    Main,
    /// `proposal/<name>`.
    Proposal,
    /// `local-archive/<name>`.
    Archive,
    /// `tag/<name>`.
    Tag,
}

/// Checks a reference name and says what it is.
pub fn ref_kind(name: &str) -> Result<RefKind> {
    if name.len() > MAX_REF_LEN {
        return Err(Error::Limit {
            what: "reference name length",
            max: MAX_REF_LEN as u64,
        });
    }
    if name == MAIN {
        return Ok(RefKind::Main);
    }
    let (kind, rest) = if let Some(rest) = name.strip_prefix(PROPOSAL_PREFIX) {
        (RefKind::Proposal, rest)
    } else if let Some(rest) = name.strip_prefix(ARCHIVE_PREFIX) {
        (RefKind::Archive, rest)
    } else if let Some(rest) = name.strip_prefix(TAG_PREFIX) {
        (RefKind::Tag, rest)
    } else {
        return Err(Error::invalid(
            "reference must be main, proposal/<name>, local-archive/<name>, or tag/<name>",
        ));
    };
    let segment_ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    };
    if rest.contains("..") || !rest.split('/').all(segment_ok) {
        return Err(Error::invalid(
            "reference name segments must be non-empty [A-Za-z0-9._-] not starting with '.'",
        ));
    }
    Ok(kind)
}

/// Archive reference for a head set aside at `time_ms`:
/// `local-archive/YYYYMMDDTHHMMSS.mmmZ` (UTC), with `-2`, `-3`, ... added
/// while `taken` says the name is in use.
pub fn archive_name(time_ms: i64, taken: &dyn Fn(&str) -> bool) -> Result<String> {
    if time_ms < 0 {
        return Err(Error::invalid("archive time must not be negative"));
    }
    let base = format!("{ARCHIVE_PREFIX}{}", utc_stamp(time_ms));
    if !taken(&base) {
        return Ok(base);
    }
    for n in 2..=MAX_ARCHIVE_SUFFIX {
        let name = format!("{base}-{n}");
        if !taken(&name) {
            return Ok(name);
        }
    }
    Err(Error::Limit {
        what: "archive names for one millisecond",
        max: u64::from(MAX_ARCHIVE_SUFFIX),
    })
}

fn utc_stamp(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let sod = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}.{milli:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// Proleptic Gregorian date of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

// ---------------------------------------------------------------- encoding helpers

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_len(out, b.len());
    out.extend_from_slice(b);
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
            Fault::Bad(what) if stored => Error::Corrupt { page: None, what },
            Fault::Bad(what) => Error::invalid(what),
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    truncated: &'static str,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], truncated: &'static str) -> Self {
        Self { b, pos: 0, truncated }
    }

    fn done(&self) -> bool {
        self.pos >= self.b.len()
    }

    fn take(&mut self, n: usize) -> Fr<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Fault::Bad(self.truncated))?;
        let s = self.b.get(self.pos..end).ok_or(Fault::Bad(self.truncated))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Fr<u8> {
        self.take(1)?.first().copied().ok_or(Fault::Bad(self.truncated))
    }

    fn varint(&mut self) -> Fr<u64> {
        let rest = self.b.get(self.pos..).unwrap_or(&[]);
        let (v, used) = varint::decode_u64(rest).map_err(|_| Fault::Bad("bad varint"))?;
        self.pos += used;
        Ok(v)
    }

    fn len(&mut self) -> Fr<usize> {
        usize::try_from(self.varint()?).map_err(|_| Fault::Bad("length does not fit"))
    }

    fn hash(&mut self) -> Fr<Hash> {
        let mut h = [0u8; 32];
        h.copy_from_slice(self.take(32)?);
        Ok(Hash(h))
    }

    fn text(&mut self, what: &'static str) -> Fr<&'a str> {
        let n = self.len()?;
        std::str::from_utf8(self.take(n)?).map_err(|_| Fault::Bad(what))
    }
}

fn nonzero(h: Hash, what: &'static str) -> Fr<Hash> {
    if h == Hash::ZERO { Err(Fault::Bad(what)) } else { Ok(h) }
}

fn parse_opt(r: &mut Reader<'_>, what: &'static str) -> Fr<Option<Hash>> {
    match r.byte()? {
        0 => Ok(None),
        1 => Ok(Some(nonzero(r.hash()?, what)?)),
        _ => Err(Fault::Bad("commit option flag must be 0 or 1")),
    }
}

fn git_id(r: &mut Reader<'_>, len: usize) -> Fr<Vec<u8>> {
    let id = r.take(len)?;
    if id.iter().all(|&b| b == 0) {
        return Err(Fault::Bad("git id is zero"));
    }
    Ok(id.to_vec())
}

fn parse_commit(b: &[u8]) -> Fr<Commit> {
    if b.len() > MAX_COMMIT_LEN {
        return Err(Fault::Limit("commit length", MAX_COMMIT_LEN));
    }
    let mut r = Reader::new(b, "commit is truncated");
    if r.byte()? != FORMAT {
        return Err(Fault::Bad("unknown commit format"));
    }
    let n = r.len()?;
    if n > MAX_PARENTS {
        return Err(Fault::Limit("commit parents", MAX_PARENTS));
    }
    let mut parents: Vec<Hash> = Vec::with_capacity(n);
    for _ in 0..n {
        let p = nonzero(r.hash()?, "commit parent is zero")?;
        if parents.contains(&p) {
            return Err(Fault::Bad("commit parent repeats"));
        }
        parents.push(p);
    }
    let db_root = nonzero(r.hash()?, "commit database root is zero")?;
    let n = r.len()?;
    let mut level_roots: Vec<(u8, Hash)> = Vec::new();
    for _ in 0..n {
        let level = r.byte()?;
        let root = nonzero(r.hash()?, "commit level root is zero")?;
        if level_roots.last().is_some_and(|(prev, _)| *prev >= level) {
            return Err(Fault::Bad("commit level roots must ascend by level"));
        }
        level_roots.push((level, root));
    }
    let time_ms = i64::try_from(r.varint()?).map_err(|_| Fault::Bad("commit time is out of range"))?;
    if time_ms < 1 {
        return Err(Fault::Bad("commit time must be at least 1"));
    }
    let session = nonzero(r.hash()?, "commit session is zero")?;
    let attribution = parse_opt(&mut r, "commit attribution is zero")?;
    let proposal = parse_opt(&mut r, "commit proposal is zero")?;
    let impact = parse_opt(&mut r, "commit impact report is zero")?;
    let git = match r.byte()? {
        0 => None,
        1 => {
            let id_len = usize::from(r.byte()?);
            if id_len != 20 && id_len != 32 {
                return Err(Fault::Bad("git id must be 20 or 32 bytes"));
            }
            let commit = git_id(&mut r, id_len)?;
            let n = r.len()?;
            if n > MAX_GIT_PARENTS {
                return Err(Fault::Limit("git parents", MAX_GIT_PARENTS));
            }
            let mut gp = Vec::with_capacity(n);
            for _ in 0..n {
                gp.push(git_id(&mut r, id_len)?);
            }
            Some(GitSource { commit, parents: gp })
        }
        _ => return Err(Fault::Bad("commit option flag must be 0 or 1")),
    };
    if !r.done() {
        return Err(Fault::Bad("commit has trailing bytes"));
    }
    Ok(Commit {
        parents,
        db_root,
        level_roots,
        time_ms,
        session,
        attribution,
        proposal,
        impact,
        git,
    })
}

fn parse_attrib(b: &[u8]) -> Fr<Attribution> {
    if b.len() > MAX_ATTRIB_LEN {
        return Err(Fault::Limit("attribution length", MAX_ATTRIB_LEN));
    }
    let mut r = Reader::new(b, "attribution is truncated");
    if r.byte()? != FORMAT {
        return Err(Fault::Bad("unknown attribution format"));
    }
    let n = r.len()?;
    if n == 0 {
        return Err(Fault::Bad("an attribution without entries is left out"));
    }
    let mut entries: Vec<AttribEntry> = Vec::new();
    for _ in 0..n {
        let table = r.text("attribution text is not utf-8")?;
        if !record::table_name_ok(table) {
            return Err(Fault::Bad("table name must be 1 to 128 bytes without NUL"));
        }
        let id = r.text("attribution text is not utf-8")?;
        if id.is_empty() || id.len() > record::MAX_ID_LEN || id.contains('\0') {
            return Err(Fault::Bad("record id must be 1 to 512 bytes without NUL"));
        }
        let field = r.text("attribution text is not utf-8")?;
        if field.len() > record::MAX_NAME_LEN || field.contains('\0') {
            return Err(Fault::Bad("field name must be at most 255 bytes without NUL"));
        }
        let session = nonzero(r.hash()?, "attribution session is zero")?;
        let e = AttribEntry {
            table: table.to_owned(),
            id: id.to_owned(),
            field: field.to_owned(),
            session,
        };
        if entries.last().is_some_and(|p| p.key() >= e.key()) {
            return Err(Fault::Bad("attribution entries must be unique and ascending"));
        }
        entries.push(e);
    }
    if !r.done() {
        return Err(Fault::Bad("attribution has trailing bytes"));
    }
    Ok(Attribution { entries })
}

fn parse_db(b: &[u8]) -> Fr<DbRoot> {
    if b.len() > MAX_DB_LEN {
        return Err(Fault::Limit("database root length", MAX_DB_LEN));
    }
    let empty = prolly::empty_root();
    let mut r = Reader::new(b, "database root is truncated");
    let mut tables: Vec<(String, Hash)> = Vec::new();
    while !r.done() {
        let name = r.text("table name is not utf-8")?;
        if !record::table_name_ok(name) {
            return Err(Fault::Bad("table name must be 1 to 128 bytes without NUL"));
        }
        if tables.last().is_some_and(|(prev, _)| prev.as_bytes() >= name.as_bytes()) {
            return Err(Fault::Bad("table names must be unique and ascending"));
        }
        let root = nonzero(r.hash()?, "table root is zero")?;
        if root == empty {
            return Err(Fault::Bad("an empty table is left out of the database root"));
        }
        tables.push((name.to_owned(), root));
    }
    Ok(DbRoot { tables })
}

#[cfg(feature = "store")]
pub use store_glue::{
    ATTRIB_KIND, CommitRules, DB_ROOT_KIND, first_parents, read_attribution, read_commit, read_db, verify_commit,
};
#[cfg(feature = "store")]
raw_pub! {
    pub use store_glue::{
        engine_config, publish_step, publish_switch, set_ref, write_attribution, write_commit, write_db, write_step,
    };
}

#[cfg(feature = "store")]
mod store_glue {
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::{Attribution, Commit, DbRoot, REPORTS_TABLE, RefKind, ref_kind};
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing::{ObjectRules, StoreNodes, level};
    use crate::prolly::{self, MAX_NODE_ENTRIES, Node};
    use crate::record::{Masked, Record};
    use crate::storage::{
        BackendConfig, BackendRead, BackendTxn, CommitDecoder, CommitInfo, Head, LocalChange, ObjKind, Repr, ScanStep,
    };

    /// Object kind of database root objects.
    pub const DB_ROOT_KIND: ObjKind = ObjKind::DB_ROOT;
    const _: () = assert!(ObjKind::DB_ROOT.0 == super::DB_KIND);
    /// Object kind of attribution objects.
    pub const ATTRIB_KIND: ObjKind = ObjKind::ATTRIB;
    const _: () = assert!(ObjKind::ATTRIB.0 == super::ATTRIB_KIND_BYTE);

    /// The engine's [`CommitDecoder`]: backends use it to check that a head
    /// matches its commit object and extends the current head.
    ///
    /// It reports only the main parent, so the backend's step check ("the
    /// current head is a parent") becomes "the current head is the main
    /// parent": a commit whose main parent is a side branch cannot be
    /// stepped onto the head, even when written without [`publish_step`].
    #[derive(Clone, Copy, Debug, Default)]
    pub struct CommitRules;

    impl CommitDecoder for CommitRules {
        fn decode(&self, bytes: &[u8]) -> Result<CommitInfo> {
            let c = Commit::decode(bytes)?;
            Ok(CommitInfo {
                parents: c.parents.first().copied().into_iter().collect(),
                db_root: c.db_root,
                time_ms: c.time_ms,
            })
        }
    }

    /// A backend config with the engine's hasher and commit decoder, and
    /// the dump marker table ([`crate::dump::DUMP_UPPER`]) registered.
    #[must_use]
    pub fn engine_config(store_uuid: [u8; 16], genesis_anchor: Hash) -> BackendConfig {
        let mut cfg = BackendConfig::new(store_uuid, genesis_anchor);
        cfg.hasher = Arc::new(ObjectRules);
        cfg.commits = Some(Arc::new(CommitRules));
        cfg.upper.push(crate::dump::DUMP_UPPER);
        cfg
    }

    fn stored(r: &dyn BackendRead, h: &Hash, kind: ObjKind, what: &'static str) -> Result<Vec<u8>> {
        match r.object(h)? {
            Some(o) if o.kind == kind && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
            Some(_) => Err(Error::Corrupt { page: None, what }),
            None => Err(Error::NotFound),
        }
    }

    /// Reads a stored commit.
    pub fn read_commit(r: &dyn BackendRead, h: &Hash) -> Result<Commit> {
        Commit::decode(&stored(r, h, ObjKind::COMMIT, "object is not a commit")?)
    }

    /// Reads a stored database root object.
    pub fn read_db(r: &dyn BackendRead, h: &Hash) -> Result<DbRoot> {
        DbRoot::decode(&stored(r, h, DB_ROOT_KIND, "object is not a database root")?)
    }

    /// Reads a stored attribution object.
    pub fn read_attribution(r: &dyn BackendRead, h: &Hash) -> Result<Attribution> {
        Attribution::decode(&stored(r, h, ATTRIB_KIND, "object is not an attribution")?)
    }

    /// Missing or wrong-kind objects named by a new commit are the writer's
    /// error, not damage.
    fn edge<T>(got: Result<T>, what: &'static str) -> Result<T> {
        match got {
            Err(Error::NotFound | Error::Corrupt { .. }) => Err(Error::invalid(what)),
            other => other,
        }
    }

    fn load_node(r: &dyn BackendRead, h: &Hash) -> Result<Node> {
        edge(stored(r, h, ObjKind::NODE, "object is not a tree node"), "tree edge does not name a stored node")
            .and_then(|b| Node::decode(&b))
    }

    /// Stores the database root object of `tables` (any order; empty trees
    /// are left out) and returns the database root. Every table root must
    /// be a stored tree node.
    pub fn write_db(txn: &mut dyn BackendTxn, tables: &[(&str, Hash)]) -> Result<Hash> {
        let db = DbRoot::new(tables)?;
        for (_, root) in &db.tables {
            load_node(&*txn, root)?;
        }
        let want = db.hash()?;
        let got = txn.put_object(DB_ROOT_KIND, &db.encode()?)?;
        if got != want {
            return Err(Error::invalid("database root hash differs from the store's hash rule"));
        }
        Ok(got)
    }

    /// Stores an attribution object and returns its hash.
    pub fn write_attribution(txn: &mut dyn BackendTxn, a: &Attribution) -> Result<Hash> {
        let want = a.hash()?;
        let got = txn.put_object(ATTRIB_KIND, &a.encode()?)?;
        if got != want {
            return Err(Error::invalid("attribution hash differs from the store's hash rule"));
        }
        Ok(got)
    }

    /// Checks a commit and stores it ([`verify_commit`], trusting its main
    /// parent), then returns the head that names it (`txn` 0; the backend
    /// assigns it). Step it with `step` or `commit`.
    pub fn write_commit(txn: &mut dyn BackendTxn, c: &Commit) -> Result<Head> {
        let want = c.hash()?;
        verify_commit(&*txn, c, true)?;
        let got = txn.put_object(ObjKind::COMMIT, &c.encode()?)?;
        if got != want {
            return Err(Error::invalid("commit hash differs from the store's hash rule"));
        }
        Ok(head_of(got, c))
    }

    /// [`write_commit`] then [`publish_step`], with [`verify_commit`] run
    /// once: the main parent must be the current head (use
    /// [`publish_switch`] to change lines), the commit is checked trusting
    /// that parent, stored, and stepped. Returns the head as
    /// [`write_commit`] does.
    pub fn write_step(txn: &mut dyn BackendTxn, c: &Commit) -> Result<Head> {
        let current = txn.head().commit;
        if current != Hash::ZERO && c.parents.first() != Some(&current) {
            return Err(Error::invalid("the main parent must be the current head; use switch_head"));
        }
        let head = write_commit(txn, c)?;
        txn.step(head)?;
        Ok(head)
    }

    fn head_of(commit: Hash, c: &Commit) -> Head {
        Head {
            txn: 0,
            commit,
            db_root: c.db_root,
            time_ms: c.time_ms,
        }
    }

    fn named_commit(r: &dyn BackendRead, head: &Head) -> Result<Commit> {
        let c = edge(read_commit(r, &head.commit), "head does not name a stored commit")?;
        if c.db_root != head.db_root || c.time_ms != head.time_ms {
            return Err(Error::invalid("head root or time differs from its commit object"));
        }
        Ok(c)
    }

    /// The publish check for a commit already stored (for example by a
    /// stepwise import): the main parent must be the current head (use
    /// [`publish_switch`] to change lines), then [`verify_commit`], then
    /// `step`.
    pub fn publish_step(txn: &mut dyn BackendTxn, head: Head) -> Result<()> {
        let c = named_commit(&*txn, &head)?;
        let current = txn.head().commit;
        if current != Hash::ZERO && c.parents.first() != Some(&current) {
            return Err(Error::invalid("the main parent must be the current head; use switch_head"));
        }
        verify_commit(&*txn, &c, true)?;
        txn.step(head)
    }

    /// [`verify_commit`], then `switch_head`.
    pub fn publish_switch(txn: &mut dyn BackendTxn, head: Head, archive: Option<&str>) -> Result<()> {
        let c = named_commit(&*txn, &head)?;
        verify_commit(&*txn, &c, true)?;
        txn.switch_head(head, archive)
    }

    /// Checks the typed edges of a commit before it is published:
    ///
    /// - every parent is a stored commit older than it;
    /// - the database root and every level root are stored database root
    ///   objects; every table root is a tree node; inner nodes point at
    ///   nodes one level lower whose last key is the parent entry's key;
    ///   leaves point at records (full or masked) of that table and id;
    ///   every node ends exactly where the cut rule cuts, and no root above
    ///   the leaves has a single child, so each tree has its canonical shape;
    /// - the attribution object, if any, is stored, canonical for the
    ///   commit's session, and names only records the commit changed
    ///   against its main parent;
    /// - every session named has a valid header in the commit's
    ///   `_sessions` table ([`crate::session::check_header`]: decodes, id
    ///   matches, or masked), and the impact report a record in `_reports`.
    ///
    /// With `trust_main_parent`, tables and subtrees equal to the main
    /// parent's are taken as checked (the parent was checked when it was
    /// published); without it every reachable tree is checked.
    pub fn verify_commit(r: &dyn BackendRead, c: &Commit, trust_main_parent: bool) -> Result<()> {
        let mut parents = Vec::with_capacity(c.parents.len());
        for p in &c.parents {
            let parent = edge(read_commit(r, p), "commit parent is not a stored commit")?;
            if parent.time_ms >= c.time_ms {
                return Err(Error::invalid("commit time must be later than every parent's time"));
            }
            parents.push(parent);
        }
        let main = parents.first();
        let main_db = match main {
            Some(m) => Some(edge(read_db(r, &m.db_root), "parent root is not a stored database root")?),
            None => None,
        };
        let db = verify_db(r, &c.db_root, main_db.as_ref().filter(|_| trust_main_parent))?;
        for (lvl, root) in &c.level_roots {
            let old = match main.and_then(|m| m.level_roots.iter().find(|(l, _)| l == lvl)) {
                Some((_, h)) if trust_main_parent => Some(edge(read_db(r, h), "parent level root is not stored")?),
                _ => None,
            };
            verify_db(r, root, old.as_ref())?;
        }
        let mut sessions = vec![c.session];
        if let Some(a) = &c.attribution {
            let attrib = edge(read_attribution(r, a), "commit attribution is not a stored attribution")?;
            attrib.check_canonical(&c.session)?;
            for (table, id) in attrib.records() {
                let now = lookup(r, &db, table, id.as_bytes())?;
                let before = match &main_db {
                    Some(m) => lookup(r, m, table, id.as_bytes())?,
                    None => None,
                };
                if now == before {
                    return Err(Error::invalid("attribution names a record the commit did not change"));
                }
            }
            sessions.extend(attrib.sessions());
        }
        for s in &sessions {
            crate::session::check_header(r, &db, s)?;
        }
        if let Some(rep) = &c.impact
            && lookup(r, &db, REPORTS_TABLE, rep.to_hex().as_bytes())?.is_none()
        {
            return Err(Error::invalid("impact report is not in the commit's _reports table"));
        }
        Ok(())
    }

    fn lookup(r: &dyn BackendRead, db: &DbRoot, table: &str, key: &[u8]) -> Result<Option<Hash>> {
        match db.get(table) {
            Some(root) => prolly::get(&StoreNodes(r), &root, key),
            None => Ok(None),
        }
    }

    fn verify_db(r: &dyn BackendRead, h: &Hash, old: Option<&DbRoot>) -> Result<DbRoot> {
        let db = edge(read_db(r, h), "commit root is not a stored database root")?;
        for (table, root) in &db.tables {
            let old_root = old.and_then(|o| o.get(table));
            if old_root == Some(*root) {
                continue;
            }
            let node = load_node(r, root)?;
            if node.entries.is_empty() {
                return Err(Error::invalid("an empty tree is left out of the database root"));
            }
            if node.height > 0 && node.entries.len() < 2 {
                return Err(Error::invalid("a tree root above the leaves has a single child"));
            }
            let old_node = match old_root {
                Some(o) => vec![(load_node(r, &o)?, true, None)],
                None => Vec::new(),
            };
            verify_node(r, table, &node, true, None, &old_node)?;
        }
        Ok(db)
    }

    /// A node of the trusted tree, whether it was the rightmost node of its
    /// level, and the key just before its range.
    type OldNode = (Node, bool, Option<Vec<u8>>);

    /// Trusted subtrees by (lower bound, separator key, child hash), with
    /// whether each was rightmost. Leaf entries have no lower bound here.
    type Known<'a> = BTreeMap<(Option<&'a [u8]>, &'a [u8], Hash), bool>;

    /// `lower`: every key under `node` must be greater than this key (the
    /// parent's previous separator). `old`: the trusted nodes, all of one
    /// height, whose key ranges meet this node's (see [`OldNode`]).
    fn verify_node(
        r: &dyn BackendRead,
        table: &str,
        node: &Node,
        rightmost: bool,
        lower: Option<&[u8]>,
        old: &[OldNode],
    ) -> Result<()> {
        let n = node.entries.len();
        let mut prev: Option<&[u8]> = lower;
        for (k, _) in &node.entries {
            if prev.is_some_and(|p| k.as_slice() <= p) {
                return Err(Error::invalid("tree keys are not above their lower bound in order"));
            }
            prev = Some(k.as_slice());
        }
        for (i, (k, _)) in node.entries.iter().enumerate() {
            let cut = level(k) > node.height;
            if i + 1 < n && cut {
                return Err(Error::invalid("tree node does not end at its first cut"));
            }
            if i + 1 == n && !rightmost && !cut && n < MAX_NODE_ENTRIES {
                return Err(Error::invalid("tree node ends where the cut rule does not cut"));
            }
        }
        // Line the trusted tree up with this node by key range: a taller one
        // is followed down to this height; a shorter one (the tree grew) is
        // handed down unchanged until the heights meet.
        let last = node.entries.last().map(|e| e.0.as_slice());
        let mut old: Cow<'_, [OldNode]> = Cow::Borrowed(old);
        while old.first().is_some_and(|o| o.0.height > node.height) {
            let mut next = Vec::new();
            for o in old.iter() {
                old_children(r, o, lower, last, &mut next)?;
            }
            old = Cow::Owned(next);
        }
        let same = old.first().is_some_and(|o| o.0.height == node.height);
        // A trusted subtree is reused only with the same key, hash, and lower
        // bound: a moved left neighbour changes the range it must stay in. A
        // leaf entry's own check (a record of this table and id) does not
        // depend on its neighbours, so leaves match on key and hash alone.
        let leaf = node.height == 0;
        let mut known: Known<'_> = BTreeMap::new();
        for (o, o_rm, o_lower) in old.iter().filter(|_| same) {
            let m = o.entries.len();
            for (i, (k, h)) in o.entries.iter().enumerate() {
                let before = match i {
                    _ if leaf => None,
                    0 => o_lower.as_deref(),
                    _ => Some(o.entries[i - 1].0.as_slice()),
                };
                known.insert((before, k.as_slice(), *h), *o_rm && i + 1 == m);
            }
        }
        for (i, (k, child)) in node.entries.iter().enumerate() {
            let child_rm = rightmost && i + 1 == n;
            let before = if i == 0 { lower } else { Some(node.entries[i - 1].0.as_slice()) };
            if let Some(&was_rm) = known.get(&(before.filter(|_| !leaf), k.as_slice(), *child))
                && (leaf || !was_rm || child_rm)
            {
                continue;
            }
            if leaf {
                verify_record(r, table, k, child)?;
                continue;
            }
            let c = load_node(r, child)?;
            if c.height.checked_add(1) != Some(node.height) {
                return Err(Error::invalid("tree child is not one level below its parent"));
            }
            if c.entries.last().map(|e| e.0.as_slice()) != Some(k.as_slice()) {
                return Err(Error::invalid("tree child's last key differs from its parent entry"));
            }
            let mut below = Vec::new();
            for o in old.iter() {
                if same {
                    old_children(r, o, before, Some(k), &mut below)?;
                } else if meets(o.2.as_deref(), o.0.entries.last().map(|e| e.0.as_slice()), before, Some(k)) {
                    below.push(o.clone());
                }
            }
            verify_node(r, table, &c, child_rm, before, &below)?;
        }
        Ok(())
    }

    /// Whether the key ranges `(a_lo, a_hi]` and `(b_lo, b_hi]` share a key;
    /// a missing bound is open.
    fn meets(a_lo: Option<&[u8]>, a_hi: Option<&[u8]>, b_lo: Option<&[u8]>, b_hi: Option<&[u8]>) -> bool {
        let below = |lo: Option<&[u8]>, hi: Option<&[u8]>| lo.zip(hi).is_none_or(|(l, h)| l < h);
        below(a_lo, b_hi) && below(b_lo, a_hi)
    }

    /// Adds to `out` the children of the trusted inner node `o` whose key
    /// ranges meet `(lo, hi]`.
    fn old_children(r: &dyn BackendRead, o: &OldNode, lo: Option<&[u8]>, hi: Option<&[u8]>, out: &mut Vec<OldNode>) -> Result<()> {
        let (node, o_rm, o_lower) = o;
        if node.height == 0 {
            return Ok(());
        }
        let m = node.entries.len();
        let from = lo.map_or(0, |l| node.entries.partition_point(|(k, _)| k.as_slice() <= l));
        for j in from..m {
            let before = if j == 0 { o_lower.as_deref() } else { Some(node.entries[j - 1].0.as_slice()) };
            if !meets(before, Some(&node.entries[j].0), lo, hi) {
                break;
            }
            let c = load_node(r, &node.entries[j].1)?;
            if c.height.checked_add(1) == Some(node.height) {
                out.push((c, *o_rm && j + 1 == m, before.map(<[u8]>::to_vec)));
            }
        }
        Ok(())
    }

    fn verify_record(r: &dyn BackendRead, table: &str, key: &[u8], h: &Hash) -> Result<()> {
        let obj = r.object(h)?.ok_or_else(|| Error::invalid("tree leaf names a missing record"))?;
        if obj.kind != ObjKind::RECORD {
            return Err(Error::invalid("tree leaf does not name a record"));
        }
        let (t, id) = match obj.repr {
            Repr::Full => {
                let rec = Record::decode(&obj.bytes)?;
                (rec.table, rec.id)
            }
            Repr::Masked => {
                let m = Masked::decode(&obj.bytes)?;
                (m.table, m.id)
            }
        };
        if t != table || id.as_bytes() != key {
            return Err(Error::invalid("tree leaf names a record of another table or id"));
        }
        Ok(())
    }

    /// Points reference `name` at stored commit `target` after checking the
    /// name ([`ref_kind`]).
    pub fn set_ref(txn: &mut dyn BackendTxn, name: &str, target: Hash) -> Result<RefKind> {
        let kind = ref_kind(name)?;
        txn.set_local(LocalChange::SetRef {
            name: name.to_owned(),
            target,
        })?;
        Ok(kind)
    }

    /// Calls `f` on `from` and then each main parent in turn, until the
    /// root commit or [`ScanStep::Stop`]. Time must strictly decrease going
    /// back; a chain where it does not is [`Error::Corrupt`].
    pub fn first_parents(r: &dyn BackendRead, from: &Hash, f: &mut dyn FnMut(&Hash, &Commit) -> ScanStep) -> Result<()> {
        let mut h = *from;
        let mut later: Option<i64> = None;
        loop {
            let c = read_commit(r, &h)?;
            if later.is_some_and(|t| c.time_ms >= t) {
                return Err(Error::Corrupt {
                    page: None,
                    what: "commit time does not increase along the first-parent chain",
                });
            }
            later = Some(c.time_ms);
            let next = c.parents.first().copied();
            if f(&h, &c) == ScanStep::Stop {
                return Ok(());
            }
            match next {
                Some(p) => h = p,
                None => return Ok(()),
            }
        }
    }
}
