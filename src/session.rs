// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Session headers (`_sessions`), their id, the synthetic `unattributed`
//! header of replayed history, opening a session, and deletion reasons.
//!
//! # Header record
//!
//! A header is a [`SystemRecord`] of table `_sessions` with these fields,
//! in this order:
//!
//! | Field | Value |
//! |---|---|
//! | `actor` | str, not empty |
//! | `parent` | 32 bytes or null: the session that delegated the work |
//! | `kind` | str: `"work"`, `"migration"`, `"revert"`, `"maintenance"` |
//! | `grant` | 32 bytes or null: id of a `_grants` record |
//! | `instruction_ref` | str |
//! | `instruction_hash` | 32 bytes, not zero |
//! | `tool` | str |
//! | `proposal_hash` | 32 bytes or null |
//! | `scope` | str (query text) or null |
//! | `touched` | list of `[table, id]`, strictly ascending |
//! | `deletes` | list of `[table, id, reason]`, strictly ascending by `(table, id)`; `reason` is a [`reason_code`] |
//! | `started_ms` | int, at least 1 |
//!
//! ```text
//! id = SHA256("cretula/v1/session\0" || CE(map of the twelve fields))
//! ```
//!
//! and the record id is the id's 64 lower-case hex digits. Every field is
//! in the id; the nonces are not, so the id is the same on every machine.
//!
//! # The synthetic `unattributed` header
//!
//! [`Session::unattributed`] builds the header replay gives to changes no
//! session file declared. Every field is fixed by the
//! records given to it and the engine time; it holds no Git commit id
//! (`instruction_ref` is [`UNATTRIBUTED_REF`], `instruction_hash` is
//! `SHA256("cretula/v1/unattributed\0")`), so rewriting Git history with
//! masked versions leaves it, and the root, unchanged; the Git commit is in
//! the commit object's `git.commit`.
//!
//! `unattributed` is a reserved actor: a header with that actor must equal,
//! field by field, the header [`Session::unattributed`] rebuilds from its
//! own `touched`, `deletes` keys, and `started_ms`, or it is
//! [`Error::Invalid`]. Because replay must give the same root on every
//! machine and that header is not in the dump yet, its record takes nonces
//! derived from its id ([`Session::unattributed_record`]) and has exactly
//! that one record form: [`SystemRecord::to_record`] with random nonces
//! refuses it, and [`SystemRecord::from_record`] refuses any other nonces.
//! Its content is the engine time and record keys, which the commit, the
//! attribution object, and the tree keys hold anyway and which cannot be
//! masked, so the derived nonces hide nothing that random ones would.
//!
//! # Where headers are looked up
//!
//! A commit's session and every session in its attribution must have a
//! valid header in that commit's own `_sessions` table: present, decoding
//! as a [`Session`] whose id is its record id, or masked
//! ([`check_header`], called by [`crate::commit::verify_commit`]).
//! [`SessionReasons`] reads the reason of a deletion from the header in
//! the deleting commit's root, so a header dropped or masked later does not
//! change which commit is read.

use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::{Sha256, sha256};
use crate::record::{Nonce, Record};
use crate::systables::{
    Fields, SystemRecord, check_hash, check_key, check_text, hash_value, opt_hash_value, parse_record, reason_code,
    record_of, str_of,
};

/// Table of session headers.
pub const SESSIONS_TABLE: &str = crate::commit::SESSIONS_TABLE;
/// Domain of session ids.
pub const DOMAIN_SESSION: &[u8] = b"cretula/v1/session\0";
/// Domain of the nonces of the synthetic header's record.
pub const DOMAIN_SESSION_NONCE: &[u8] = b"cretula/v1/session-nonce\0";
/// Actor of the synthetic header.
pub const UNATTRIBUTED_ACTOR: &str = "unattributed";
/// Tool of the synthetic header.
pub const UNATTRIBUTED_TOOL: &str = "load_git";
/// Reason of every deletion in the synthetic header.
pub const UNDECLARED_REASON: &str = "undeclared";
/// `instruction_ref` of the synthetic header.
pub const UNATTRIBUTED_REF: &str = "git-replay";
/// Its `instruction_hash` is `SHA256` of this string.
pub const DOMAIN_UNATTRIBUTED: &[u8] = b"cretula/v1/unattributed\0";

/// What a session is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// Ordinary work.
    Work,
    /// A migration.
    Migration,
    /// A revert.
    Revert,
    /// Maintenance.
    Maintenance,
}

impl SessionKind {
    fn name(self) -> &'static str {
        match self {
            SessionKind::Work => "work",
            SessionKind::Migration => "migration",
            SessionKind::Revert => "revert",
            SessionKind::Maintenance => "maintenance",
        }
    }

    fn from_name(s: &str) -> Result<Self> {
        match s {
            "work" => Ok(SessionKind::Work),
            "migration" => Ok(SessionKind::Migration),
            "revert" => Ok(SessionKind::Revert),
            "maintenance" => Ok(SessionKind::Maintenance),
            _ => Err(Error::invalid("session kind must be work, migration, revert, or maintenance")),
        }
    }
}

/// One declared deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deletion {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Why, as a [`reason_code`].
    pub reason: String,
}

/// An immutable session header. Its status (suspended, reverted)
/// comes from `_suspends` and `_reverts`, not from here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Who works in it.
    pub actor: String,
    /// Session that delegated the work.
    pub parent: Option<Hash>,
    /// What it is for.
    pub kind: SessionKind,
    /// Grant it works under.
    pub grant: Option<Hash>,
    /// Public reference of the instruction.
    pub instruction_ref: String,
    /// SHA-256 of the instruction text; not zero.
    pub instruction_hash: Hash,
    /// Tool that opened it.
    pub tool: String,
    /// Hash of the proposal file it came from.
    pub proposal_hash: Option<Hash>,
    /// Self-declared scope as query text, when there is no grant.
    pub scope: Option<String>,
    /// Records it declares to touch, strictly ascending.
    pub touched: Vec<(String, String)>,
    /// Deletions it declares, strictly ascending by `(table, id)`.
    pub deletes: Vec<Deletion>,
    /// Start time, milliseconds since the Unix epoch, at least 1.
    pub started_ms: i64,
}

fn pair_value(table: &str, id: &str) -> Value {
    Value::List(vec![Value::Str(table.to_owned()), Value::Str(id.to_owned())])
}

fn ascending<'a>(keys: impl Iterator<Item = (&'a str, &'a str)>, what: &str) -> Result<()> {
    let mut prev: Option<(&str, &str)> = None;
    for (t, id) in keys {
        check_key(t, id)?;
        if prev.is_some_and(|p| (p.0.as_bytes(), p.1.as_bytes()) >= (t.as_bytes(), id.as_bytes())) {
            return Err(Error::invalid(&format!("{what} must be strictly ascending by (table, id)")));
        }
        prev = Some((t, id));
    }
    Ok(())
}

/// The synthetic header with these lists as given (no sorting, no checks).
fn synthetic(touched: Vec<(String, String)>, deleted: Vec<(String, String)>, started_ms: i64) -> Session {
    Session {
        actor: UNATTRIBUTED_ACTOR.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: UNATTRIBUTED_REF.to_owned(),
        instruction_hash: Hash(sha256(DOMAIN_UNATTRIBUTED)),
        tool: UNATTRIBUTED_TOOL.to_owned(),
        proposal_hash: None,
        scope: None,
        touched,
        deletes: deleted
            .into_iter()
            .map(|(table, id)| Deletion {
                table,
                id,
                reason: UNDECLARED_REASON.to_owned(),
            })
            .collect(),
        started_ms,
    }
}

impl Session {
    /// The synthetic header of replayed changes no session declared:
    /// actor `unattributed`, no parent, kind work, no
    /// grant, `instruction_ref` = [`UNATTRIBUTED_REF`], `instruction_hash`
    /// = `SHA256("cretula/v1/unattributed\0")`, tool `load_git`, no proposal,
    /// no scope, `touched` and `deletes` sorted by bytes without repeats
    /// (every reason `undeclared`), `started_ms` = the replayed commit's
    /// engine time. No Git commit id: that is in the commit's `git.commit`.
    pub fn unattributed(
        mut touched: Vec<(String, String)>,
        mut deleted: Vec<(String, String)>,
        started_ms: i64,
    ) -> Result<Session> {
        touched.sort();
        touched.dedup();
        deleted.sort();
        deleted.dedup();
        let s = synthetic(touched, deleted, started_ms);
        s.id_fields()?;
        Ok(s)
    }

    /// Whether this is the synthetic header: equal, field by field, to the
    /// one [`Session::unattributed`] rebuilds from this header's own
    /// `touched`, `deletes` keys, and `started_ms`.
    #[must_use]
    pub fn is_unattributed(&self) -> bool {
        let mut touched = self.touched.clone();
        touched.sort();
        touched.dedup();
        let mut deleted: Vec<(String, String)> = self.deletes.iter().map(|d| (d.table.clone(), d.id.clone())).collect();
        deleted.sort();
        deleted.dedup();
        *self == synthetic(touched, deleted, self.started_ms)
    }

    /// The one record of a synthetic header, with nonces derived from its
    /// id: field `i` (from 0) takes the first 16 bytes of
    /// `SHA256("cretula/v1/session-nonce\0" || id || i as one byte)`.
    /// Any other header is [`Error::Invalid`]; use
    /// [`SystemRecord::to_record`] with random nonces.
    pub fn unattributed_record(&self) -> Result<Record> {
        if !self.is_unattributed() {
            return Err(Error::invalid("derived nonces are only for the synthetic unattributed header"));
        }
        let id = self.id()?;
        let mut i: u8 = 0;
        record_of(self, &mut || {
            let mut h = Sha256::new();
            h.update(DOMAIN_SESSION_NONCE);
            h.update(&id.0);
            h.update(&[i]);
            i = i.wrapping_add(1);
            let d = h.finalize();
            let mut n: Nonce = [0; 16];
            n.copy_from_slice(d.get(..16).ok_or(Error::invalid("digest is short"))?);
            Ok(n)
        })
    }

    /// The reason this header declares for deleting `(table, id)`.
    #[must_use]
    pub fn reason_for(&self, table: &str, id: &str) -> Option<&str> {
        self.deletes
            .binary_search_by(|d| (d.table.as_bytes(), d.id.as_bytes()).cmp(&(table.as_bytes(), id.as_bytes())))
            .ok()
            .and_then(|i| self.deletes.get(i))
            .map(|d| d.reason.as_str())
    }
}

impl SystemRecord for Session {
    const TABLE: &'static str = SESSIONS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_SESSION;

    fn to_record(&self, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Record> {
        if self.actor == UNATTRIBUTED_ACTOR {
            return Err(Error::invalid("the synthetic header takes derived nonces; use unattributed_record"));
        }
        record_of(self, fresh)
    }

    fn from_record(rec: &Record) -> Result<Self> {
        let s: Session = parse_record(rec)?;
        if s.actor == UNATTRIBUTED_ACTOR && *rec != s.unattributed_record()? {
            return Err(Error::invalid("a synthetic header record must carry the derived nonces"));
        }
        Ok(s)
    }

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        check_text(&self.actor, "session actor")?;
        if self.actor == UNATTRIBUTED_ACTOR && !self.is_unattributed() {
            return Err(Error::invalid("actor unattributed is reserved for the synthetic header"));
        }
        check_hash(&self.instruction_hash, "instruction hash")?;
        let named = [(self.parent, "parent session"), (self.grant, "grant"), (self.proposal_hash, "proposal hash")];
        for (h, what) in named.into_iter().filter_map(|(h, w)| h.map(|h| (h, w))) {
            check_hash(&h, what)?;
        }
        if self.started_ms < 1 {
            return Err(Error::invalid("session start time must be at least 1"));
        }
        ascending(self.touched.iter().map(|(t, i)| (t.as_str(), i.as_str())), "touched")?;
        ascending(self.deletes.iter().map(|d| (d.table.as_str(), d.id.as_str())), "deletes")?;
        for d in &self.deletes {
            reason_code(&d.reason, "deletion reason")?;
        }
        let kv = |n: &str, v: Value| (n.to_owned(), v);
        Ok(vec![
            kv("actor", Value::Str(self.actor.clone())),
            kv("parent", opt_hash_value(self.parent.as_ref())),
            kv("kind", Value::Str(self.kind.name().to_owned())),
            kv("grant", opt_hash_value(self.grant.as_ref())),
            kv("instruction_ref", Value::Str(self.instruction_ref.clone())),
            kv("instruction_hash", hash_value(&self.instruction_hash)),
            kv("tool", Value::Str(self.tool.clone())),
            kv("proposal_hash", opt_hash_value(self.proposal_hash.as_ref())),
            kv("scope", self.scope.clone().map_or(Value::Null, Value::Str)),
            kv("touched", Value::List(self.touched.iter().map(|(t, i)| pair_value(t, i)).collect())),
            kv(
                "deletes",
                Value::List(
                    self.deletes
                        .iter()
                        .map(|d| {
                            Value::List(vec![
                                Value::Str(d.table.clone()),
                                Value::Str(d.id.clone()),
                                Value::Str(d.reason.clone()),
                            ])
                        })
                        .collect(),
                ),
            ),
            kv("started_ms", Value::Int(self.started_ms)),
        ])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let actor = f.text("actor")?;
        let parent = f.opt_hash("parent")?;
        let kind = SessionKind::from_name(&f.text("kind")?)?;
        let grant = f.opt_hash("grant")?;
        let instruction_ref = f.text("instruction_ref")?;
        let instruction_hash = f.hash("instruction_hash")?;
        let tool = f.text("tool")?;
        let proposal_hash = f.opt_hash("proposal_hash")?;
        let scope = f.opt_text("scope")?;
        let touched = f
            .list("touched")?
            .iter()
            .map(|v| match v {
                Value::List(p) => match p.as_slice() {
                    [t, i] => Ok((str_of(t, "touched table")?, str_of(i, "touched id")?)),
                    _ => Err(Error::invalid("touched entry must be [table, id]")),
                },
                _ => Err(Error::invalid("touched entry must be a list")),
            })
            .collect::<Result<Vec<_>>>()?;
        let deletes = f
            .list("deletes")?
            .iter()
            .map(|v| match v {
                Value::List(p) => match p.as_slice() {
                    [t, i, r] => Ok(Deletion {
                        table: str_of(t, "deleted table")?,
                        id: str_of(i, "deleted id")?,
                        reason: str_of(r, "deletion reason")?,
                    }),
                    _ => Err(Error::invalid("deletes entry must be [table, id, reason]")),
                },
                _ => Err(Error::invalid("deletes entry must be a list")),
            })
            .collect::<Result<Vec<_>>>()?;
        let started_ms = f.int("started_ms")?;
        f.end()?;
        Ok(Session {
            actor,
            parent,
            kind,
            grant,
            instruction_ref,
            instruction_hash,
            tool,
            proposal_hash,
            scope,
            touched,
            deletes,
            started_ms,
        })
    }
}

#[cfg(feature = "store")]
pub use store_glue::{SessionReasons, check_header, read_header, verify_headers};
#[cfg(feature = "store")]
raw_pub! {
    pub use store_glue::stage_header;
}
#[cfg(feature = "admin")]
raw_pub! {
    /// Not in an `agent` build; public with `admin` and `raw` (otherwise
    /// [`open_session_os`]).
    pub use store_glue::open_session;
}

/// Opens session `s` on the store at `at` as one durable commit
/// ([`open_session`] in a transaction of the engine's own writer, under its
/// lock). The store is opened without recovery or an open hook; a local
/// gate on the head moves to the new head (on a clean trusted `main` one
/// starts there, so a formal write can follow) and the pending limits retry
/// rides the same commit, so a refusal leaves the
/// transaction count, the limits, and the files as they were. While a
/// purge waits for its rewrite the header record passes the purge gate
/// before it is stored. Returns the session id and the receipt. Unix only;
/// not in an `agent` build.
///
/// # Errors
///
/// [`crate::trash::OsWriteError::Open`] when the store does not open
/// (`unsupported-platform` off Unix, or a store that needs recovery:
/// [`crate::storage::is_needs_recovery`]);
/// [`crate::trash::OsWriteError::Write`] with [`open_session`]'s errors
/// (`purge-target-reintroduced` among them) or the commit's.
#[cfg(feature = "admin")]
pub fn open_session_os(
    at: &crate::storage::StorePath<'_>,
    s: &Session,
    now_ms: i64,
    fresh: &mut dyn FnMut() -> crate::error::Result<crate::record::Nonce>,
) -> std::result::Result<(crate::digest::Hash, crate::storage::CommitReceipt), crate::trash::OsWriteError> {
    use crate::storage::Backend as _;
    use crate::trash::OsWriteError;
    if !crate::j1_ci::WRITES_STORES {
        return Err(OsWriteError::Open(crate::error::Error::invalid(
            "unsupported-platform: stores are written on Unix only",
        )));
    }
    let mut b = crate::storage::open_controlled_writer(at).map_err(OsWriteError::Open)?;
    let mut run = || -> crate::error::Result<(crate::digest::Hash, crate::storage::CommitReceipt)> {
        let mut txn = b.begin(crate::storage::WriteClass::Normal, crate::storage::SpaceBudget::new(1 << 20))?;
        let parent = txn.head().commit;
        let (id, head) = store_glue::open_session(&mut *txn, s, now_ms, fresh)?;
        // A local gate on the parent moves with the header commit, or
        // starts on it when the parent is a clean `main`.
        crate::replay::advance_local_gate(&mut *txn, &parent, None)?;
        crate::replay::retry_for_write(&mut *txn)?;
        Ok((id, txn.commit(head, crate::storage::Durability::Full)?))
    };
    run().map_err(OsWriteError::Write)
}

#[cfg(feature = "store")]
#[cfg_attr(not(feature = "admin"), allow(dead_code, unused_imports))]
mod store_glue {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::{SESSIONS_TABLE, Session};
    use crate::commit::{self, Commit, DbRoot};
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing::{StoreNodes, write_made_nodes};
    use crate::history;
    use crate::prolly;
    use crate::record::Nonce;
    use crate::storage::{BackendRead, BackendTxn, Head, ObjKind, Repr};
    use crate::systables::{GRANTS_TABLE, SystemRecord, read_record, read_system};
    use crate::trash::{DeleteReasons, TrashEntry};

    fn head_db(r: &dyn BackendRead) -> Result<(Option<Commit>, DbRoot)> {
        let head = r.head();
        if head.commit == Hash::ZERO {
            return Ok((None, DbRoot::default()));
        }
        let c = commit::read_commit(r, &head.commit)?;
        let db = commit::read_db(r, &c.db_root)?;
        Ok((Some(c), db))
    }

    /// The header of session `id` in the root of commit `at`: `None` when
    /// that root has none, [`Error::Purged`] when it was masked.
    pub fn read_header(r: &dyn BackendRead, at: &Hash, id: &Hash) -> Result<Option<Session>> {
        let c = commit::read_commit(r, at)?;
        let db = commit::read_db(r, &c.db_root)?;
        read_system::<Session>(r, &db, id)
    }

    /// Stores the header record of `s` (nonces from `fresh`) and returns the
    /// session id and the record version; the caller puts
    /// `(_sessions, id in hex) -> version` into the commit that opens it.
    /// The record is built once and passes [`crate::trash::erase_gate`]
    /// before it is stored: while a purge waits for its rewrite,
    /// a target value or nonce in it is `purge-target-reintroduced` and
    /// nothing is stored.
    pub fn stage_header(txn: &mut dyn BackendTxn, s: &Session, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<(Hash, Hash)> {
        let id = s.id()?;
        let rec = s.to_record(fresh)?;
        crate::trash::erase_gate(&*txn, std::slice::from_ref(&rec), None)?;
        let version = txn.put_object(ObjKind::RECORD, &rec.encode()?)?;
        Ok((id, version))
    }

    /// Opens session `s`: one commit on the head whose session is `s` and
    /// whose only change is its header in `_sessions`, at
    /// `commit::local_time(parent, now_ms)`, published with
    /// [`history::step`]. The parent session and the grant, when named,
    /// must already be in the head's `_sessions` and `_grants`; a header
    /// already there is [`Error::Invalid`], and so is a header the purge
    /// gate refuses ([`stage_header`]). Returns the id and the new head;
    /// the caller commits the transaction.
    #[cfg(feature = "admin")]
    pub fn open_session(
        txn: &mut dyn BackendTxn,
        s: &Session,
        now_ms: i64,
        fresh: &mut dyn FnMut() -> Result<Nonce>,
    ) -> Result<(Hash, Head)> {
        let id = s.id()?;
        let (head, db) = head_db(&*txn)?;
        if read_record(&*txn, &db, SESSIONS_TABLE, &id.to_hex())?.is_some() {
            return Err(Error::invalid("session header is already in _sessions"));
        }
        if let Some(p) = &s.parent
            && read_record(&*txn, &db, SESSIONS_TABLE, &p.to_hex())?.is_none()
        {
            return Err(Error::invalid("parent session header is not in _sessions"));
        }
        if let Some(g) = &s.grant
            && read_record(&*txn, &db, GRANTS_TABLE, &g.to_hex())?.is_none()
        {
            return Err(Error::invalid("grant is not in _grants"));
        }
        let (_, version) = stage_header(txn, s, fresh)?;
        let edits: BTreeMap<Vec<u8>, Option<Hash>> = [(id.to_hex().into_bytes(), Some(version))].into();
        let root = db.get(SESSIONS_TABLE).unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &edits)?;
        write_made_nodes(txn, &up.nodes)?;
        let mut tables: Vec<(&str, Hash)> =
            db.tables.iter().filter(|(n, _)| n != SESSIONS_TABLE).map(|(n, h)| (n.as_str(), *h)).collect();
        tables.push((SESSIONS_TABLE, up.root));
        let db_root = commit::write_db(txn, &tables)?;
        let parent = txn.head();
        let c = Commit {
            parents: head.as_ref().map(|_| parent.commit).into_iter().collect(),
            db_root,
            level_roots: Vec::new(),
            time_ms: commit::local_time(&[parent.time_ms], now_ms)?,
            session: id,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        history::write_step(txn, &c)?;
        Ok((id, txn.head()))
    }

    /// The publish check of one session named by a commit whose root is
    /// `db`: its header is in `_sessions` and decodes as a [`Session`] whose
    /// id is its record id (a synthetic header with its derived nonces), or
    /// it is masked (its values are gone; the record hash still binds
    /// them). Anything else is [`Error::Invalid`].
    pub fn check_header(r: &dyn BackendRead, db: &DbRoot, id: &Hash) -> Result<()> {
        match read_system::<Session>(r, db, id) {
            Ok(Some(_)) | Err(Error::Purged) => Ok(()),
            Ok(None) => Err(Error::invalid("session header is not in the commit's _sessions table")),
            Err(Error::Invalid { what }) => Err(Error::invalid(&format!("session header is not valid: {what}"))),
            Err(e) => Err(e),
        }
    }

    /// [`check_header`] for every session `c` names (its own and its
    /// attribution's), in `c`'s root. [`commit::verify_commit`] runs the
    /// same check.
    pub fn verify_headers(r: &dyn BackendRead, c: &Commit) -> Result<()> {
        let db = commit::read_db(r, &c.db_root)?;
        let mut sessions = vec![c.session];
        if let Some(a) = &c.attribution {
            sessions.extend(commit::read_attribution(r, a)?.sessions());
        }
        for s in &sessions {
            check_header(r, &db, s)?;
        }
        Ok(())
    }

    /// [`DeleteReasons`] from session headers: finds the deleting commit by
    /// the tombstone's sequence number, reads the header of the
    /// tombstone's session in that commit's root, and returns the reason
    /// its `deletes` gives the record. No header, a masked header, or no
    /// matching entry answers `None`.
    ///
    /// A header is cached with its record version, and the version's form
    /// is read again in the view of every call: a header masked after it
    /// was cached (by a purge, before or after its rewrite) answers `None`
    /// on any later view, as a new resolver does.
    #[derive(Debug, Default)]
    pub struct SessionReasons {
        cache: RefCell<BTreeMap<(Hash, Hash), Option<Cached>>>,
    }

    /// A header read in full and its record version.
    type Cached = (Hash, Session);

    /// The record version of session `id`'s header in the root of commit
    /// `at`, if there is one.
    fn header_version(r: &dyn BackendRead, at: &Hash, id: &Hash) -> Result<Option<Hash>> {
        let c = commit::read_commit(r, at)?;
        let db = commit::read_db(r, &c.db_root)?;
        match db.get(SESSIONS_TABLE) {
            Some(root) => prolly::get(&StoreNodes(r), &root, id.to_hex().as_bytes()),
            None => Ok(None),
        }
    }

    impl SessionReasons {
        /// An empty cache.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }
    }

    impl DeleteReasons for SessionReasons {
        fn reason(&self, r: &dyn BackendRead, entry: &TrashEntry) -> Result<Option<String>> {
            let deleting = history::commit_at(r, entry.seq)?.ok_or(Error::Corrupt {
                page: None,
                what: "tombstone commit is not indexed",
            })?;
            let key = (deleting.commit, entry.session);
            if !self.cache.borrow().contains_key(&key) {
                let header = match read_header(r, &deleting.commit, &entry.session) {
                    Err(Error::Purged) => None,
                    other => other?,
                };
                let cached = match (header, header_version(r, &deleting.commit, &entry.session)?) {
                    (Some(h), Some(v)) => Some((v, h)),
                    _ => None,
                };
                self.cache.borrow_mut().insert(key, cached);
            }
            let cache = self.cache.borrow();
            let Some((version, header)) = cache.get(&key).and_then(Option::as_ref) else { return Ok(None) };
            // Masked since it was cached: the values are gone.
            if r.object(version)?.is_none_or(|o| o.repr != Repr::Full) {
                return Ok(None);
            }
            Ok(header.reason_for(&entry.table, &entry.id).map(str::to_owned))
        }
    }
}
