// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Record layouts of the engine's system tables: `_reverts`, `_suspends`,
//! `_grants`, `_adopts`, and the minimal `_reports` record. Session headers
//! (`_sessions`) are in [`crate::session`]. Also the list of append-only
//! tables and where system records go in the dump.
//!
//! # One layout per table
//!
//! A system record is an ordinary record ([`crate::record`]) whose
//! top-level fields are fixed: names, order, and value types below, nothing
//! more and nothing less. Hashes are 32-byte `bytes` values, never zero;
//! optional values are `null` when absent (the field is still there);
//! integers are `int`. Decoding re-encodes and compares, so each value has
//! one record layout.
//!
//! The record id is the content id, 64 lower-case hex digits:
//!
//! ```text
//! id = SHA256(domain || CE(map of the id fields, in order))
//! ```
//!
//! The id covers values only, not the field nonces, so the same content has
//! the same id on every machine. A record whose id is not its content id is
//! rejected.
//!
//! The `reason` of `_reverts`, `_suspends`, and `_adopts` (and of each
//! `_sessions` deletion) is a [`reason_code`], not free text.
//!
//! | Table | Domain | Id fields | Other fields |
//! |---|---|---|---|
//! | `_reverts` | `cretula/v1/revert\0` | `session`, `by_session`, `reason` | |
//! | `_suspends` | `cretula/v1/suspend\0` | `kind` = `"suspend"`, `session`, `by`, `reason`; or `kind` = `"lift"`, `suspend`, `by` | |
//! | `_grants` | `cretula/v1/grant\0` | `actor`, `scope`, `tables`, `limits` {`insert`, `modify`, `delete`}, `max_level_touched`, `max_loss_weight`, `expires_ms`, `instruction_ref`, `instruction_hash`, `issued_by` | `sigs` |
//! | `_adopts` | `cretula/v1/adopt\0` | `from`, `kind` (`"write"` or `"delete"`), `table`, `id`, `field`, `to`, `by`, `reason`, `supersedes` | |
//! | `_sessions` | `cretula/v1/session\0` | see [`crate::session`] | |
//!
//! `_reports` holds impact report bodies: id = the report hash in hex, one
//! field `body` (bytes). How the hash is computed from the body belongs to
//! the guard stage; this layer does not check it.
//!
//! Signatures in `_grants` are binary SSHSIG blobs: 0 to
//! [`MAX_GRANT_SIGS`], strictly ascending by bytes, each an Ed25519 or
//! RSA-4096 frame in its one form ([`grant_sig`]). Encoding and decoding
//! check that; whether they verify is the guard's check.
//!
//! [`APPEND_ONLY_TABLES`] are never changed or deleted once written.
//! [`scope_rule`] gives the dump scope of each system table: `_sessions` by
//! the UTC month of `started_ms` ([`month_scope`]); `_grants`, `_reverts`,
//! `_suspends`, `_reports`, `_adopts`, `_batches`, and `_seals` by the first
//! two hex digits of the record id ([`id_scope`]); `_claims` by the claim's
//! writing session ([`session_bucket`]). The layouts of `_claims`,
//! `_batches`, and `_seals` are in [`crate::evidence`].

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::evidence::Sig;
use crate::record::{self, Field, Nonce, Record};

/// Table of reverts.
pub const REVERTS_TABLE: &str = "_reverts";
/// Table of suspensions and lifts.
pub const SUSPENDS_TABLE: &str = "_suspends";
/// Table of signed grants.
pub const GRANTS_TABLE: &str = "_grants";
/// Table of impact reports.
pub const REPORTS_TABLE: &str = crate::commit::REPORTS_TABLE;
/// Table of adoptions.
pub const ADOPTS_TABLE: &str = "_adopts";
/// Table of session headers.
pub const SESSIONS_TABLE: &str = crate::commit::SESSIONS_TABLE;
/// Table of claims ([`crate::evidence::SignedClaim`]).
pub const CLAIMS_TABLE: &str = "_claims";
/// Table of batches ([`crate::evidence::Batch`]).
pub const BATCHES_TABLE: &str = "_batches";
/// Table of seals ([`crate::evidence::Seal`]).
pub const SEALS_TABLE: &str = "_seals";
/// Tables whose records are never changed or deleted once written. A
/// deletion in one of them cannot be adopted.
pub const APPEND_ONLY_TABLES: [&str; 8] = [
    SESSIONS_TABLE,
    CLAIMS_TABLE,
    BATCHES_TABLE,
    SEALS_TABLE,
    GRANTS_TABLE,
    SUSPENDS_TABLE,
    REPORTS_TABLE,
    ADOPTS_TABLE,
];
/// Domain of [`Revert`] ids.
pub const DOMAIN_REVERT: &[u8] = b"cretula/v1/revert\0";
/// Domain of [`Suspension`] ids.
pub const DOMAIN_SUSPEND: &[u8] = b"cretula/v1/suspend\0";
/// Domain of [`Grant`] ids.
pub const DOMAIN_GRANT: &[u8] = b"cretula/v1/grant\0";
/// Domain of [`Adopt`] ids.
pub const DOMAIN_ADOPT: &[u8] = b"cretula/v1/adopt\0";

/// Whether `table` is one of [`APPEND_ONLY_TABLES`].
#[must_use]
pub fn is_append_only(table: &str) -> bool {
    APPEND_ONLY_TABLES.contains(&table)
}

/// Content id: `SHA256(domain || CE(map of fields))`.
pub fn content_id(domain: &[u8], fields: &[(String, Value)]) -> Result<Hash> {
    let ce = ce::encode(&Value::Map(fields.to_vec())).map_err(|e| Error::invalid(&format!("system record: {e}")))?;
    let mut h = Sha256::new();
    h.update(domain);
    h.update(&ce);
    Ok(Hash(h.finalize()))
}

/// A record of a system table with a fixed layout and a content id.
pub trait SystemRecord: Sized {
    /// Table the record lives in.
    const TABLE: &'static str;
    /// Domain of the content id.
    const DOMAIN: &'static [u8];

    /// The fields the id covers, in order. Checks the value's rules.
    fn id_fields(&self) -> Result<Vec<(String, Value)>>;

    /// Fields after the id fields that the id does not cover.
    fn extra_fields(&self) -> Result<Vec<(String, Value)>> {
        Ok(Vec::new())
    }

    /// Reads a value from all its fields (id fields, then extra fields).
    /// The result is checked by re-encoding in [`SystemRecord::from_fields`].
    fn parse(fields: &[(String, Value)]) -> Result<Self>;

    /// The content id.
    fn id(&self) -> Result<Hash> {
        content_id(Self::DOMAIN, &self.id_fields()?)
    }

    /// All fields, in record order.
    fn fields(&self) -> Result<Vec<(String, Value)>> {
        let mut out = self.id_fields()?;
        out.extend(self.extra_fields()?);
        Ok(out)
    }

    /// Reads a value and rejects any layout but the canonical one.
    fn from_fields(fields: &[(String, Value)]) -> Result<Self> {
        let v = Self::parse(fields)?;
        if v.fields()? != fields {
            return Err(Error::invalid("system record fields are not in their canonical layout"));
        }
        Ok(v)
    }

    /// The record: table [`SystemRecord::TABLE`], id = the content id in
    /// hex, one nonce from `fresh` per field in order.
    fn to_record(&self, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Record> {
        record_of(self, fresh)
    }

    /// Reads a record of [`SystemRecord::TABLE`] whose id is its content
    /// id.
    fn from_record(rec: &Record) -> Result<Self> {
        parse_record(rec)
    }
}

/// The default [`SystemRecord::to_record`].
pub(crate) fn record_of<T: SystemRecord>(v: &T, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Record> {
    let id = v.id()?;
    let mut out = Record::new(T::TABLE, &id.to_hex());
    for (name, value) in v.fields()? {
        out.fields.push(Field {
            name,
            nonce: fresh()?,
            value,
        });
    }
    Ok(out)
}

/// The default [`SystemRecord::from_record`].
pub(crate) fn parse_record<T: SystemRecord>(rec: &Record) -> Result<T> {
    if rec.table != T::TABLE {
        return Err(Error::invalid("record is not in this system table"));
    }
    let fields: Vec<(String, Value)> = rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
    let v = T::from_fields(&fields)?;
    if v.id()?.to_hex() != rec.id {
        return Err(Error::invalid("system record id is not its content id"));
    }
    Ok(v)
}

// ---------------------------------------------------------------- value helpers

pub(crate) fn hash_value(h: &Hash) -> Value {
    Value::Bytes(h.0.to_vec())
}

pub(crate) fn opt_hash_value(h: Option<&Hash>) -> Value {
    h.map_or(Value::Null, hash_value)
}

pub(crate) fn check_hash(h: &Hash, what: &str) -> Result<()> {
    if *h == Hash::ZERO {
        return Err(Error::invalid(&format!("{what} must not be zero")));
    }
    Ok(())
}

pub(crate) fn check_text(s: &str, what: &str) -> Result<()> {
    if s.is_empty() {
        return Err(Error::invalid(&format!("{what} must not be empty")));
    }
    Ok(())
}

/// Longest reason code, in bytes.
pub const MAX_REASON_CODE_LEN: usize = 32;

/// Checks a reason code: 1 to [`MAX_REASON_CODE_LEN`] bytes of words of
/// `a` to `z` joined by single `-` (`^[a-z]+(-[a-z]+)*$`). The reasons of
/// `_sessions` `deletes`, `_adopts`, `_reverts`, and `_suspends`, and of
/// proposal deletions, are codes, not text: those records decide replay,
/// so their Git history cannot be rewritten with masked versions without
/// changing the roots, and they must hold nothing that may need
/// erasing. Digits are refused too, which keeps out phone numbers, ids,
/// and dates. What a code means is the caller's table, not the engine's.
pub fn reason_code(s: &str, what: &str) -> Result<()> {
    let words_ok = s.split('-').all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()));
    if s.len() > MAX_REASON_CODE_LEN || !words_ok {
        return Err(Error::invalid(&format!(
            "{what} must be a code of 1 to 32 bytes: a-z words joined by single -"
        )));
    }
    Ok(())
}

pub(crate) fn check_key(table: &str, id: &str) -> Result<()> {
    if !record::table_name_ok(table) {
        return Err(Error::invalid("table name must be 1 to 128 bytes without NUL"));
    }
    if id.is_empty() || id.len() > record::MAX_ID_LEN || id.contains('\0') {
        return Err(Error::invalid("record id must be 1 to 512 bytes without NUL"));
    }
    Ok(())
}

/// Reads fields in a fixed order.
pub(crate) struct Fields<'a> {
    it: std::slice::Iter<'a, (String, Value)>,
}

impl<'a> Fields<'a> {
    pub(crate) fn new(fields: &'a [(String, Value)]) -> Self {
        Self { it: fields.iter() }
    }

    pub(crate) fn next(&mut self, name: &str) -> Result<&'a Value> {
        match self.it.next() {
            Some((n, v)) if n == name => Ok(v),
            _ => Err(Error::invalid(&format!("system record must have field {name:?} here"))),
        }
    }

    pub(crate) fn end(mut self) -> Result<()> {
        if self.it.next().is_some() {
            return Err(Error::invalid("system record has extra fields"));
        }
        Ok(())
    }

    pub(crate) fn text(&mut self, name: &str) -> Result<String> {
        match self.next(name)? {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(Error::invalid(&format!("field {name:?} must be a str"))),
        }
    }

    pub(crate) fn opt_text(&mut self, name: &str) -> Result<Option<String>> {
        match self.next(name)? {
            Value::Null => Ok(None),
            Value::Str(s) => Ok(Some(s.clone())),
            _ => Err(Error::invalid(&format!("field {name:?} must be a str or null"))),
        }
    }

    pub(crate) fn hash(&mut self, name: &str) -> Result<Hash> {
        hash_of(self.next(name)?, name)
    }

    pub(crate) fn opt_hash(&mut self, name: &str) -> Result<Option<Hash>> {
        match self.next(name)? {
            Value::Null => Ok(None),
            v => hash_of(v, name).map(Some),
        }
    }

    pub(crate) fn int(&mut self, name: &str) -> Result<i64> {
        int_of(self.next(name)?, name)
    }

    pub(crate) fn list(&mut self, name: &str) -> Result<&'a [Value]> {
        match self.next(name)? {
            Value::List(l) => Ok(l),
            _ => Err(Error::invalid(&format!("field {name:?} must be a list"))),
        }
    }
}

pub(crate) fn hash_of(v: &Value, name: &str) -> Result<Hash> {
    match v {
        Value::Bytes(b) => {
            let a: [u8; 32] = b
                .as_slice()
                .try_into()
                .map_err(|_| Error::invalid(&format!("field {name:?} must be 32 bytes")))?;
            Ok(Hash(a))
        }
        _ => Err(Error::invalid(&format!("field {name:?} must be bytes"))),
    }
}

fn int_of(v: &Value, name: &str) -> Result<i64> {
    match v {
        Value::Int(n) => Ok(*n),
        _ => Err(Error::invalid(&format!("field {name:?} must be an int"))),
    }
}

pub(crate) fn str_of(v: &Value, what: &str) -> Result<String> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        _ => Err(Error::invalid(&format!("{what} must be a str"))),
    }
}

fn u32_of(v: &Value, name: &str) -> Result<u32> {
    u32::try_from(int_of(v, name)?).map_err(|_| Error::invalid(&format!("field {name:?} must fit in u32")))
}

fn kv(name: &str, v: Value) -> (String, Value) {
    (name.to_owned(), v)
}

// ---------------------------------------------------------------- _reverts

/// `_reverts`: session `session` was reverted by session `by_session`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revert {
    /// The reverted session.
    pub session: Hash,
    /// The session that did the revert.
    pub by_session: Hash,
    /// Why, as a [`reason_code`].
    pub reason: String,
}

impl SystemRecord for Revert {
    const TABLE: &'static str = REVERTS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_REVERT;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        check_hash(&self.session, "reverted session")?;
        check_hash(&self.by_session, "reverting session")?;
        reason_code(&self.reason, "revert reason")?;
        Ok(vec![
            kv("session", hash_value(&self.session)),
            kv("by_session", hash_value(&self.by_session)),
            kv("reason", Value::Str(self.reason.clone())),
        ])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let out = Revert {
            session: f.hash("session")?,
            by_session: f.hash("by_session")?,
            reason: f.text("reason")?,
        };
        f.end()?;
        Ok(out)
    }
}

// ---------------------------------------------------------------- _suspends

/// `_suspends`: a suspension of a session, or the lift of one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suspension {
    /// Session `session` is suspended.
    Suspend {
        /// The suspended session.
        session: Hash,
        /// Actor who suspended it.
        by: String,
        /// Why, as a [`reason_code`].
        reason: String,
    },
    /// The suspension with id `suspend` is lifted.
    Lift {
        /// Id of the [`Suspension::Suspend`] record.
        suspend: Hash,
        /// Actor who lifted it.
        by: String,
    },
}

impl SystemRecord for Suspension {
    const TABLE: &'static str = SUSPENDS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_SUSPEND;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        match self {
            Suspension::Suspend { session, by, reason } => {
                check_hash(session, "suspended session")?;
                check_text(by, "suspending actor")?;
                reason_code(reason, "suspension reason")?;
                Ok(vec![
                    kv("kind", Value::Str("suspend".into())),
                    kv("session", hash_value(session)),
                    kv("by", Value::Str(by.clone())),
                    kv("reason", Value::Str(reason.clone())),
                ])
            }
            Suspension::Lift { suspend, by } => {
                check_hash(suspend, "lifted suspension")?;
                check_text(by, "lifting actor")?;
                Ok(vec![
                    kv("kind", Value::Str("lift".into())),
                    kv("suspend", hash_value(suspend)),
                    kv("by", Value::Str(by.clone())),
                ])
            }
        }
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let out = match f.text("kind")?.as_str() {
            "suspend" => Suspension::Suspend {
                session: f.hash("session")?,
                by: f.text("by")?,
                reason: f.text("reason")?,
            },
            "lift" => Suspension::Lift {
                suspend: f.hash("suspend")?,
                by: f.text("by")?,
            },
            _ => return Err(Error::invalid("suspension kind must be \"suspend\" or \"lift\"")),
        };
        f.end()?;
        Ok(out)
    }
}

// ---------------------------------------------------------------- _grants

/// How many records a grant allows to insert, modify, and delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantLimits {
    /// Inserts.
    pub insert: u32,
    /// Modifications.
    pub modify: u32,
    /// Deletions.
    pub delete: u32,
}

/// A grant: scope and limits signed in advance for one actor's work.
/// Its id (the hash sessions name in `grant`) covers these fields only,
/// not the signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Actor the work is given to.
    pub actor: String,
    /// Allowed scope, as query text.
    pub scope: String,
    /// Allowed tables, strictly ascending.
    pub tables: Vec<String>,
    /// Allowed counts.
    pub limits: GrantLimits,
    /// Highest grade level the work may touch.
    pub max_level_touched: u8,
    /// Most trust loss allowed.
    pub max_loss_weight: u32,
    /// Expiry, milliseconds since the Unix epoch, at least 1.
    pub expires_ms: i64,
    /// Public reference of the instruction.
    pub instruction_ref: String,
    /// SHA-256 of the instruction text.
    pub instruction_hash: Hash,
    /// Who issued it.
    pub issued_by: String,
}

/// Most signatures one `_grants` record holds.
pub const MAX_GRANT_SIGS: usize = 8;

/// `_grants`: a grant and its SSHSIG signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGrant {
    /// The grant.
    pub grant: Grant,
    /// SSHSIG blobs (binary form): 0 to [`MAX_GRANT_SIGS`], strictly
    /// ascending by bytes, each in the one form [`grant_sig`] takes.
    pub sigs: Vec<Vec<u8>>,
}

/// The `{key, sig}` of one stored `_grants` signature: the blob
/// must be exactly what `ssh-keygen -Y sign -n cretula` writes for an
/// Ed25519 or RSA-4096 key ([`Sig::framed_key`], then [`Sig::from_blob`]:
/// version 1, namespace [`crate::evidence::NAMESPACE`], empty reserved
/// string, `sha512`, the key's signature type and length), and framing the
/// result again must give the same bytes. The signature is not verified
/// here.
pub fn grant_sig(blob: &[u8]) -> Result<Sig> {
    let sig = Sig::from_blob(blob, &Sig::framed_key(blob)?)?;
    if sig.blob() != blob {
        return Err(Error::invalid("grant signature is not in its one stored form"));
    }
    Ok(sig)
}

impl SignedGrant {
    /// The signatures as `{key, sig}`, in stored order, each checked by
    /// [`grant_sig`], with the count and order rules.
    pub fn signatures(&self) -> Result<Vec<Sig>> {
        if self.sigs.len() > MAX_GRANT_SIGS {
            return Err(Error::invalid("a grant holds at most 8 signatures"));
        }
        if self.sigs.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(Error::invalid("grant signatures must be strictly ascending by bytes"));
        }
        self.sigs
            .iter()
            .map(|s| grant_sig(s).map_err(|e| Error::invalid(&format!("grant signature: {e}"))))
            .collect()
    }
}

impl SystemRecord for SignedGrant {
    const TABLE: &'static str = GRANTS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_GRANT;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        let g = &self.grant;
        check_text(&g.actor, "grant actor")?;
        check_text(&g.issued_by, "grant issuer")?;
        check_hash(&g.instruction_hash, "grant instruction hash")?;
        if g.expires_ms < 1 {
            return Err(Error::invalid("grant expiry must be at least 1"));
        }
        for (i, t) in g.tables.iter().enumerate() {
            if !record::table_name_ok(t) {
                return Err(Error::invalid("grant table name must be 1 to 128 bytes without NUL"));
            }
            if i > 0 && g.tables.get(i - 1).is_some_and(|p| p.as_bytes() >= t.as_bytes()) {
                return Err(Error::invalid("grant tables must be strictly ascending"));
            }
        }
        Ok(vec![
            kv("actor", Value::Str(g.actor.clone())),
            kv("scope", Value::Str(g.scope.clone())),
            kv("tables", Value::List(g.tables.iter().map(|t| Value::Str(t.clone())).collect())),
            kv(
                "limits",
                Value::Map(vec![
                    kv("insert", Value::Int(i64::from(g.limits.insert))),
                    kv("modify", Value::Int(i64::from(g.limits.modify))),
                    kv("delete", Value::Int(i64::from(g.limits.delete))),
                ]),
            ),
            kv("max_level_touched", Value::Int(i64::from(g.max_level_touched))),
            kv("max_loss_weight", Value::Int(i64::from(g.max_loss_weight))),
            kv("expires_ms", Value::Int(g.expires_ms)),
            kv("instruction_ref", Value::Str(g.instruction_ref.clone())),
            kv("instruction_hash", hash_value(&g.instruction_hash)),
            kv("issued_by", Value::Str(g.issued_by.clone())),
        ])
    }

    fn extra_fields(&self) -> Result<Vec<(String, Value)>> {
        self.signatures()?;
        Ok(vec![kv("sigs", Value::List(self.sigs.iter().map(|s| Value::Bytes(s.clone())).collect()))])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let actor = f.text("actor")?;
        let scope = f.text("scope")?;
        let tables = f.list("tables")?.iter().map(|v| str_of(v, "grant table")).collect::<Result<Vec<_>>>()?;
        let limits = match f.next("limits")? {
            Value::Map(m) => {
                let mut l = Fields::new(m);
                let out = GrantLimits {
                    insert: u32_of(l.next("insert")?, "insert")?,
                    modify: u32_of(l.next("modify")?, "modify")?,
                    delete: u32_of(l.next("delete")?, "delete")?,
                };
                l.end()?;
                out
            }
            _ => return Err(Error::invalid("field \"limits\" must be a map")),
        };
        let max_level_touched =
            u8::try_from(f.int("max_level_touched")?).map_err(|_| Error::invalid("max_level_touched must fit in u8"))?;
        let max_loss_weight = u32_of(f.next("max_loss_weight")?, "max_loss_weight")?;
        let expires_ms = f.int("expires_ms")?;
        let instruction_ref = f.text("instruction_ref")?;
        let instruction_hash = f.hash("instruction_hash")?;
        let issued_by = f.text("issued_by")?;
        let sigs = f
            .list("sigs")?
            .iter()
            .map(|v| match v {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(Error::invalid("grant signature must be bytes")),
            })
            .collect::<Result<Vec<_>>>()?;
        f.end()?;
        Ok(SignedGrant {
            grant: Grant {
                actor,
                scope,
                tables,
                limits,
                max_level_touched,
                max_loss_weight,
                expires_ms,
                instruction_ref,
                instruction_hash,
                issued_by,
            },
            sigs,
        })
    }
}

// ---------------------------------------------------------------- _reports

/// `_reports`: an impact report body under its report hash. The guard
/// stage defines the body and how the hash is computed; this layer stores
/// and reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Report hash; the record id is its hex.
    pub hash: Hash,
    /// Report body.
    pub body: Vec<u8>,
}

impl Report {
    /// The record, with one nonce from `fresh`.
    pub fn to_record(&self, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Record> {
        check_hash(&self.hash, "report hash")?;
        let mut out = Record::new(REPORTS_TABLE, &self.hash.to_hex());
        out.fields.push(Field {
            name: "body".into(),
            nonce: fresh()?,
            value: Value::Bytes(self.body.clone()),
        });
        Ok(out)
    }

    /// Reads a `_reports` record.
    pub fn from_record(rec: &Record) -> Result<Self> {
        if rec.table != REPORTS_TABLE {
            return Err(Error::invalid("record is not in _reports"));
        }
        let fields: Vec<(String, Value)> = rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
        let mut f = Fields::new(&fields);
        let body = match f.next("body")? {
            Value::Bytes(b) => b.clone(),
            _ => return Err(Error::invalid("report body must be bytes")),
        };
        f.end()?;
        let hash = parse_hex(&rec.id).ok_or_else(|| Error::invalid("report id must be 64 lower-case hex digits"))?;
        check_hash(&hash, "report hash")?;
        Ok(Report { hash, body })
    }
}

/// Parses 64 lower-case hex digits.
#[must_use]
pub fn parse_hex(s: &str) -> Option<Hash> {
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
    for (o, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        let (hi, lo) = (pair.first().copied()?, pair.get(1).copied()?);
        *o = (digit(hi)? << 4) | digit(lo)?;
    }
    Some(Hash(out))
}

// ---------------------------------------------------------------- _adopts

/// What an adoption takes over: a write or a deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptKind {
    /// A write of a record or of one top-level field.
    Write,
    /// A deletion of a record.
    Delete,
}

impl AdoptKind {
    fn as_str(self) -> &'static str {
        match self {
            AdoptKind::Write => "write",
            AdoptKind::Delete => "delete",
        }
    }
}

/// `_adopts`: the change to `(table, id, field)` first attributed to session
/// `from` (synthetic or provisional) now belongs to session `to`, as
/// declared by session `by`. It names no Git commit; the session
/// `from` already points at the replayed commit. A later adoption whose
/// `supersedes` names this one's id replaces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopt {
    /// Session the change was first attributed to.
    pub from: Hash,
    /// Write or deletion.
    pub kind: AdoptKind,
    /// Table of the changed record.
    pub table: String,
    /// Id of the changed record.
    pub id: String,
    /// Top-level field name, or `None` for the whole record. Always `None`
    /// for a deletion.
    pub field: Option<String>,
    /// Session the change belongs to now.
    pub to: Hash,
    /// Session that declares the adoption.
    pub by: Hash,
    /// Why the record was deleted, as a [`reason_code`]: required for a
    /// deletion, `None` for a write.
    pub reason: Option<String>,
    /// Id of the adoption this one replaces.
    pub supersedes: Option<Hash>,
}

impl SystemRecord for Adopt {
    const TABLE: &'static str = ADOPTS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_ADOPT;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        check_hash(&self.from, "adopted-from session")?;
        check_hash(&self.to, "adopting session")?;
        check_hash(&self.by, "declaring session")?;
        check_key(&self.table, &self.id)?;
        if let Some(f) = &self.field
            && (f.is_empty() || f.len() > record::MAX_NAME_LEN || f.contains('\0') || f == record::ELEMENT_KEY)
        {
            return Err(Error::invalid("adopted field must be a top-level field name"));
        }
        match (self.kind, &self.reason) {
            (AdoptKind::Write, None) => {}
            (AdoptKind::Write, Some(_)) => return Err(Error::invalid("a write adoption has no reason")),
            (AdoptKind::Delete, Some(r)) => {
                reason_code(r, "deletion adoption reason")?;
                if self.field.is_some() {
                    return Err(Error::invalid("a deletion adoption covers the whole record"));
                }
            }
            (AdoptKind::Delete, None) => return Err(Error::invalid("a deletion adoption needs a reason")),
        }
        if let Some(s) = &self.supersedes {
            check_hash(s, "superseded adoption")?;
        }
        Ok(vec![
            kv("from", hash_value(&self.from)),
            kv("kind", Value::Str(self.kind.as_str().into())),
            kv("table", Value::Str(self.table.clone())),
            kv("id", Value::Str(self.id.clone())),
            kv("field", self.field.clone().map_or(Value::Null, Value::Str)),
            kv("to", hash_value(&self.to)),
            kv("by", hash_value(&self.by)),
            kv("reason", self.reason.clone().map_or(Value::Null, Value::Str)),
            kv("supersedes", opt_hash_value(self.supersedes.as_ref())),
        ])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let from = f.hash("from")?;
        let kind = match f.text("kind")?.as_str() {
            "write" => AdoptKind::Write,
            "delete" => AdoptKind::Delete,
            _ => return Err(Error::invalid("adoption kind must be \"write\" or \"delete\"")),
        };
        let out = Adopt {
            from,
            kind,
            table: f.text("table")?,
            id: f.text("id")?,
            field: f.opt_text("field")?,
            to: f.hash("to")?,
            by: f.hash("by")?,
            reason: f.opt_text("reason")?,
            supersedes: f.opt_hash("supersedes")?,
        };
        f.end()?;
        Ok(out)
    }
}

// ---------------------------------------------------------------- dump scope

/// How the dump scope of a system table's records is found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeRule {
    /// UTC `yyyy-mm` of the header's `started_ms`: [`month_scope`].
    Month,
    /// First two hex digits of the record id: [`id_scope`].
    IdPrefix,
    /// The claim's writing session: scope = its first two hex digits, file
    /// = its first twelve ([`session_bucket`]). One session's claims share
    /// a file.
    Session,
}

/// The scope rule of system table `table`; `None` for any other table.
#[must_use]
pub fn scope_rule(table: &str) -> Option<ScopeRule> {
    match table {
        SESSIONS_TABLE => Some(ScopeRule::Month),
        GRANTS_TABLE | REVERTS_TABLE | SUSPENDS_TABLE | REPORTS_TABLE | ADOPTS_TABLE | BATCHES_TABLE | SEALS_TABLE => {
            Some(ScopeRule::IdPrefix)
        }
        CLAIMS_TABLE => Some(ScopeRule::Session),
        _ => None,
    }
}

/// Dump scope and file name of a claim written in session `session`
/// ([`ScopeRule::Session`]): its first 2 and first 12 hex digits.
#[must_use]
pub fn session_bucket(session: &Hash) -> (String, String) {
    let hex = session.to_hex();
    (hex.get(..2).unwrap_or_default().to_owned(), session.short())
}

/// The scope of record `id` in a table whose rule is
/// [`ScopeRule::IdPrefix`]: the first two digits of the id. Works on masked
/// records too, since it reads only the id. [`Error::Invalid`] for another
/// table or an id that is not 64 lower-case hex digits.
pub fn id_scope(table: &str, id: &str) -> Result<String> {
    if scope_rule(table) != Some(ScopeRule::IdPrefix) {
        return Err(Error::invalid("table is not scoped by record id"));
    }
    match (parse_hex(id), id.get(..2)) {
        (Some(_), Some(p)) => Ok(p.to_owned()),
        _ => Err(Error::invalid("system record id must be 64 lower-case hex digits")),
    }
}

/// The scope of a session header started at `started_ms` (milliseconds
/// since the Unix epoch): its UTC month, `yyyy-mm`.
#[must_use]
pub fn month_scope(started_ms: i64) -> String {
    let (y, m) = year_month(started_ms.div_euclid(86_400_000));
    format!("{y:04}-{m:02}")
}

/// Proleptic Gregorian year and month of a day count since 1970-01-01.
fn year_month(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m)
}

// ---------------------------------------------------------------- reading from a root

#[cfg(feature = "store")]
pub use store_glue::{read_report, read_system};

#[cfg(feature = "store")]
mod store_glue {
    use super::{REPORTS_TABLE, Report, SystemRecord};
    use crate::commit::DbRoot;
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::hashing::StoreNodes;
    use crate::prolly;
    use crate::record::Record;
    use crate::storage::{BackendRead, ObjKind, Repr};

    /// The record `(table, id)` in `db`: `None` when absent,
    /// [`Error::Purged`] when masked.
    pub(crate) fn read_record(r: &dyn BackendRead, db: &DbRoot, table: &str, id: &str) -> Result<Option<Record>> {
        let Some(root) = db.get(table) else {
            return Ok(None);
        };
        let Some(h) = prolly::get(&StoreNodes(r), &root, id.as_bytes())? else {
            return Ok(None);
        };
        let obj = r.object(&h)?.ok_or(Error::Corrupt {
            page: None,
            what: "tree leaf names a missing record",
        })?;
        if obj.kind != ObjKind::RECORD {
            return Err(Error::Corrupt {
                page: None,
                what: "tree leaf does not name a record",
            });
        }
        if obj.repr == Repr::Masked {
            return Err(Error::Purged);
        }
        let rec = Record::decode(&obj.bytes)?;
        if rec.table != table || rec.id != id {
            return Err(Error::Corrupt {
                page: None,
                what: "tree leaf names a record of another table or id",
            });
        }
        Ok(Some(rec))
    }

    /// The system record with content id `id` in `db`: `None` when absent,
    /// [`Error::Purged`] when masked, [`Error::Invalid`] when the stored
    /// record breaks its layout.
    pub fn read_system<T: SystemRecord>(r: &dyn BackendRead, db: &DbRoot, id: &Hash) -> Result<Option<T>> {
        match read_record(r, db, T::TABLE, &id.to_hex())? {
            Some(rec) => T::from_record(&rec).map(Some),
            None => Ok(None),
        }
    }

    /// The impact report with hash `hash` in `db`.
    pub fn read_report(r: &dyn BackendRead, db: &DbRoot, hash: &Hash) -> Result<Option<Report>> {
        match read_record(r, db, REPORTS_TABLE, &hash.to_hex())? {
            Some(rec) => Report::from_record(&rec).map(Some),
            None => Ok(None),
        }
    }
}

#[cfg(feature = "store")]
pub(crate) use store_glue::read_record;
