// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The salted scan credential of an immediate purge and the purge gate.
//!
//! A credential holds, for every searched field of every target version,
//! `SHA256("cretula/v1/purge-scan\0" || salt || content)` of:
//!
//! | content | of |
//! |---|---|
//! | `"v" || CE(scalar)` | every scalar of the value except `Null` (lists and map values one by one; bytes that decode as `CE` are opened and scanned too) |
//! | `"n" || text::normalize(s)` | every string scalar, when the normal form is not empty |
//! | `"k" || nonce` | the field's nonce |
//!
//! Lists, maps, and bytes opened as `CE` share one depth budget of
//! [`ce::MAX_DEPTH`] levels, counted across the outer value and everything
//! opened inside it. A value the scan cannot open to the end is
//! [`Error::Limit`], never a value with fewer contents: building a
//! credential, the residue scan, and the write gate all fail closed on it.
//!
//! A value hits when any of its contents does, except a key position: a
//! string of a system record (table name starting with `_`) that is
//! exactly a table name or record id equal to a target value. Keys are
//! outside the purge and the preview lists them; a data value of a
//! user record still hits. The credential never holds
//! a value or an unsalted digest; it lives in the local store only and the
//! purge rewrite drops it with the old file.
//!
//! Everything here is pure; storage glue is in `crate::trash`.

use std::collections::BTreeSet;

use super::codes::ReasonInstance;
use super::report::Report;
use super::{bad, ce_bytes, sha};
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::record::{Nonce, Record};
use crate::text;

/// Domain of credential digests.
pub const DOMAIN_PURGE_SCAN: &[u8] = b"cretula/v1/purge-scan\0";
/// First bytes of an encoded credential.
pub const CREDENTIAL_MAGIC: &[u8] = b"cretula/v1/purge-credential\0";
/// Code of a purge whose own report would carry a target value.
pub const PURGE_OUTPUT_HIT: &str = "purge-output-hit";
/// Code of a write that brings a target value back while a purge waits for
/// its rewrite.
pub const PURGE_TARGET_REINTRODUCED: &str = "purge-target-reintroduced";
/// Code of a purge of a control version in force.
pub const PURGE_ACTIVE_CONTROL: &str = "purge-active-control";

/// A place a target value or nonce was found: one field of one stored
/// record version.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record version.
    pub version: Hash,
    /// Top-level field.
    pub field: String,
}

impl Position {
    fn to_value(&self) -> Value {
        Value::List(vec![
            Value::Str(self.table.clone()),
            Value::Str(self.id.clone()),
            Value::Bytes(self.version.0.to_vec()),
            Value::Str(self.field.clone()),
        ])
    }

    fn from_value(v: &Value) -> Result<Self> {
        match v {
            Value::List(items) => match items.as_slice() {
                [Value::Str(table), Value::Str(id), Value::Bytes(h), Value::Str(field)] => Ok(Position {
                    table: table.clone(),
                    id: id.clone(),
                    version: Hash(h.as_slice().try_into().map_err(|_| bad("credential position hash is not 32 bytes"))?),
                    field: field.clone(),
                }),
                _ => Err(bad("credential position is not [table, id, version, field]")),
            },
            _ => Err(bad("credential position is not a list")),
        }
    }
}

/// The salted scan credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanCredential {
    /// The plan it was made for.
    pub plan_hash: Hash,
    /// 32 bytes from the operating system.
    pub salt: [u8; 32],
    /// Salted digests of every searched content.
    pub digests: BTreeSet<Hash>,
    /// The explicit keep list: positions the owner keeps, by position only.
    pub keep: BTreeSet<Position>,
    /// Salted digests (`"v" || CE(Str)`) of the table names and record ids
    /// equal to a target value: keys are outside the purge and the
    /// preview lists them, so a string scalar of a system record equal to
    /// one of them is a key position, not a hit.
    pub keys: BTreeSet<Hash>,
}

/// The [`Error::Limit`] of a value the scan cannot open to the end.
fn too_deep() -> Error {
    Error::Limit {
        what: "purge scan depth",
        max: ce::MAX_DEPTH as u64,
    }
}

/// Every scalar of `v`, which sits under `depth` levels. A list, a map, and
/// bytes opened as `CE` are one level each, one budget of [`ce::MAX_DEPTH`]
/// across the outer value and every value opened inside it: a scan never
/// stops early, a value it cannot open to the end is an error.
///
/// Bytes are opened only when they are a whole canonical value on their own
/// (`ce::decode`, its own budget); anything else (cut short, trailing bytes,
/// a non-canonical varint) is an opaque scalar compared as it is, and as a
/// string when it is valid UTF-8. Matching is by whole value: a target
/// embedded inside a longer string or inside such opaque bytes is not
/// found, since the credential keeps only salted digests. Bytes
/// whose own nesting is past [`ce::MAX_DEPTH`] cannot be told apart from a
/// value too deep to open, so they are an error too.
fn scalars(v: &Value, out: &mut Vec<Value>, depth: usize) -> Result<()> {
    match v {
        Value::Null => {}
        Value::List(_) | Value::Map(_) if depth >= ce::MAX_DEPTH => return Err(too_deep()),
        Value::List(items) => {
            for i in items {
                scalars(i, out, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            for (_, i) in entries {
                scalars(i, out, depth + 1)?;
            }
        }
        Value::Bytes(b) => {
            out.push(v.clone());
            // Bytes may be a text stored as raw UTF-8, whether or not they
            // also read as an encoded value: compared as that text as well.
            if let Ok(s) = std::str::from_utf8(b) {
                out.push(Value::Str(s.to_owned()));
            }
            match ce::decode(b) {
                Ok(inner) if depth < ce::MAX_DEPTH => scalars(&inner, out, depth + 1)?,
                Ok(_) | Err(ce::Error::DepthLimit) => return Err(too_deep()),
                Err(_) => {}
            }
        }
        other => out.push(other.clone()),
    }
    Ok(())
}

/// The searched contents of one value (module docs), unsalted.
///
/// # Errors
///
/// [`Error::Invalid`] when a scalar does not encode; [`Error::Limit`] when
/// the value nests, counting bytes opened as `CE`, deeper than
/// [`ce::MAX_DEPTH`].
pub fn value_contents(v: &Value) -> Result<Vec<Vec<u8>>> {
    let mut sc = Vec::new();
    scalars(v, &mut sc, 0)?;
    let mut out = Vec::new();
    for s in &sc {
        out.extend(scalar_contents(s)?);
    }
    Ok(out)
}

/// The searched contents of one scalar: `"v" || CE`, and for a string its
/// normal form.
fn scalar_contents(s: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(2);
    let mut c = b"v".to_vec();
    c.extend_from_slice(&ce_bytes(s)?);
    out.push(c);
    if let Value::Str(t) = s {
        let n = text::normalize(t);
        if !n.is_empty() {
            let mut c = b"n".to_vec();
            c.extend_from_slice(n.as_bytes());
            out.push(c);
        }
    }
    Ok(out)
}

fn nonce_content(n: &Nonce) -> Vec<u8> {
    let mut c = b"k".to_vec();
    c.extend_from_slice(n);
    c
}

impl ScanCredential {
    /// A credential over `fields` of every target version in `targets`
    /// (full records). A field a version does not have adds nothing.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn new(plan_hash: Hash, salt: [u8; 32], targets: &[Record], fields: &[String], keep: BTreeSet<Position>) -> Result<Self> {
        let mut c = ScanCredential {
            plan_hash,
            salt,
            digests: BTreeSet::new(),
            keep,
            keys: BTreeSet::new(),
        };
        for rec in targets {
            for f in rec.fields.iter().filter(|f| fields.contains(&f.name)) {
                for content in value_contents(&f.value)? {
                    let d = c.digest(&content);
                    c.digests.insert(d);
                }
                let d = c.digest(&nonce_content(&f.nonce));
                c.digests.insert(d);
            }
        }
        Ok(c)
    }

    fn digest(&self, content: &[u8]) -> Hash {
        sha(&[DOMAIN_PURGE_SCAN, &self.salt, content])
    }

    /// Whether any searched content of `v` is a target's.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_value(&self, v: &Value) -> Result<bool> {
        Ok(value_contents(v)?.iter().any(|c| self.digests.contains(&self.digest(c))))
    }

    /// Whether `n` is a target field's nonce.
    #[must_use]
    pub fn hits_nonce(&self, n: &Nonce) -> bool {
        self.digests.contains(&self.digest(&nonce_content(n)))
    }

    /// Whether the text `s` (a table name or a record id) is a target value.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_text(&self, s: &str) -> Result<bool> {
        self.hits_value(&Value::Str(s.to_owned()))
    }

    fn key_digest(&self, text: &str) -> Result<Hash> {
        let mut c = b"v".to_vec();
        c.extend_from_slice(&ce_bytes(&Value::Str(text.to_owned()))?);
        Ok(self.digest(&c))
    }

    /// Records `text` (a table name or record id equal to a target value)
    /// as a key position.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn add_key(&mut self, text: &str) -> Result<()> {
        let d = self.key_digest(text)?;
        self.keys.insert(d);
        Ok(())
    }

    /// Whether string `s` in a record of `table` is a key position: the
    /// table is a system table and `s` is exactly a recorded key.
    fn key_position(&self, table: &str, s: &Value) -> Result<bool> {
        match s {
            Value::Str(t) if table.starts_with('_') && !self.keys.is_empty() => Ok(self.keys.contains(&self.key_digest(t)?)),
            _ => Ok(false),
        }
    }

    /// The fields of `rec` whose value or nonce hits, in record order. A
    /// string of a system record that is exactly a recorded key is a key
    /// position and does not hit; the same text in a user record is a
    /// data value and does.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hit_fields(&self, rec: &Record) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for f in &rec.fields {
            let mut hit = self.hits_nonce(&f.nonce);
            if !hit {
                let mut sc = Vec::new();
                scalars(&f.value, &mut sc, 0)?;
                for s in &sc {
                    if self.key_position(&rec.table, s)? {
                        continue;
                    }
                    if scalar_contents(s)?.iter().any(|c| self.digests.contains(&self.digest(c))) {
                        hit = true;
                        break;
                    }
                }
            }
            if hit {
                out.push(f.name.clone());
            }
        }
        Ok(out)
    }

    /// The bytes stored for this credential.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it does not encode.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let v = Value::Map(vec![
            (
                "digests".to_owned(),
                Value::List(self.digests.iter().map(|d| Value::Bytes(d.0.to_vec())).collect()),
            ),
            ("keep".to_owned(), Value::List(self.keep.iter().map(Position::to_value).collect())),
            (
                "keys".to_owned(),
                Value::List(self.keys.iter().map(|d| Value::Bytes(d.0.to_vec())).collect()),
            ),
            ("plan".to_owned(), Value::Bytes(self.plan_hash.0.to_vec())),
            ("salt".to_owned(), Value::Bytes(self.salt.to_vec())),
        ]);
        let mut out = CREDENTIAL_MAGIC.to_vec();
        out.extend_from_slice(&ce_bytes(&v)?);
        Ok(out)
    }

    /// Reads [`ScanCredential::encode`] back.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything else.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let body = b.strip_prefix(CREDENTIAL_MAGIC).ok_or_else(|| bad("not a purge scan credential"))?;
        let v = ce::decode(body).map_err(|e| bad(&format!("purge scan credential: {e}")))?;
        let Value::Map(m) = &v else { return Err(bad("purge scan credential is not a map")) };
        let get = |k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v).ok_or_else(|| bad("purge scan credential misses a key"));
        let h32 = |v: &Value| -> Result<[u8; 32]> {
            match v {
                Value::Bytes(b) => b.as_slice().try_into().map_err(|_| bad("credential hash is not 32 bytes")),
                _ => Err(bad("credential hash is not bytes")),
            }
        };
        let list = |v: &Value| -> Result<Vec<Value>> {
            match v {
                Value::List(l) => Ok(l.clone()),
                _ => Err(bad("credential list is not a list")),
            }
        };
        let c = ScanCredential {
            plan_hash: Hash(h32(get("plan")?)?),
            salt: h32(get("salt")?)?,
            digests: list(get("digests")?)?.iter().map(|d| h32(d).map(Hash)).collect::<Result<_>>()?,
            keep: list(get("keep")?)?.iter().map(Position::from_value).collect::<Result<_>>()?,
            keys: list(get("keys")?)?.iter().map(|d| h32(d).map(Hash)).collect::<Result<_>>()?,
        };
        if c.encode()? != b {
            return Err(bad("purge scan credential is not canonical"));
        }
        Ok(c)
    }
}

/// Every dimension value of report keys 9, 14, and 17 (groups, drift
/// groups, reason objects), in report order.
#[must_use]
pub fn report_dims(report: &Report) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for g in &report.groups {
        for d in g.group.dims.iter().flatten() {
            out.push((g.group.table.clone(), d.clone()));
        }
    }
    if let Some(drift) = &report.drift {
        for g in &drift.groups {
            for d in g.group.dims.iter().flatten() {
                out.push((g.group.table.clone(), d.clone()));
            }
        }
    }
    for r in &report.reasons {
        for d in r.instance.dims().into_iter().flatten() {
            out.push((r.instance.table().unwrap_or_default().to_owned(), d.clone()));
        }
    }
    out
}

/// The first table whose report dimension value hits `cred`, if any.
///
/// # Errors
///
/// As [`value_contents`].
pub fn report_hit(cred: &ScanCredential, report: &Report) -> Result<Option<String>> {
    for (table, v) in report_dims(report) {
        if cred.hits_value(&v)? {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

/// The refusal of a purge reason: [`Error::Invalid`] whose text starts
/// with the code, then the object.
#[must_use]
pub fn refusal(code: &str, instance: &ReasonInstance) -> Error {
    Error::invalid(&format!("{code}: {:?}", instance.object_value()))
}

/// P1 refuses when its own report carries a target value:
/// [`PURGE_OUTPUT_HIT`], nothing written.
///
/// # Errors
///
/// [`Error::Invalid`] naming [`PURGE_OUTPUT_HIT`] on a hit.
pub fn output_gate(cred: &ScanCredential, report: &Report) -> Result<()> {
    if report_hit(cred, report)?.is_some() {
        return Err(output_hit());
    }
    Ok(())
}

/// The [`PURGE_OUTPUT_HIT`] refusal (object all `Null`).
#[must_use]
pub fn output_hit() -> Error {
    match ReasonInstance::new(PURGE_OUTPUT_HIT, None, None, None) {
        Ok(i) => refusal(PURGE_OUTPUT_HIT, &i),
        Err(e) => e,
    }
}

/// The purge gate of a local write while a purge waits for its rewrite:
/// every value and nonce of every
/// record version the write stores, and every dimension value of the
/// report it lands. A hit is [`PURGE_TARGET_REINTRODUCED`], object
/// `[table, Null, Null]`; no confirmation releases it.
///
/// # Errors
///
/// [`Error::Invalid`] naming [`PURGE_TARGET_REINTRODUCED`] on a hit.
pub fn write_gate(cred: &ScanCredential, written: &[Record], report: Option<&Report>) -> Result<()> {
    let mut table = None;
    for rec in written {
        if !cred.hit_fields(rec)?.is_empty() {
            table = Some(rec.table.clone());
            break;
        }
    }
    if table.is_none()
        && let Some(r) = report
    {
        table = report_hit(cred, r)?;
    }
    match table {
        Some(t) => Err(refusal(
            PURGE_TARGET_REINTRODUCED,
            &ReasonInstance::new(PURGE_TARGET_REINTRODUCED, Some(&t), None, None)?,
        )),
        None => Ok(()),
    }
}
