// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The salted scan credential of an immediate purge and the purge gate.
//!
//! A credential holds, for every searched field of every target version,
//! `SHA256("cretula/v1/purge-scan\0" || salt || content)` of:
//!
//! | content | of |
//! |---|---|
//! | `"v" || CE(scalar)` | every scalar of the value except `Null` (lists and map keys and values one by one; bytes that decode as `CE` are opened, and malformed `CE` bytes are scanned per-offset for embedded scalars of canonical length ≥ 6 bytes) |
//! | `"n" || text::normalize(s)` | every string scalar, when the normal form is not empty |
//! | `"k" || nonce` | the field's nonce |
//!
//! Lists, maps, and bytes opened as canonical `CE` share one depth budget of
//! [`ce::MAX_DEPTH`] levels, counted across the outer value and everything
//! opened inside it. Malformed `CE` bytes use a bounded per-offset scalar
//! scan with two meters, each linear in the value's length: bytes
//! inspected (UTF-8, number, long varint, and NUL checks) up to
//! `16 * len + 64 KiB`, and hash work (each salted digest 320 plus the
//! bytes it hashes) up to `4 * len + 1 MiB`. A value exceeding the depth
//! budget fails closed with [`Error::Limit`] everywhere. A value exceeding
//! the work budget fails closed with [`Error::Limit`] in the write gate
//! ([`GATE_WORK`]); the residue scan of a purge lists it as a hit it cannot
//! prove clean ([`ScanCredential::residue_fields`]), for the owner to add
//! to the targets or keep, so no value passes unscanned (see "Values the
//! scan cannot finish").
//!
//! In malformed `CE` bytes, an untagged map key `varint(len) || utf8` is
//! read at every offset where a key can start or end: right after a map or
//! list header, after any value read at an earlier offset, at the start of
//! the bytes, or right before the end of the bytes or a `CE` tag. Whether
//! an earlier key of the same map reads does not matter. An untagged key
//! holding a NUL byte is not read: arrays of small integers, sparse
//! zero-filled data, and NUL-terminated string tables would otherwise give
//! a candidate key every few bytes. A string target holding a NUL byte
//! written as such a key is therefore not found; as a tagged string it
//! still is.
//!
//! A value hits when any of its contents does, except a key position: a
//! string equal to a table name or record id that equals a target value,
//! at a place a system record's layout fixes for a table name or record
//! id (a session header's `touched` and `deletes` keys, an adoption's
//! `table` and `id`, a grant's `tables`, the tables of the `_guard` rows
//! `groups` and `protected` and an invariant rule row's `table` and
//! `target`, a `version` claim subject's table and id, a `purge` claim's
//! `targets` keys, and in a report body that
//! decodes as a report the keys of the `restore-at`, `undelete`, and
//! `revert-sessions` arguments, the table of each groups, fields, and drift
//! groups row, a reason object's table and, when that table is a system
//! table, its target, and each sample's table and id); or, in a
//! record the engine writes itself (the append-only system tables and
//! `_reverts`), a map key that is one of the engine's fixed schema keys
//! (the report's, and those of claim bodies, confirmations, signatures,
//! grant limits, and seal states) when the map decodes whole; or a code
//! the engine fills in at a fixed place: the `kind` of a session header;
//! an engine claim kind (`purge`, `confirm`, `retract`, `void`), the
//! subject tag of a claim, and a confirmation's `max_severity`; the `kind`
//! of a suspension or adoption; a reserved actor as a session header's,
//! a claim's, or a grant's `actor`, a grant's `issued_by`, or a
//! suspension's or adoption's `by`; and in a report body that
//! decodes as a report, the op kind and entry, the verdict, the grant
//! status, and each reason row's code and severities, export kind,
//! unverified cause, invariant status, and disabled detector. Keys are
//! outside the purge and the preview lists them; a data value of a user
//! record, a map key or code word of a user record or of a control table
//! (`_actors`, `_guard`, `_policy`, `_schema`), user-derived text in an
//! engine record (report dimension values, actors, session scope,
//! instruction references, claim bodies), and a string read from malformed
//! bytes still hit, also when the same text is a table name or record id
//! elsewhere.
//!
//! # Values the scan cannot finish
//!
//! Text dense in tabs (TSV and similar), 8-bit data whose bytes mostly lie
//! in 1 to 40, and adversarial inputs can exceed the work budget from about
//! 4 KiB on: the residue scan lists them as unproven hits and the write
//! gate refuses them with [`Error::Limit`] of [`GATE_WORK`]. As a target,
//! such a value is no error: its whole value and nonce are recorded and the
//! purge masks it, but the scalars inside it that the scan does not reach
//! within the budget are not recorded, so the write gate and later residue
//! scans do not look for them elsewhere.
//! The credential never holds a value or an unsalted digest; it lives in
//! the local store only and the purge rewrite drops it with the old file.
//!
//! # Known limit: large binary targets inside malformed bytes
//!
//! The credential holds salted digests only, not the lengths of the target
//! values. Inside malformed `CE` bytes, a `TAG_BYTES` slice of 128 bytes or
//! more that does not start the bytes is hashed only when what follows it
//! looks like a `CE` value boundary (`large_bytes_boundary_plausible`):
//! hashing every such slice of an ordinary 16 MiB random, encrypted, or
//! compressed blob would cost far more than the linear work budget. A
//! writer can therefore wrap an erased non-UTF-8 binary target of 128
//! bytes or more in malformed bytes with junk after it and pass the write
//! gate and the residue scan. Closing this needs the target lengths in the
//! credential, a persistent format change planned for format 0.3. String,
//! number, reference, and integer targets, binary targets under 128 bytes,
//! and any target in canonical `CE` are not affected.
//!
//! Everything here is pure; storage glue is in `crate::trash`.

use std::collections::BTreeSet;

use super::codes::ReasonInstance;
use super::report::{REPORT_KEYS, Report};
use super::{CONFIRM_KEYS, GUARD_TABLE, OpKind, Severity, bad, ce_bytes, decode_report, sha};
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::RESERVED_ACTORS;
use crate::record::{Field, Nonce, Record};
use crate::systables::{
    ADOPTS_TABLE, APPEND_ONLY_TABLES, CLAIMS_TABLE, GRANTS_TABLE, REPORTS_TABLE, REVERTS_TABLE, SESSIONS_TABLE, SUSPENDS_TABLE,
};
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
    /// preview lists them, so a string equal to one of them at a place a
    /// system record's layout fixes for a table name or record id is a key
    /// position, not a hit (module docs).
    pub keys: BTreeSet<Hash>,
}

/// The [`Error::Limit`] of a value the scan cannot open to the end.
fn too_deep() -> Error {
    Error::Limit {
        what: "purge scan depth",
        max: ce::MAX_DEPTH as u64,
    }
}

/// Minimum canonical CE byte length of a scalar matched during per-offset
/// tolerant scanning of malformed `Value::Bytes`.
///
/// Excludes 1-byte `Bool`, 2-5 byte small `Int` (`-134_217_728..=134_217_727`),
/// and 0-3 byte `Str`/`Bytes`/`Num`/`Ref` payloads so large random binary
/// blobs (up to 16 MiB) have negligible false-positive probability.
const MIN_TOLERANT_CE_LEN: usize = 6;
/// Bytes the scan of malformed bytes may inspect (UTF-8, number, long
/// varint, and NUL checks) per byte of the value.
const INSPECT_PER_BYTE: u64 = 16;
/// Hash work the scan of malformed bytes may spend per byte of the value:
/// each salted digest costs [`HASH_CALL_WORK`] plus the bytes it hashes.
const HASH_PER_BYTE: u64 = 4;
/// Allowance added to the inspection meter so small malformed values
/// always complete.
const INSPECT_BASE: u64 = 64 * 1024;
/// Allowance added to the hash meter so small malformed values always
/// complete (a few thousand digests, milliseconds).
const HASH_BASE: u64 = 1 << 20;
/// Hash work of one salted digest besides its payload: the domain and salt
/// block, the lookup, and for a string its normal form. Measured, these
/// cost about as much as hashing 320 more bytes.
const HASH_CALL_WORK: u64 = 320;
/// The `what` of the [`Error::Limit`] of a value the scan of malformed
/// bytes cannot finish within its work budget. The residue scan of a purge
/// lists such a position as a hit it cannot prove clean
/// ([`ScanCredential::residue_fields`]).
pub const SCAN_WORK: &str = "purge scan work";
/// The `what` of the [`Error::Limit`] of [`write_gate`] for such a value.
pub const GATE_WORK: &str =
    "purge write gate work: the value cannot be proven free of the erased values while the purge waits for its rewrite (finish the purge, then write it)";

/// Borrowed scalar visited during credential construction or scanning.
#[derive(Clone, Copy)]
enum ScalarRef<'a> {
    Bool(bool),
    Int(i64),
    Num(&'a str),
    Str(&'a str),
    Bytes(&'a [u8]),
    Ref(&'a str),
    /// A key of a map that decoded whole: compared as [`ScalarRef::Str`].
    Key(&'a str),
}

/// Claim kinds the engine itself states (`purge`, confirmations,
/// retractions, void claims).
const ENGINE_CLAIM_KINDS: [&str; 4] = ["purge", "confirm", "retract", "void"];
/// The tags of a claim subject.
const SUBJECT_TAGS: [&str; 5] = ["version", "key", "claim", "batch", "change"];

/// Kinds of a `_suspends` record.
const SUSPEND_KINDS: [&str; 2] = ["suspend", "lift"];
/// Kinds of an `_adopts` record.
const ADOPT_KINDS: [&str; 2] = ["write", "delete"];

/// A field value of `rec` with its engine-filled code positions set to
/// `Null` (module docs), or `None` when the field has none. In `_sessions`
/// the `kind` and a reserved `actor`; in `_claims` an engine claim `kind`,
/// a reserved `actor`, the subject tag, and a confirmation's
/// `max_severity`; in `_grants` a reserved `actor` or `issued_by`; in
/// `_suspends` and `_adopts` the `kind` and a reserved `by`; in `_reports`
/// the codes of a body that decodes as a report.
fn without_engine_codes(rec: &Record, f: &Field) -> Option<Value> {
    let reserved = |s: &String| RESERVED_ACTORS.contains(&s.as_str());
    match (rec.table.as_str(), f.name.as_str(), &f.value) {
        (SESSIONS_TABLE, "kind", Value::Str(s)) if OpKind::of_code(s).is_some() => Some(Value::Null),
        (SESSIONS_TABLE, "actor", Value::Str(s))
        | (CLAIMS_TABLE, "actor", Value::Str(s))
        | (GRANTS_TABLE, "actor" | "issued_by", Value::Str(s))
        | (SUSPENDS_TABLE | ADOPTS_TABLE, "by", Value::Str(s))
            if reserved(s) =>
        {
            Some(Value::Null)
        }
        (SUSPENDS_TABLE, "kind", Value::Str(s)) if SUSPEND_KINDS.contains(&s.as_str()) => Some(Value::Null),
        (ADOPTS_TABLE, "kind", Value::Str(s)) if ADOPT_KINDS.contains(&s.as_str()) => Some(Value::Null),
        (CLAIMS_TABLE, "kind", Value::Str(s)) if ENGINE_CLAIM_KINDS.contains(&s.as_str()) => Some(Value::Null),
        (CLAIMS_TABLE, "body", Value::Map(m))
            if rec.fields.iter().any(|k| k.name == "kind" && k.value == Value::Str("confirm".to_owned())) =>
        {
            let mut m = m.clone();
            for (k, x) in &mut m {
                if k == "max_severity" && matches!(x, Value::Str(s) if Severity::of_code(s).is_some()) {
                    *x = Value::Null;
                }
            }
            Some(Value::Map(m))
        }
        (CLAIMS_TABLE, "subject", Value::List(items))
            if items.first().is_some_and(|t| matches!(t, Value::Str(s) if SUBJECT_TAGS.contains(&s.as_str()))) =>
        {
            let mut items = items.clone();
            items[0] = Value::Null;
            Some(Value::List(items))
        }
        (REPORTS_TABLE, "body", Value::Bytes(b)) if decode_report(b).is_ok() => {
            let mut body = ce::decode(b).ok()?;
            strip_report_codes(&mut body);
            Some(body)
        }
        _ => None,
    }
}

/// Sets the code positions of a decoded report to `Null`: the op kind and
/// entry, the verdict, the grant status, each reason row's code and
/// severities, each export row's kind, each unverified row's cause, each
/// invariant row's status, and the disabled detector ids. Table names,
/// dimension values, actors, and every other text stay.
fn strip_report_codes(report: &mut Value) {
    let null_keys = |m: &mut Vec<(String, Value)>, keys: &[&str]| {
        for (k, x) in m.iter_mut() {
            if keys.contains(&k.as_str()) {
                *x = Value::Null;
            }
        }
    };
    let null_items = |rows: &mut Vec<Value>, at: &[usize]| {
        for row in rows.iter_mut() {
            if let Value::List(items) = row {
                for &i in at {
                    if let Some(x) = items.get_mut(i) {
                        *x = Value::Null;
                    }
                }
            }
        }
    };
    let Value::Map(entries) = report else { return };
    for (k, x) in entries.iter_mut() {
        match (k.as_str(), x) {
            ("op", Value::Map(m)) => null_keys(m, &["kind", "entry"]),
            ("verdict", Value::Map(m)) => null_keys(m, &["kind", "severity"]),
            ("grant", Value::Map(m)) => null_keys(m, &["status"]),
            ("reasons", Value::List(rows)) => null_items(rows, &[0, 3, 4, 5]),
            ("export", Value::List(rows)) => null_items(rows, &[3]),
            ("unverified", Value::List(rows)) => null_items(rows, &[1]),
            ("invariants", Value::List(rows)) => null_items(rows, &[1]),
            ("disabled", Value::List(names)) => names.iter_mut().for_each(|n| *n = Value::Null),
            _ => {}
        }
    }
}

/// Map keys of the engine's own system records, each fixed by the layout
/// that decodes it: the report ([`REPORT_KEYS`] and the nested maps
/// `decode_report` reads), the `purge` and `retract` claim bodies,
/// confirmation bodies ([`CONFIRM_KEYS`]), signatures, grant limits, and
/// seal states.
const ENGINE_NESTED_MAP_KEYS: [&str; 36] = [
    // report `op`, `policy`, `roots`, `verdict`, `budget`
    "kind",
    "params",
    "entry",
    "args",
    "guard",
    "policy",
    "schema",
    "db",
    "levels",
    "severity",
    "objects",
    "bytes",
    // report `trust`
    "loss_weight",
    "records_dropped",
    "audits_invalidated",
    "claims_gained",
    "claims_lost",
    "a1_score",
    // report `grant`
    "id",
    "status",
    "used_before",
    "used_after",
    "limits",
    // report `drift` and `rate`
    "baseline",
    "groups",
    "window_sum",
    "events",
    // `purge` and `retract` claim bodies
    "reason",
    "targets",
    // signatures
    "key",
    "sig",
    // `_grants` limits
    "insert",
    "modify",
    "delete",
    // `_seals` state
    "db_root",
    "level_roots",
];

/// Whether `key` is a fixed schema map key of a record the engine writes
/// itself (module docs).
fn engine_map_key(key: &str) -> bool {
    REPORT_KEYS.contains(&key) || ENGINE_NESTED_MAP_KEYS.contains(&key) || CONFIRM_KEYS.contains(&key)
}

/// Whether `table` holds only records the engine writes itself: no local
/// write reaches it (the control tables a local write may change are not
/// among them).
fn engine_table(table: &str) -> bool {
    APPEND_ONLY_TABLES.contains(&table) || table == REVERTS_TABLE
}

/// Whether field `f` of `rec` is a `_guard` row field whose layout keeps
/// table names: `tables` of the `groups` row (each entry's table),
/// `fields` of the `protected` row (each entry's table), and `table` and
/// `target` of an invariant rule row (`inv-<rule id>`).
fn guard_table_slot(rec: &Record, f: &Field) -> bool {
    rec.table == GUARD_TABLE
        && match f.name.as_str() {
            "tables" => rec.id == "groups",
            "fields" => rec.id == "protected",
            "table" | "target" => rec.id.starts_with("inv-"),
            _ => false,
        }
}

/// Offsets of malformed bytes where an untagged map key may start: after a
/// map or list header or after a value read at an earlier offset.
struct KeyStarts(Vec<u64>);

impl KeyStarts {
    fn new(len: usize) -> Self {
        let mut s = KeyStarts(vec![0; len.div_ceil(64)]);
        s.set(0);
        s
    }

    fn set(&mut self, at: usize) {
        if let Some(w) = self.0.get_mut(at / 64) {
            *w |= 1u64 << (at % 64);
        }
    }

    fn get(&self, at: usize) -> bool {
        self.0.get(at / 64).is_some_and(|&w| w & (1u64 << (at % 64)) != 0)
    }
}

/// One meter of a [`WorkBudget`].
struct Meter {
    used: u64,
    max: u64,
}

impl Meter {
    fn for_len(len: usize, per_byte: u64, base: u64) -> Self {
        Meter {
            used: 0,
            max: (len as u64).saturating_mul(per_byte).saturating_add(base),
        }
    }

    fn charge(&mut self, amount: u64) -> Result<()> {
        self.used = self.used.saturating_add(amount);
        if self.used > self.max {
            return Err(Error::Limit { what: SCAN_WORK, max: self.max });
        }
        Ok(())
    }
}

/// The work the scan of one malformed value may do, linear in its length:
/// bytes inspected, and hash work (digests and the bytes they hash).
struct WorkBudget {
    inspect: Meter,
    hash: Meter,
}

impl WorkBudget {
    fn for_len(len: usize) -> Self {
        WorkBudget {
            inspect: Meter::for_len(len, INSPECT_PER_BYTE, INSPECT_BASE),
            hash: Meter::for_len(len, HASH_PER_BYTE, HASH_BASE),
        }
    }

    fn inspect(&mut self, bytes: u64) -> Result<()> {
        self.inspect.charge(bytes)
    }

    /// Charges `digests` salted digests over a payload of `bytes`.
    fn hash(&mut self, digests: u64, bytes: usize) -> Result<()> {
        self.hash.charge(digests.saturating_mul(HASH_CALL_WORK.saturating_add(bytes as u64)))
    }

    fn inspect_remaining(&self) -> u64 {
        self.inspect.max.saturating_sub(self.inspect.used)
    }
}

/// Whether `e` is the [`Error::Limit`] of [`SCAN_WORK`].
#[must_use]
pub fn is_scan_work_limit(e: &Error) -> bool {
    matches!(e, Error::Limit { what, .. } if *what == SCAN_WORK)
}

/// The text of an untagged map key: UTF-8 without a NUL byte (module
/// docs). Stops at the first NUL or invalid byte and charges the bytes
/// looked at.
fn key_text<'a>(slice: &'a [u8], budget: &mut WorkBudget) -> Result<Option<&'a str>> {
    let ascii = slice.iter().position(|&x| x == 0 || x >= 0x80).unwrap_or(slice.len());
    if slice.get(ascii) == Some(&0) {
        budget.inspect(ascii as u64 + 1)?;
        return Ok(None);
    }
    budget.inspect(ascii as u64)?;
    let rest = &slice[ascii..];
    if !rest.is_empty() && (checked_utf8(rest, budget)?.is_none() || has_nul(rest, budget)?) {
        return Ok(None);
    }
    Ok(std::str::from_utf8(slice).ok())
}

/// Whether `slice` holds a NUL byte, charging the bytes looked at.
fn has_nul(slice: &[u8], budget: &mut WorkBudget) -> Result<bool> {
    match slice.iter().position(|&x| x == 0) {
        Some(p) => {
            budget.inspect(p as u64 + 1)?;
            Ok(true)
        }
        None => {
            budget.inspect(slice.len() as u64)?;
            Ok(false)
        }
    }
}

fn canonical_varint_len(v: u64) -> usize {
    if v == 0 {
        return 1;
    }
    let bits = 64 - v.leading_zeros() as usize;
    bits.div_ceil(7)
}

fn write_u64_varint(mut v: u64, buf: &mut [u8; 10]) -> usize {
    let mut i = 0;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            buf[i] = byte;
            i += 1;
        } else {
            buf[i] = byte;
            return i + 1;
        }
    }
}

/// Decodes an unsigned LEB128 integer, accepting non-canonical (overlong)
/// zero-padded encodings as long as the value fits in `u64`.
///
/// Continuation bytes past the 10-byte canonical LEB128 width are charged
/// against `budget` so repeated `0x80` runs fail closed linearly.
fn decode_u64_relaxed(input: &[u8], budget: &mut WorkBudget) -> Result<Option<(u64, usize)>> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (i, &byte) in input.iter().enumerate() {
        if i >= 10 {
            budget.inspect(1)?;
        }
        let low = u64::from(byte & 0x7F);
        if shift < 63 {
            value |= low << shift;
        } else if shift == 63 {
            if low > 1 {
                return Ok(None);
            }
            value |= low << 63;
        } else if low != 0 {
            return Ok(None);
        }
        if byte & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
        shift = shift.saturating_add(7);
    }
    Ok(None)
}

fn decode_i64_relaxed(input: &[u8], budget: &mut WorkBudget) -> Result<Option<(i64, usize)>> {
    let Some((u, used)) = decode_u64_relaxed(input, budget)? else { return Ok(None) };
    Ok(Some((crate::varint::zigzag_decode(u), used)))
}

/// Reads a relaxed LEB128 length at `offset` and checks that `len` bytes
/// remain in `b`, without allocating.
fn take_len_range(b: &[u8], offset: usize, budget: &mut WorkBudget) -> Result<Option<(usize, usize)>> {
    let Some(rest) = b.get(offset..) else { return Ok(None) };
    let Some((len, used)) = decode_u64_relaxed(rest, budget)? else { return Ok(None) };
    let Ok(len) = usize::try_from(len) else { return Ok(None) };
    let Some(data_start) = offset.checked_add(used) else { return Ok(None) };
    let Some(data_end) = data_start.checked_add(len) else { return Ok(None) };
    if data_end > b.len() {
        return Ok(None);
    }
    Ok(Some((data_start, data_end)))
}

/// Validates `slice` as UTF-8 while charging every inspected byte against
/// `budget`. Never inspects more than its remaining inspection + 1 bytes.
fn checked_utf8<'a>(slice: &'a [u8], budget: &mut WorkBudget) -> Result<Option<&'a str>> {
    let rem = budget.inspect_remaining();
    if (slice.len() as u64) <= rem {
        return match std::str::from_utf8(slice) {
            Ok(s) => {
                budget.inspect(slice.len() as u64)?;
                Ok(Some(s))
            }
            Err(e) => {
                budget.inspect((e.valid_up_to() + 1) as u64)?;
                Ok(None)
            }
        };
    }
    let probe_len = usize::try_from(rem.saturating_add(1)).unwrap_or(slice.len()).min(slice.len());
    match std::str::from_utf8(&slice[..probe_len]) {
        Ok(_) => {
            budget.inspect(probe_len as u64)?;
            Err(Error::Limit {
                what: SCAN_WORK,
                max: budget.inspect.max,
            })
        }
        Err(e) => {
            let scanned = if e.error_len().is_none() { probe_len } else { e.valid_up_to() + 1 };
            budget.inspect(scanned as u64)?;
            Ok(None)
        }
    }
}

/// For large `TAG_BYTES` payloads (`len >= 128`), require structural
/// plausibility at the slice boundary so random binary blobs do not hash
/// accidental multi-byte varint slices (`O(N^(13/7))` expected work).
/// A large binary target placed where this check fails is not hashed: the
/// known limit in the module docs.
fn large_bytes_boundary_plausible(b: &[u8], i: usize, de: usize, len: usize) -> bool {
    if len < 128 {
        return true;
    }
    if i == 0 || b.len() - de <= 16 {
        return true;
    }
    if len < 4096 {
        return b[de] <= ce::TAG_REF;
    }
    if i <= 64 {
        return true;
    }
    // Mid-buffer raw-bytes payloads >= 4 KiB must be followed by a plausible
    // CE value boundary (tag + body followed by EOF or another CE tag <= 0x09)
    // so random 15-16 MiB binary blobs stay well inside the linear work budget.
    let next_end = match b[de] {
        ce::TAG_NULL | ce::TAG_FALSE | ce::TAG_TRUE => {
            if b.get(de + 1).is_some_and(|&t| t <= ce::TAG_REF) {
                de + 2
            } else {
                return false;
            }
        }
        ce::TAG_INT | ce::TAG_LIST | ce::TAG_MAP => {
            if b.get(de + 1).is_some_and(|&v| v < 0x80) {
                de + 2
            } else {
                return false;
            }
        }
        ce::TAG_NUM | ce::TAG_STR | ce::TAG_BYTES | ce::TAG_REF => {
            let Some(&l) = b.get(de + 1) else { return false };
            if l >= 0x80 {
                return false;
            }
            let Some(end) = (de + 2).checked_add(usize::from(l)) else { return false };
            if end > b.len() {
                return false;
            }
            end
        }
        _ => return false,
    };
    next_end == b.len()
        || (b.get(next_end).is_some_and(|&t| t <= ce::TAG_REF)
            && b.get(next_end + 1).is_none_or(|&v| v < 0x80))
}

/// Fault-tolerant per-offset CE scalar scanner for `Value::Bytes` buffers
/// rejected by strict [`ce::decode`] for reasons other than
/// [`ce::Error::DepthLimit`].
///
/// Any nested CE scalar inside lists, maps, or nested bytes appears verbatim
/// as contiguous bytes in `b`, so probing every byte offset `0..b.len()`
/// without recursion or resync heuristics catches tag-eating prefixes,
/// truncated containers, duplicate or fake map keys, non-canonical varints,
/// and arbitrarily deep malformed nesting.
///
/// Untagged map keys `varint(len) || utf8` are probed at every offset that
/// either starts where a key can start ([`KeyStarts`]: the start of `b`,
/// right after a map or list header, or right after a value read at an
/// earlier offset) or ends where a value can start (the end of `b` or a
/// byte `<= TAG_REF`). Each offset stands on its own: an earlier key of the
/// same map need not read.
///
/// Only scalars whose canonical CE encoding is at least
/// [`MIN_TOLERANT_CE_LEN`] bytes are emitted. Total UTF-8/number validation
/// and hashing work is bounded by [`WorkBudget`], failing closed with
/// [`Error::Limit`].
fn scan_malformed_bytes<F>(b: &[u8], f: &mut F) -> Result<()>
where
    F: FnMut(ScalarRef<'_>) -> Result<bool>,
{
    let mut budget = WorkBudget::for_len(b.len());
    let mut key_starts = KeyStarts::new(b.len());
    for i in 0..b.len() {
        let tag = b[i];
        let next = i + 1;
        match tag {
            ce::TAG_NULL | ce::TAG_FALSE | ce::TAG_TRUE => key_starts.set(next),
            ce::TAG_LIST | ce::TAG_MAP => {
                if let Some((_, used)) = decode_u64_relaxed(&b[next..], &mut budget)? {
                    key_starts.set(next + used);
                }
            }
            ce::TAG_INT => {
                if let Some((n, used)) = decode_i64_relaxed(&b[next..], &mut budget)? {
                    key_starts.set(next + used);
                    let canon_len = 1 + canonical_varint_len(crate::varint::zigzag_encode(n));
                    if canon_len >= MIN_TOLERANT_CE_LEN {
                        budget.hash(1, canon_len)?;
                        if f(ScalarRef::Int(n))? {
                            return Ok(());
                        }
                    }
                }
            }
            ce::TAG_NUM => {
                if let Some((ds, de)) = take_len_range(b, next, &mut budget)? {
                    key_starts.set(de);
                    let len = de - ds;
                    let canon_len = 1 + canonical_varint_len(len as u64) + len;
                    if canon_len >= MIN_TOLERANT_CE_LEN {
                        let max_scan = usize::try_from(budget.inspect_remaining().saturating_add(1)).unwrap_or(len).min(len);
                        let (ok, inspected) = ce::check_json_number_bytes_bounded(&b[ds..de], max_scan);
                        budget.inspect(inspected as u64)?;
                        if ok && let Ok(text) = std::str::from_utf8(&b[ds..de]) {
                            budget.hash(1, len)?;
                            if f(ScalarRef::Num(text))? {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            ce::TAG_STR | ce::TAG_REF => {
                if let Some((ds, de)) = take_len_range(b, next, &mut budget)? {
                    key_starts.set(de);
                    let len = de - ds;
                    let canon_len = 1 + canonical_varint_len(len as u64) + len;
                    if canon_len >= MIN_TOLERANT_CE_LEN
                        && let Some(text) = checked_utf8(&b[ds..de], &mut budget)?
                    {
                        if tag == ce::TAG_STR {
                            budget.hash(2, len)?;
                            if f(ScalarRef::Str(text))? {
                                return Ok(());
                            }
                        } else {
                            budget.hash(1, len)?;
                            if f(ScalarRef::Ref(text))? {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            ce::TAG_BYTES => {
                if let Some((ds, de)) = take_len_range(b, next, &mut budget)? {
                    key_starts.set(de);
                    let len = de - ds;
                    let canon_len = 1 + canonical_varint_len(len as u64) + len;
                    if canon_len >= MIN_TOLERANT_CE_LEN {
                        let slice = &b[ds..de];
                        if large_bytes_boundary_plausible(b, i, de, len) {
                            budget.hash(1, len)?;
                            if f(ScalarRef::Bytes(slice))? {
                                return Ok(());
                            }
                        }
                        if let Some(text) = checked_utf8(slice, &mut budget)? {
                            budget.hash(2, len)?;
                            if f(ScalarRef::Str(text))? {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        // Probe an untagged CE map-key string `varint(len) || utf8` at offset `i`
        // when a key can start here (after a container header or any value) or
        // when it is followed by EOF (truncated map) or a CE value tag
        // (`0x00..=0x09`), unless the key holds a NUL byte (module docs). Skip
        // when `b[i - 1]` is TAG_STR or TAG_BYTES, because offset `i - 1`
        // already checked and emitted the exact same string slice, whatever
        // the boundaries and NUL bytes.
        let already_emitted_as_str = i > 0 && matches!(b[i - 1], ce::TAG_STR | ce::TAG_BYTES);
        if !already_emitted_as_str
            && let Some((ks, ke)) = take_len_range(b, i, &mut budget)?
        {
            let klen = ke - ks;
            let canon_len = 1 + canonical_varint_len(klen as u64) + klen;
            if canon_len >= MIN_TOLERANT_CE_LEN
                && (key_starts.get(i) || ke == b.len() || b[ke] <= ce::TAG_REF)
                && let Some(text) = key_text(&b[ks..ke], &mut budget)?
            {
                budget.hash(2, klen)?;
                if f(ScalarRef::Str(text))? {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Visits every scalar of `v`, which sits under `depth` levels. A list, a
/// map, and bytes opened as canonical `CE` are one level each, sharing one
/// budget of [`ce::MAX_DEPTH`] across the outer value and everything opened
/// inside it. Map keys are visited as [`ScalarRef::Key`] alongside map
/// values.
///
/// Bytes rejected by strict [`ce::decode`] for reasons other than
/// [`ce::Error::DepthLimit`] are passed to the bounded per-offset scanner
/// [`scan_malformed_bytes`] for both credential construction and matching.
/// The callback returns `Ok(true)` to signal an early match inside a single
/// malformed buffer; the strict tree traversal still walks every branch so
/// depth limits remain fail-closed.
fn visit_scalars<F>(v: &Value, depth: usize, f: &mut F) -> Result<()>
where
    F: FnMut(ScalarRef<'_>) -> Result<bool>,
{
    visit_scalars_with(v, depth, false, f)
}

/// [`visit_scalars`]; with `partial`, malformed bytes the scan cannot
/// finish within its work budget give the scalars read before the budget
/// ran out instead of an error (building a credential over a target).
fn visit_scalars_with<F>(v: &Value, depth: usize, partial: bool, f: &mut F) -> Result<()>
where
    F: FnMut(ScalarRef<'_>) -> Result<bool>,
{
    match v {
        Value::Null => {}
        Value::List(_) | Value::Map(_) if depth >= ce::MAX_DEPTH => return Err(too_deep()),
        Value::List(items) => {
            for i in items {
                visit_scalars_with(i, depth + 1, partial, f)?;
            }
        }
        Value::Map(entries) => {
            for (k, i) in entries {
                let _ = f(ScalarRef::Key(k))?;
                visit_scalars_with(i, depth + 1, partial, f)?;
            }
        }
        Value::Bytes(b) => {
            let _ = f(ScalarRef::Bytes(b))?;
            // Bytes may be a text stored as raw UTF-8, whether or not they
            // also read as an encoded value: compared as that text as well.
            if let Ok(s) = std::str::from_utf8(b) {
                let _ = f(ScalarRef::Str(s))?;
            }
            match ce::decode(b) {
                Ok(inner) if depth < ce::MAX_DEPTH => {
                    visit_scalars_with(&inner, depth + 1, partial, f)?;
                }
                Ok(_) | Err(ce::Error::DepthLimit) => return Err(too_deep()),
                Err(_) if !b.is_empty() => match scan_malformed_bytes(b, f) {
                    Err(e) if partial && is_scan_work_limit(&e) => {}
                    r => r?,
                },
                Err(_) => {}
            }
        }
        Value::Bool(b) => {
            let _ = f(ScalarRef::Bool(*b))?;
        }
        Value::Int(n) => {
            let _ = f(ScalarRef::Int(*n))?;
        }
        Value::Num(s) => {
            let _ = f(ScalarRef::Num(s))?;
        }
        Value::Str(s) => {
            let _ = f(ScalarRef::Str(s))?;
        }
        Value::Ref(s) => {
            let _ = f(ScalarRef::Ref(s))?;
        }
    }
    Ok(())
}

/// The searched contents of one value (module docs), unsalted.
///
/// # Errors
///
/// [`Error::Invalid`] when a scalar does not encode; [`Error::Limit`] when
/// the value nests, counting bytes opened as `CE`, deeper than
/// [`ce::MAX_DEPTH`], or exceeds the malformed-bytes work budget.
pub fn value_contents(v: &Value) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    visit_scalars(v, 0, &mut |s| {
        push_scalar_contents(s, &mut out)?;
        Ok(false)
    })?;
    Ok(out)
}

/// Appends the unsalted searched contents of one scalar: `"v" || CE`, and
/// for a string its normal form.
fn push_scalar_contents(s: ScalarRef<'_>, out: &mut Vec<Vec<u8>>) -> Result<()> {
    let mut c = Vec::new();
    c.push(b'v');
    match s {
        ScalarRef::Bool(false) => c.push(ce::TAG_FALSE),
        ScalarRef::Bool(true) => c.push(ce::TAG_TRUE),
        ScalarRef::Int(n) => {
            c.push(ce::TAG_INT);
            crate::varint::encode_i64(n, &mut c);
        }
        ScalarRef::Num(t) => {
            if !ce::is_json_number_bytes(t.as_bytes()) {
                return Err(bad("num is not a json number"));
            }
            c.push(ce::TAG_NUM);
            crate::varint::encode_u64(t.len() as u64, &mut c);
            c.extend_from_slice(t.as_bytes());
        }
        ScalarRef::Str(t) | ScalarRef::Key(t) => {
            c.push(ce::TAG_STR);
            crate::varint::encode_u64(t.len() as u64, &mut c);
            c.extend_from_slice(t.as_bytes());
        }
        ScalarRef::Bytes(b) => {
            c.push(ce::TAG_BYTES);
            crate::varint::encode_u64(b.len() as u64, &mut c);
            c.extend_from_slice(b);
        }
        ScalarRef::Ref(t) => {
            c.push(ce::TAG_REF);
            crate::varint::encode_u64(t.len() as u64, &mut c);
            c.extend_from_slice(t.as_bytes());
        }
    }
    out.push(c);
    if let ScalarRef::Str(t) | ScalarRef::Key(t) = s {
        let n = text::normalize(t);
        if !n.is_empty() {
            let mut nc = Vec::with_capacity(1 + n.len());
            nc.push(b'n');
            nc.extend_from_slice(n.as_bytes());
            out.push(nc);
        }
    }
    Ok(())
}

fn nonce_digest(salt: &[u8; 32], n: &Nonce) -> Hash {
    sha(&[DOMAIN_PURGE_SCAN, salt, b"k", n])
}

fn scalar_value_digest(salt: &[u8; 32], s: ScalarRef<'_>) -> Result<Hash> {
    let mut vb = [0u8; 10];
    let h = match s {
        ScalarRef::Bool(false) => sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_FALSE]]),
        ScalarRef::Bool(true) => sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_TRUE]]),
        ScalarRef::Int(n) => {
            let vl = write_u64_varint(crate::varint::zigzag_encode(n), &mut vb);
            sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_INT], &vb[..vl]])
        }
        ScalarRef::Num(t) => {
            if !ce::is_json_number_bytes(t.as_bytes()) {
                return Err(bad("num is not a json number"));
            }
            let vl = write_u64_varint(t.len() as u64, &mut vb);
            sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_NUM], &vb[..vl], t.as_bytes()])
        }
        ScalarRef::Str(t) | ScalarRef::Key(t) => {
            let vl = write_u64_varint(t.len() as u64, &mut vb);
            sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_STR], &vb[..vl], t.as_bytes()])
        }
        ScalarRef::Bytes(b) => {
            let vl = write_u64_varint(b.len() as u64, &mut vb);
            sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_BYTES], &vb[..vl], b])
        }
        ScalarRef::Ref(t) => {
            let vl = write_u64_varint(t.len() as u64, &mut vb);
            sha(&[DOMAIN_PURGE_SCAN, salt, &[b'v', ce::TAG_REF], &vb[..vl], t.as_bytes()])
        }
    };
    Ok(h)
}

fn scalar_norm_digest(salt: &[u8; 32], text: &str) -> Option<Hash> {
    let n = text::normalize(text);
    if n.is_empty() {
        return None;
    }
    Some(sha(&[DOMAIN_PURGE_SCAN, salt, b"n", n.as_bytes()]))
}

impl ScanCredential {
    /// A credential over `fields` of every target version in `targets`
    /// (full records). A field a version does not have adds nothing. A
    /// target value whose malformed bytes the scan cannot finish within its
    /// work budget is no error: its whole value, nonce, and the scalars read
    /// within the budget are recorded (module docs).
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
                visit_scalars_with(&f.value, 0, true, &mut |s| {
                    c.digests.insert(scalar_value_digest(&c.salt, s)?);
                    if let ScalarRef::Str(t) | ScalarRef::Key(t) = s
                        && let Some(nd) = scalar_norm_digest(&c.salt, t)
                    {
                        c.digests.insert(nd);
                    }
                    Ok(false)
                })?;
                c.digests.insert(nonce_digest(&c.salt, &f.nonce));
            }
        }
        Ok(c)
    }

    fn matches_scalar(&self, s: ScalarRef<'_>) -> Result<bool> {
        if self.digests.contains(&scalar_value_digest(&self.salt, s)?) {
            return Ok(true);
        }
        if let ScalarRef::Str(t) | ScalarRef::Key(t) = s
            && let Some(nd) = scalar_norm_digest(&self.salt, t)
            && self.digests.contains(&nd)
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Whether any searched content of `v` is a target's.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_value(&self, v: &Value) -> Result<bool> {
        let mut hit = false;
        visit_scalars(v, 0, &mut |s| {
            if !hit && self.matches_scalar(s)? {
                hit = true;
            }
            Ok(hit)
        })?;
        Ok(hit)
    }

    /// Whether `n` is a target field's nonce.
    #[must_use]
    pub fn hits_nonce(&self, n: &Nonce) -> bool {
        self.digests.contains(&nonce_digest(&self.salt, n))
    }

    /// Whether the text `s` (a table name or a record id) is a target value.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hits_text(&self, s: &str) -> Result<bool> {
        self.matches_scalar(ScalarRef::Str(s))
    }

    fn key_digest(&self, text: &str) -> Hash {
        let mut vb = [0u8; 10];
        let vl = write_u64_varint(text.len() as u64, &mut vb);
        sha(&[DOMAIN_PURGE_SCAN, &self.salt, &[b'v', ce::TAG_STR], &vb[..vl], text.as_bytes()])
    }

    /// Records `text` (a table name or record id equal to a target value)
    /// as a key position.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn add_key(&mut self, text: &str) -> Result<()> {
        let d = self.key_digest(text);
        self.keys.insert(d);
        Ok(())
    }

    /// Whether string `s` in a record of `table` is a key position: the
    /// table is one the engine alone writes and `s` is a map key of its
    /// fixed schema. Table names and record ids at their fixed places are
    /// set to `Null` before the visit ([`ScanCredential::without_keys`]).
    fn key_position(table: &str, s: ScalarRef<'_>) -> bool {
        matches!(s, ScalarRef::Key(t) if engine_table(table) && engine_map_key(t))
    }

    /// `v` set to `Null` when it is exactly a recorded key.
    fn null_key(&self, v: &mut Value) {
        if matches!(v, Value::Str(t) if self.keys.contains(&self.key_digest(t))) {
            *v = Value::Null;
        }
    }

    /// [`ScanCredential::null_key`] on items `at` of the list `row`.
    fn null_row(&self, row: &mut Value, at: &[usize]) {
        if let Value::List(items) = row {
            for &i in at {
                if let Some(x) = items.get_mut(i) {
                    self.null_key(x);
                }
            }
        }
    }

    /// [`ScanCredential::null_row`] on each row of the list `rows`.
    fn null_rows(&self, rows: &mut Value, at: &[usize]) {
        if let Value::List(rows) = rows {
            for row in rows {
                self.null_row(row, at);
            }
        }
    }

    /// Whether field `f` of `rec` has places that hold a table name or a
    /// record id ([`ScanCredential::without_keys`]).
    fn has_key_slots(&self, rec: &Record, f: &Field) -> bool {
        !self.keys.is_empty()
            && (matches!(
                (rec.table.as_str(), f.name.as_str()),
                (SESSIONS_TABLE, "touched" | "deletes") | (ADOPTS_TABLE, "table" | "id") | (GRANTS_TABLE, "tables") | (CLAIMS_TABLE, "subject" | "body")
            ) || guard_table_slot(rec, f))
    }

    /// `v`, the value of field `f` of `rec` (its engine codes already set
    /// to `Null` when it has any), with each place the layout fixes for a
    /// table name or a record id set to `Null` when it holds exactly a
    /// recorded key (module docs). Every other string stays.
    fn without_keys(&self, rec: &Record, f: &Field, mut v: Value) -> Value {
        if self.keys.is_empty() {
            return v;
        }
        let claim_kind = |k: &str| rec.fields.iter().any(|x| x.name == "kind" && matches!(&x.value, Value::Str(s) if s == k));
        match (rec.table.as_str(), f.name.as_str()) {
            (SESSIONS_TABLE, "touched" | "deletes") => self.null_rows(&mut v, &[0, 1]),
            (ADOPTS_TABLE, "table" | "id") => self.null_key(&mut v),
            (GRANTS_TABLE, "tables") => self.null_rows_flat(&mut v),
            (CLAIMS_TABLE, "subject")
                if matches!(&f.value, Value::List(items) if items.len() == 4 && matches!(items.first(), Some(Value::Str(t)) if t == "version")) =>
            {
                self.null_row(&mut v, &[1, 2]);
            }
            (CLAIMS_TABLE, "body") if claim_kind("purge") => {
                if let Value::Map(m) = &mut v {
                    for (k, x) in m.iter_mut() {
                        if k == "targets" {
                            self.null_rows(x, &[0, 1]);
                        }
                    }
                }
            }
            (REPORTS_TABLE, "body") => self.report_without_keys(&mut v),
            (GUARD_TABLE, "tables" | "fields") if guard_table_slot(rec, f) => self.null_rows(&mut v, &[0]),
            (GUARD_TABLE, "table" | "target") if guard_table_slot(rec, f) => self.null_key(&mut v),
            _ => {}
        }
        v
    }

    /// [`ScanCredential::null_key`] on each item of the list `v`.
    fn null_rows_flat(&self, v: &mut Value) {
        if let Value::List(items) = v {
            for x in items {
                self.null_key(x);
            }
        }
    }

    /// The table names and record ids of a decoded report: the keys of the
    /// `restore-at`, `undelete`, and `revert-sessions` arguments, the table
    /// of each groups, fields, and drift groups row, and in each reason
    /// row the object's table (and its target when that table is a system
    /// table) and each sample's table and id.
    fn report_without_keys(&self, report: &mut Value) {
        let Value::Map(entries) = report else { return };
        for (k, x) in entries.iter_mut() {
            match (k.as_str(), x) {
                ("op", Value::Map(m)) => {
                    for (k, a) in m.iter_mut() {
                        if k == "args" {
                            self.args_without_keys(a);
                        }
                    }
                }
                ("groups" | "fields", rows) => self.null_rows(rows, &[0]),
                ("drift", Value::Map(m)) => {
                    for (k, g) in m.iter_mut() {
                        if k == "groups" {
                            self.null_rows(g, &[0]);
                        }
                    }
                }
                ("reasons", Value::List(rows)) => {
                    for row in rows {
                        let Value::List(items) = row else { continue };
                        if let Some(Value::List(obj)) = items.get_mut(2)
                            && let [table, _, target] = obj.as_mut_slice()
                        {
                            let system = matches!(table, Value::Str(t) if t.starts_with('_'));
                            self.null_key(table);
                            if system {
                                self.null_key(target);
                            }
                        }
                        if let Some(samples) = items.get_mut(7) {
                            self.null_rows(samples, &[0, 1]);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The keys of the report `op.args` of `restore-at`
    /// (`[at, [[table, id]]]`), `revert-sessions` (`[1, sessions, [[table,
    /// id]], last]`), and `undelete` (`[[table, id, version]]`).
    fn args_without_keys(&self, args: &mut Value) {
        let Value::List(items) = args else { return };
        match items.as_mut_slice() {
            [Value::Int(_), rows] | [Value::Int(_), Value::List(_), rows, Value::Bool(_)] => self.null_rows(rows, &[0, 1]),
            rows if rows.iter().all(|r| matches!(r, Value::List(_))) => {
                for row in rows {
                    self.null_row(row, &[0, 1]);
                }
            }
            _ => {}
        }
    }

    /// Whether field `f` of `rec` hits. The engine-filled
    /// code positions of the field ([`without_engine_codes`]) and its
    /// table names and record ids equal to a recorded key
    /// ([`ScanCredential::without_keys`]) are key positions; a report body
    /// is still compared whole as bytes.
    fn field_hits(&self, rec: &Record, f: &Field) -> Result<bool> {
        let mut hit = self.hits_nonce(&f.nonce);
        if hit {
            return Ok(true);
        }
        let mut visit = |s: ScalarRef<'_>| -> Result<bool> {
            if !hit && !Self::key_position(&rec.table, s) && self.matches_scalar(s)? {
                hit = true;
            }
            Ok(hit)
        };
        match (without_engine_codes(rec, f), &f.value) {
            (Some(stripped), Value::Bytes(b)) => {
                visit(ScalarRef::Bytes(b))?;
                if let Ok(s) = std::str::from_utf8(b) {
                    visit(ScalarRef::Str(s))?;
                }
                visit_scalars(&self.without_keys(rec, f, stripped), 1, &mut visit)?;
            }
            (Some(stripped), _) => visit_scalars(&self.without_keys(rec, f, stripped), 0, &mut visit)?,
            (None, v) if self.has_key_slots(rec, f) => visit_scalars(&self.without_keys(rec, f, v.clone()), 0, &mut visit)?,
            (None, v) => visit_scalars(v, 0, &mut visit)?,
        }
        Ok(hit)
    }

    /// The fields of `rec` whose value or nonce hits, in record order. A
    /// recorded key at a place a system record's layout fixes for a table
    /// name or record id, and a fixed schema map key or engine constant
    /// value of a record the engine alone writes, are key positions and do
    /// not hit; the same text in any other place, or in a user record, is
    /// a data value and does.
    ///
    /// # Errors
    ///
    /// As [`value_contents`].
    pub fn hit_fields(&self, rec: &Record) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for f in &rec.fields {
            if self.field_hits(rec, f)? {
                out.push(f.name.clone());
            }
        }
        Ok(out)
    }

    /// As [`ScanCredential::hit_fields`] for the residue scan of a purge:
    /// `(hits, unproven)`, where `unproven` are the fields whose malformed
    /// bytes the scan could not finish within its work budget (an
    /// [`Error::Limit`] of [`SCAN_WORK`]). They cannot be proven free of a
    /// target value, so the purge treats them as hits; `hits` lists them
    /// too, in record order.
    ///
    /// # Errors
    ///
    /// As [`value_contents`], except the work budget.
    pub fn residue_fields(&self, rec: &Record) -> Result<(Vec<String>, Vec<String>)> {
        let (mut hits, mut unproven) = (Vec::new(), Vec::new());
        for f in &rec.fields {
            match self.field_hits(rec, f) {
                Ok(false) => {}
                Ok(true) => hits.push(f.name.clone()),
                Err(e) if is_scan_work_limit(&e) => {
                    hits.push(f.name.clone());
                    unproven.push(f.name.clone());
                }
                Err(e) => return Err(e),
            }
        }
        Ok((hits, unproven))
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

/// The [`PURGE_OUTPUT_HIT`] refusal of a record P1 writes itself: the
/// text names its table and field and says what to change (`why`).
#[must_use]
pub fn output_hit_in(table: &str, field: &str, why: &str) -> Error {
    match ReasonInstance::new(PURGE_OUTPUT_HIT, None, None, None) {
        Ok(i) => Error::invalid(&format!(
            "{PURGE_OUTPUT_HIT}: {:?}; the purge's own {table} record holds a target value in field {field}: {why}",
            i.object_value()
        )),
        Err(e) => e,
    }
}

/// The purge gate of a local write while a purge waits for its rewrite:
/// every value and nonce of every
/// record version the write stores, and every dimension value of the
/// report it lands. A hit is [`PURGE_TARGET_REINTRODUCED`], object
/// `[table, Null, Null]`; no confirmation releases it. A value whose
/// malformed bytes the scan cannot finish within its work budget is
/// refused too, as [`Error::Limit`] of [`GATE_WORK`].
///
/// # Errors
///
/// [`Error::Invalid`] naming [`PURGE_TARGET_REINTRODUCED`] on a hit;
/// [`Error::Limit`] of [`GATE_WORK`] for a value the scan cannot finish.
pub fn write_gate(cred: &ScanCredential, written: &[Record], report: Option<&Report>) -> Result<()> {
    let gate_limit = |e: Error| match e {
        Error::Limit { what, max } if what == SCAN_WORK => Error::Limit { what: GATE_WORK, max },
        e => e,
    };
    let mut table = None;
    for rec in written {
        if !cred.hit_fields(rec).map_err(gate_limit)?.is_empty() {
            table = Some(rec.table.clone());
            break;
        }
    }
    if table.is_none()
        && let Some(r) = report
    {
        table = report_hit(cred, r).map_err(gate_limit)?;
    }
    match table {
        Some(t) => Err(refusal(
            PURGE_TARGET_REINTRODUCED,
            &ReasonInstance::new(PURGE_TARGET_REINTRODUCED, Some(&t), None, None)?,
        )),
        None => Ok(()),
    }
}
