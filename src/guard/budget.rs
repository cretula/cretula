// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `budget.bytes` and invariant instance keys.

use super::{DOMAIN_INV_INSTANCE, bad, ce_bytes, field_ok, id_ok, sha, str_value, table_ok};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};

fn leb_len(n: usize) -> usize {
    let mut len = 1;
    let mut n = n >> 7;
    while n > 0 {
        n >>= 7;
        len += 1;
    }
    len
}

fn limit() -> Error {
    Error::Limit {
        what: "guard budget bytes",
        max: i64::MAX as u64,
    }
}

/// Length of the full record object (`0x01` first, a 16-byte nonce
/// per field), without the object header:
///
/// ```text
/// 1 + V(len table) + len table + V(len id) + len id + V(N)
///   + Σ (V(len name) + len name + 16 + V(len CE(value))) + Σ len CE(value)
/// ```
///
/// `fields` are the top-level fields in record order.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad table, id, or field name, or a value that
/// does not encode; [`Error::Limit`] past `i64`.
pub fn record_len(table: &str, id: &str, fields: &[(String, Value)]) -> Result<i64> {
    if !table_ok(table) || !id_ok(id) {
        return Err(bad("record table or id breaks the key rules"));
    }
    let mut total = 1 + leb_len(table.len()) + table.len() + leb_len(id.len()) + id.len() + leb_len(fields.len());
    for (name, value) in fields {
        if !field_ok(name) {
            return Err(bad("field name must be 1 to 255 bytes without NUL and not _k"));
        }
        let ce = ce_bytes(value)?.len();
        total = [leb_len(name.len()), name.len(), 16, leb_len(ce), ce]
            .into_iter()
            .try_fold(total, usize::checked_add)
            .ok_or_else(limit)?;
    }
    i64::try_from(total).map_err(|_| limit())
}

/// One change list row for [`budget_bytes`]: table, id, and the top-level
/// fields of the version after the operation, `None` when that version is
/// absent or cannot be read.
pub type BudgetRow = (String, String, Option<Vec<(String, Value)>>);

/// Sum of [`record_len`] over the change list rows. `None` fields (a
/// delete, a masked new version, a version held by `PurgeHeld`) count 0.
///
/// # Errors
///
/// As [`record_len`]; [`Error::Limit`] when the sum passes `i64`.
pub fn budget_bytes(rows: &[BudgetRow]) -> Result<i64> {
    let mut total: i64 = 0;
    for (table, id, fields) in rows {
        let Some(fields) = fields else { continue };
        total = total.checked_add(record_len(table, id, fields)?).ok_or_else(limit)?;
    }
    Ok(total)
}

/// `SHA256("cretula/v1/inv-instance\0" || CE(List(parts)))`.
///
/// # Errors
///
/// [`Error::Invalid`] when the list does not encode.
pub fn inv_instance_key(parts: &[Value]) -> Result<Hash> {
    Ok(sha(&[DOMAIN_INV_INSTANCE, &ce_bytes(&Value::List(parts.to_vec()))?]))
}

/// Instance key of a `unique` conflict group: `L = List[Str table, Str
/// smallest id]`. Values never enter it.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad table or id.
pub fn unique_instance_key(table: &str, min_id: &str) -> Result<Hash> {
    if !table_ok(table) || !id_ok(min_id) {
        return Err(bad("unique instance table or id breaks the key rules"));
    }
    inv_instance_key(&[str_value(table), str_value(min_id)])
}

/// The violation key of report key 16: the instance key in 64 lower-case
/// hex digits.
///
/// # Errors
///
/// As [`inv_instance_key`].
pub fn violation_key(parts: &[Value]) -> Result<String> {
    Ok(inv_instance_key(parts)?.to_hex())
}
