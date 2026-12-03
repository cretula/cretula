// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `change_digest`.

use super::{DOMAIN_CHANGE, DOMAIN_CHANGE_PARAMS, bad, ce_bytes, hash_value, id_ok, sha, str_value, strict_sort, text_ok};
use crate::ce::Value;
use crate::commit::REPORTS_TABLE;
use crate::digest::Hash;
use crate::error::Result;
use crate::session::UNATTRIBUTED_ACTOR;

/// The bytes every change map starts with: a map of four entries whose
/// first is `version` = `Int 1`.
pub const CHANGE_MAP_HEAD: &[u8] = &[
    0x08, 0x04, 0x07, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x03, 0x02,
];

const CLAIMS_TABLE: &str = "_claims";

/// The kind of the committing session header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpKind {
    /// Ordinary work.
    Work,
    /// A migration.
    Migration,
    /// A revert of sessions.
    Revert,
    /// Maintenance.
    Maintenance,
}

impl OpKind {
    /// All four.
    pub const ALL: [OpKind; 4] = [OpKind::Work, OpKind::Migration, OpKind::Revert, OpKind::Maintenance];

    /// The code (the header `kind`).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            OpKind::Work => "work",
            OpKind::Migration => "migration",
            OpKind::Revert => "revert",
            OpKind::Maintenance => "maintenance",
        }
    }

    /// The kind of `code`.
    #[must_use]
    pub fn of_code(code: &str) -> Option<OpKind> {
        OpKind::ALL.into_iter().find(|k| k.code() == code)
    }
}

/// One row of the change list: `(table, id, before, after)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hash before the operation; `None` when absent.
    pub before: Option<Hash>,
    /// Record hash after the operation; `None` when absent.
    pub after: Option<Hash>,
    /// For a `_claims` row: its content can be read and its kind is
    /// `confirm`. A masked claim is `false`.
    pub readable_confirm: bool,
}

impl Change {
    /// A row that is not a readable confirmation.
    #[must_use]
    pub fn new(table: &str, id: &str, before: Option<Hash>, after: Option<Hash>) -> Self {
        Self {
            table: table.to_owned(),
            id: id.to_owned(),
            before,
            after,
            readable_confirm: false,
        }
    }

    /// The one exclusion predicate: absent before, and the table
    /// is `_reports`, or `_claims` with readable kind `confirm`.
    #[must_use]
    pub fn excluded(&self) -> bool {
        self.before.is_none()
            && (self.table == REPORTS_TABLE || (self.table == CLAIMS_TABLE && self.readable_confirm))
    }
}

/// Drops rows whose hashes are equal and rows the exclusion predicate
/// removes, then sorts by `(table, id)` in UTF-8 order.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for an empty or NUL-bearing table or id, or
/// two rows with the same `(table, id)`.
pub fn normalize_changes(rows: &[Change]) -> Result<Vec<Change>> {
    let mut kept = Vec::new();
    for r in rows {
        if !text_ok(&r.table) || !text_ok(&r.id) {
            return Err(bad("change table or id is empty or has NUL"));
        }
        if r.before == r.after || r.excluded() {
            continue;
        }
        kept.push(r.clone());
    }
    strict_sort(kept, |r| (r.table.as_bytes().to_vec(), r.id.as_bytes().to_vec()))
}

/// `session` of each new `_reverts` row whose `by_session` is the
/// committing session, in input order, not deduplicated. `pairs` is
/// `(by_session, session)`.
#[must_use]
pub fn collect_revert_sessions(pairs: &[(Hash, Hash)], commit_session: &Hash) -> Vec<Hash> {
    pairs.iter().filter(|(by, _)| by == commit_session).map(|(_, s)| *s).collect()
}

/// P: for `revert`, the sessions sorted and deduplicated as
/// `List[Bytes32]` (possibly empty); otherwise `Null`.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when a kind other than `revert` has sessions.
pub fn op_params_value(kind: OpKind, sessions: &[Hash]) -> Result<Value> {
    if kind != OpKind::Revert {
        if !sessions.is_empty() {
            return Err(bad("only revert has operation parameters"));
        }
        return Ok(Value::Null);
    }
    let mut s = sessions.to_vec();
    s.sort();
    s.dedup();
    Ok(Value::List(s.iter().map(hash_value).collect()))
}

/// `SHA256("cretula/v1/change-params\0" || CE(P))`.
///
/// # Errors
///
/// As [`op_params_value`].
pub fn op_params_hash(kind: OpKind, sessions: &[Hash]) -> Result<Hash> {
    let p = op_params_value(kind, sessions)?;
    Ok(sha(&[DOMAIN_CHANGE_PARAMS, &ce_bytes(&p)?]))
}

/// The change map: `version`, `op_kind`, `op_params`, `changes`, in this
/// order.
///
/// # Errors
///
/// As [`normalize_changes`] and [`op_params_value`].
pub fn change_map(kind: OpKind, rows: &[Change], sessions: &[Hash]) -> Result<Value> {
    let changes = normalize_changes(rows)?
        .iter()
        .map(|r| {
            Value::List(vec![
                str_value(&r.table),
                str_value(&r.id),
                r.before.as_ref().map_or(Value::Null, hash_value),
                r.after.as_ref().map_or(Value::Null, hash_value),
            ])
        })
        .collect();
    Ok(Value::Map(vec![
        ("version".to_owned(), Value::Int(1)),
        ("op_kind".to_owned(), str_value(kind.code())),
        ("op_params".to_owned(), hash_value(&op_params_hash(kind, sessions)?)),
        ("changes".to_owned(), Value::List(changes)),
    ]))
}

/// `SHA256("cretula/v1/change\0" || CE(change map))`.
///
/// # Errors
///
/// As [`change_map`].
pub fn change_digest(kind: OpKind, rows: &[Change], sessions: &[Hash]) -> Result<Hash> {
    Ok(sha(&[DOMAIN_CHANGE, &ce_bytes(&change_map(kind, rows, sessions)?)?]))
}

/// The nominal session of a replay step: among the new session
/// headers `(id, actor)` whose actor is not `unattributed`, the smallest id
/// in UTF-8 order. `None` means the caller uses the synthesized header.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for a bad id.
pub fn nominal_session_id(headers: &[(String, String)]) -> Result<Option<String>> {
    let mut chosen: Option<&str> = None;
    for (id, actor) in headers {
        if !id_ok(id) {
            return Err(bad("session id must be 1 to 512 bytes without NUL"));
        }
        if actor == UNATTRIBUTED_ACTOR {
            continue;
        }
        if chosen.is_none_or(|c| id.as_bytes() < c.as_bytes()) {
            chosen = Some(id);
        }
    }
    Ok(chosen.map(str::to_owned))
}
