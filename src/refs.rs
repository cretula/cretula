// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Named references and `local-archive/`.
//!
//! References live in the backend's local state, not in any root:
//! `main`, `proposal/<name>`, `local-archive/<name>`, and
//! `tag/<name>`, named by [`commit::ref_kind`] and set by
//! [`commit::set_ref`]. This module adds reading, listing, deleting, and
//! setting a head aside.
//!
//! - `local-archive/*` references are kept: [`delete_ref`] refuses them,
//!   because dropping one drops versions (which requires explicit owner
//!   action).
//! - [`set_aside`] moves the head to another line and keeps the old head
//!   under `local-archive/<UTC time>` ([`commit::archive_name`], `-2`, `-3`,
//!   ... when the name is taken), in the same transaction, through
//!   [`history::switch`] so the derived tables follow the new head. It does
//!   not move `main` or any other reference.

use crate::commit::{self, RefKind};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::history;
use crate::storage::{BackendRead, BackendTxn, Head, LocalChange};

/// The commit reference `name` points at.
pub fn get_ref(r: &dyn BackendRead, name: &str) -> Result<Option<Hash>> {
    commit::ref_kind(name)?;
    Ok(r.local().refs.get(name).copied())
}

/// References of `kind` (all when `None`), by name ascending. A stored
/// name that breaks the naming rule is [`Error::Corrupt`].
pub fn list_refs(r: &dyn BackendRead, kind: Option<RefKind>) -> Result<Vec<(String, Hash)>> {
    let mut out = Vec::new();
    for (name, target) in &r.local().refs {
        let k = commit::ref_kind(name).map_err(|_| Error::Corrupt {
            page: None,
            what: "stored reference name breaks the naming rule",
        })?;
        if kind.is_none_or(|want| want == k) {
            out.push((name.clone(), *target));
        }
    }
    Ok(out)
}

raw_pub! {
/// Deletes reference `name`. `local-archive/*` is [`Error::Invalid`];
/// a missing reference is [`Error::NotFound`]. Public with `raw` only.
pub fn delete_ref(txn: &mut dyn BackendTxn, name: &str) -> Result<RefKind> {
    let kind = commit::ref_kind(name)?;
    if kind == RefKind::Archive {
        return Err(Error::invalid("archive references are kept; dropping one drops versions"));
    }
    txn.set_local(LocalChange::DeleteRef { name: name.to_owned() })?;
    Ok(kind)
}
}

raw_pub! {
/// Switches the head to `to` and keeps the old head under a new
/// `local-archive/` reference named for `now_ms`. Returns that name, or
/// `None` when the store had no head. Switching to the current head is
/// [`Error::Invalid`]. Public with `raw` only.
pub fn set_aside(txn: &mut dyn BackendTxn, to: Head, now_ms: i64) -> Result<Option<String>> {
    let old = txn.head();
    if old.commit == Hash::ZERO {
        history::switch(txn, to, None)?;
        return Ok(None);
    }
    if old.commit == to.commit {
        return Err(Error::invalid("the head is already that commit"));
    }
    let name = {
        let refs = &txn.local().refs;
        commit::archive_name(now_ms, &|n| refs.contains_key(n))?
    };
    history::switch(txn, to, Some(&name))?;
    Ok(Some(name))
}
}
