// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Blame: who last wrote each part of a record, and in which commit.
//!
//! Read from the history index ([`crate::history`]), so it describes the
//! head's first-parent chain. For a record present at sequence number
//! `seq`, the answer has one entry for the record's existence, one per
//! top-level field in field order, and after each list field one per
//! element (by element key, ascending) whose latest write is still its
//! value. Each entry is the newest write of that path at or before `seq`.
//! The existence entry is the commit that created the record (its
//! commitment is the version it created). Field writes must leave exactly
//! the value commitment the version holds; anything else is
//! [`Error::Corrupt`]. An element write
//! stands when the element's encoding now is the one it wrote (its
//! commitment is keyed by the field nonce of that time, which a later
//! change elsewhere in the field replaces). Masked versions are indexed at
//! field level only, so a change of the field after the element write with
//! a masked version on either side breaks the evidence: the element may
//! have changed and changed back unseen. Such an element is left out (its
//! field entry covers it) until a later visible element write.

use std::collections::BTreeMap;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::history::{self, Path};
use crate::storage::BackendRead;

/// The last write of one path of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blame {
    /// The path.
    pub path: Path,
    /// Sequence number of the commit that wrote it.
    pub seq: u64,
    /// That commit.
    pub commit: Hash,
    /// Its time.
    pub time_ms: i64,
    /// Session the write belongs to.
    pub session: Hash,
    /// Commitment it left: the record version, the field's value
    /// commitment, or the element commitment.
    pub commitment: Hash,
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// Blame of `(table, id)` at the newest indexed commit. Empty when the
/// record is absent.
pub fn blame(r: &dyn BackendRead, table: &str, id: &str) -> Result<Vec<Blame>> {
    match history::tip(r)? {
        Some(t) => blame_at(r, table, id, t.seq),
        None => Ok(Vec::new()),
    }
}

/// Blame of `(table, id)` as of sequence number `seq`. Empty when the
/// record is absent then.
pub fn blame_at(r: &dyn BackendRead, table: &str, id: &str, seq: u64) -> Result<Vec<Blame>> {
    let Some(version) = history::version_at(r, table, id, seq)?.and_then(|v| v.version) else {
        return Ok(Vec::new());
    };
    let ver = history::load_ver(r, &version)?;
    let mut last: BTreeMap<Path, history::FieldWrite> = BTreeMap::new();
    let mut field_seqs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for w in history::record_writes_of(r, table, id)? {
        if w.seq <= seq {
            if let Path::Field(name) = &w.path {
                field_seqs.entry(name.clone()).or_default().push(w.seq);
            }
            last.insert(w.path.clone(), w);
        }
    }
    let mut commits: BTreeMap<u64, (Hash, i64)> = BTreeMap::new();
    let mut entry = |w: &history::FieldWrite, commitment: Hash| -> Result<Blame> {
        let (commit, time_ms) = match commits.get(&w.seq) {
            Some(c) => *c,
            None => {
                let e = history::commit_at(r, w.seq)?.ok_or(corrupt("write names a commit the index lacks"))?;
                commits.insert(w.seq, (e.commit, e.time_ms));
                (e.commit, e.time_ms)
            }
        };
        Ok(Blame {
            path: w.path.clone(),
            seq: w.seq,
            commit,
            time_ms,
            session: w.session,
            commitment,
        })
    };
    let mut vers: BTreeMap<u64, Option<history::Ver>> = BTreeMap::new();
    let mut out = Vec::new();
    let exists = last.get(&Path::Exists).ok_or(corrupt("a present record has no existence write"))?;
    let created = exists.after.ok_or(corrupt("a present record was last written absent"))?;
    out.push(entry(exists, created)?);
    for (name, commit) in &ver.commits {
        let path = Path::Field(name.clone());
        let w = last.get(&path).ok_or(corrupt("a present field has no write"))?;
        if w.after != Some(*commit) {
            return Err(corrupt("field write does not leave the current value"));
        }
        out.push(entry(w, *commit)?);
        let Some(field) = ver.full.as_ref().and_then(|rec| rec.fields.iter().find(|f| &f.name == name)) else {
            continue;
        };
        let now = history::elements(field)?;
        for (p, w) in last.range(Path::Element {
            field: name.clone(),
            key: String::new(),
        }..)
        {
            let Path::Element { field: f, key } = p else { break };
            if f != name {
                break;
            }
            let (Some(after), Some((ce, current))) = (w.after, now.get(key)) else {
                continue;
            };
            // A later change of the field with a masked version on either
            // side breaks the evidence: element writes are not indexed
            // across it, so the element may have changed and changed back.
            let mut broken = false;
            for &s in field_seqs.get(name.as_str()).into_iter().flatten() {
                if s > w.seq && (masked_at(r, table, id, s, &mut vers)? || masked_at(r, table, id, s - 1, &mut vers)?) {
                    broken = true;
                    break;
                }
            }
            if broken {
                continue;
            }
            // The element commitment is keyed by the field's nonce, which
            // changes whenever the field's value does; the write still
            // stands when the element's encoding is the one it wrote.
            let stands = after == *current
                || ver_at(r, table, id, w.seq, &mut vers)?
                    .and_then(|v| v.full.as_ref())
                    .and_then(|rec| rec.fields.iter().find(|f| &f.name == name))
                    .is_some_and(|f| history::element_commit(&f.nonce, ce) == after);
            if stands {
                out.push(entry(w, after)?);
            }
        }
    }
    Ok(out)
}

/// The version of `(table, id)` at `seq` as the index sees it, cached.
fn ver_at<'c>(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    seq: u64,
    cache: &'c mut BTreeMap<u64, Option<history::Ver>>,
) -> Result<Option<&'c history::Ver>> {
    let ver = match cache.entry(seq) {
        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::btree_map::Entry::Vacant(e) => {
            let ver = match history::version_at(r, table, id, seq)?.and_then(|v| v.version) {
                Some(h) => Some(history::load_ver(r, &h)?),
                None => None,
            };
            e.insert(ver)
        }
    };
    Ok(ver.as_ref())
}

/// Whether the version of `(table, id)` at `seq` is stored masked.
fn masked_at(
    r: &dyn BackendRead,
    table: &str,
    id: &str,
    seq: u64,
    cache: &mut BTreeMap<u64, Option<history::Ver>>,
) -> Result<bool> {
    Ok(ver_at(r, table, id, seq, cache)?.is_some_and(|v| v.full.is_none()))
}
