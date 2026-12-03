// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Authoritative local state: data that cannot be rebuilt from objects and
//! is published in the same commit as the head.
//!
//! The state is bounded by [`MAX_LOCAL_STATE_LEN`] so every write of it fits
//! the emergency budget. Large authoritative data lives in objects the state
//! points to: the replay's pending set is one [`ObjKind::PENDING`] object
//! (format and children defined by the replay layer), and named references
//! keep only commit hashes.

use std::collections::BTreeMap;

use super::{
    Error, Hash, MAX_KEY_LEN, MAX_LOCAL_STATE_LEN, MAX_REF_NAME_LEN, ObjKind, Result, SpaceLimits,
    UpperKind, UpperTable,
};
use crate::varint;

const MAGIC: &[u8; 4] = b"VLS\x02";
const MAX_PENDING_FILE_LEN: usize = 4096;
const MAX_UPPER_VALUE_LEN: usize = 4096;

/// Local state of a store.
///
/// [`LocalState::encode`] is canonical: equal states give equal bytes, so
/// every backend stores the same local state object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalState {
    /// Named references (`main`, `proposal/*`, `local-archive/*`, tags) to
    /// commit objects.
    pub refs: BTreeMap<String, Hash>,
    /// Where the last replay of the shared history stopped.
    pub replay_cursor: Option<Vec<u8>>,
    /// The replay's pending set, an [`ObjKind::PENDING`] object.
    pub pending: Option<Hash>,
    /// Purge and whole-file rewrite progress.
    pub rewrite: RewriteState,
    /// Authoritative upper tables, keyed by `(table id, key)`. Values hold
    /// no object references.
    pub upper: BTreeMap<(u16, Vec<u8>), Vec<u8>>,
    /// Effective limits from `_guard`, when set.
    pub limits: Option<SpaceLimits>,
}

/// Where a whole-file rewrite started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewriteSource {
    /// Store id of the source file.
    pub store_uuid: [u8; 16],
    /// Generation of the source file.
    pub generation: u64,
    /// Transaction the copy started from.
    pub txn: u64,
}

/// Purge progress. `purge_id` and `plan_hash` are identifiers, not object
/// references.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RewriteState {
    /// Nothing in progress.
    #[default]
    None,
    /// Objects are masked (phase 1 of purge); the old file still holds the original bytes.
    Masked {
        /// Purge id.
        purge_id: Hash,
        /// Hash of the confirmed plan.
        plan_hash: Hash,
    },
    /// A new file is being written.
    Rewriting {
        /// Purge id.
        purge_id: Hash,
        /// Name of the unfinished new file.
        pending_file: String,
        /// Source the copy started from.
        source: RewriteSource,
    },
}

/// One change to the local state. Public with `raw` only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "raw"), allow(dead_code))]
pub enum LocalChange {
    /// Points `name` at a stored commit object.
    SetRef {
        /// Reference name.
        name: String,
        /// Commit object.
        target: Hash,
    },
    /// Removes a reference. Missing names are [`Error::NotFound`].
    DeleteRef {
        /// Reference name.
        name: String,
    },
    /// Sets or clears the replay cursor.
    SetReplayCursor(Option<Vec<u8>>),
    /// Sets or clears the pending set. The object must exist with kind
    /// [`ObjKind::PENDING`].
    SetPending(Option<Hash>),
    /// Sets the purge progress. Maintenance transactions only.
    SetRewrite(RewriteState),
    /// Sets a key in an authoritative upper table.
    PutUpper {
        /// Table id.
        table: u16,
        /// Key.
        key: Vec<u8>,
        /// Value.
        value: Vec<u8>,
    },
    /// Deletes a key in an authoritative upper table. Missing keys are
    /// [`Error::NotFound`].
    DeleteUpper {
        /// Table id.
        table: u16,
        /// Key.
        key: Vec<u8>,
    },
    /// Sets the effective limits (from `_guard`).
    SetLimits(SpaceLimits),
}

enum Undo {
    Ref(String, Option<Hash>),
    Cursor(Option<Vec<u8>>),
    Pending(Option<Hash>),
    Rewrite(RewriteState),
    Upper((u16, Vec<u8>), Option<Vec<u8>>),
    Limits(Option<SpaceLimits>),
}

fn check_len(len: usize, max: usize, what: &'static str) -> Result<()> {
    if len > max {
        return Err(Error::Limit {
            what,
            max: max as u64,
        });
    }
    Ok(())
}

fn check_authoritative(upper: &[UpperTable], table: u16) -> Result<()> {
    match upper.iter().find(|t| t.id == table).map(|t| t.kind) {
        Some(UpperKind::Authoritative) => Ok(()),
        Some(UpperKind::Derived) => Err(Error::invalid("derived upper table is not in local state")),
        None => Err(Error::invalid("upper table is not registered")),
    }
}

impl LocalState {
    /// Objects the local state keeps alive: reference targets and the
    /// pending set, ascending and without duplicates.
    #[must_use]
    pub fn roots(&self) -> Vec<Hash> {
        let mut out: Vec<Hash> = self.refs.values().copied().collect();
        out.extend(self.pending);
        out.sort_unstable();
        out.dedup();
        out
    }

    fn validate(&self, change: &LocalChange, lookup: &dyn Fn(&Hash) -> Option<ObjKind>, upper: &[UpperTable]) -> Result<()> {
        match change {
            LocalChange::SetRef { name, target } => {
                if name.is_empty() {
                    return Err(Error::invalid("reference name is empty"));
                }
                check_len(name.len(), MAX_REF_NAME_LEN, "reference name length")?;
                if lookup(target) != Some(ObjKind::COMMIT) {
                    return Err(Error::invalid("reference target is not a stored commit"));
                }
            }
            LocalChange::DeleteRef { name } => {
                if !self.refs.contains_key(name) {
                    return Err(Error::NotFound);
                }
            }
            LocalChange::SetReplayCursor(cursor) => {
                if let Some(c) = cursor {
                    check_len(c.len(), MAX_KEY_LEN, "replay cursor length")?;
                }
            }
            LocalChange::SetPending(p) => {
                if let Some(h) = p
                    && lookup(h) != Some(ObjKind::PENDING)
                {
                    return Err(Error::invalid("pending set is not a stored pending object"));
                }
            }
            LocalChange::SetRewrite(state) => {
                if let RewriteState::Rewriting { pending_file, .. } = state {
                    check_len(pending_file.len(), MAX_PENDING_FILE_LEN, "pending file name length")?;
                }
            }
            LocalChange::PutUpper { table, key, value } => {
                check_authoritative(upper, *table)?;
                check_len(key.len(), MAX_KEY_LEN, "key length")?;
                check_len(value.len(), MAX_UPPER_VALUE_LEN, "authoritative value length")?;
            }
            LocalChange::DeleteUpper { table, key } => {
                check_authoritative(upper, *table)?;
                if !self.upper.contains_key(&(*table, key.clone())) {
                    return Err(Error::NotFound);
                }
            }
            LocalChange::SetLimits(l) => l.validate()?,
        }
        Ok(())
    }

    fn mutate(&mut self, change: LocalChange) -> Undo {
        match change {
            LocalChange::SetRef { name, target } => {
                let old = self.refs.insert(name.clone(), target);
                Undo::Ref(name, old)
            }
            LocalChange::DeleteRef { name } => {
                let old = self.refs.remove(&name);
                Undo::Ref(name, old)
            }
            LocalChange::SetReplayCursor(c) => Undo::Cursor(std::mem::replace(&mut self.replay_cursor, c)),
            LocalChange::SetPending(p) => Undo::Pending(std::mem::replace(&mut self.pending, p)),
            LocalChange::SetRewrite(s) => Undo::Rewrite(std::mem::replace(&mut self.rewrite, s)),
            LocalChange::PutUpper { table, key, value } => {
                let k = (table, key);
                let old = self.upper.insert(k.clone(), value);
                Undo::Upper(k, old)
            }
            LocalChange::DeleteUpper { table, key } => {
                let k = (table, key);
                let old = self.upper.remove(&k);
                Undo::Upper(k, old)
            }
            LocalChange::SetLimits(l) => Undo::Limits(self.limits.replace(l)),
        }
    }

    fn undo(&mut self, u: Undo) {
        match u {
            Undo::Ref(name, Some(h)) => {
                self.refs.insert(name, h);
            }
            Undo::Ref(name, None) => {
                self.refs.remove(&name);
            }
            Undo::Cursor(c) => self.replay_cursor = c,
            Undo::Pending(p) => self.pending = p,
            Undo::Rewrite(s) => self.rewrite = s,
            Undo::Upper(k, Some(v)) => {
                self.upper.insert(k, v);
            }
            Undo::Upper(k, None) => {
                self.upper.remove(&k);
            }
            Undo::Limits(l) => self.limits = l,
        }
    }

    /// Validates `change` and applies it in place. On error nothing changes.
    /// `lookup` returns the kind of an object visible to the transaction.
    /// Rewrite-state transitions are checked by the caller.
    pub(crate) fn apply(
        &mut self,
        change: LocalChange,
        lookup: &dyn Fn(&Hash) -> Option<ObjKind>,
        upper: &[UpperTable],
    ) -> Result<()> {
        self.validate(&change, lookup, upper)?;
        let undo = self.mutate(change);
        if self.encode().len() > MAX_LOCAL_STATE_LEN {
            self.undo(undo);
            return Err(Error::Limit {
                what: "local state size",
                max: MAX_LOCAL_STATE_LEN as u64,
            });
        }
        Ok(())
    }

    /// Canonical encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(MAGIC);
        put_len(&mut out, self.refs.len());
        for (name, h) in &self.refs {
            put_bytes(&mut out, name.as_bytes());
            out.extend_from_slice(&h.0);
        }
        match &self.replay_cursor {
            None => out.push(0),
            Some(c) => {
                out.push(1);
                put_bytes(&mut out, c);
            }
        }
        match &self.pending {
            None => out.push(0),
            Some(h) => {
                out.push(1);
                out.extend_from_slice(&h.0);
            }
        }
        match &self.rewrite {
            RewriteState::None => out.push(0),
            RewriteState::Masked {
                purge_id,
                plan_hash,
            } => {
                out.push(1);
                out.extend_from_slice(&purge_id.0);
                out.extend_from_slice(&plan_hash.0);
            }
            RewriteState::Rewriting {
                purge_id,
                pending_file,
                source,
            } => {
                out.push(2);
                out.extend_from_slice(&purge_id.0);
                put_bytes(&mut out, pending_file.as_bytes());
                out.extend_from_slice(&source.store_uuid);
                varint::encode_u64(source.generation, &mut out);
                varint::encode_u64(source.txn, &mut out);
            }
        }
        put_len(&mut out, self.upper.len());
        for ((table, key), value) in &self.upper {
            out.extend_from_slice(&table.to_le_bytes());
            put_bytes(&mut out, key);
            put_bytes(&mut out, value);
        }
        match &self.limits {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                varint::encode_u64(l.max_file_bytes, &mut out);
                varint::encode_u64(l.warn_file_bytes, &mut out);
                out.push(l.reserve_percent);
                varint::encode_u64(l.emergency_bytes, &mut out);
            }
        }
        out
    }

    /// Decodes [`LocalState::encode`] output. Rejects anything that is not
    /// canonical or exceeds the limits writers enforce, with
    /// [`Error::Corrupt`].
    pub fn decode(bytes: &[u8]) -> Result<LocalState> {
        if bytes.len() > MAX_LOCAL_STATE_LEN {
            return Err(corrupt());
        }
        let mut r = Reader { buf: bytes, pos: 0 };
        if r.take(4)? != MAGIC {
            return Err(corrupt());
        }
        let mut s = LocalState::default();
        let n = r.count()?;
        for _ in 0..n {
            let name = String::from_utf8(r.bytes()?.to_vec()).map_err(|_| corrupt())?;
            if name.is_empty() || name.len() > MAX_REF_NAME_LEN {
                return Err(corrupt());
            }
            let h = r.hash()?;
            if s.refs.last_key_value().is_some_and(|(k, _)| *k >= name) {
                return Err(corrupt());
            }
            s.refs.insert(name, h);
        }
        s.replay_cursor = match r.byte()? {
            0 => None,
            1 => {
                let c = r.bytes()?.to_vec();
                if c.len() > MAX_KEY_LEN {
                    return Err(corrupt());
                }
                Some(c)
            }
            _ => return Err(corrupt()),
        };
        s.pending = match r.byte()? {
            0 => None,
            1 => Some(r.hash()?),
            _ => return Err(corrupt()),
        };
        s.rewrite = match r.byte()? {
            0 => RewriteState::None,
            1 => RewriteState::Masked {
                purge_id: r.hash()?,
                plan_hash: r.hash()?,
            },
            2 => {
                let purge_id = r.hash()?;
                let pending_file = String::from_utf8(r.bytes()?.to_vec()).map_err(|_| corrupt())?;
                if pending_file.len() > MAX_PENDING_FILE_LEN {
                    return Err(corrupt());
                }
                let mut store_uuid = [0u8; 16];
                store_uuid.copy_from_slice(r.take(16)?);
                let generation = r.varint()?;
                let txn = r.varint()?;
                RewriteState::Rewriting {
                    purge_id,
                    pending_file,
                    source: RewriteSource {
                        store_uuid,
                        generation,
                        txn,
                    },
                }
            }
            _ => return Err(corrupt()),
        };
        let n = r.count()?;
        for _ in 0..n {
            let t = r.take(2)?;
            let table = u16::from_le_bytes([t.first().copied().unwrap_or(0), t.get(1).copied().unwrap_or(0)]);
            let key = r.bytes()?.to_vec();
            let value = r.bytes()?.to_vec();
            if key.len() > MAX_KEY_LEN || value.len() > MAX_UPPER_VALUE_LEN {
                return Err(corrupt());
            }
            let k = (table, key);
            if s.upper.last_key_value().is_some_and(|(last, _)| *last >= k) {
                return Err(corrupt());
            }
            s.upper.insert(k, value);
        }
        s.limits = match r.byte()? {
            0 => None,
            1 => {
                let l = SpaceLimits {
                    max_file_bytes: r.varint()?,
                    warn_file_bytes: r.varint()?,
                    reserve_percent: r.byte()?,
                    emergency_bytes: r.varint()?,
                };
                l.validate().map_err(|_| corrupt())?;
                Some(l)
            }
            _ => return Err(corrupt()),
        };
        if r.pos != bytes.len() {
            return Err(corrupt());
        }
        Ok(s)
    }
}

fn corrupt() -> Error {
    Error::Corrupt {
        page: None,
        what: "local state",
    }
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_len(out, b.len());
    out.extend_from_slice(b);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(corrupt)?;
        let s = self.buf.get(self.pos..end).ok_or_else(corrupt)?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or_else(corrupt)
    }

    fn varint(&mut self) -> Result<u64> {
        let rest = self.buf.get(self.pos..).ok_or_else(corrupt)?;
        let (v, used) = varint::decode_u64(rest).map_err(|_| corrupt())?;
        self.pos += used;
        Ok(v)
    }

    /// A count or length that cannot exceed the bytes left.
    fn count(&mut self) -> Result<usize> {
        let v = usize::try_from(self.varint()?).map_err(|_| corrupt())?;
        if v > self.buf.len() - self.pos {
            return Err(corrupt());
        }
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.count()?;
        self.take(n)
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut h = [0u8; 32];
        h.copy_from_slice(self.take(32)?);
        Ok(Hash(h))
    }
}
