// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Batches (`_batches`): the list a batch seal signs, its root, and
//! inclusion proofs.

use super::{DOMAIN_BATCH, DOMAIN_BATCH_LEAF, digest, fixed, hash_value, is_code};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hashing::{DOMAIN_MERKLE, merkle_root};
use crate::systables::{self, BATCHES_TABLE, Fields, SystemRecord};
use crate::varint;

/// Most leaves of one batch, all three lists together.
pub const MAX_BATCH_LEAVES: usize = 65_536;

const KIND_ITEM: u8 = 1;
const KIND_CLAIM: u8 = 2;
const KIND_SESSION: u8 = 3;

/// One leaf of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// A record version.
    Item {
        /// Table.
        table: String,
        /// Record id.
        id: String,
        /// Record hash of the version.
        record_hash: Hash,
    },
    /// A claim id.
    Claim(Hash),
    /// A session id.
    Session(Hash),
}

impl Leaf {
    fn kind(&self) -> u8 {
        match self {
            Leaf::Item { .. } => KIND_ITEM,
            Leaf::Claim(_) => KIND_CLAIM,
            Leaf::Session(_) => KIND_SESSION,
        }
    }

    /// The content the leaf hashes after its kind byte; lists sort by it.
    #[must_use]
    pub fn content(&self) -> Vec<u8> {
        match self {
            Leaf::Item { table, id, record_hash } => {
                let mut out = Vec::with_capacity(table.len() + id.len() + 36);
                varint::encode_u64(table.len() as u64, &mut out);
                out.extend_from_slice(table.as_bytes());
                varint::encode_u64(id.len() as u64, &mut out);
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(&record_hash.0);
                out
            }
            Leaf::Claim(h) | Leaf::Session(h) => h.0.to_vec(),
        }
    }

    /// `SHA256("cretula/v1/batch-leaf\0" || kind || content)`.
    #[must_use]
    pub fn hash(&self) -> Hash {
        digest(&[DOMAIN_BATCH_LEAF, &[self.kind()], &self.content()])
    }
}

/// A batch list: an actor and three lists, each strictly ascending by leaf
/// content, not all empty, at most [`MAX_BATCH_LEAVES`] leaves together.
/// Its record id is the hex of [`Batch::root`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Actor the batch belongs to; its seal must be by the same actor.
    pub actor: String,
    /// Record versions `(table, id, record_hash)`.
    pub items: Vec<(String, String, Hash)>,
    /// Claim ids.
    pub claims: Vec<Hash>,
    /// Session ids.
    pub sessions: Vec<Hash>,
}

impl Batch {
    /// A batch with each list sorted by leaf content. Duplicates stay and
    /// fail [`Batch::check`].
    #[must_use]
    pub fn sorted(actor: &str, items: Vec<(String, String, Hash)>, claims: Vec<Hash>, sessions: Vec<Hash>) -> Batch {
        let mut b = Batch {
            actor: actor.to_owned(),
            items,
            claims,
            sessions,
        };
        b.items.sort_by_cached_key(|(t, i, h)| {
            Leaf::Item {
                table: t.clone(),
                id: i.clone(),
                record_hash: *h,
            }
            .content()
        });
        b.claims.sort_unstable();
        b.sessions.sort_unstable();
        b
    }

    /// Every leaf: items, then claims, then sessions.
    #[must_use]
    pub fn leaves(&self) -> Vec<Leaf> {
        let mut out = Vec::with_capacity(self.items.len() + self.claims.len() + self.sessions.len());
        out.extend(self.items.iter().map(|(t, i, h)| Leaf::Item {
            table: t.clone(),
            id: i.clone(),
            record_hash: *h,
        }));
        out.extend(self.claims.iter().copied().map(Leaf::Claim));
        out.extend(self.sessions.iter().copied().map(Leaf::Session));
        out
    }

    fn counts(&self) -> [u64; 3] {
        [self.items.len() as u64, self.claims.len() as u64, self.sessions.len() as u64]
    }

    /// Checks the rules in the type docs: actor a code string, keys follow
    /// the record key rules, no zero hash, each list strictly ascending.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] naming the first broken rule.
    pub fn check(&self) -> Result<()> {
        if !is_code(&self.actor) {
            return Err(Error::invalid("batch actor must be a code string"));
        }
        let total = self.items.len() + self.claims.len() + self.sessions.len();
        if total == 0 {
            return Err(Error::invalid("batch must have at least one leaf"));
        }
        if total > MAX_BATCH_LEAVES {
            return Err(Error::Limit {
                what: "batch leaves",
                max: MAX_BATCH_LEAVES as u64,
            });
        }
        for (t, i, h) in &self.items {
            systables::check_key(t, i)?;
            systables::check_hash(h, "batch item record hash")?;
        }
        for h in self.claims.iter().chain(&self.sessions) {
            systables::check_hash(h, "batch claim or session")?;
        }
        let leaves = self.leaves();
        let mut start = 0;
        for n in self.counts() {
            let end = start + n as usize;
            let contents: Vec<Vec<u8>> = leaves.get(start..end).unwrap_or_default().iter().map(Leaf::content).collect();
            if contents.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
                return Err(Error::invalid("batch list must be strictly ascending by leaf content"));
            }
            start = end;
        }
        Ok(())
    }

    /// `batch_root = SHA256("cretula/v1/batch\0" || LEB(len actor) || actor
    /// || LEB(n1) || LEB(n2) || LEB(n3) || MerkleList(leaves))`.
    ///
    /// # Errors
    ///
    /// As [`Batch::check`].
    pub fn root(&self) -> Result<Hash> {
        self.check()?;
        let leaves: Vec<Hash> = self.leaves().iter().map(Leaf::hash).collect();
        Ok(root_of(&self.actor, self.counts(), &merkle_root(&leaves)))
    }

    /// Inclusion proof of the leaf at `index` (items, then claims, then
    /// sessions).
    ///
    /// # Errors
    ///
    /// As [`Batch::check`], or an index past the last leaf.
    pub fn prove(&self, index: usize) -> Result<BatchProof> {
        self.check()?;
        let leaves = self.leaves();
        let Some(leaf) = leaves.get(index).cloned() else {
            return Err(Error::invalid("batch leaf index is past the last leaf"));
        };
        let hashes: Vec<Hash> = leaves.iter().map(Leaf::hash).collect();
        let mut siblings = Vec::new();
        audit_path(index, &hashes, &mut siblings);
        Ok(BatchProof {
            actor: self.actor.clone(),
            counts: self.counts(),
            index: index as u64,
            leaf,
            siblings,
        })
    }

    /// Index of `leaf`, if the batch has it.
    #[must_use]
    pub fn position(&self, leaf: &Leaf) -> Option<usize> {
        self.leaves().iter().position(|l| l == leaf)
    }
}

fn root_of(actor: &str, counts: [u64; 3], list_root: &Hash) -> Hash {
    let mut head = Vec::with_capacity(actor.len() + 16);
    varint::encode_u64(actor.len() as u64, &mut head);
    head.extend_from_slice(actor.as_bytes());
    for n in counts {
        varint::encode_u64(n, &mut head);
    }
    digest(&[DOMAIN_BATCH, &head, &list_root.0])
}

fn node(left: &Hash, right: &Hash) -> Hash {
    digest(&[DOMAIN_MERKLE, &left.0, &right.0])
}

/// Largest power of two strictly below `n` (`n >= 2`).
fn split_point(n: u64) -> u64 {
    if n <= 2 {
        return 1;
    }
    1u64 << (63 - (n - 1).leading_zeros())
}

/// Siblings of leaf `i`, from the leaf up (RFC 6962 audit path).
fn audit_path(i: usize, leaves: &[Hash], out: &mut Vec<Hash>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = split_point(leaves.len() as u64) as usize;
    let (left, right) = leaves.split_at(k);
    if i < k {
        audit_path(i, left, out);
        out.push(merkle_root(right));
    } else {
        audit_path(i - k, right, out);
        out.push(merkle_root(left));
    }
}

/// That one leaf is in a batch: enough to recompute the batch root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProof {
    /// The batch's actor.
    pub actor: String,
    /// Lengths of the item, claim, and session lists.
    pub counts: [u64; 3],
    /// Index of the leaf among all leaves.
    pub index: u64,
    /// The leaf.
    pub leaf: Leaf,
    /// Sibling hashes, from the leaf up.
    pub siblings: Vec<Hash>,
}

impl BatchProof {
    /// The batch root this proof leads to.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the counts are out of range, the index is
    /// past them, the leaf's kind is not the kind of the list its index
    /// falls in, or the path has the wrong length.
    pub fn root(&self) -> Result<Hash> {
        let [n1, n2, n3] = self.counts;
        let total = n1
            .checked_add(n2)
            .and_then(|s| s.checked_add(n3))
            .filter(|t| (1..=MAX_BATCH_LEAVES as u64).contains(t))
            .ok_or_else(|| Error::invalid("batch proof counts are out of range"))?;
        if self.index >= total {
            return Err(Error::invalid("batch proof index is past the leaf count"));
        }
        let kind = if self.index < n1 {
            KIND_ITEM
        } else if self.index < n1 + n2 {
            KIND_CLAIM
        } else {
            KIND_SESSION
        };
        if self.leaf.kind() != kind {
            return Err(Error::invalid("batch proof leaf is not in the list its index names"));
        }
        let (mut i, mut n) = (self.index, total);
        let mut left_side = Vec::new();
        while n > 1 {
            let k = split_point(n);
            if i < k {
                left_side.push(true);
                n = k;
            } else {
                left_side.push(false);
                i -= k;
                n -= k;
            }
        }
        if left_side.len() != self.siblings.len() {
            return Err(Error::invalid("batch proof path has the wrong length"));
        }
        let mut h = self.leaf.hash();
        for (is_left, s) in left_side.iter().rev().zip(&self.siblings) {
            h = if *is_left { node(&h, s) } else { node(s, &h) };
        }
        Ok(root_of(&self.actor, self.counts, &h))
    }

    /// Checks that the proof leads to `root`.
    ///
    /// # Errors
    ///
    /// As [`BatchProof::root`], or [`Error::Invalid`] for another root.
    pub fn verify(&self, root: &Hash) -> Result<()> {
        if self.root()? != *root {
            return Err(Error::invalid("batch proof leads to another root"));
        }
        Ok(())
    }
}

impl SystemRecord for Batch {
    const TABLE: &'static str = BATCHES_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_BATCH;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        self.check()?;
        let item = |(t, i, h): &(String, String, Hash)| {
            Value::List(vec![Value::Str(t.clone()), Value::Str(i.clone()), hash_value(h)])
        };
        Ok(vec![
            ("actor".to_owned(), Value::Str(self.actor.clone())),
            ("items".to_owned(), Value::List(self.items.iter().map(item).collect())),
            ("claims".to_owned(), Value::List(self.claims.iter().map(hash_value).collect())),
            ("sessions".to_owned(), Value::List(self.sessions.iter().map(hash_value).collect())),
        ])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let actor = f.text("actor")?;
        let items = f
            .list("items")?
            .iter()
            .map(|v| match v {
                Value::List(p) => match p.as_slice() {
                    [Value::Str(t), Value::Str(i), Value::Bytes(h)] => {
                        Ok((t.clone(), i.clone(), Hash(fixed::<32>(h, "batch item hash")?)))
                    }
                    _ => Err(Error::invalid("batch item must be [table, id, record_hash]")),
                },
                _ => Err(Error::invalid("batch item must be a list")),
            })
            .collect::<Result<Vec<_>>>()?;
        let hashes = |l: &[Value]| {
            l.iter()
                .map(|v| systables::hash_of(v, "batch leaf"))
                .collect::<Result<Vec<_>>>()
        };
        let claims = hashes(f.list("claims")?)?;
        let sessions = hashes(f.list("sessions")?)?;
        f.end()?;
        Ok(Batch {
            actor,
            items,
            claims,
            sessions,
        })
    }

    fn id(&self) -> Result<Hash> {
        self.root()
    }
}
