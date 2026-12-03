// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Hash rules of the data model, candidate format 1.
//!
//! Every hash is SHA-256 over a domain string and then the parts listed:
//!
//! ```text
//! vcommit(nonce, v)  = H("cretula/v1/vcommit\0" || nonce[16] || CE(v))
//! field_leaf(n, c)   = H("cretula/v1/field\0"   || len(n) || n || c)          c = vcommit, 32 bytes
//! record_hash(r)     = H("cretula/v1/record\0"  || table || 0x00 || id || 0x00 || len(N) || MerkleList(every field_leaf))
//! content_hash(r)    = H("cretula/v1/content\0" || table || 0x00 || id || 0x00 || len(M) || MerkleList(content field_leafs))
//! node_hash(n)       = H("cretula/v1/node\0"    || node bytes)        node bytes = height || entries
//! db_root            = H("cretula/v1/db\0"      || (len(name) || name || table_root)...)   names ascending
//! level(key)         = leading zero bits of H("cretula/v1/level\0" || key), divided by 5
//! MerkleList         = binary Merkle tree with the RFC 6962 split;
//!                      inner node = H("cretula/v1/merkle\0" || left || right);
//!                      a one-leaf list is that leaf; an empty list is 32 zero bytes
//! merge nonce        = first 16 bytes of H("cretula/v1/nonce-merge\0" || min(a, b) || max(a, b))
//! commit             = H("cretula/v1/commit\0" || commit bytes)          (crate::commit)
//! state              = H("cretula/v1/state\0"  || db_root || levels)      (crate::commit)
//! attribution        = H("cretula/v1/attrib\0" || attribution bytes)     (crate::commit)
//! other objects      = H("cretula/v1/object\0" || kind || bytes)
//! ```
//!
//! `len` is the shortest unsigned LEB128. `N` and `M` are the leaf counts
//! of their own lists, in field order. Table names, ids, and field names
//! never contain NUL.
//!
//! Empty tables are left out of `db_root`: the data root commits only to
//! non-empty tables. That a table exists and is empty is shown by its
//! `_schema` record in the same root together with the table's absence.
//!
//! With the `store` feature this module also connects these rules to the
//! storage interface: [`ObjectRules`] is the object hasher and walker, and
//! [`StoreNodes`] reads tree nodes from a backend.

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::varint;

/// Format version of records, nodes, and these hash rules.
pub const FORMAT_VERSION: u32 = 1;

/// Domain of [`vcommit`].
pub const DOMAIN_VCOMMIT: &[u8] = b"cretula/v1/vcommit\0";
/// Domain of [`field_leaf`].
pub const DOMAIN_FIELD: &[u8] = b"cretula/v1/field\0";
/// Domain of [`record_hash`].
pub const DOMAIN_RECORD: &[u8] = b"cretula/v1/record\0";
/// Domain of [`content_hash`].
pub const DOMAIN_CONTENT: &[u8] = b"cretula/v1/content\0";
/// Domain of [`node_hash`].
pub const DOMAIN_NODE: &[u8] = b"cretula/v1/node\0";
/// Domain of [`db_root`].
pub const DOMAIN_DB: &[u8] = b"cretula/v1/db\0";
/// Domain of [`level`].
pub const DOMAIN_LEVEL: &[u8] = b"cretula/v1/level\0";
/// Domain of inner Merkle list nodes ([`merkle_root`]).
pub const DOMAIN_MERKLE: &[u8] = b"cretula/v1/merkle\0";
/// Domain of the merged nonce ([`crate::record::merge_nonce`]).
pub const DOMAIN_NONCE_MERGE: &[u8] = b"cretula/v1/nonce-merge\0";
/// Domain of [`object_hash`].
pub const DOMAIN_OBJECT: &[u8] = b"cretula/v1/object\0";

/// Bits of leading zeros per key level. Average fan-out is `2^LEVEL_BITS`.
pub const LEVEL_BITS: u32 = 5;

fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn leb(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(2);
    varint::encode_u64(n as u64, &mut v);
    v
}

/// Value commitment of a field given the canonical encoding of its value.
#[must_use]
pub fn vcommit(nonce: &[u8; 16], ce: &[u8]) -> Hash {
    digest(&[DOMAIN_VCOMMIT, nonce, ce])
}

/// Value commitment of a field value.
pub fn vcommit_value(nonce: &[u8; 16], v: &crate::ce::Value) -> Result<Hash> {
    let ce = crate::ce::encode(v).map_err(|e| Error::invalid(&e.to_string()))?;
    Ok(vcommit(nonce, &ce))
}

/// Leaf of field `name` with value commitment `commit`.
#[must_use]
pub fn field_leaf(name: &str, commit: &Hash) -> Hash {
    digest(&[DOMAIN_FIELD, &leb(name.len()), name.as_bytes(), &commit.0])
}

/// Root of a Merkle list (RFC 6962 split). An empty list is
/// [`Hash::ZERO`].
#[must_use]
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => Hash::ZERO,
        [one] => *one,
        _ => {
            let k = split_point(leaves.len());
            let (left, right) = leaves.split_at(k);
            digest(&[DOMAIN_MERKLE, &merkle_root(left).0, &merkle_root(right).0])
        }
    }
}

/// Largest power of two strictly less than `n` (`n >= 2`).
fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn table_id_hash(domain: &[u8], table: &str, id: &str, leaves: &[Hash]) -> Hash {
    digest(&[
        domain,
        table.as_bytes(),
        &[0],
        id.as_bytes(),
        &[0],
        &leb(leaves.len()),
        &merkle_root(leaves).0,
    ])
}

/// Record hash from every field leaf, in field order.
#[must_use]
pub fn record_hash(table: &str, id: &str, leaves: &[Hash]) -> Hash {
    table_id_hash(DOMAIN_RECORD, table, id, leaves)
}

/// Content hash from the leaves of the content fields only, in field order.
#[must_use]
pub fn content_hash(table: &str, id: &str, leaves: &[Hash]) -> Hash {
    table_id_hash(DOMAIN_CONTENT, table, id, leaves)
}

/// Hash of encoded tree node bytes.
#[must_use]
pub fn node_hash(node: &[u8]) -> Hash {
    digest(&[DOMAIN_NODE, node])
}

/// Hash of an object of a kind with no rule of its own.
#[must_use]
pub fn object_hash(kind: u8, bytes: &[u8]) -> Hash {
    digest(&[DOMAIN_OBJECT, &[kind], bytes])
}

/// Level of a tree key: leading zero bits of its level hash, divided by
/// [`LEVEL_BITS`].
#[must_use]
pub fn level(key: &[u8]) -> u8 {
    let h = digest(&[DOMAIN_LEVEL, key]);
    let mut zeros = 0u32;
    for b in h.0 {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    // At most 256 / 5 = 51.
    u8::try_from(zeros / LEVEL_BITS).unwrap_or(u8::MAX)
}

/// Bytes `db_root` hashes: each `(name, root)` as `len(name) || name ||
/// root`, names in ascending byte order. Tables whose root is the empty
/// tree are left out. Names follow the record table-name rule and are
/// unique.
pub fn encode_db(tables: &[(&str, Hash)]) -> Result<Vec<u8>> {
    let empty = crate::prolly::empty_root();
    let mut sorted: Vec<&(&str, Hash)> = tables.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut out = Vec::new();
    let mut prev: Option<&str> = None;
    for (name, root) in sorted {
        if !crate::record::table_name_ok(name) {
            return Err(Error::invalid("table name must be 1 to 128 bytes without NUL"));
        }
        if prev == Some(*name) {
            return Err(Error::invalid("table name appears twice"));
        }
        prev = Some(name);
        if *root == empty {
            continue;
        }
        varint::encode_u64(name.len() as u64, &mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&root.0);
    }
    Ok(out)
}

/// Database root of `(table name, table root)` pairs in any order.
pub fn db_root(tables: &[(&str, Hash)]) -> Result<Hash> {
    Ok(digest(&[DOMAIN_DB, &encode_db(tables)?]))
}

#[cfg(feature = "store")]
pub use store_glue::{ObjectRules, StoreNodes, WalkerWith};
#[cfg(feature = "store")]
raw_pub! {
    pub use store_glue::write_nodes;
}
#[cfg(feature = "store")]
pub(crate) use store_glue::write_made_nodes;

#[cfg(feature = "store")]
mod store_glue {
    use std::borrow::Cow;

    use crate::commit::{self, ATTRIB_KIND, DB_ROOT_KIND};
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::prolly::{self, NodeSource};
    use crate::record;
    use crate::storage::{BackendRead, BackendTxn, ObjKind, ObjectHasher, ObjectWalker, Repr};

    /// The engine's object rules: the real [`ObjectHasher`] and the
    /// [`ObjectWalker`] for the kinds the engine defines.
    ///
    /// Records, tree nodes, commits, database roots, and attributions use
    /// their own hash rules and are checked to be canonical on every hash;
    /// every other kind uses [`super::object_hash`]. Only records have a
    /// masked form. The walker knows records (they refer to nothing), nodes
    /// (their children), blobs (nothing), commits (parents, database root,
    /// level roots, attribution), database roots (table roots), and
    /// attributions (nothing: sessions are identifiers found through the
    /// root); any other kind is an error, so a rewrite never drops what an
    /// unknown kind refers to. Use [`WalkerWith`] to hand other kinds to
    /// another walker.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct ObjectRules;

    impl ObjectHasher for ObjectRules {
        fn full(&self, kind: ObjKind, bytes: &[u8]) -> Result<Hash> {
            match kind {
                ObjKind::RECORD => record::hash_full(bytes),
                ObjKind::NODE => prolly::hash_node(bytes),
                ObjKind::COMMIT => commit::commit_hash(bytes),
                DB_ROOT_KIND => commit::db_object_hash(bytes),
                ATTRIB_KIND => commit::attribution_hash(bytes),
                other => Ok(super::object_hash(other.0, bytes)),
            }
        }

        fn masked(&self, kind: ObjKind, masked: &[u8]) -> Result<Hash> {
            if kind != ObjKind::RECORD {
                return Err(Error::invalid("this object kind has no masked form"));
            }
            record::hash_masked(masked)
        }
    }

    impl ObjectWalker for ObjectRules {
        fn children(&self, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<Vec<Hash>> {
            match (kind, repr) {
                (ObjKind::RECORD | ObjKind::BLOB, _) => Ok(Vec::new()),
                (ObjKind::NODE, Repr::Full) => prolly::node_children(bytes),
                (ObjKind::COMMIT, Repr::Full) => commit::commit_children(bytes),
                (DB_ROOT_KIND, Repr::Full) => commit::db_children(bytes),
                (ATTRIB_KIND, Repr::Full) => commit::Attribution::decode(bytes).map(|_| Vec::new()),
                _ => Err(Error::invalid("no walker for this object kind")),
            }
        }
    }

    /// [`ObjectRules`] for records, nodes, blobs, commits, database roots,
    /// and attributions; `upper` for every other kind.
    #[derive(Clone, Copy)]
    pub struct WalkerWith<'a> {
        /// Walker for the kinds [`ObjectRules`] does not know.
        pub upper: &'a dyn ObjectWalker,
    }

    impl ObjectWalker for WalkerWith<'_> {
        fn children(&self, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<Vec<Hash>> {
            match kind {
                ObjKind::RECORD | ObjKind::BLOB | ObjKind::NODE | ObjKind::COMMIT | DB_ROOT_KIND | ATTRIB_KIND => {
                    ObjectRules.children(kind, repr, bytes)
                }
                _ => self.upper.children(kind, repr, bytes),
            }
        }
    }

    /// Reads tree nodes through a snapshot or transaction.
    #[derive(Clone, Copy)]
    pub struct StoreNodes<'a>(pub &'a dyn BackendRead);

    impl NodeSource for StoreNodes<'_> {
        fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>> {
            match self.0.object(h)? {
                Some(obj) if obj.kind == ObjKind::NODE && obj.repr == Repr::Full => Ok(obj.bytes),
                Some(_) => Err(Error::Corrupt {
                    page: None,
                    what: "tree node has the wrong kind",
                }),
                None => Err(Error::Corrupt {
                    page: None,
                    what: "tree node is missing",
                }),
            }
        }
    }

    /// Stores the nodes of a [`prolly::Update`] and checks each hash.
    pub fn write_nodes(txn: &mut dyn BackendTxn, nodes: &[(Hash, Vec<u8>)]) -> Result<()> {
        for (h, bytes) in nodes {
            let got = txn.put_object(ObjKind::NODE, bytes)?;
            if got != *h {
                return Err(Error::invalid("node hash differs from the store's hash rule"));
            }
        }
        Ok(())
    }

    /// Stores the nodes [`prolly::apply`] or [`prolly::build`] just made,
    /// under the hashes the tree computed as it cut them: one hash per node
    /// via [`BackendTxn::put_known`]. With the precomputed-hash fast path
    /// off (`CRETULA_OFF=E`), this falls back to [`write_nodes`].
    /// Crate-only: the hashes are trusted, so only nodes this crate's
    /// [`prolly`] code just made may come here.
    pub(crate) fn write_made_nodes(txn: &mut dyn BackendTxn, nodes: &[(Hash, Vec<u8>)]) -> Result<()> {
        if record::speed_off('E') {
            return write_nodes(txn, nodes);
        }
        for (h, bytes) in nodes {
            txn.put_known(ObjKind::NODE, bytes, h)?;
        }
        Ok(())
    }
}
