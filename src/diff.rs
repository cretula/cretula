// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Differences between two versions of a database: tables, records, and
//! fields.
//!
//! Two trees are walked side by side; a subtree whose hash is the same on
//! both sides at the same place is skipped whole, so the cost is about the
//! number of changes times the tree height. Records are compared by record
//! hash only. A changed record can then be expanded to fields
//! (`diff_fields`, with the `store` feature) by comparing field value
//! commitments, the same rule the history index uses for writes
//! (`crate::history::Path`): a top-level field whose value commitment
//! differs (absent counts as a value), and an element (by element key `_k`)
//! of a top-level list whose encoding differs when both versions hold
//! values. A version whose only change is field order has no field changes
//! and `FieldDiff::order_changed` set.

use crate::commit::DbRoot;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::prolly::{self, Node, NodeSource};

/// How one table or record differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Only in the second version.
    Added(Hash),
    /// Only in the first version.
    Removed(Hash),
    /// In both, with different hashes.
    Changed {
        /// Hash in the first version.
        before: Hash,
        /// Hash in the second version.
        after: Hash,
    },
}

impl Change {
    fn of(before: Option<Hash>, after: Option<Hash>) -> Option<Change> {
        match (before, after) {
            (None, Some(a)) => Some(Change::Added(a)),
            (Some(b), None) => Some(Change::Removed(b)),
            (Some(b), Some(a)) if a != b => Some(Change::Changed { before: b, after: a }),
            _ => None,
        }
    }

    /// Hash in the first version.
    #[must_use]
    pub fn before(&self) -> Option<Hash> {
        match self {
            Change::Added(_) => None,
            Change::Removed(b) | Change::Changed { before: b, .. } => Some(*b),
        }
    }

    /// Hash in the second version.
    #[must_use]
    pub fn after(&self) -> Option<Hash> {
        match self {
            Change::Removed(_) => None,
            Change::Added(a) | Change::Changed { after: a, .. } => Some(*a),
        }
    }
}

/// A table whose root differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableDiff {
    /// Table name.
    pub table: String,
    /// Table roots. An empty table counts as absent.
    pub change: Change,
}

/// A record whose version differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDiff {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hashes.
    pub change: Change,
}

/// One changed key of a tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyDiff {
    /// The key.
    pub key: Vec<u8>,
    /// Its values.
    pub change: Change,
}

/// Tables whose roots differ between two database root objects, names
/// ascending.
#[must_use]
pub fn diff_tables(a: &DbRoot, b: &DbRoot) -> Vec<TableDiff> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    loop {
        let (x, y) = (a.tables.get(i), b.tables.get(j));
        let (name, before, after) = match (x, y) {
            (None, None) => break,
            (Some((n, h)), None) => {
                i += 1;
                (n, Some(*h), None)
            }
            (None, Some((n, h))) => {
                j += 1;
                (n, None, Some(*h))
            }
            (Some((n1, h1)), Some((n2, h2))) => match n1.as_bytes().cmp(n2.as_bytes()) {
                std::cmp::Ordering::Less => {
                    i += 1;
                    (n1, Some(*h1), None)
                }
                std::cmp::Ordering::Greater => {
                    j += 1;
                    (n2, None, Some(*h2))
                }
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                    (n1, Some(*h1), Some(*h2))
                }
            },
        };
        if let Some(change) = Change::of(before, after) {
            out.push(TableDiff {
                table: name.clone(),
                change,
            });
        }
    }
    out
}

enum Item {
    Node { hash: Hash, height: u8 },
    Leaf { key: Vec<u8>, value: Hash },
}

struct Walk<'a> {
    src: &'a dyn NodeSource,
    /// Next item last.
    stack: Vec<Item>,
}

impl<'a> Walk<'a> {
    fn new(src: &'a dyn NodeSource, root: &Hash) -> Result<Self> {
        let mut stack = Vec::new();
        if *root != prolly::empty_root() {
            let node = Node::decode(&src.node(root)?)?;
            if !node.entries.is_empty() {
                stack.push(Item::Node {
                    hash: *root,
                    height: node.height,
                });
            }
        }
        Ok(Self { src, stack })
    }

    fn height(&self) -> i32 {
        match self.stack.last() {
            Some(Item::Node { height, .. }) => i32::from(*height),
            _ => -1,
        }
    }

    fn expand(&mut self) -> Result<()> {
        let Some(Item::Node { hash, height }) = self.stack.pop() else {
            return Err(corrupt("tree walk expanded a leaf"));
        };
        let node = Node::decode(&self.src.node(&hash)?)?;
        if node.height != height || node.entries.is_empty() {
            return Err(corrupt("tree node height or shape is wrong"));
        }
        for (key, h) in node.entries.into_iter().rev() {
            self.stack.push(if height == 0 {
                Item::Leaf { key, value: h }
            } else {
                Item::Node {
                    hash: h,
                    height: height - 1,
                }
            });
        }
        Ok(())
    }
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// Changed keys between the trees `a` and `b`, ascending.
pub fn diff_tree(src: &dyn NodeSource, a: &Hash, b: &Hash) -> Result<Vec<KeyDiff>> {
    let mut out = Vec::new();
    if a == b {
        return Ok(out);
    }
    let (mut x, mut y) = (Walk::new(src, a)?, Walk::new(src, b)?);
    let mut push = |key: &[u8], before: Option<Hash>, after: Option<Hash>| {
        if let Some(change) = Change::of(before, after) {
            out.push(KeyDiff {
                key: key.to_vec(),
                change,
            });
        }
    };
    loop {
        match (x.stack.last(), y.stack.last()) {
            (None, None) => break,
            (Some(Item::Node { hash: p, .. }), Some(Item::Node { hash: q, .. })) if p == q => {
                x.stack.pop();
                y.stack.pop();
            }
            (Some(Item::Leaf { key: k1, value: v1 }), Some(Item::Leaf { key: k2, value: v2 })) => {
                match k1.cmp(k2) {
                    std::cmp::Ordering::Less => {
                        push(k1, Some(*v1), None);
                        x.stack.pop();
                    }
                    std::cmp::Ordering::Greater => {
                        push(k2, None, Some(*v2));
                        y.stack.pop();
                    }
                    std::cmp::Ordering::Equal => {
                        push(k1, Some(*v1), Some(*v2));
                        x.stack.pop();
                        y.stack.pop();
                    }
                }
            }
            (Some(Item::Leaf { key, value }), None) => {
                push(key, Some(*value), None);
                x.stack.pop();
            }
            (None, Some(Item::Leaf { key, value })) => {
                push(key, None, Some(*value));
                y.stack.pop();
            }
            _ => {
                let (hx, hy) = (x.height(), y.height());
                if hx >= hy {
                    x.expand()?;
                }
                if hy >= hx {
                    y.expand()?;
                }
            }
        }
    }
    Ok(out)
}

/// Changed records between two database root objects, by table name and
/// then id, ascending.
pub fn diff_records(src: &dyn NodeSource, a: &DbRoot, b: &DbRoot) -> Result<Vec<RecordDiff>> {
    let empty = prolly::empty_root();
    let mut out = Vec::new();
    for t in diff_tables(a, b) {
        let ra = t.change.before().unwrap_or(empty);
        let rb = t.change.after().unwrap_or(empty);
        for k in diff_tree(src, &ra, &rb)? {
            out.push(RecordDiff {
                table: t.table.clone(),
                id: String::from_utf8(k.key).map_err(|_| corrupt("record id is not utf-8"))?,
                change: k.change,
            });
        }
    }
    Ok(out)
}

#[cfg(feature = "store")]
pub use store_side::{FieldChange, FieldDiff, diff_commits, diff_db, diff_fields};

#[cfg(feature = "store")]
mod store_side {
    use super::{RecordDiff, diff_records};
    use crate::commit;
    use crate::digest::Hash;
    use crate::error::Result;
    use crate::hashing::StoreNodes;
    use crate::history::{self, Path};
    use crate::storage::BackendRead;

    /// One changed field or list element of a record.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FieldChange {
        /// [`Path::Field`] or [`Path::Element`].
        pub path: Path,
        /// Commitment before: the field's value commitment, or the
        /// element commitment ([`history::element_commit`]); `None` when
        /// absent.
        pub before: Option<Hash>,
        /// Commitment after; `None` when absent.
        pub after: Option<Hash>,
    }

    /// Field-level difference of two versions of one record.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct FieldDiff {
        /// Changed fields, each followed by its changed elements; fields
        /// by name, elements by key.
        pub changes: Vec<FieldChange>,
        /// Whether the fields both versions have come in a different
        /// order.
        pub order_changed: bool,
    }

    /// Field-level difference between two stored versions of one record
    /// (`None`: absent). Elements are compared only when both versions
    /// present are stored in full.
    pub fn diff_fields(r: &dyn BackendRead, before: Option<&Hash>, after: Option<&Hash>) -> Result<FieldDiff> {
        let old = before.map(|h| history::load_ver(r, h)).transpose()?;
        let new = after.map(|h| history::load_ver(r, h)).transpose()?;
        let writes = history::record_writes(old.as_ref(), new.as_ref(), &|_| Hash::ZERO)?;
        let changes = writes
            .into_iter()
            .filter(|w| w.path != Path::Exists)
            .map(|w| FieldChange {
                path: w.path,
                before: w.before,
                after: w.after,
            })
            .collect();
        let order_changed = match (&old, &new) {
            (Some(o), Some(n)) => {
                let on: Vec<&str> = o.field_names().filter(|x| n.has_field(x)).collect();
                let nn: Vec<&str> = n.field_names().filter(|x| o.has_field(x)).collect();
                on != nn
            }
            _ => false,
        };
        Ok(FieldDiff { changes, order_changed })
    }

    /// Changed records between two stored database root objects.
    pub fn diff_db(r: &dyn BackendRead, a: &Hash, b: &Hash) -> Result<Vec<RecordDiff>> {
        if a == b {
            return Ok(Vec::new());
        }
        diff_records(&StoreNodes(r), &commit::read_db(r, a)?, &commit::read_db(r, b)?)
    }

    /// Changed records between the database roots of two stored commits.
    pub fn diff_commits(r: &dyn BackendRead, a: &Hash, b: &Hash) -> Result<Vec<RecordDiff>> {
        let ra = commit::read_commit(r, a)?.db_root;
        let rb = commit::read_commit(r, b)?.db_root;
        diff_db(r, &ra, &rb)
    }
}
