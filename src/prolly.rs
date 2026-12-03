// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Prolly trees: the history-independent Merkle tree of one table.
//!
//! Leaves hold `(key, record hash)` in ascending key order; every node
//! above holds one `(last key of the child, child node hash)` per child.
//! A node of height `h` ends after entry `e` when
//! `level(e.key) >= h + 1` ([`crate::hashing::level`]), or when it already
//! has [`MAX_NODE_ENTRIES`] entries. The tree grows until a height has a
//! single node; that node is the root. The shape depends only on the set
//! of entries, never on the order they were written in.
//!
//! # Node bytes (candidate format 1)
//!
//! ```text
//! height: u8 | entries...
//! entry = len shared | len suffix | suffix | hash[32]
//! ```
//!
//! Keys are prefix-compressed against the previous key: `shared` is
//! exactly the length of the common prefix. Keys are 1 to [`MAX_KEY_LEN`]
//! bytes and strictly ascending. The empty tree is one leaf with no
//! entries, the single byte `0x00` ([`empty_root`]). Nodes carry no
//! storage locations; a node's hash is [`crate::hashing::node_hash`] of
//! these bytes.
//!
//! # Updates
//!
//! [`apply`] re-chunks only what changed. Every node starts right after a
//! cut, and a cut resets the chunker, so a node with no edits whose own end
//! is a cut is reused whole as soon as no smaller chunk is pending.
//!
//! Cost of one edit: re-chunking runs from the edited node to the next
//! natural cut at each height. With natural cuts every 32 entries on
//! average, that is O(height) nodes. Inside a long run with no natural cut,
//! an insert or delete shifts every forced (512-entry) boundary up to the
//! next natural cut, so one edit can rewrite a number of nodes linear in
//! the run length divided by 512. Such runs are rare (each key ends a run
//! with probability 1/32) but not impossible.
//!
//! # Proofs and slices
//!
//! A node hash covers only its own bytes. A verifier of a slice or proof
//! must also check what spans nodes: child heights one below the parent,
//! each child's last key equal to its parent entry, keys inside the range
//! the separators give, and cuts where the rule puts them. A node holds at
//! most 512 entries of at most 1024-byte keys, about 530 KiB in the worst
//! case; about 1.7 KB is typical.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ops::ControlFlow;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hashing::{level, node_hash};
use crate::varint;

/// Most entries in one node. A run without a natural cut is cut here.
pub const MAX_NODE_ENTRIES: usize = 512;
/// Longest key, in bytes.
pub const MAX_KEY_LEN: usize = 1024;
/// Highest node height a decoder accepts.
pub const MAX_HEIGHT: u8 = 64;

/// A decoded node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// 0 for leaves.
    pub height: u8,
    /// `(key, hash)` in strictly ascending key order. Leaves point at
    /// records, other nodes at child nodes.
    pub entries: Vec<(Vec<u8>, Hash)>,
}

impl Node {
    /// Node bytes. Rejects what [`Node::decode`] rejects: a height above
    /// [`MAX_HEIGHT`], an inner node with no entries, more than
    /// [`MAX_NODE_ENTRIES`] entries, and keys out of order or out of bounds.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.height > MAX_HEIGHT {
            return Err(Error::invalid("node height is too large"));
        }
        if self.entries.is_empty() && self.height != 0 {
            return Err(Error::invalid("inner node has no entries"));
        }
        if self.entries.len() > MAX_NODE_ENTRIES {
            return Err(Error::invalid("node has too many entries"));
        }
        let mut prev: &[u8] = &[];
        for (i, (k, _)) in self.entries.iter().enumerate() {
            if k.is_empty() || k.len() > MAX_KEY_LEN || (i > 0 && k.as_slice() <= prev) {
                return Err(Error::invalid("node keys must be 1 to 1024 bytes and ascending"));
            }
            prev = k;
        }
        Ok(encode_entries(self.height, self.entries.iter().map(|(k, h)| (k.as_slice(), h))))
    }

    /// Decodes and checks node bytes.
    pub fn decode(bytes: &[u8]) -> Result<Node> {
        let (&height, mut rest) = bytes.split_first().ok_or(bad("node is empty"))?;
        if height > MAX_HEIGHT {
            return Err(bad("node height is too large"));
        }
        let mut entries: Vec<(Vec<u8>, Hash)> = Vec::new();
        while !rest.is_empty() {
            if entries.len() == MAX_NODE_ENTRIES {
                return Err(bad("node has too many entries"));
            }
            let (shared, used) = read_len(rest)?;
            rest = &rest[used..];
            let (suffix_len, used) = read_len(rest)?;
            rest = &rest[used..];
            if suffix_len > rest.len() || shared.saturating_add(suffix_len) > MAX_KEY_LEN {
                return Err(bad("node key is too long or truncated"));
            }
            let (suffix, tail) = rest.split_at(suffix_len);
            let prev: &[u8] = entries.last().map_or(&[], |e| e.0.as_slice());
            if shared > prev.len() || (shared < prev.len() && suffix.first().is_none_or(|&c| c == prev[shared])) {
                return Err(bad("node key prefix is not canonical"));
            }
            let mut key = Vec::with_capacity(shared + suffix_len);
            key.extend_from_slice(&prev[..shared]);
            key.extend_from_slice(suffix);
            if key.is_empty() || (!entries.is_empty() && key.as_slice() <= prev) {
                return Err(bad("node keys are not ascending"));
            }
            let (h, tail) = tail.split_at_checked(32).ok_or(bad("node is truncated"))?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(h);
            entries.push((key, Hash(hash)));
            rest = tail;
        }
        if entries.is_empty() && height != 0 {
            return Err(bad("inner node has no entries"));
        }
        Ok(Node { height, entries })
    }
}

fn bad(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn read_len(input: &[u8]) -> Result<(usize, usize)> {
    let (n, used) = varint::decode_u64(input).map_err(|_| bad("bad node varint"))?;
    Ok((usize::try_from(n).map_err(|_| bad("bad node varint"))?, used))
}

fn encode_entries<'a>(height: u8, entries: impl Iterator<Item = (&'a [u8], &'a Hash)>) -> Vec<u8> {
    let mut out = vec![height];
    let mut prev: &[u8] = &[];
    for (k, h) in entries {
        let shared = prev.iter().zip(k).take_while(|(a, b)| a == b).count();
        varint::encode_u64(shared as u64, &mut out);
        varint::encode_u64((k.len() - shared) as u64, &mut out);
        out.extend_from_slice(&k[shared..]);
        out.extend_from_slice(&h.0);
        prev = k;
    }
    out
}

/// Hash of node bytes after checking they decode.
pub fn hash_node(bytes: &[u8]) -> Result<Hash> {
    Node::decode(bytes)?;
    Ok(node_hash(bytes))
}

/// Hashes a node refers to: child nodes, or records for a leaf.
pub fn node_children(bytes: &[u8]) -> Result<Vec<Hash>> {
    Ok(Node::decode(bytes)?.entries.into_iter().map(|(_, h)| h).collect())
}

/// Root of the empty tree.
#[must_use]
pub fn empty_root() -> Hash {
    node_hash(&[0])
}

/// Where tree nodes are read from.
pub trait NodeSource {
    /// Bytes of node `h`. A missing node is an error.
    fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>>;
}

/// Nodes held in memory.
#[derive(Clone, Debug, Default)]
pub struct MemNodes {
    nodes: HashMap<Hash, Vec<u8>>,
}

impl MemNodes {
    /// No nodes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the nodes of an update.
    pub fn insert(&mut self, update: &Update) {
        for (h, bytes) in &update.nodes {
            self.nodes.entry(*h).or_insert_with(|| bytes.clone());
        }
    }

    /// Whether node `h` is held.
    #[must_use]
    pub fn contains(&self, h: &Hash) -> bool {
        self.nodes.contains_key(h)
    }

    /// Number of nodes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether no node is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl NodeSource for MemNodes {
    fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>> {
        match self.nodes.get(h) {
            Some(b) => Ok(Cow::Borrowed(b.as_slice())),
            None if *h == empty_root() => Ok(Cow::Borrowed(&[0])),
            None => Err(bad("tree node is missing")),
        }
    }
}

/// A new root and the nodes it needs that the update created. Nodes the
/// source already holds may appear again; storing them is a no-op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    /// The new root.
    pub root: Hash,
    /// `(hash, bytes)` of each created node, children before parents.
    pub nodes: Vec<(Hash, Vec<u8>)>,
}

/// Builds a tree from entries in strictly ascending key order.
pub fn build(entries: &[(Vec<u8>, Hash)]) -> Result<Update> {
    let mut b = Builder::new(None);
    let mut prev: Option<&[u8]> = None;
    for (k, h) in entries {
        check_key(k)?;
        if prev.is_some_and(|p| p >= k.as_slice()) {
            return Err(Error::invalid("entries are not in ascending key order"));
        }
        prev = Some(k);
        b.push(0, k.clone(), *h, level(k));
    }
    b.finish()
}

/// Applies `edits` to the tree at `root`: `Some(hash)` puts a key,
/// `None` deletes it (deleting a missing key does nothing).
pub fn apply(src: &dyn NodeSource, root: &Hash, edits: &BTreeMap<Vec<u8>, Option<Hash>>) -> Result<Update> {
    for k in edits.keys() {
        check_key(k)?;
    }
    if edits.is_empty() {
        return Ok(Update {
            root: *root,
            nodes: Vec::new(),
        });
    }
    let mut b = Builder::new(Some(src));
    let mut it = edits.iter().peekable();
    if *root == empty_root() {
        b.feed_rest(&mut it);
    } else {
        b.visit(root, true, &mut it)?;
    }
    b.finish()
}

/// Value of `key`, or `None`.
pub fn get(src: &dyn NodeSource, root: &Hash, key: &[u8]) -> Result<Option<Hash>> {
    let mut h = *root;
    loop {
        let node = Node::decode(&src.node(&h)?)?;
        let i = node.entries.partition_point(|(k, _)| k.as_slice() < key);
        let Some((k, child)) = node.entries.get(i) else {
            return Ok(None);
        };
        if node.height == 0 {
            return Ok((k.as_slice() == key).then_some(*child));
        }
        h = *child;
    }
}

/// Calls `f` on each entry with key `>= start`, in ascending order, until
/// it breaks.
pub fn scan(
    src: &dyn NodeSource,
    root: &Hash,
    start: Option<&[u8]>,
    f: &mut dyn FnMut(&[u8], &Hash) -> ControlFlow<()>,
) -> Result<()> {
    scan_node(src, root, start, f).map(|_| ())
}

fn scan_node(
    src: &dyn NodeSource,
    h: &Hash,
    start: Option<&[u8]>,
    f: &mut dyn FnMut(&[u8], &Hash) -> ControlFlow<()>,
) -> Result<ControlFlow<()>> {
    let node = Node::decode(&src.node(h)?)?;
    let from = start.map_or(0, |s| node.entries.partition_point(|(k, _)| k.as_slice() < s));
    for (k, child) in &node.entries[from..] {
        let flow = if node.height == 0 {
            f(k, child)
        } else {
            scan_node(src, child, start, f)?
        };
        if flow.is_break() {
            return Ok(flow);
        }
    }
    Ok(ControlFlow::Continue(()))
}

fn check_key(k: &[u8]) -> Result<()> {
    if k.is_empty() || k.len() > MAX_KEY_LEN {
        return Err(Error::Limit {
            what: "tree key length",
            max: MAX_KEY_LEN as u64,
        });
    }
    Ok(())
}

type Edits<'e> = std::iter::Peekable<std::collections::btree_map::Iter<'e, Vec<u8>, Option<Hash>>>;

/// Pending entry: key, hash, level of the key.
type Pending = (Vec<u8>, Hash, u8);

struct Builder<'s> {
    src: Option<&'s dyn NodeSource>,
    /// Entries waiting to become a node, per height.
    pending: Vec<Vec<Pending>>,
    /// Nodes made or reused, per height.
    made: Vec<u64>,
    /// Last node made or reused, per height.
    last: Vec<Hash>,
    /// Tallest reused node.
    reused_top: Option<usize>,
    /// Created nodes with their heights.
    out: Vec<(usize, Hash, Vec<u8>)>,
}

impl<'s> Builder<'s> {
    fn new(src: Option<&'s dyn NodeSource>) -> Self {
        Self {
            src,
            pending: Vec::new(),
            made: Vec::new(),
            last: Vec::new(),
            reused_top: None,
            out: Vec::new(),
        }
    }

    fn grow(&mut self, h: usize) {
        while self.pending.len() <= h {
            self.pending.push(Vec::new());
            self.made.push(0);
            self.last.push(Hash::ZERO);
        }
    }

    fn push(&mut self, h: usize, key: Vec<u8>, hash: Hash, key_level: u8) {
        self.grow(h);
        self.pending[h].push((key, hash, key_level));
        if usize::from(key_level) > h || self.pending[h].len() >= MAX_NODE_ENTRIES {
            self.cut(h);
        }
    }

    fn cut(&mut self, h: usize) {
        let entries = std::mem::take(&mut self.pending[h]);
        let Some((last_key, _, last_level)) = entries.last() else {
            return;
        };
        let (last_key, last_level) = (last_key.clone(), *last_level);
        let height = u8::try_from(h).unwrap_or(u8::MAX);
        let bytes = encode_entries(height, entries.iter().map(|(k, hh, _)| (k.as_slice(), hh)));
        let hash = node_hash(&bytes);
        self.out.push((h, hash, bytes));
        self.emit(h, last_key, hash, last_level);
    }

    fn emit(&mut self, h: usize, key: Vec<u8>, hash: Hash, key_level: u8) {
        self.grow(h);
        self.made[h] += 1;
        self.last[h] = hash;
        self.push(h + 1, key, hash, key_level);
    }

    fn feed_rest(&mut self, edits: &mut Edits<'_>) {
        for (k, v) in edits.by_ref() {
            if let Some(v) = v {
                self.push(0, k.clone(), *v, level(k));
            }
        }
    }

    /// A node of the old tree.
    fn load_old(&self, h: &Hash) -> Result<Node> {
        let src = self.src.ok_or(bad("tree node is missing"))?;
        Node::decode(&src.node(h)?)
    }

    /// A node of the new tree: created by this update or reused.
    fn load_new(&self, h: &Hash) -> Result<Node> {
        match self.out.iter().rev().find(|(_, oh, _)| oh == h) {
            Some((_, _, bytes)) => Node::decode(bytes),
            None => self.load_old(h),
        }
    }

    fn visit(&mut self, hash: &Hash, rightmost: bool, edits: &mut Edits<'_>) -> Result<()> {
        let node = self.load_old(hash)?;
        let h = usize::from(node.height);
        let Some((last, _)) = node.entries.last() else {
            if h != 0 || !rightmost {
                return Err(bad("empty node inside a tree"));
            }
            self.feed_rest(edits);
            return Ok(());
        };
        let full = node.entries.len() >= MAX_NODE_ENTRIES;
        if self.try_reuse(h, last, hash, rightmost, full, edits) {
            return Ok(());
        }
        if h == 0 {
            self.merge_leaf(node.entries, rightmost, edits);
            return Ok(());
        }
        let n = node.entries.len();
        for (i, (key, child)) in node.entries.iter().enumerate() {
            let child_rightmost = rightmost && i + 1 == n;
            // The parent entry already names the child's last key, so most
            // untouched children are reused without being read.
            if !self.try_reuse(h - 1, key, child, child_rightmost, false, edits) {
                self.visit(child, child_rightmost, edits)?;
            }
        }
        Ok(())
    }

    /// Reuses the old node `hash` of height `h` whose last key is `last`
    /// when no edit falls in it, nothing smaller is pending, and its end is
    /// a cut in the new tree too. `full`: the node is known to hold
    /// [`MAX_NODE_ENTRIES`] entries.
    fn try_reuse(&mut self, h: usize, last: &[u8], hash: &Hash, rightmost: bool, full: bool, edits: &mut Edits<'_>) -> bool {
        let touched = edits.peek().is_some_and(|(k, _)| rightmost || k.as_slice() <= last);
        if touched || !self.pending.iter().take(h + 1).all(Vec::is_empty) {
            return false;
        }
        let lvl = level(last);
        if !(rightmost || full || usize::from(lvl) > h) {
            return false;
        }
        self.reused_top = Some(self.reused_top.map_or(h, |t| t.max(h)));
        self.emit(h, last.to_vec(), *hash, lvl);
        true
    }

    fn merge_leaf(&mut self, entries: Vec<(Vec<u8>, Hash)>, rightmost: bool, edits: &mut Edits<'_>) {
        let last = entries.last().map(|e| e.0.clone()).unwrap_or_default();
        let mut old = entries.into_iter().peekable();
        loop {
            let edit = edits.peek().copied().filter(|(k, _)| rightmost || k.as_slice() <= last.as_slice());
            let take_edit = match (edit, old.peek()) {
                (Some((ek, _)), Some((ok, _))) => ek.as_slice() <= ok.as_slice(),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if let (true, Some((ek, ev))) = (take_edit, edit) {
                if old.peek().is_some_and(|(ok, _)| ok == ek) {
                    old.next();
                }
                if let Some(v) = ev {
                    self.push(0, ek.clone(), *v, level(ek));
                }
                edits.next();
            } else if let Some((k, v)) = old.next() {
                let lvl = level(&k);
                self.push(0, k, v, lvl);
            }
        }
    }

    fn finish(mut self) -> Result<Update> {
        let floor = self.reused_top.unwrap_or(0);
        let mut h = 0;
        loop {
            self.grow(h);
            if !self.pending[h].is_empty() {
                self.cut(h);
            }
            if h >= floor && self.made[h] <= 1 {
                break;
            }
            h += 1;
        }
        if self.made[h] == 0 {
            let bytes = vec![0u8];
            let root = node_hash(&bytes);
            return Ok(Update {
                root,
                nodes: vec![(root, bytes)],
            });
        }
        let mut root = self.last[h];
        while h > 0 {
            let node = self.load_new(&root)?;
            match node.entries.as_slice() {
                [(_, only)] => {
                    root = *only;
                    h -= 1;
                }
                _ => break,
            }
        }
        let nodes = self
            .out
            .into_iter()
            .filter(|(nh, _, _)| *nh <= h)
            .map(|(_, hash, bytes)| (hash, bytes))
            .collect();
        Ok(Update { root, nodes })
    }
}
