// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Byte-level Aho-Corasick for a set of keyword patterns.
//!
//! Edges are sparse, each state has a failure link, and matches hang off an
//! output chain. This is the simple automaton: not a dense DFA and not a
//! double array. Patterns and text are raw bytes. A caller that compares
//! several normalized views builds one automaton per view and feeds it the
//! bytes of that view. This module does not normalize text.
//!
//! The DKAC section is a rebuildable local cache. The authority is the
//! ordered pattern list the caller already holds. The cache is bound to a
//! view id, a normalization version, and the SHA-256 of that list in that
//! order ([`pattern_list_hash`]). [`AutomatonRef::parse`] checks the section
//! bytes. [`AutomatonRef::parse_cache`] also checks the binding and returns
//! [`Error::Tampered`] when it does not match, which means the caller
//! rebuilds from the pattern list.
//!
//! [`Automaton::build`] compiles patterns into an owned cache.
//! [`Automaton::find`] and [`AutomatonRef::find`] write hits into a buffer
//! the caller owns.

use std::collections::VecDeque;

use crate::crc32c::{crc32c, crc32c_append};
use crate::hash::sha256::Sha256;
use crate::{Error, Result};

/// Section magic, ASCII `DKAC`.
pub const SECTION_MAGIC: [u8; 4] = *b"DKAC";
/// Section format version. Version 2 is the cache binding.
///
/// Version 1 has no view, normalization version, or pattern-list hash.
/// This build does not read it. The caller rebuilds from the pattern list.
pub const SECTION_VERSION: u16 = 2;
/// Builder that produced the section. Unknown builders are rejected.
pub const SECTION_BUILDER: u32 = 1;
/// Byte length of the section header.
pub const SECTION_HEADER_LEN: usize = 112;
/// Offset of the CRC-32C field inside the header.
pub const SECTION_CRC_OFFSET: usize = 32;
/// Offset of the caller view id.
pub const CACHE_VIEW_OFFSET: usize = 72;
/// Offset of the caller normalization version.
pub const CACHE_NORM_OFFSET: usize = 76;
/// Offset of the pattern-list SHA-256.
pub const CACHE_HASH_OFFSET: usize = 80;
/// Byte length of the pattern-list SHA-256.
pub const CACHE_HASH_LEN: usize = 32;
/// Byte length of one state record.
pub const STATE_STRIDE: usize = 24;
/// Byte length of one edge record.
pub const EDGE_STRIDE: usize = 8;
/// Byte length of one output record.
pub const OUT_STRIDE: usize = 8;

const NONE: u32 = u32::MAX;
const STATE_FAIL: usize = 12;
const STATE_OUT: usize = 16;

/// One match. `start..end` is a half-open byte range in the text.
///
/// `pattern` is the index of the pattern in the slice passed to
/// [`Automaton::build`] or [`crate::frozen::fallback::FallbackMatcher::build`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hit {
    /// Index of the pattern in the list given to `build`.
    pub pattern: u32,
    /// First byte of the match.
    pub start: u32,
    /// One past the last byte of the match.
    pub end: u32,
}

/// Owned automaton cache. The section bytes are the local cache.
#[derive(Clone, Debug)]
pub struct Automaton {
    bytes: Vec<u8>,
    states: u32,
    edges: u32,
    outs: u32,
    patterns: u32,
    state_at: usize,
    edge_at: usize,
    out_at: usize,
    len_at: usize,
}

impl Automaton {
    /// Compiles `patterns`. The pattern index is its position in the slice.
    ///
    /// An empty pattern is rejected. The same bytes may appear more than
    /// once; each index is reported on its own.
    ///
    /// # Examples
    ///
    /// ```
    /// use cretula::frozen::automaton::{Automaton, Hit};
    ///
    /// let ac = Automaton::build(&[b"he", b"she"]).unwrap();
    /// let mut hits = [Hit::default(); 4];
    /// let n = ac.find(b"she", &mut hits).unwrap();
    /// assert_eq!(n, 2);
    /// ```
    pub fn build(patterns: &[&[u8]]) -> Result<Self> {
        Self::build_cache(patterns, 0, 0, &[0u8; 32])
    }

    /// [`Automaton::build`] that stamps a 32-byte root into the section.
    ///
    /// The view id and the normalization version are both zero.
    /// [`AutomatonRef::parse`] ignores the root.
    /// [`AutomatonRef::parse_for_root`] requires it to match.
    pub fn build_with_root(patterns: &[&[u8]], root: &[u8; 32]) -> Result<Self> {
        Self::build_cache(patterns, 0, 0, root)
    }

    /// Compiles `patterns` into a cache bound to `view`, `norm_version`, and
    /// the ordered pattern list.
    ///
    /// `view` and `norm_version` are caller-defined. This crate does not
    /// interpret them and does not normalize text. `root` is the pack root
    /// checked by [`AutomatonRef::parse_for_root`].
    pub fn build_cache(
        patterns: &[&[u8]],
        view: u32,
        norm_version: u32,
        root: &[u8; 32],
    ) -> Result<Self> {
        let bytes = assemble(patterns, root, view, norm_version)?;
        let parsed = AutomatonRef::parse(&bytes)?;
        let states = parsed.states;
        let edges = parsed.edges;
        let outs = parsed.outs;
        let patterns = parsed.patterns;
        let state_at = parsed.state_at;
        let edge_at = parsed.edge_at;
        let out_at = parsed.out_at;
        let len_at = parsed.len_at;
        Ok(Self {
            bytes,
            states,
            edges,
            outs,
            patterns,
            state_at,
            edge_at,
            out_at,
            len_at,
        })
    }

    /// Cache section. The same patterns, view, normalization version, and
    /// root always produce the same bytes.
    #[must_use]
    pub fn section(&self) -> &[u8] {
        &self.bytes
    }

    /// Searches `text` and writes hits into `out`.
    ///
    /// Returns how many hits were written. Hits come out in increasing end
    /// position; ties break toward the longer pattern, then the smaller
    /// pattern index. When a hit does not fit, returns [`Error::Truncated`]
    /// after filling `out` with the prefix. Does not allocate.
    pub fn find(&self, text: &[u8], out: &mut [Hit]) -> Result<usize> {
        self.view().find(text, out)
    }

    fn view(&self) -> AutomatonRef<'_> {
        AutomatonRef {
            bytes: &self.bytes,
            states: self.states,
            edges: self.edges,
            outs: self.outs,
            patterns: self.patterns,
            state_at: self.state_at,
            edge_at: self.edge_at,
            out_at: self.out_at,
            len_at: self.len_at,
        }
    }
}

/// Borrowed view of a pack section. Searching does not copy the tables.
#[derive(Clone, Copy, Debug)]
pub struct AutomatonRef<'a> {
    bytes: &'a [u8],
    states: u32,
    edges: u32,
    outs: u32,
    patterns: u32,
    state_at: usize,
    edge_at: usize,
    out_at: usize,
    len_at: usize,
}

impl<'a> AutomatonRef<'a> {
    /// Checks `bytes` and borrows them as an automaton.
    ///
    /// Rejects a bad magic, version, checksum, bound, edge shape, output
    /// chain, or failure link. A failure link must point at a state whose
    /// depth is strictly smaller, so the link graph has no cycle. Does not
    /// panic on a bad section.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let view = open_header(bytes)?;
        let stored = u32_of(bytes, SECTION_CRC_OFFSET)?;
        if stored != checksum(bytes) {
            return Err(bad("automaton checksum"));
        }
        check_tree(&view)?;
        check_outputs(&view)?;
        Ok(view)
    }

    /// [`AutomatonRef::parse`] plus the cache binding.
    ///
    /// Returns [`Error::Tampered`] when `view`, `norm_version`, or the
    /// ordered pattern list does not match the section. The caller then
    /// rebuilds from the pattern list. The section bytes can still be
    /// structurally valid.
    pub fn parse_cache(
        bytes: &'a [u8],
        view: u32,
        norm_version: u32,
        patterns: &[&[u8]],
    ) -> Result<Self> {
        let parsed = Self::parse(bytes)?;
        if parsed.view_id()? != view {
            return Err(Error::Tampered {
                what: "automaton view",
            });
        }
        if parsed.norm_version()? != norm_version {
            return Err(Error::Tampered {
                what: "automaton norm",
            });
        }
        if parsed.pattern_hash()? != pattern_list_hash(patterns)? {
            return Err(Error::Tampered {
                what: "automaton patterns",
            });
        }
        Ok(parsed)
    }

    /// [`AutomatonRef::parse`] plus an exact root check.
    pub fn parse_for_root(bytes: &'a [u8], root: &[u8; 32]) -> Result<Self> {
        let view = Self::parse(bytes)?;
        if view.root()? != *root {
            return Err(Error::Tampered {
                what: "automaton root",
            });
        }
        Ok(view)
    }

    /// Root stamped into the section header.
    pub fn root(&self) -> Result<[u8; 32]> {
        let Some(bytes) = self.bytes.get(40..72) else {
            return Err(bad("automaton header"));
        };
        let mut root = [0u8; 32];
        root.copy_from_slice(bytes);
        Ok(root)
    }

    /// View id stored in the cache.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is shorter than the field.
    pub fn view_id(&self) -> Result<u32> {
        u32_of(self.bytes, CACHE_VIEW_OFFSET)
    }

    /// Normalization version stored in the cache.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is shorter than the field.
    pub fn norm_version(&self) -> Result<u32> {
        u32_of(self.bytes, CACHE_NORM_OFFSET)
    }

    /// SHA-256 of the ordered pattern list stored in the cache.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is shorter than the field.
    pub fn pattern_hash(&self) -> Result<[u8; 32]> {
        let end = CACHE_HASH_OFFSET + CACHE_HASH_LEN;
        let Some(bytes) = self.bytes.get(CACHE_HASH_OFFSET..end) else {
            return Err(bad("automaton header"));
        };
        let mut hash = [0u8; CACHE_HASH_LEN];
        hash.copy_from_slice(bytes);
        Ok(hash)
    }

    /// Number of trie states, including the root.
    #[must_use]
    pub fn state_count(&self) -> u32 {
        self.states
    }

    /// Number of patterns recorded in the section.
    #[must_use]
    pub fn pattern_count(&self) -> u32 {
        self.patterns
    }

    /// Searches `text`. See [`Automaton::find`]. Does not allocate.
    pub fn find(&self, text: &[u8], out: &mut [Hit]) -> Result<usize> {
        if text.len() > u32::MAX as usize {
            return Err(Error::Limit {
                what: "text bytes",
                max: u32::MAX as u64,
            });
        }
        let mut state = 0u32;
        let mut written = 0usize;
        for (index, &byte) in text.iter().enumerate() {
            state = self.step(state, byte)?;
            let end = (index as u32).wrapping_add(1);
            self.emit(state, end, out, &mut written)?;
        }
        Ok(written)
    }

    fn step(&self, mut state: u32, byte: u8) -> Result<u32> {
        let mut guard = 0u32;
        loop {
            if let Some(next) = self.lookup(state, byte)? {
                return Ok(next);
            }
            if state == 0 {
                return Ok(0);
            }
            let depth = self.depth(state)?;
            let via = self.fail_of(state)?;
            let via_depth = self.depth(via)?;
            if via == state || via_depth >= depth {
                return Err(bad("automaton fail"));
            }
            state = via;
            guard = guard.saturating_add(1);
            if guard > self.states {
                return Err(bad("automaton fail"));
            }
        }
    }

    fn emit(&self, state: u32, end: u32, out: &mut [Hit], written: &mut usize) -> Result<()> {
        let depth = self.depth(state)?;
        let mut link = self.out_head(state)?;
        let mut hops = 0u32;
        while link != NONE {
            hops = hops.saturating_add(1);
            if hops > self.outs {
                return Err(bad("automaton output"));
            }
            let (pattern, next) = self.output(link)?;
            let len = self.pat_len(pattern)?;
            if len == 0 || len > depth || len > end {
                return Err(bad("automaton output"));
            }
            if *written >= out.len() {
                return Err(Error::Truncated);
            }
            out[*written] = Hit {
                pattern,
                start: end - len,
                end,
            };
            *written += 1;
            link = next;
        }
        Ok(())
    }

    fn lookup(&self, state: u32, byte: u8) -> Result<Option<u32>> {
        let rec = self.state(state)?;
        let mut left = 0u32;
        let mut right = rec.edge_n;
        while left < right {
            let mid = left + (right - left) / 2;
            let index = rec.edge_lo.checked_add(mid).ok_or(bad("automaton edge"))?;
            let (have, to) = self.edge(index)?;
            if have < byte {
                left = mid + 1;
            } else if have > byte {
                right = mid;
            } else {
                return Ok(Some(to));
            }
        }
        Ok(None)
    }

    fn state(&self, index: u32) -> Result<StateRec> {
        let off = self.slot(self.state_at, index, STATE_STRIDE, self.states)?;
        let edge_lo = u32_of(self.bytes, off)?;
        let edge_n = u32::from(u16_of(self.bytes, off + 4)?);
        let pad = u16_of(self.bytes, off + 6)?;
        let depth = u32_of(self.bytes, off + 8)?;
        let fail = u32_of(self.bytes, off + STATE_FAIL)?;
        let out_head = u32_of(self.bytes, off + STATE_OUT)?;
        let tail = u32_of(self.bytes, off + 20)?;
        if pad != 0 || tail != 0 {
            return Err(bad("automaton state"));
        }
        Ok(StateRec {
            edge_lo,
            edge_n,
            depth,
            fail,
            out_head,
        })
    }

    fn edge(&self, index: u32) -> Result<(u8, u32)> {
        let off = self.slot(self.edge_at, index, EDGE_STRIDE, self.edges)?;
        let byte = *self.bytes.get(off).ok_or(bad("automaton edge"))?;
        let pad = self.bytes.get(off + 1..off + 4).ok_or(bad("automaton edge"))?;
        if pad != [0, 0, 0] {
            return Err(bad("automaton edge"));
        }
        let to = u32_of(self.bytes, off + 4)?;
        Ok((byte, to))
    }

    fn output(&self, index: u32) -> Result<(u32, u32)> {
        let off = self.slot(self.out_at, index, OUT_STRIDE, self.outs)?;
        Ok((u32_of(self.bytes, off)?, u32_of(self.bytes, off + 4)?))
    }

    fn pat_len(&self, pattern: u32) -> Result<u32> {
        let off = self.slot(self.len_at, pattern, 4, self.patterns)?;
        u32_of(self.bytes, off)
    }

    fn depth(&self, state: u32) -> Result<u32> {
        Ok(self.state(state)?.depth)
    }

    fn fail_of(&self, state: u32) -> Result<u32> {
        let fail = self.state(state)?.fail;
        if fail >= self.states {
            return Err(bad("automaton fail"));
        }
        Ok(fail)
    }

    fn out_head(&self, state: u32) -> Result<u32> {
        let head = self.state(state)?.out_head;
        if head != NONE && head >= self.outs {
            return Err(bad("automaton output"));
        }
        Ok(head)
    }

    fn slot(&self, base: usize, index: u32, stride: usize, limit: u32) -> Result<usize> {
        if index >= limit {
            return Err(bad("automaton index"));
        }
        let delta = (index as usize)
            .checked_mul(stride)
            .ok_or(bad("automaton index"))?;
        base.checked_add(delta).ok_or(bad("automaton index"))
    }
}

struct StateRec {
    edge_lo: u32,
    edge_n: u32,
    depth: u32,
    fail: u32,
    out_head: u32,
}

struct Node {
    edges: Vec<(u8, u32)>,
    outs: Vec<u32>,
    depth: u32,
}

fn assemble(
    patterns: &[&[u8]],
    root: &[u8; 32],
    view: u32,
    norm_version: u32,
) -> Result<Vec<u8>> {
    if patterns.len() > u32::MAX as usize {
        return Err(Error::Limit {
            what: "patterns",
            max: u32::MAX as u64,
        });
    }
    let nodes = build_trie(patterns)?;
    let (edge_b, edge_to, head, nedge, depth) = flatten(&nodes)?;
    let fail = compute_fail(&head, &nedge, &edge_b, &edge_to, &depth)?;
    let (out_head, out_pid, out_next) = build_outputs(&nodes, &fail, &depth)?;
    let lens = pattern_lens(patterns)?;
    let list_hash = pattern_list_hash(patterns)?;
    write_section(
        root,
        view,
        norm_version,
        &list_hash,
        &head,
        &nedge,
        &depth,
        &fail,
        &out_head,
        &edge_b,
        &edge_to,
        &out_pid,
        &out_next,
        &lens,
    )
}

fn build_trie(patterns: &[&[u8]]) -> Result<Vec<Node>> {
    let mut nodes = vec![Node {
        edges: Vec::new(),
        outs: Vec::new(),
        depth: 0,
    }];
    for (id, pat) in patterns.iter().enumerate() {
        if pat.is_empty() {
            return Err(Error::invalid("empty pattern"));
        }
        if pat.len() > u32::MAX as usize {
            return Err(Error::Limit {
                what: "pattern bytes",
                max: u32::MAX as u64,
            });
        }
        let mut node = 0u32;
        for &byte in *pat {
            node = descend(&mut nodes, node, byte)?;
        }
        nodes[node as usize].outs.push(id as u32);
    }
    for node in &mut nodes {
        node.outs.sort_unstable();
    }
    Ok(nodes)
}

fn descend(nodes: &mut Vec<Node>, parent: u32, byte: u8) -> Result<u32> {
    let found = {
        let edges = &nodes[parent as usize].edges;
        match edges.binary_search_by_key(&byte, |edge| edge.0) {
            Ok(index) => Some(edges[index].1),
            Err(_) => None,
        }
    };
    if let Some(id) = found {
        return Ok(id);
    }
    if nodes.len() >= u32::MAX as usize {
        return Err(Error::Limit {
            what: "automaton states",
            max: u32::MAX as u64,
        });
    }
    let depth = nodes[parent as usize]
        .depth
        .checked_add(1)
        .ok_or(Error::Limit {
            what: "automaton depth",
            max: u32::MAX as u64,
        })?;
    let id = nodes.len() as u32;
    nodes.push(Node {
        edges: Vec::new(),
        outs: Vec::new(),
        depth,
    });
    let edges = &mut nodes[parent as usize].edges;
    let index = match edges.binary_search_by_key(&byte, |edge| edge.0) {
        Ok(_) => return Err(bad("automaton edge")),
        Err(index) => index,
    };
    edges.insert(index, (byte, id));
    Ok(id)
}

#[allow(clippy::type_complexity)]
fn flatten(nodes: &[Node]) -> Result<(Vec<u8>, Vec<u32>, Vec<u32>, Vec<u32>, Vec<u32>)> {
    let n = nodes.len();
    let mut edge_b = Vec::new();
    let mut edge_to = Vec::new();
    let mut head = vec![0u32; n];
    let mut nedge = vec![0u32; n];
    let mut depth = vec![0u32; n];
    let mut cursor = 0u32;
    for (index, node) in nodes.iter().enumerate() {
        head[index] = cursor;
        let count = u32::try_from(node.edges.len()).map_err(|_| bad("automaton edge"))?;
        nedge[index] = count;
        cursor = cursor.checked_add(count).ok_or(Error::Limit {
            what: "automaton edges",
            max: u32::MAX as u64,
        })?;
        depth[index] = node.depth;
        for &(byte, to) in &node.edges {
            edge_b.push(byte);
            edge_to.push(to);
        }
    }
    Ok((edge_b, edge_to, head, nedge, depth))
}

fn compute_fail(
    head: &[u32],
    nedge: &[u32],
    edge_b: &[u8],
    edge_to: &[u32],
    depth: &[u32],
) -> Result<Vec<u32>> {
    let n = head.len();
    let mut fail = vec![0u32; n];
    let mut queue = VecDeque::new();
    let root_n = nedge[0] as usize;
    let root_h = head[0] as usize;
    for index in 0..root_n {
        let child = edge_to[root_h + index];
        fail[child as usize] = 0;
        queue.push_back(child);
    }
    while let Some(parent) = queue.pop_front() {
        let start = head[parent as usize] as usize;
        let count = nedge[parent as usize] as usize;
        for index in 0..count {
            let byte = edge_b[start + index];
            let child = edge_to[start + index];
            fail[child as usize] = fail_dest(&fail, head, nedge, edge_b, edge_to, parent, byte)?;
            queue.push_back(child);
        }
    }
    for (index, &link) in fail.iter().enumerate() {
        if index == 0 {
            if link != 0 {
                return Err(bad("automaton fail"));
            }
            continue;
        }
        if link as usize >= n || depth[link as usize] >= depth[index] {
            return Err(bad("automaton fail"));
        }
    }
    Ok(fail)
}

fn fail_dest(
    fail: &[u32],
    head: &[u32],
    nedge: &[u32],
    edge_b: &[u8],
    edge_to: &[u32],
    parent: u32,
    byte: u8,
) -> Result<u32> {
    let mut fallback = fail[parent as usize];
    for _ in 0..fail.len() {
        if let Some(found) = find_edge(head, nedge, edge_b, edge_to, fallback, byte) {
            return Ok(found);
        }
        if fallback == 0 {
            return Ok(0);
        }
        fallback = fail[fallback as usize];
    }
    Err(bad("automaton fail"))
}

fn find_edge(
    head: &[u32],
    nedge: &[u32],
    edge_b: &[u8],
    edge_to: &[u32],
    node: u32,
    byte: u8,
) -> Option<u32> {
    let start = head[node as usize] as usize;
    let count = nedge[node as usize] as usize;
    let mut left = 0usize;
    let mut right = count;
    while left < right {
        let mid = left + (right - left) / 2;
        let have = edge_b[start + mid];
        if have < byte {
            left = mid + 1;
        } else if have > byte {
            right = mid;
        } else {
            return Some(edge_to[start + mid]);
        }
    }
    None
}

fn build_outputs(
    nodes: &[Node],
    fail: &[u32],
    depth: &[u32],
) -> Result<(Vec<u32>, Vec<u32>, Vec<u32>)> {
    let n = nodes.len();
    let mut own_head = vec![NONE; n];
    let mut cursor = 0u32;
    for (index, node) in nodes.iter().enumerate() {
        if node.outs.is_empty() {
            continue;
        }
        own_head[index] = cursor;
        let count = u32::try_from(node.outs.len()).map_err(|_| bad("automaton output"))?;
        cursor = cursor.checked_add(count).ok_or(Error::Limit {
            what: "automaton outputs",
            max: u32::MAX as u64,
        })?;
    }
    let mut dict = vec![NONE; n];
    let mut order: Vec<u32> = (0..n as u32).collect();
    order.sort_by_key(|&state| depth[state as usize]);
    for state in order {
        if state == 0 {
            continue;
        }
        let via = fail[state as usize] as usize;
        dict[state as usize] = if nodes[via].outs.is_empty() {
            dict[via]
        } else {
            own_head[via]
        };
    }
    let mut out_head = vec![NONE; n];
    let mut out_pid = Vec::new();
    let mut out_next = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if node.outs.is_empty() {
            out_head[index] = dict[index];
            continue;
        }
        out_head[index] = own_head[index];
        let last = node.outs.len() - 1;
        for (k, &pid) in node.outs.iter().enumerate() {
            let next = if k == last {
                dict[index]
            } else {
                own_head[index] + k as u32 + 1
            };
            out_pid.push(pid);
            out_next.push(next);
        }
    }
    Ok((out_head, out_pid, out_next))
}

/// SHA-256 of an ordered pattern list.
///
/// Each pattern contributes its little-endian `u32` byte length and then
/// its bytes. The order is the list order, so a permutation is a different
/// cache. Pattern index `i` is pattern `i` in this list.
///
/// # Errors
///
/// Returns [`Error::Limit`] when a pattern is longer than `u32::MAX` bytes.
pub fn pattern_list_hash(patterns: &[&[u8]]) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    for pat in patterns {
        let len = u32::try_from(pat.len()).map_err(|_| Error::Limit {
            what: "pattern bytes",
            max: u32::MAX as u64,
        })?;
        hasher.update(&len.to_le_bytes());
        hasher.update(pat);
    }
    Ok(hasher.finalize())
}

fn pattern_lens(patterns: &[&[u8]]) -> Result<Vec<u32>> {
    let mut lens = Vec::with_capacity(patterns.len());
    for pat in patterns {
        let len = u32::try_from(pat.len()).map_err(|_| Error::Limit {
            what: "pattern bytes",
            max: u32::MAX as u64,
        })?;
        lens.push(len);
    }
    Ok(lens)
}

#[allow(clippy::too_many_arguments)]
fn write_section(
    root: &[u8; 32],
    view: u32,
    norm_version: u32,
    list_hash: &[u8; CACHE_HASH_LEN],
    head: &[u32],
    nedge: &[u32],
    depth: &[u32],
    fail: &[u32],
    out_head: &[u32],
    edge_b: &[u8],
    edge_to: &[u32],
    out_pid: &[u32],
    out_next: &[u32],
    lens: &[u32],
) -> Result<Vec<u8>> {
    let states = head.len();
    let mut buf = Vec::new();
    buf.extend_from_slice(&SECTION_MAGIC);
    push_u16(&mut buf, SECTION_VERSION);
    push_u16(&mut buf, SECTION_HEADER_LEN as u16);
    push_u32(&mut buf, states as u32);
    push_u32(&mut buf, edge_b.len() as u32);
    push_u32(&mut buf, out_pid.len() as u32);
    push_u32(&mut buf, lens.len() as u32);
    push_u32(&mut buf, SECTION_BUILDER);
    push_u32(&mut buf, 0);
    push_u32(&mut buf, 0);
    push_u32(&mut buf, 0);
    buf.extend_from_slice(root);
    push_u32(&mut buf, view);
    push_u32(&mut buf, norm_version);
    buf.extend_from_slice(list_hash);
    debug_assert_eq!(buf.len(), SECTION_HEADER_LEN);
    for index in 0..states {
        let edge_n = u16::try_from(nedge[index]).map_err(|_| bad("automaton edge"))?;
        push_u32(&mut buf, head[index]);
        push_u16(&mut buf, edge_n);
        push_u16(&mut buf, 0);
        push_u32(&mut buf, depth[index]);
        push_u32(&mut buf, fail[index]);
        push_u32(&mut buf, out_head[index]);
        push_u32(&mut buf, 0);
    }
    for (byte, to) in edge_b.iter().zip(edge_to.iter()) {
        buf.push(*byte);
        buf.push(0);
        buf.push(0);
        buf.push(0);
        push_u32(&mut buf, *to);
    }
    for (pid, next) in out_pid.iter().zip(out_next.iter()) {
        push_u32(&mut buf, *pid);
        push_u32(&mut buf, *next);
    }
    for len in lens {
        push_u32(&mut buf, *len);
    }
    let sum = checksum(&buf);
    buf[SECTION_CRC_OFFSET..SECTION_CRC_OFFSET + 4].copy_from_slice(&sum.to_le_bytes());
    Ok(buf)
}

fn open_header(bytes: &[u8]) -> Result<AutomatonRef<'_>> {
    if bytes.len() < SECTION_HEADER_LEN {
        return Err(bad("automaton header"));
    }
    if !bytes.starts_with(&SECTION_MAGIC) {
        return Err(bad("automaton magic"));
    }
    let version = u16_of(bytes, 4)?;
    if version != SECTION_VERSION {
        return Err(Error::Unsupported {
            found: (version, 0),
            supported: (SECTION_VERSION, 0),
        });
    }
    if usize::from(u16_of(bytes, 6)?) != SECTION_HEADER_LEN {
        return Err(bad("automaton header"));
    }
    let states = u32_of(bytes, 8)?;
    let edges = u32_of(bytes, 12)?;
    let outs = u32_of(bytes, 16)?;
    let patterns = u32_of(bytes, 20)?;
    if u32_of(bytes, 24)? != SECTION_BUILDER {
        return Err(bad("automaton builder"));
    }
    if u32_of(bytes, 28)? != 0 || u32_of(bytes, 36)? != 0 {
        return Err(bad("automaton flags"));
    }
    if states == 0 {
        return Err(bad("automaton state"));
    }
    let state_bytes = mul(states, STATE_STRIDE)?;
    let edge_bytes = mul(edges, EDGE_STRIDE)?;
    let out_bytes = mul(outs, OUT_STRIDE)?;
    let len_bytes = mul(patterns, 4)?;
    let body = state_bytes
        .checked_add(edge_bytes)
        .and_then(|n| n.checked_add(out_bytes))
        .and_then(|n| n.checked_add(len_bytes))
        .ok_or(bad("automaton length"))?;
    let total = SECTION_HEADER_LEN
        .checked_add(body)
        .ok_or(bad("automaton length"))?;
    if bytes.len() != total {
        return Err(bad("automaton length"));
    }
    Ok(AutomatonRef {
        bytes,
        states,
        edges,
        outs,
        patterns,
        state_at: SECTION_HEADER_LEN,
        edge_at: SECTION_HEADER_LEN + state_bytes,
        out_at: SECTION_HEADER_LEN + state_bytes + edge_bytes,
        len_at: SECTION_HEADER_LEN + state_bytes + edge_bytes + out_bytes,
    })
}

fn check_tree(view: &AutomatonRef<'_>) -> Result<()> {
    let states = view.states as usize;
    let mut seen = vec![0u8; states];
    let mut cursor = 0u32;
    for s in 0..view.states {
        let rec = view.state(s)?;
        if rec.edge_lo != cursor {
            return Err(bad("automaton edge"));
        }
        let next = cursor.checked_add(rec.edge_n).ok_or(bad("automaton edge"))?;
        if next > view.edges {
            return Err(bad("automaton edge"));
        }
        if s == 0 {
            if rec.depth != 0 {
                return Err(bad("automaton state"));
            }
        } else if seen[s as usize] == 0 {
            return Err(bad("automaton state"));
        }
        let mut prev: Option<u8> = None;
        for i in 0..rec.edge_n {
            let index = rec.edge_lo.checked_add(i).ok_or(bad("automaton edge"))?;
            let (byte, to) = view.edge(index)?;
            if prev.is_some_and(|p| byte <= p) {
                return Err(bad("automaton edge"));
            }
            prev = Some(byte);
            if to <= s || to >= view.states {
                return Err(bad("automaton edge"));
            }
            if seen[to as usize] != 0 {
                return Err(bad("automaton state"));
            }
            seen[to as usize] = 1;
            let child = view.state(to)?;
            let expect = rec.depth.checked_add(1).ok_or(bad("automaton state"))?;
            if child.depth != expect {
                return Err(bad("automaton state"));
            }
        }
        cursor = next;
    }
    if cursor != view.edges {
        return Err(bad("automaton edge"));
    }
    if seen[1..].contains(&0) {
        return Err(bad("automaton state"));
    }
    Ok(())
}

fn check_outputs(view: &AutomatonRef<'_>) -> Result<()> {
    let mut saw = vec![0u8; view.patterns as usize];
    for s in 0..view.states {
        let rec = view.state(s)?;
        if s == 0 {
            if rec.out_head != NONE || rec.fail != 0 || rec.depth != 0 {
                return Err(bad("automaton output"));
            }
            continue;
        }
        if rec.fail >= view.states {
            return Err(bad("automaton fail"));
        }
        let fail = view.state(rec.fail)?;
        if fail.depth >= rec.depth {
            return Err(bad("automaton fail"));
        }
        if !own_prefix(view, &rec, &mut saw)? {
            return Err(bad("automaton output"));
        }
        if !chain_ends(view, rec.out_head)? {
            return Err(bad("automaton output"));
        }
    }
    if saw.contains(&0) {
        return Err(bad("automaton pattern"));
    }
    for pattern in 0..view.patterns {
        let len = view.pat_len(pattern)?;
        if len == 0 || len >= view.states {
            return Err(bad("automaton pattern"));
        }
    }
    Ok(())
}

fn own_prefix(view: &AutomatonRef<'_>, rec: &StateRec, saw: &mut [u8]) -> Result<bool> {
    let fail_head = view.state(rec.fail)?.out_head;
    let mut link = rec.out_head;
    let mut prev: Option<u32> = None;
    let mut guard = 0u32;
    while link != NONE {
        guard = guard.saturating_add(1);
        if guard > view.outs || link >= view.outs {
            return Ok(false);
        }
        let (pid, next) = view.output(link)?;
        if pid >= view.patterns {
            return Ok(false);
        }
        let len = view.pat_len(pid)?;
        if len == 0 || len > rec.depth {
            return Ok(false);
        }
        if len != rec.depth {
            break;
        }
        if prev.is_some_and(|p| pid <= p) || saw[pid as usize] != 0 {
            return Ok(false);
        }
        saw[pid as usize] = 1;
        prev = Some(pid);
        if next != NONE && next >= view.outs {
            return Ok(false);
        }
        link = next;
    }
    Ok(link == fail_head)
}

fn chain_ends(view: &AutomatonRef<'_>, mut link: u32) -> Result<bool> {
    let mut hops = 0u32;
    while link != NONE {
        hops = hops.saturating_add(1);
        if hops > view.outs || link >= view.outs {
            return Ok(false);
        }
        let (_, next) = view.output(link)?;
        if next != NONE && next >= view.outs {
            return Ok(false);
        }
        link = next;
    }
    Ok(true)
}

fn checksum(bytes: &[u8]) -> u32 {
    let head = crc32c(&bytes[..SECTION_CRC_OFFSET]);
    crc32c_append(head, &bytes[SECTION_CRC_OFFSET + 4..])
}

fn mul(count: u32, size: usize) -> Result<usize> {
    (count as usize)
        .checked_mul(size)
        .ok_or(bad("automaton length"))
}

fn bad(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn push_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn u16_of(bytes: &[u8], off: usize) -> Result<u16> {
    let end = off.checked_add(2).ok_or(bad("automaton truncated"))?;
    let Some(chunk) = bytes.get(off..end) else {
        return Err(bad("automaton truncated"));
    };
    Ok(u16::from_le_bytes([chunk[0], chunk[1]]))
}

fn u32_of(bytes: &[u8], off: usize) -> Result<u32> {
    let end = off.checked_add(4).ok_or(bad("automaton truncated"))?;
    let Some(chunk) = bytes.get(off..end) else {
        return Err(bad("automaton truncated"));
    };
    Ok(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}
