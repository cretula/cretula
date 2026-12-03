// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Roaring bitmaps of `u32` values, in the portable format.
//!
//! High 16 bits select a container. A container is an array (at most 4096
//! values), a bitset (1024 little-endian `u64`s), or a run. Encode picks
//! the shortest of those: a run only when its payload is strictly smaller
//! than the array (cardinality ≤ 4096) or the 8192-byte bitset (otherwise).
//! Equal sizes stay an array, or a bitset past 4096.
//!
//! The byte layout is the portable 32-bit Roaring format (little-endian):
//!
//! - no runs: `u32` cookie `12346`, `u32` container count, then for each
//!   container a `u16` key and a `u16` cardinality−1, then one `u32` offset
//!   per container (from the first byte), then the payloads
//! - runs: `u32` cookie `12347 | ((count − 1) << 16)`, `(count + 7) / 8`
//!   flag bytes (bit `i % 8` of byte `i / 8` marks a run), the same key and
//!   cardinality pairs, offsets only when `count ≥ 4`, then payloads
//!
//! An array payload is the `u16` values. A bitset payload is 8192 bytes.
//! A run payload is a `u16` run count, then each run as start and
//! length−1. Empty input is the 8-byte no-run header with a zero count.
//! Decode accepts any well-formed bitmap and stores the canonical
//! containers. Truncation, a bad cookie, unsorted or duplicate keys or
//! values, overlapping runs, a run that passes 65535, a bitset whose
//! popcount disagrees, a bad offset, padding in the run flags, or trailing
//! bytes is [`crate::Error::Corrupt`].

use std::cmp::Ordering;

use crate::index::{corrupt, limit, rows_ok, MAX_SEGMENT_ROWS};
use crate::Result;

const COOKIE_NO_RUN: u32 = 12_346;
const COOKIE_RUN: u32 = 12_347;
const ARRAY_MAX: u32 = 4096;
const BITSET_BYTES: usize = 8192;
const NO_OFFSET_THRESHOLD: usize = 4;

/// Which container holds one high-16 block, after canonical selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerKind {
    /// Sorted `u16` values, cardinality 1..=4096.
    Array,
    /// 65536 bits, cardinality 4097..=65536, and not a shorter run.
    Bitmap,
    /// Inclusive runs, used only when that payload is strictly shorter.
    Run,
}

/// One container, for tests and planners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerInfo {
    /// High 16 bits of every value in the container.
    pub key: u16,
    /// Canonical container kind.
    pub kind: ContainerKind,
    /// Values in the container.
    pub cardinality: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Array(Vec<u16>),
    Bits(Vec<u64>),
    Run(Vec<(u16, u16)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Container {
    key: u16,
    kind: Kind,
}

/// A set of `u32` values.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Bitmap {
    containers: Vec<Container>,
}

#[derive(Clone, Copy)]
enum Op {
    And,
    Or,
    AndNot,
}

enum Pos {
    Arr(usize),
    Run { index: usize, cur: u32, last: u32 },
    Bits { word: usize, rest: u64 },
    Done,
}

/// Values in ascending order, starting at the first one that is `≥ from`.
pub struct Iter<'a> {
    bm: &'a Bitmap,
    idx: usize,
    pos: Pos,
}

impl Bitmap {
    /// Empty set.
    #[must_use]
    pub fn new() -> Self {
        Self { containers: Vec::new() }
    }

    /// Sorted unique values. Duplicates and a descending pair are
    /// [`crate::Error::Invalid`].
    pub fn try_from_sorted(vals: &[u32]) -> Result<Self> {
        for w in vals.windows(2) {
            if w[0] >= w[1] {
                return Err(crate::Error::invalid("bitmap values are not strictly sorted"));
            }
        }
        Ok(Self::pack_sorted(vals))
    }

    /// Set of `vals`. Duplicates collapse. Order does not matter.
    #[must_use]
    pub fn from_values<I>(vals: I) -> Self
    where
        I: IntoIterator<Item = u32>,
    {
        let mut v: Vec<u32> = vals.into_iter().collect();
        v.sort_unstable();
        v.dedup();
        Self::pack_sorted(&v)
    }

    /// Segment-local rows. A row `≥ `[`MAX_SEGMENT_ROWS`] is
    /// [`crate::Error::Limit`]. Duplicates collapse.
    pub fn try_from_rows<I>(rows: I) -> Result<Self>
    where
        I: IntoIterator<Item = u32>,
    {
        let mut v: Vec<u32> = Vec::new();
        for row in rows {
            rows_ok(row)?;
            v.push(row);
        }
        v.sort_unstable();
        v.dedup();
        Ok(Self::pack_sorted(&v))
    }

    /// Half-open range `[start, end)`. `start > end` is
    /// [`crate::Error::Invalid`].
    pub fn from_range(start: u32, end: u32) -> Result<Self> {
        if start > end {
            return Err(crate::Error::invalid("range start is after its end"));
        }
        if start == end {
            return Ok(Self::new());
        }
        let last = end - 1;
        let mut containers = Vec::new();
        let mut key = start >> 16;
        let end_key = last >> 16;
        loop {
            let lo = if key == start >> 16 { start as u16 } else { 0 };
            let hi = if key == end_key { last as u16 } else { u16::MAX };
            let kind = pack_runs(&[(lo, hi)], u64::from(hi) - u64::from(lo) + 1);
            containers.push(Container { key: key as u16, kind });
            if key == end_key {
                break;
            }
            key += 1;
        }
        Ok(Self { containers })
    }

    /// Intersection.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        self.merge(other, Op::And)
    }

    /// Union.
    #[must_use]
    pub fn or(&self, other: &Self) -> Self {
        self.merge(other, Op::Or)
    }

    /// Values in `self` and not in `other`.
    #[must_use]
    pub fn andnot(&self, other: &Self) -> Self {
        self.merge(other, Op::AndNot)
    }

    /// Size of the intersection, without building it.
    #[must_use]
    pub fn and_cardinality(&self, other: &Self) -> u64 {
        let (mut i, mut j, mut n) = (0, 0, 0u64);
        while i < self.containers.len() && j < other.containers.len() {
            let (a, b) = (&self.containers[i], &other.containers[j]);
            match a.key.cmp(&b.key) {
                Ordering::Equal => {
                    n += and_card(&a.kind, &b.kind);
                    i += 1;
                    j += 1;
                }
                Ordering::Less => i += 1,
                Ordering::Greater => j += 1,
            }
        }
        n
    }

    /// How many values are set.
    #[must_use]
    pub fn cardinality(&self) -> u64 {
        self.containers.iter().map(Container::card).sum()
    }

    /// Whether `value` is set.
    #[must_use]
    pub fn contains(&self, value: u32) -> bool {
        let key = (value >> 16) as u16;
        match self.containers.binary_search_by_key(&key, |c| c.key) {
            Ok(i) => self.containers[i].contains_low(value as u16),
            Err(_) => false,
        }
    }

    /// Value of rank `rank` in ascending order, counting from 0.
    /// `None` when `rank ≥ cardinality`.
    #[must_use]
    pub fn select(&self, mut rank: u64) -> Option<u32> {
        for c in &self.containers {
            let card = c.card();
            if rank < card {
                let low = c.select_low(rank)?;
                return Some((u32::from(c.key) << 16) | u32::from(low));
            }
            rank -= card;
        }
        None
    }

    /// Ascending values that are `≥ from`.
    #[must_use]
    pub fn iter_from(&self, from: u32) -> Iter<'_> {
        let key = (from >> 16) as u16;
        let idx = self.containers.partition_point(|c| c.key < key);
        if idx >= self.containers.len() {
            return Iter { bm: self, idx, pos: Pos::Done };
        }
        let min = if self.containers[idx].key == key {
            Some(from as u16)
        } else {
            None
        };
        let pos = Pos::start(&self.containers[idx], min);
        Iter { bm: self, idx, pos }
    }

    /// Every value, ascending. Same as `iter_from(0)`.
    #[must_use]
    pub fn iter(&self) -> Iter<'_> {
        self.iter_from(0)
    }

    /// Canonical containers, low key first.
    #[must_use]
    pub fn containers(&self) -> Vec<ContainerInfo> {
        self.containers
            .iter()
            .map(|c| ContainerInfo {
                key: c.key,
                kind: c.kind.view(),
                cardinality: c.card(),
            })
            .collect()
    }

    /// Portable encoding. The same set always produces the same bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let n = self.containers.len();
        let has_run = self.containers.iter().any(|c| matches!(c.kind, Kind::Run(_)));
        let mut out = Vec::new();
        if has_run {
            let cookie = COOKIE_RUN | (((n - 1) as u32) << 16);
            out.extend_from_slice(&cookie.to_le_bytes());
            let mut flags = vec![0u8; n.div_ceil(8)];
            for (i, c) in self.containers.iter().enumerate() {
                if matches!(c.kind, Kind::Run(_)) {
                    flags[i / 8] |= 1 << (i % 8);
                }
            }
            out.extend_from_slice(&flags);
        } else {
            out.extend_from_slice(&COOKIE_NO_RUN.to_le_bytes());
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        for c in &self.containers {
            out.extend_from_slice(&c.key.to_le_bytes());
            let stored = (c.card() - 1) as u16;
            out.extend_from_slice(&stored.to_le_bytes());
        }
        let write_offsets = !has_run || n >= NO_OFFSET_THRESHOLD;
        if write_offsets {
            let mut at = out.len() + 4 * n;
            for c in &self.containers {
                out.extend_from_slice(&(at as u32).to_le_bytes());
                at += c.payload_len();
            }
        }
        for c in &self.containers {
            c.write_payload(&mut out);
        }
        out
    }

    /// Decodes a portable bitmap. See the module docs for what is corrupt.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cur = Cur { buf: input, i: 0 };
        let (n, has_run, flags) = read_cookie(&mut cur)?;
        if n == 0 {
            if cur.i != input.len() {
                return Err(corrupt("roaring trailing"));
            }
            return Ok(Self::new());
        }
        let mut metas = Vec::with_capacity(n);
        for _ in 0..n {
            let key = cur.u16()?;
            let card = u32::from(cur.u16()?) + 1;
            if let Some(&(prev, _)) = metas.last()
                && key <= prev
            {
                return Err(corrupt("roaring key order"));
            }
            metas.push((key, card));
        }
        let write_offsets = !has_run || n >= NO_OFFSET_THRESHOLD;
        let mut offsets = Vec::new();
        if write_offsets {
            for _ in 0..n {
                offsets.push(cur.u32()? as usize);
            }
        }
        let mut containers = Vec::with_capacity(n);
        for (i, (key, card)) in metas.into_iter().enumerate() {
            if write_offsets && cur.i != offsets[i] {
                return Err(corrupt("roaring offset"));
            }
            let is_run = flag_at(&flags, i);
            let kind = if is_run {
                read_run(&mut cur, card)?
            } else if card <= ARRAY_MAX {
                read_array(&mut cur, card)?
            } else {
                read_bits(&mut cur, card)?
            };
            containers.push(Container { key, kind });
        }
        if cur.i != input.len() {
            return Err(corrupt("roaring trailing"));
        }
        Ok(Self { containers })
    }

    fn pack_sorted(vals: &[u32]) -> Self {
        let mut containers = Vec::new();
        let mut i = 0;
        while i < vals.len() {
            let key = (vals[i] >> 16) as u16;
            let start = i;
            i += 1;
            while i < vals.len() && (vals[i] >> 16) as u16 == key {
                i += 1;
            }
            let mut lows = Vec::with_capacity(i - start);
            for v in &vals[start..i] {
                lows.push(*v as u16);
            }
            containers.push(Container { key, kind: pack_lows(&lows) });
        }
        Self { containers }
    }

    fn merge(&self, other: &Self, op: Op) -> Self {
        let mut containers = Vec::new();
        let mut i = 0;
        let mut j = 0;
        while i < self.containers.len() && j < other.containers.len() {
            let ka = self.containers[i].key;
            let kb = other.containers[j].key;
            match ka.cmp(&kb) {
                Ordering::Equal => {
                    if let Some(kind) = combine(&self.containers[i].kind, &other.containers[j].kind, &op)
                    {
                        containers.push(Container { key: ka, kind });
                    }
                    i += 1;
                    j += 1;
                }
                Ordering::Less => {
                    if matches!(op, Op::Or | Op::AndNot) {
                        containers.push(self.containers[i].clone());
                    }
                    i += 1;
                }
                Ordering::Greater => {
                    if matches!(op, Op::Or) {
                        containers.push(other.containers[j].clone());
                    }
                    j += 1;
                }
            }
        }
        if matches!(op, Op::Or | Op::AndNot) {
            containers.extend(self.containers[i..].iter().cloned());
        }
        if matches!(op, Op::Or) {
            containers.extend(other.containers[j..].iter().cloned());
        }
        Self { containers }
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        loop {
            if self.idx >= self.bm.containers.len() {
                return None;
            }
            let container = &self.bm.containers[self.idx];
            if let Some(low) = step(container, &mut self.pos) {
                return Some((u32::from(container.key) << 16) | u32::from(low));
            }
            self.idx += 1;
            if self.idx >= self.bm.containers.len() {
                return None;
            }
            self.pos = Pos::start(&self.bm.containers[self.idx], None);
        }
    }
}

/// `[0, row_count)` with `dead` removed.
///
/// `row_count > `[`MAX_SEGMENT_ROWS`] is [`crate::Error::Limit`]. A set bit
/// at or past `row_count` is [`crate::Error::Corrupt`].
pub fn live_rows(row_count: u32, dead: &Bitmap) -> Result<Bitmap> {
    if row_count > MAX_SEGMENT_ROWS {
        return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
    }
    if dead.iter_from(row_count).next().is_some() {
        return Err(corrupt("dead row"));
    }
    Ok(Bitmap::from_range(0, row_count)?.andnot(dead))
}

impl Kind {
    fn view(&self) -> ContainerKind {
        match self {
            Self::Array(_) => ContainerKind::Array,
            Self::Bits(_) => ContainerKind::Bitmap,
            Self::Run(_) => ContainerKind::Run,
        }
    }
}

impl Container {
    fn card(&self) -> u64 {
        match &self.kind {
            Kind::Array(v) => v.len() as u64,
            Kind::Bits(b) => b.iter().map(|w| u64::from(w.count_ones())).sum(),
            Kind::Run(runs) => card_runs(runs),
        }
    }

    fn contains_low(&self, low: u16) -> bool {
        match &self.kind {
            Kind::Array(v) => v.binary_search(&low).is_ok(),
            Kind::Bits(b) => {
                let w = b[usize::from(low) / 64];
                w & (1u64 << (low % 64)) != 0
            }
            Kind::Run(runs) => runs.iter().any(|&(s, e)| low >= s && low <= e),
        }
    }

    fn select_low(&self, rank: u64) -> Option<u16> {
        match &self.kind {
            Kind::Array(v) => v.get(rank as usize).copied(),
            Kind::Bits(b) => select_bits(b, rank),
            Kind::Run(runs) => select_run(runs, rank),
        }
    }

    fn payload_len(&self) -> usize {
        match &self.kind {
            Kind::Array(v) => 2 * v.len(),
            Kind::Bits(_) => BITSET_BYTES,
            Kind::Run(runs) => 2 + 4 * runs.len(),
        }
    }

    fn write_payload(&self, out: &mut Vec<u8>) {
        match &self.kind {
            Kind::Array(v) => {
                for x in v {
                    out.extend_from_slice(&x.to_le_bytes());
                }
            }
            Kind::Bits(b) => {
                for w in b {
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }
            Kind::Run(runs) => {
                out.extend_from_slice(&(runs.len() as u16).to_le_bytes());
                for &(s, e) in runs {
                    out.extend_from_slice(&s.to_le_bytes());
                    out.extend_from_slice(&(e - s).to_le_bytes());
                }
            }
        }
    }
}

impl Pos {
    fn start(container: &Container, min: Option<u16>) -> Self {
        match &container.kind {
            Kind::Array(v) => {
                let i = match min {
                    Some(low) => v.partition_point(|x| *x < low),
                    None => 0,
                };
                if i >= v.len() { Self::Done } else { Self::Arr(i) }
            }
            Kind::Run(runs) => {
                let low = min.unwrap_or(0);
                for (index, &(s, e)) in runs.iter().enumerate() {
                    if e < low {
                        continue;
                    }
                    return Self::Run {
                        index,
                        cur: u32::from(s.max(low)),
                        last: u32::from(e),
                    };
                }
                Self::Done
            }
            Kind::Bits(b) => {
                let low = min.unwrap_or(0);
                let word = usize::from(low) / 64;
                let bit = u32::from(low) % 64;
                let mut rest = b[word];
                if bit > 0 {
                    rest &= !((1u64 << bit) - 1);
                }
                Self::Bits { word, rest }
            }
        }
    }
}

fn step(container: &Container, pos: &mut Pos) -> Option<u16> {
    match std::mem::replace(pos, Pos::Done) {
        Pos::Done => None,
        Pos::Arr(i) => match &container.kind {
            Kind::Array(v) if i < v.len() => {
                if i + 1 < v.len() {
                    *pos = Pos::Arr(i + 1);
                }
                Some(v[i])
            }
            _ => None,
        },
        Pos::Run { index, cur, last } => {
            let Kind::Run(runs) = &container.kind else {
                return None;
            };
            if cur > last {
                return None;
            }
            if cur == last {
                let next = index + 1;
                if next < runs.len() {
                    let (s, e) = runs[next];
                    *pos = Pos::Run {
                        index: next,
                        cur: u32::from(s),
                        last: u32::from(e),
                    };
                }
            } else {
                *pos = Pos::Run { index, cur: cur + 1, last };
            }
            Some(cur as u16)
        }
        Pos::Bits { mut word, mut rest } => {
            let Kind::Bits(bits) = &container.kind else {
                return None;
            };
            loop {
                if rest != 0 {
                    let b = rest.trailing_zeros();
                    rest &= rest - 1;
                    *pos = Pos::Bits { word, rest };
                    return Some((word as u32 * 64 + b) as u16);
                }
                word += 1;
                if word >= bits.len() {
                    return None;
                }
                rest = bits[word];
            }
        }
    }
}

fn card_runs(runs: &[(u16, u16)]) -> u64 {
    runs.iter().map(|&(s, e)| u64::from(e) - u64::from(s) + 1).sum()
}

fn runs_of(lows: &[u16]) -> Vec<(u16, u16)> {
    let mut runs = Vec::new();
    if lows.is_empty() {
        return runs;
    }
    let mut start = lows[0];
    let mut prev = lows[0];
    for &v in &lows[1..] {
        if prev < u16::MAX && v == prev + 1 {
            prev = v;
        } else {
            runs.push((start, prev));
            start = v;
            prev = v;
        }
    }
    runs.push((start, prev));
    runs
}

fn pack_lows(lows: &[u16]) -> Kind {
    let runs = runs_of(lows);
    pack_runs(&runs, lows.len() as u64)
}

fn coalesce(runs: &[(u16, u16)]) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for &(start, end) in runs {
        if let Some((_, last)) = out.last_mut()
            && *last < u16::MAX
            && start == *last + 1
        {
            *last = end;
            continue;
        }
        out.push((start, end));
    }
    out
}

fn pack_runs(runs: &[(u16, u16)], card: u64) -> Kind {
    let runs = coalesce(runs);
    let run_size = 2 + 4 * runs.len();
    if card <= u64::from(ARRAY_MAX) {
        let array_size = 2 * card as usize;
        if run_size < array_size {
            Kind::Run(runs)
        } else {
            Kind::Array(expand_runs(&runs))
        }
    } else if run_size < BITSET_BYTES {
        Kind::Run(runs)
    } else {
        Kind::Bits(bits_from_runs(&runs))
    }
}

fn expand_runs(runs: &[(u16, u16)]) -> Vec<u16> {
    let mut out = Vec::new();
    for &(s, e) in runs {
        let mut v = u32::from(s);
        let end = u32::from(e);
        while v <= end {
            out.push(v as u16);
            if v == end {
                break;
            }
            v += 1;
        }
    }
    out
}

fn bits_from_runs(runs: &[(u16, u16)]) -> Vec<u64> {
    let mut bits = vec![0u64; 1024];
    for &(s, e) in runs {
        set_range(&mut bits, s, e);
    }
    bits
}

fn bits_from_lows(lows: &[u16]) -> Vec<u64> {
    let mut bits = vec![0u64; 1024];
    for &v in lows {
        bits[usize::from(v) / 64] |= 1u64 << (v % 64);
    }
    bits
}

fn set_range(bits: &mut [u64], start: u16, last: u16) {
    let mut v = u32::from(start);
    let end = u32::from(last);
    while v <= end {
        let word = (v / 64) as usize;
        let bit = v % 64;
        let n = (64 - bit).min(end - v + 1);
        if n == 64 {
            bits[word] = u64::MAX;
        } else {
            bits[word] |= ((1u64 << n) - 1) << bit;
        }
        v += n;
    }
}

fn to_bits(kind: &Kind) -> Vec<u64> {
    match kind {
        Kind::Array(v) => bits_from_lows(v),
        Kind::Bits(b) => b.clone(),
        Kind::Run(runs) => bits_from_runs(runs),
    }
}

fn finish_bits(bits: Vec<u64>) -> Option<Kind> {
    let card: u64 = bits.iter().map(|w| u64::from(w.count_ones())).sum();
    if card == 0 {
        return None;
    }
    if card <= u64::from(ARRAY_MAX) {
        return Some(pack_lows(&values_from_bits(&bits)));
    }
    let n_runs: usize = (0..bits.len()).map(|i| run_starts(&bits, i).count_ones() as usize).sum();
    let run_size = 2 + 4 * n_runs;
    if run_size < BITSET_BYTES {
        Some(Kind::Run(runs_from_bits(&bits)))
    } else {
        Some(Kind::Bits(bits))
    }
}

/// Bits of word `i` that start a run (set, with the bit below clear).
fn run_starts(bits: &[u64], i: usize) -> u64 {
    let below = if i > 0 { bits[i - 1] >> 63 } else { 0 };
    bits[i] & !((bits[i] << 1) | below)
}

/// Bits of word `i` that end a run (set, with the bit above clear).
fn run_ends(bits: &[u64], i: usize) -> u64 {
    let above = bits.get(i + 1).map_or(0, |w| w & 1);
    bits[i] & !((bits[i] >> 1) | (above << 63))
}

fn values_from_bits(bits: &[u64]) -> Vec<u16> {
    let mut out = Vec::new();
    for (i, w) in bits.iter().enumerate() {
        let mut x = *w;
        while x != 0 {
            let b = x.trailing_zeros();
            out.push((i as u32 * 64 + b) as u16);
            x &= x - 1;
        }
    }
    out
}

fn runs_from_bits(bits: &[u64]) -> Vec<(u16, u16)> {
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    for i in 0..bits.len() {
        if bits[i] == 0 {
            continue;
        }
        for (mut x, out) in [(run_starts(bits, i), &mut starts), (run_ends(bits, i), &mut ends)] {
            while x != 0 {
                out.push((i as u32 * 64 + x.trailing_zeros()) as u16);
                x &= x - 1;
            }
        }
    }
    starts.into_iter().zip(ends).collect()
}

fn and_card(a: &Kind, b: &Kind) -> u64 {
    let pop = |x: &[u64], y: &[u64]| -> u64 { x.iter().zip(y).map(|(p, q)| u64::from((p & q).count_ones())).sum() };
    match (a, b) {
        (Kind::Bits(x), Kind::Bits(y)) => pop(x, y),
        (Kind::Array(v), Kind::Bits(w)) | (Kind::Bits(w), Kind::Array(v)) => {
            v.iter().filter(|&&low| w[usize::from(low) / 64] & (1u64 << (low % 64)) != 0).count() as u64
        }
        (Kind::Array(x), Kind::Array(y)) => {
            let (mut i, mut j, mut n) = (0, 0, 0u64);
            while i < x.len() && j < y.len() {
                match x[i].cmp(&y[j]) {
                    Ordering::Equal => {
                        n += 1;
                        i += 1;
                        j += 1;
                    }
                    Ordering::Less => i += 1,
                    Ordering::Greater => j += 1,
                }
            }
            n
        }
        _ => pop(&to_bits(a), &to_bits(b)),
    }
}

fn combine(a: &Kind, b: &Kind, op: &Op) -> Option<Kind> {
    let left = to_bits(a);
    let right = to_bits(b);
    let mut out = vec![0u64; 1024];
    for ((slot, left_w), right_w) in out.iter_mut().zip(&left).zip(&right) {
        *slot = match op {
            Op::And => *left_w & *right_w,
            Op::Or => *left_w | *right_w,
            Op::AndNot => *left_w & !*right_w,
        };
    }
    finish_bits(out)
}

fn select_bits(bits: &[u64], mut rank: u64) -> Option<u16> {
    for (i, w) in bits.iter().enumerate() {
        let c = u64::from(w.count_ones());
        if rank < c {
            let bit = select_word(*w, rank as u32)?;
            return Some((i as u32 * 64 + bit) as u16);
        }
        rank -= c;
    }
    None
}

fn select_word(mut w: u64, mut rank: u32) -> Option<u32> {
    for bit in 0..64 {
        if w & 1 == 1 {
            if rank == 0 {
                return Some(bit);
            }
            rank -= 1;
        }
        w >>= 1;
    }
    None
}

fn select_run(runs: &[(u16, u16)], mut rank: u64) -> Option<u16> {
    for &(s, e) in runs {
        let len = u64::from(e) - u64::from(s) + 1;
        if rank < len {
            return Some((u32::from(s) + rank as u32) as u16);
        }
        rank -= len;
    }
    None
}

struct Cur<'a> {
    buf: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    fn rest(&self) -> usize {
        self.buf.len().saturating_sub(self.i)
    }

    fn u16(&mut self) -> Result<u16> {
        if self.rest() < 2 {
            return Err(corrupt("roaring truncated"));
        }
        let mut b = [0u8; 2];
        b.copy_from_slice(&self.buf[self.i..self.i + 2]);
        self.i += 2;
        Ok(u16::from_le_bytes(b))
    }

    fn u32(&mut self) -> Result<u32> {
        if self.rest() < 4 {
            return Err(corrupt("roaring truncated"));
        }
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.buf[self.i..self.i + 4]);
        self.i += 4;
        Ok(u32::from_le_bytes(b))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.rest() < n {
            return Err(corrupt("roaring truncated"));
        }
        let out = &self.buf[self.i..self.i + n];
        self.i += n;
        Ok(out)
    }
}

fn read_cookie(cur: &mut Cur<'_>) -> Result<(usize, bool, Vec<u8>)> {
    let first = cur.u32()?;
    if first == COOKIE_NO_RUN {
        let n = cur.u32()? as usize;
        if n > 65_536 {
            return Err(corrupt("roaring container count"));
        }
        Ok((n, false, Vec::new()))
    } else if first & 0xFFFF == COOKIE_RUN {
        let n = ((first >> 16) as usize) + 1;
        let flag_len = n.div_ceil(8);
        let flags = cur.bytes(flag_len)?.to_vec();
        let used = n % 8;
        if used != 0 && flags[flag_len - 1] & !((1u8 << used) - 1) != 0 {
            return Err(corrupt("roaring run flags"));
        }
        Ok((n, true, flags))
    } else {
        Err(corrupt("roaring cookie"))
    }
}

fn flag_at(flags: &[u8], i: usize) -> bool {
    if flags.is_empty() {
        return false;
    }
    flags[i / 8] & (1 << (i % 8)) != 0
}

fn read_array(cur: &mut Cur<'_>, card: u32) -> Result<Kind> {
    if card == 0 || card > ARRAY_MAX {
        return Err(corrupt("roaring cardinality"));
    }
    let mut lows = Vec::with_capacity(card as usize);
    let mut prev: Option<u16> = None;
    for _ in 0..card {
        let v = cur.u16()?;
        if let Some(p) = prev
            && v <= p
        {
            return Err(corrupt("roaring array order"));
        }
        prev = Some(v);
        lows.push(v);
    }
    Ok(pack_lows(&lows))
}

fn read_bits(cur: &mut Cur<'_>, card: u32) -> Result<Kind> {
    if card <= ARRAY_MAX {
        return Err(corrupt("roaring bitmap cardinality"));
    }
    let raw = cur.bytes(BITSET_BYTES)?;
    let mut bits = vec![0u64; 1024];
    for i in 0..1024 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw[i * 8..i * 8 + 8]);
        bits[i] = u64::from_le_bytes(b);
    }
    let got: u32 = bits.iter().map(|w| w.count_ones()).sum();
    if got != card {
        return Err(corrupt("roaring bitmap cardinality"));
    }
    finish_bits(bits).ok_or_else(|| corrupt("roaring bitmap cardinality"))
}

fn read_run(cur: &mut Cur<'_>, card: u32) -> Result<Kind> {
    let n_runs = cur.u16()? as usize;
    if n_runs == 0 {
        return Err(corrupt("roaring run count"));
    }
    let mut runs = Vec::with_capacity(n_runs);
    let mut acc = 0u32;
    let mut prev: Option<u16> = None;
    for _ in 0..n_runs {
        let start = cur.u16()?;
        let len_m1 = cur.u16()?;
        let end = u32::from(start) + u32::from(len_m1);
        if end > u32::from(u16::MAX) {
            return Err(corrupt("roaring run length"));
        }
        if let Some(p) = prev
            && start <= p
        {
            return Err(corrupt("roaring run overlap"));
        }
        prev = Some(end as u16);
        acc += u32::from(len_m1) + 1;
        runs.push((start, end as u16));
    }
    if acc != card {
        return Err(corrupt("roaring cardinality"));
    }
    Ok(pack_runs(&runs, u64::from(card)))
}
