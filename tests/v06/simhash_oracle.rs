// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Brute-force near-duplicate oracle for SimHash indexing.
//!
//! SimHash version 1 is implemented directly from the SimHash specification.
//! Character classes use the closed Unicode intervals that near-duplicate
//! features are segmented on. This file does not call the
//! engine `simhash` or `text` modules.
//!
//! The input of [`fingerprint`] is already-normalized column text, one
//! entry per field value or list element. Features do not cross entries.
//! A row that is masked, or named by an open `PurgeHeld`, is not visible:
//! the query does not read a fingerprint from it. Deleted ids are simply
//! absent.
//!
//! [`SimEngine`] is the seam the index implements. An index accepts
//! `max_distance` 0..=[`INDEX_MAX_DISTANCE`] only. This oracle also
//! answers 4, so a harness can show the pairs the buckets do not promise.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Distances the 4×16 buckets promise (a shared segment).
pub const INDEX_MAX_DISTANCE: u32 = 3;
/// Distances this brute oracle will answer. 4 is outside the bucket promise.
pub const ORACLE_MAX_DISTANCE: u32 = 4;
/// `SIMHASH_VERSION` of the definition above.
pub const SIMHASH_VERSION: u32 = 1;

/// Class byte of one dense scalar.
pub const DENSE_ONE: u8 = 0x01;
/// Class byte of two adjacent dense scalars.
pub const DENSE_TWO: u8 = 0x02;
/// Class byte of three consecutive scalars of a longer word.
pub const WORD_TRI: u8 = 0x03;
/// Class byte of a whole word of at most three scalars.
pub const WORD_SHORT: u8 = 0x04;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Dense Unicode script blocks, inclusive, judged before separators.
const DENSE: [(u32, u32); 20] = [
    (0x0E00, 0x0E7F),
    (0x0E80, 0x0EFF),
    (0x1000, 0x109F),
    (0x1100, 0x11FF),
    (0x1780, 0x17FF),
    (0x19E0, 0x19FF),
    (0x3040, 0x309F),
    (0x30A0, 0x30FF),
    (0x3100, 0x312F),
    (0x3130, 0x318F),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xA960, 0xA97F),
    (0xA9E0, 0xA9FF),
    (0xAA60, 0xAA7F),
    (0xAC00, 0xD7FF),
    (0xF900, 0xFAFF),
    (0x20000, 0x323AF),
];

/// Punctuation and symbol blocks. The step-4 spaces are matched separately.
const SEPARATOR: [(u32, u32); 8] = [
    (0x0021, 0x002F),
    (0x003A, 0x0040),
    (0x005B, 0x0060),
    (0x007B, 0x007E),
    (0x2000, 0x206F),
    (0x3000, 0x303F),
    (0xFE30, 0xFE4F),
    (0xFF5F, 0xFF65),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dense,
    Separator,
    Word,
}

fn in_ranges(u: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(lo, hi)| u >= lo && u <= hi)
}

fn kind_of(c: char) -> Kind {
    let u = c as u32;
    if in_ranges(u, &DENSE) {
        return Kind::Dense;
    }
    let space = matches!(
        c,
        ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | '\u{0085}' | '\u{00A0}' | '\u{1680}'
    );
    if space || in_ranges(u, &SEPARATOR) {
        Kind::Separator
    } else {
        Kind::Word
    }
}

/// FNV-1a 64. Offset `0xcbf29ce484222325`, prime `0x100000001b3`, wrapping.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// SplitMix64 finalizer, with no added gamma. Multiplication keeps the low 64 bits.
#[must_use]
pub fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Hash of one feature: [`mix`] of FNV-1a over `class byte ‖ UTF-8`.
#[must_use]
pub fn feature_hash(class: u8, feature: &str) -> u64 {
    let mut h = FNV_OFFSET;
    h ^= u64::from(class);
    h = h.wrapping_mul(FNV_PRIME);
    for &b in feature.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    mix(h)
}

fn piece(text: &str, chars: &[(usize, char)], from: usize, to: usize) -> String {
    let start = chars[from].0;
    let end = chars.get(to).map_or(text.len(), |&(b, _)| b);
    text[start..end].to_owned()
}

/// Feature occurrences of one normalized column, in text order.
///
/// A dense run yields every scalar (`0x01`) and every two adjacent scalars
/// (`0x02`). A word of at most three scalars yields the whole word
/// (`0x04`); a longer word yields every three consecutive scalars (`0x03`).
/// Separators yield nothing.
#[must_use]
pub fn features(text: &str) -> Vec<(u8, String)> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let kind = kind_of(chars[i].1);
        let mut j = i + 1;
        while j < chars.len() && kind_of(chars[j].1) == kind {
            j += 1;
        }
        match kind {
            Kind::Dense => {
                let mut k = i;
                while k < j {
                    out.push((DENSE_ONE, piece(text, &chars, k, k + 1)));
                    if k + 1 < j {
                        out.push((DENSE_TWO, piece(text, &chars, k, k + 2)));
                    }
                    k += 1;
                }
            }
            Kind::Word if j - i <= 3 => out.push((WORD_SHORT, piece(text, &chars, i, j))),
            Kind::Word => {
                let mut k = i;
                while k + 3 <= j {
                    out.push((WORD_TRI, piece(text, &chars, k, k + 3)));
                    k += 1;
                }
            }
            Kind::Separator => {}
        }
        i = j;
    }
    out
}

/// Fingerprint version 1, or `None` when `texts` have no feature.
///
/// Every occurrence votes once. Bit 0 is the lowest bit. A bit is 1 when
/// its tally is greater than 0, and 0 on a tie.
#[must_use]
pub fn fingerprint(texts: &[String]) -> Option<u64> {
    let mut tally = [0i64; 64];
    let mut any = false;
    for text in texts {
        for (class, feat) in features(text) {
            any = true;
            let h = feature_hash(class, &feat);
            for (bit, slot) in tally.iter_mut().enumerate() {
                if (h >> bit) & 1 == 1 {
                    *slot += 1;
                } else {
                    *slot -= 1;
                }
            }
        }
    }
    if !any {
        return None;
    }
    let mut fp = 0u64;
    for (bit, slot) in tally.iter().enumerate() {
        if *slot > 0 {
            fp |= 1u64 << bit;
        }
    }
    Some(fp)
}

/// Hamming distance.
#[must_use]
pub fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Segment `part` of a fingerprint. Low 16 bits are part 0. `part` is 0..=3;
/// a larger part yields 0.
#[must_use]
pub fn segment(fp: u64, part: u32) -> u16 {
    if part >= 4 {
        return 0;
    }
    ((fp >> (part * 16)) & 0xffff) as u16
}

/// Whether `a` and `b` share one of the four 16-bit segments.
#[must_use]
pub fn shares_segment(a: u64, b: u64) -> bool {
    (0..4).any(|part| segment(a, part) == segment(b, part))
}

/// How a stored row is seen by a near-duplicate query.
///
/// `Masked` and `PurgeHeld` stay in the snapshot and contribute nothing.
/// An id read of those rows is outside this oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sight {
    /// Visible to the query.
    Live,
    /// Masked version. Invisible.
    Masked,
    /// Named by an open `PurgeHeld`. Invisible.
    PurgeHeld,
}

/// One row. `pin` is a pre-made fingerprint (for distance fixtures).
/// When `pin` is set, `columns` are not hashed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DupRow {
    /// Record id. Unique inside its table.
    pub id: String,
    /// Visibility.
    pub sight: Sight,
    /// Normalized column texts, in near-duplicate field order.
    pub columns: Vec<String>,
    /// Pre-made fingerprint. `None` means hash `columns`.
    pub pin: Option<u64>,
}

impl DupRow {
    /// The row's fingerprint, if it has one. This does not apply visibility.
    #[must_use]
    pub fn fingerprint(&self) -> Option<u64> {
        self.pin.or_else(|| fingerprint(&self.columns))
    }
}

/// Inclusive `lo`, exclusive `hi`, compared as raw bytes. `None` is open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdRange {
    /// Inclusive lower bound.
    pub lo: Option<String>,
    /// Exclusive upper bound.
    pub hi: Option<String>,
}

impl IdRange {
    /// Every id.
    #[must_use]
    pub fn all() -> Self {
        Self { lo: None, hi: None }
    }

    /// Whether `id` lies in this range.
    #[must_use]
    pub fn covers(&self, id: &str) -> bool {
        if let Some(lo) = &self.lo
            && id.as_bytes() < lo.as_bytes()
        {
            return false;
        }
        if let Some(hi) = &self.hi
            && id.as_bytes() >= hi.as_bytes()
        {
            return false;
        }
        true
    }
}

/// What one near-duplicate query asks for.
///
/// `limit` counts classes plus fingerprint pairs. The oracle builds the
/// full answer and, when that count is above `limit`, returns
/// [`NearError::Incomplete`] with no rows. `count` on that error is the
/// full size. An index may stop early; it must still not return a short
/// `Ok`, and its `count` need only be greater than `limit`.
#[derive(Clone, Copy, Debug)]
pub struct NearReq<'a> {
    /// Table name.
    pub table: &'a str,
    /// Id window.
    pub range: &'a IdRange,
    /// 0..=3 for an index. This oracle also accepts 4.
    pub max_distance: u32,
    /// Most classes and pairs to return.
    pub limit: u64,
}

/// One fingerprint class: at least two visible ids, byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FpClass {
    /// Shared fingerprint.
    pub fingerprint: u64,
    /// Ids, ascending raw bytes, unique.
    pub ids: Vec<String>,
}

/// Two different fingerprints at distance 1..=`max_distance`. `a < b`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearPair {
    /// Lower fingerprint.
    pub a: u64,
    /// Higher fingerprint.
    pub b: u64,
    /// Hamming distance.
    pub distance: u32,
}

/// A complete near-duplicate answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearDups {
    /// Classes, ascending fingerprint. Distance 0 lives here, at every `max_distance`.
    pub classes: Vec<FpClass>,
    /// Pairs of distinct fingerprints, ascending `(a, b)`.
    pub near: Vec<NearPair>,
}

impl NearDups {
    /// How many classes and pairs this answer holds.
    #[must_use]
    pub fn len(&self) -> u64 {
        (self.classes.len() + self.near.len()) as u64
    }
}

/// Why a near-duplicate query did not return rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NearError {
    /// Distance above what this engine answers, or a segment part outside 0..=3.
    Param(String),
    /// The table is not in the snapshot. Message is `no table {name:?}`.
    UnknownTable(String),
    /// The answer is bigger than `limit`. Not a prefix of the full answer.
    Incomplete {
        /// Full size for this oracle; an index may report only `limit + 1`.
        count: u64,
        /// The limit that was asked for.
        limit: u64,
    },
}

impl std::fmt::Display for NearError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Param(msg) => write!(f, "param: {msg}"),
            Self::UnknownTable(name) => write!(f, "no table {name:?}"),
            Self::Incomplete { count, limit } => write!(f, "incomplete: {count} over {limit}"),
        }
    }
}

impl std::error::Error for NearError {}

/// Something that answers [`NearReq`] the way [`Corpus`] does for distances
/// 0..=3.
///
/// T5's adapter returns [`NearError::Param`] when `max_distance` is above
/// [`INDEX_MAX_DISTANCE`]. This oracle returns the distance-4 pairs as
/// well, and [`NearError::Param`] above 4. An unknown table is
/// [`NearError::UnknownTable`]. For 0..=3 the sets are the same: classes of equal fingerprints,
/// then pairs of different fingerprints. A pair of ids is every pair inside
/// a class, plus every pair across a `near` entry. No id pairs with itself.
pub trait SimEngine {
    /// Run one near-duplicate query.
    fn near_dups(&mut self, req: &NearReq<'_>) -> Result<NearDups, NearError>;
}

/// The expected side. Several tables, each a list of rows.
#[derive(Clone, Debug, Default)]
pub struct Corpus {
    tables: BTreeMap<String, Vec<DupRow>>,
}

impl Corpus {
    /// An empty snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self { tables: BTreeMap::new() }
    }

    /// Add a table. A second insert of the same name fails.
    pub fn add_table(&mut self, name: impl Into<String>) -> Result<(), String> {
        let name = name.into();
        if self.tables.contains_key(&name) {
            return Err(format!("duplicate table {name}"));
        }
        self.tables.insert(name, Vec::new());
        Ok(())
    }

    /// Append a row. The id must be new in that table.
    pub fn push(&mut self, table: &str, row: DupRow) -> Result<(), String> {
        let rows = self.tables.get_mut(table).ok_or_else(|| format!("no table {table}"))?;
        if rows.iter().any(|r| r.id == row.id) {
            return Err(format!("duplicate id {}", row.id));
        }
        rows.push(row);
        Ok(())
    }

    /// Live fingerprinted rows in `part`'s buckets. Hidden rows add nothing.
    /// The count is rows, not distinct fingerprints.
    pub fn bucket_sizes(&self, table: &str, part: u32) -> Result<BTreeMap<u16, u64>, NearError> {
        if part >= 4 {
            return Err(NearError::Param(format!("segment {part}")));
        }
        let rows = self.tables.get(table).ok_or_else(|| NearError::UnknownTable(table.to_owned()))?;
        let mut sizes = BTreeMap::new();
        for row in rows {
            if row.sight != Sight::Live {
                continue;
            }
            let Some(fp) = row.fingerprint() else { continue };
            *sizes.entry(segment(fp, part)).or_default() += 1;
        }
        Ok(sizes)
    }

    fn answer(&self, req: &NearReq<'_>) -> Result<NearDups, NearError> {
        if req.max_distance > ORACLE_MAX_DISTANCE {
            return Err(NearError::Param(format!(
                "max_distance {} is above {ORACLE_MAX_DISTANCE}",
                req.max_distance
            )));
        }
        let rows = self
            .tables
            .get(req.table)
            .ok_or_else(|| NearError::UnknownTable(req.table.to_owned()))?;
        let mut grouped: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for row in rows {
            if row.sight != Sight::Live || !req.range.covers(&row.id) {
                continue;
            }
            let Some(fp) = row.fingerprint() else { continue };
            grouped.entry(fp).or_default().push(row.id.clone());
        }
        for ids in grouped.values_mut() {
            ids.sort();
        }
        let classes: Vec<FpClass> = grouped
            .iter()
            .filter(|(_, ids)| ids.len() >= 2)
            .map(|(&fp, ids)| FpClass { fingerprint: fp, ids: ids.clone() })
            .collect();
        let fps: Vec<u64> = grouped.keys().copied().collect();
        let mut near = Vec::new();
        for i in 0..fps.len() {
            for j in (i + 1)..fps.len() {
                let d = distance(fps[i], fps[j]);
                if d >= 1 && d <= req.max_distance {
                    near.push(NearPair { a: fps[i], b: fps[j], distance: d });
                }
            }
        }
        let count = (classes.len() + near.len()) as u64;
        if count > req.limit {
            return Err(NearError::Incomplete { count, limit: req.limit });
        }
        Ok(NearDups { classes, near })
    }

    /// Pair scan, class stability, distance order, symmetry, and the
    /// pigeonhole for every visible pair at distance ≤ 3.
    ///
    /// The scan walks id pairs. [`SimEngine::near_dups`] groups fingerprints
    /// first. They have to agree. Hundreds of rows, not a 10k corpus.
    pub fn self_check(&mut self) -> Result<(), String> {
        let names: Vec<String> = self.tables.keys().cloned().collect();
        let range = IdRange::all();
        for name in &names {
            let live = self.collected(name, &range);
            let hidden = self.hidden_ids(name);
            let mut prev_near: Option<BTreeSet<(u64, u64)>> = None;
            let mut prev_classes: Option<Vec<FpClass>> = None;
            for d in 0..=ORACLE_MAX_DISTANCE {
                let req = NearReq { table: name, range: &range, max_distance: d, limit: u64::MAX };
                let got = self.near_dups(&req).map_err(|e| e.to_string())?;
                let expect = pairs_of(&live, d);
                if got != expect {
                    return Err(format!("{name} distance {d}: group path disagrees with the id-pair scan"));
                }
                shape_ok(&got, d)?;
                if hidden.iter().any(|id| class_has(&got, id)) {
                    return Err(format!("{name}: a hidden id is in the answer"));
                }
                if let Some(prev) = &prev_classes
                    && prev != &got.classes
                {
                    return Err(format!("{name}: classes changed at distance {d}"));
                }
                let this_near: BTreeSet<(u64, u64)> = got.near.iter().map(|p| (p.a, p.b)).collect();
                if let Some(prev) = &prev_near
                    && !prev.is_subset(&this_near)
                {
                    return Err(format!("{name}: distance {d} dropped a nearer pair"));
                }
                prev_classes = Some(got.classes);
                prev_near = Some(this_near);
            }
            symmetry_and_pigeonhole(&live)?;
        }
        if let Some(name) = names.first() {
            let req = NearReq { table: name, range: &range, max_distance: 5, limit: 1 };
            match self.near_dups(&req) {
                Err(NearError::Param(_)) => {}
                other => return Err(format!("distance 5 returned {other:?}")),
            }
        }
        Ok(())
    }

    fn collected(&self, table: &str, range: &IdRange) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        let Some(rows) = self.tables.get(table) else { return out };
        for row in rows {
            if row.sight != Sight::Live {
                continue;
            }
            if !range.covers(&row.id) {
                continue;
            }
            if let Some(fp) = row.fingerprint() {
                out.push((row.id.clone(), fp));
            }
        }
        out.sort();
        out
    }

    fn hidden_ids(&self, table: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Some(rows) = self.tables.get(table) else { return out };
        for row in rows {
            if row.sight != Sight::Live {
                out.insert(row.id.clone());
            }
        }
        out
    }
}

impl SimEngine for Corpus {
    fn near_dups(&mut self, req: &NearReq<'_>) -> Result<NearDups, NearError> {
        self.answer(req)
    }
}

fn class_has(answer: &NearDups, id: &str) -> bool {
    answer.classes.iter().any(|c| c.ids.iter().any(|x| x == id))
}

fn shape_ok(got: &NearDups, max_distance: u32) -> Result<(), String> {
    for w in got.classes.windows(2) {
        if w[0].fingerprint >= w[1].fingerprint {
            return Err("classes are not in fingerprint order".to_owned());
        }
    }
    for class in &got.classes {
        if class.ids.len() < 2 {
            return Err("a class has fewer than two ids".to_owned());
        }
        for w in class.ids.windows(2) {
            if w[0].as_bytes() >= w[1].as_bytes() {
                return Err("class ids are not in byte order".to_owned());
            }
        }
    }
    for w in got.near.windows(2) {
        if (w[0].a, w[0].b) >= (w[1].a, w[1].b) {
            return Err("near pairs are not ordered".to_owned());
        }
    }
    for pair in &got.near {
        if pair.a >= pair.b {
            return Err("a near pair is not stored lower-first".to_owned());
        }
        let d = distance(pair.a, pair.b);
        if d != pair.distance || d != distance(pair.b, pair.a) {
            return Err("a near pair's distance is not the symmetric Hamming distance".to_owned());
        }
        if d == 0 || d > max_distance {
            return Err(format!("near pair distance {d} is outside 1..={max_distance}"));
        }
    }
    Ok(())
}

/// Id-pair definition of the same answer. Different control flow from
/// [`Corpus::answer`]: walk row pairs, then fold them into classes and
/// fingerprint pairs.
fn pairs_of(live: &[(String, u64)], max_distance: u32) -> NearDups {
    let mut members: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    let mut near_set: BTreeSet<(u64, u64, u32)> = BTreeSet::new();
    for i in 0..live.len() {
        for j in (i + 1)..live.len() {
            let d = distance(live[i].1, live[j].1);
            if d == 0 {
                let entry = members.entry(live[i].1).or_default();
                entry.insert(live[i].0.clone());
                entry.insert(live[j].0.clone());
            } else if d <= max_distance {
                let (a, b) = if live[i].1 < live[j].1 {
                    (live[i].1, live[j].1)
                } else {
                    (live[j].1, live[i].1)
                };
                near_set.insert((a, b, d));
            }
        }
    }
    let classes = members
        .into_iter()
        .map(|(fp, ids)| FpClass { fingerprint: fp, ids: ids.into_iter().collect() })
        .collect();
    let near = near_set.into_iter().map(|(a, b, distance)| NearPair { a, b, distance }).collect();
    NearDups { classes, near }
}

fn symmetry_and_pigeonhole(live: &[(String, u64)]) -> Result<(), String> {
    for i in 0..live.len() {
        if distance(live[i].1, live[i].1) != 0 {
            return Err("distance to self is not 0".to_owned());
        }
        for j in (i + 1)..live.len() {
            let d = distance(live[i].1, live[j].1);
            if d != distance(live[j].1, live[i].1) {
                return Err("Hamming distance is not symmetric".to_owned());
            }
            if d <= INDEX_MAX_DISTANCE && !shares_segment(live[i].1, live[j].1) {
                return Err(format!("distance {d} shares no 16-bit segment"));
            }
        }
    }
    Ok(())
}
