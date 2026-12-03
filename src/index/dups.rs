// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Near-duplicate detection using SimHash fingerprints.
//!
//! An answer has two parts. A class is one fingerprint held by at least two
//! visible rows; its ids are in raw byte order. A pair is two different
//! fingerprints at Hamming distance `1..=max_distance`, the lower first.
//! Classes are in fingerprint order and pairs in `(a, b)` order. Distance 0
//! is only ever a class.
//!
//! Part `j` (0..=3) of a fingerprint is `(fp >> (16 * j)) & 0xffff`. Two
//! fingerprints at distance ≤ 3 share at least one part, so only fingerprints
//! sharing a part are compared; the distance is then computed and the pair
//! dropped when it is above `max_distance`. That is why `max_distance` stops
//! at [`INDEX_MAX_DISTANCE`]: above it is [`ErrorKind::Param`]. The buckets
//! are built per query, in memory, from the rows the query sees; nothing is
//! written to the store.
//!
//! The id range is `[start, end)` on raw bytes, like
//! [`KeyRange::contains`]; an open side is unbounded and `start >= end` is
//! empty. `limit` counts classes plus pairs. A bigger answer is
//! [`Near::Incomplete`] with no rows; its `count` is greater than `limit`
//! and may be less than the full size, because the search stops as soon as
//! it knows.
//!
//! [`near_dups`] reads the head. When the stored index covers it, each
//! segment's live rows (all rows minus the dead bitmap) give their ids and
//! SimHash column. Masked and held versions have no row. Otherwise the
//! table is indexed in memory with the same builder as an `as of` query and
//! read the same way. Stored fingerprints come from
//! [`crate::query::fingerprint_record`]; a pinned fingerprint
//! ([`fingerprint_pinned`]) exists only for callers that bring their own
//! rows ([`near_dups_mem`]).

use std::collections::BTreeSet;

use super::maint::{self, Coverage, KvMap, KvSrc, Live, Manifest, MapSrc, fault, load_dead, manifest_key, open_segment};
use super::plan::Path;
use super::{Bitmap, live_rows};
use crate::digest::Hash;
use crate::query::exec::{self, Context, ReplayHolds, Visibility};
use crate::query::spec::IndexSpec;
use crate::query::{ErrorKind, Failure, QueryError, fingerprint_record};
use crate::record::Record;
use crate::simhash::{SIMHASH_VERSION, distance};
use crate::storage::{BackendRead, KeyRange, Kv};
use crate::text::NORMALIZE_VERSION;

/// Largest `max_distance` the four 16-bit parts answer exactly.
pub const INDEX_MAX_DISTANCE: u32 = 3;

/// Parts of a fingerprint, one bucket set each.
pub const PARTS: u32 = 4;

/// Fingerprint of `record` under `spec`, or `pin` when it is set.
///
/// A pin is a ready-made fingerprint: the record's text is not read. `None`
/// is [`fingerprint_record`]: version 1 over the near-duplicate fields; a
/// record with no feature has no fingerprint. `Some(0)` is a fingerprint.
#[must_use]
pub fn fingerprint_pinned(record: &Record, spec: &IndexSpec, pin: Option<u64>) -> Option<u64> {
    match pin {
        Some(fp) if !fault(131) => Some(fp),
        _ => fingerprint_record(record, spec),
    }
}

/// Part `part` of `fp`. Low 16 bits are part 0; a part above 3 is 0.
#[must_use]
pub fn segment(fp: u64, part: u32) -> u16 {
    if part >= PARTS {
        return 0;
    }
    let shift = if fault(133) { part * 15 } else { part * 16 };
    ((fp >> shift) & 0xffff) as u16
}

/// One fingerprint and the visible ids that have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FpClass {
    /// Shared fingerprint.
    pub fingerprint: u64,
    /// At least two ids, raw bytes ascending.
    pub ids: Vec<Vec<u8>>,
}

/// Two different fingerprints within `max_distance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NearPair {
    /// Lower fingerprint.
    pub a: u64,
    /// Higher fingerprint.
    pub b: u64,
    /// Hamming distance, `1..=max_distance`.
    pub distance: u32,
}

/// A complete answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NearDups {
    /// Classes, fingerprint ascending.
    pub classes: Vec<FpClass>,
    /// Pairs, `(a, b)` ascending.
    pub near: Vec<NearPair>,
}

impl NearDups {
    /// Classes plus pairs: what `limit` counts.
    #[must_use]
    pub fn len(&self) -> u64 {
        (self.classes.len() + self.near.len()) as u64
    }

    /// No class and no pair.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty() && self.near.is_empty()
    }
}

/// The whole answer, or that it has more than `limit` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Near {
    /// Every class and pair.
    Dups(NearDups),
    /// More than `limit` entries; no rows. `count` is greater than `limit`.
    Incomplete {
        /// Entries found before stopping.
        count: u64,
        /// The limit asked for.
        limit: u64,
    },
}

/// A store answer and how it was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearAnswer {
    /// The answer.
    pub near: Near,
    /// [`Path::Index`] for the stored index, [`Path::SnapshotIndex`] for an
    /// index built in memory, [`Path::BruteForce`] for a table without spec
    /// (no row has a fingerprint).
    pub path: Path,
}

/// How a caller's row is seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sight {
    /// Visible.
    Live,
    /// Masked version. Not visible, no fingerprint.
    Masked,
    /// Version named by an open `PurgeHeld`. Not visible, no fingerprint.
    Held,
}

/// One row of [`near_dups_mem`]. The id is `record.id`.
#[derive(Clone, Copy, Debug)]
pub struct DupInput<'a> {
    /// The record.
    pub record: &'a Record,
    /// Its visibility.
    pub sight: Sight,
    /// Ready-made fingerprint, see [`fingerprint_pinned`].
    pub pin: Option<u64>,
}

fn qerr(kind: ErrorKind, msg: String) -> Failure {
    Failure::Query(QueryError::new(kind, (0, 0), msg))
}

fn check_distance(max_distance: u32) -> Result<(), Failure> {
    if max_distance > INDEX_MAX_DISTANCE && !fault(138) {
        return Err(qerr(
            ErrorKind::Param,
            format!("max_distance {max_distance} is above {INDEX_MAX_DISTANCE}"),
        ));
    }
    Ok(())
}

fn unknown(table: &str) -> Failure {
    qerr(ErrorKind::UnknownTable, format!("no table {table:?}"))
}

fn in_range(range: &KeyRange<'_>, id: &[u8]) -> bool {
    let below_end = match range.end {
        Some(e) if fault(132) => id <= e,
        Some(e) => id < e,
        None => true,
    };
    range.start.is_none_or(|s| id >= s) && below_end
}

/// The lowest part `a` and `b` share.
fn first_shared(a: u64, b: u64) -> Option<u32> {
    (0..PARTS).find(|&p| !skipped(p) && segment(a, p) == segment(b, p))
}

fn skipped(part: u32) -> bool {
    fault(140 + part)
}

fn incomplete(count: usize, limit: u64, classes: Vec<FpClass>, near: Vec<NearPair>) -> Near {
    if fault(136) {
        let keep = usize::try_from(limit).unwrap_or(usize::MAX);
        let classes: Vec<FpClass> = classes.into_iter().take(keep).collect();
        let near = near.into_iter().take(keep.saturating_sub(classes.len())).collect();
        return Near::Dups(NearDups { classes, near });
    }
    Near::Incomplete { count: count as u64, limit }
}

/// Classes and pairs of `(fingerprint, id)` rows, ids unique.
fn pair_up(mut rows: Vec<(u64, Vec<u8>)>, max_distance: u32, limit: u64) -> Near {
    if fault(137) {
        rows.sort_by(|x, y| (x.0, x.1.len(), &x.1).cmp(&(y.0, y.1.len(), &y.1)));
    } else {
        rows.sort_unstable();
    }
    let mut fps: Vec<u64> = Vec::new();
    let mut classes: Vec<FpClass> = Vec::new();
    let mut it = rows.into_iter().peekable();
    while let Some((fp, id)) = it.next() {
        fps.push(fp);
        let mut ids = vec![id];
        while let Some((_, next)) = it.next_if(|r| r.0 == fp) {
            ids.push(next);
        }
        if ids.len() >= 2 {
            classes.push(FpClass { fingerprint: fp, ids });
        }
    }
    let over = |n: usize| (n as u64) > limit;
    if over(classes.len()) {
        return incomplete(classes.len(), limit, classes, Vec::new());
    }
    let reach = if fault(134) { max_distance + 1 } else { max_distance };
    let mut near: Vec<NearPair> = Vec::new();
    if reach > 0 && fps.len() > 1 {
        let mut keyed: Vec<(u16, u32)> = Vec::with_capacity(fps.len());
        for part in 0..PARTS {
            if skipped(part) {
                continue;
            }
            keyed.clear();
            keyed.extend(fps.iter().enumerate().map(|(k, &fp)| (segment(fp, part), k as u32)));
            keyed.sort_unstable();
            for run in keyed.chunk_by(|x, y| x.0 == y.0) {
                for (i, x) in run.iter().enumerate() {
                    for y in &run[i + 1..] {
                        // `fps` ascends and a run keeps index order, so a < b.
                        let (a, b) = (fps[x.1 as usize], fps[y.1 as usize]);
                        let d = distance(a, b);
                        if d > reach || first_shared(a, b) != Some(part) {
                            continue;
                        }
                        near.push(NearPair { a, b, distance: d });
                        if over(classes.len() + near.len()) {
                            return incomplete(classes.len() + near.len(), limit, classes, near);
                        }
                    }
                }
            }
        }
        near.sort_unstable_by_key(|p| (p.a, p.b));
    }
    Near::Dups(NearDups { classes, near })
}

/// Near duplicates of rows the caller holds (no store).
///
/// `rows` is the table, `None` when there is no table named `table`
/// ([`ErrorKind::UnknownTable`], `no table {table:?}`). Only [`Sight::Live`]
/// rows inside `range` get a fingerprint ([`fingerprint_pinned`]). Ids must
/// be unique.
pub fn near_dups_mem(
    table: &str,
    rows: Option<&[DupInput<'_>]>,
    spec: &IndexSpec,
    range: KeyRange<'_>,
    max_distance: u32,
    limit: u64,
) -> Result<Near, Failure> {
    check_distance(max_distance)?;
    let rows = rows.ok_or_else(|| unknown(table))?;
    let mut seen = Vec::new();
    for row in rows {
        let visible = match row.sight {
            Sight::Live => true,
            Sight::Held => fault(135),
            Sight::Masked => false,
        };
        let id = row.record.id.as_bytes();
        if !visible || !in_range(&range, id) {
            continue;
        }
        if let Some(fp) = fingerprint_pinned(row.record, spec, row.pin) {
            seen.push((fp, id.to_vec()));
        }
    }
    Ok(pair_up(seen, max_distance, limit))
}

/// Near duplicates of `table` at the head of `r`, with the authoritative
/// visibility ([`ReplayHolds`]).
///
/// Errors: `max_distance` above [`INDEX_MAX_DISTANCE`] is
/// [`ErrorKind::Param`]; a table with neither rows nor spec is
/// [`ErrorKind::UnknownTable`] (`no table {table:?}`, as a query); a spec
/// this build cannot run is [`ErrorKind::Unsupported`]. Store errors pass
/// through.
pub fn near_dups(
    r: &dyn BackendRead,
    ctx: &Context<'_>,
    table: &str,
    range: KeyRange<'_>,
    max_distance: u32,
    limit: u64,
) -> Result<NearAnswer, Failure> {
    near_dups_with(r, ctx, table, range, max_distance, limit, &ReplayHolds)
}

/// [`near_dups`] with another visibility provider (local owner and tests).
pub fn near_dups_with(
    r: &dyn BackendRead,
    ctx: &Context<'_>,
    table: &str,
    range: KeyRange<'_>,
    max_distance: u32,
    limit: u64,
    vis: &dyn Visibility,
) -> Result<NearAnswer, Failure> {
    check_distance(max_distance)?;
    let snap = exec::head_snapshot(r);
    let spec = ctx.specs.spec(r, &snap.db_root, table)?;
    let root = exec::table_root(r, &snap, table)?;
    if spec.is_none() && root.is_none() {
        return Err(unknown(table));
    }
    let Some(spec) = spec else {
        return Ok(NearAnswer { near: Near::Dups(NearDups::default()), path: Path::BruteForce });
    };
    spec.validate()?;
    if spec.normalize_version != NORMALIZE_VERSION || spec.simhash_version != SIMHASH_VERSION {
        return Err(qerr(
            ErrorKind::Unsupported,
            format!(
                "index spec wants normalization {} and SimHash {}; this build runs {NORMALIZE_VERSION} and {SIMHASH_VERSION}",
                spec.normalize_version, spec.simhash_version
            ),
        ));
    }
    let Some(root) = root else {
        return Ok(NearAnswer { near: Near::Dups(NearDups::default()), path: Path::Index });
    };
    let held = vis.held(r)?;
    let live_src = Live(r);
    let mem: KvMap;
    let map_src;
    let (src, manifest, path): (&dyn KvSrc, Option<Manifest>, Path) =
        match maint::coverage_in(r, ctx.specs, vis, Some(&held), table)? {
            Coverage::Covered(view) => (&live_src, view.manifest, Path::Index),
            Coverage::NotCovering(_) => {
                let none = BTreeSet::<Hash>::new();
                mem = maint::snapshot_table_kv(r, table, &spec, &root, if fault(135) { &none } else { &held })?;
                map_src = MapSrc(&mem);
                let m = map_src.get(Kv::IndexMeta, &manifest_key(table))?.map(|v| Manifest::decode(&v)).transpose()?;
                (&map_src, m, Path::SnapshotIndex)
            }
        };
    let mut seen = Vec::new();
    for info in manifest.map(|m| m.segs).unwrap_or_default() {
        let dead = if fault(139) { Bitmap::new() } else { load_dead(src, table, info.id)? };
        let live = live_rows(info.rows, &dead)?;
        if live.cardinality() == 0 {
            continue;
        }
        let mut seg = open_segment(src, table, info.id, &|kind, _| kind == 1 || kind == 4)?;
        let first = range.start.map_or(0, |s| seg.blocks_before(s).saturating_sub(1));
        let end = range.end.map_or(seg.block_count(), |e| seg.blocks_before(e));
        for b in first..end {
            let (start, stop) = (seg.block_start(b), seg.block_end(b));
            let hashes = seg.simhash_block(b)?.to_vec();
            let mut picked = Vec::new();
            for row in live.iter_from(start).take_while(|&row| row < stop) {
                if let Some(fp) = hashes.get((row - start) as usize).copied().flatten() {
                    picked.push(((row - start) as usize, fp));
                }
            }
            if picked.is_empty() {
                continue;
            }
            let ids = seg.block_ids(b)?;
            for (local, fp) in picked {
                let id = &ids[local];
                if in_range(&range, id) {
                    seen.push((fp, id.clone()));
                }
            }
        }
    }
    Ok(NearAnswer { near: pair_up(seen, max_distance, limit), path })
}
