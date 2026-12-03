// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Index maintenance inside transactions.
//!
//! Each table with an [`IndexSpec`] has a manifest, one base segment (id 0)
//! and zero or more fragments (ids from 1). Rows are segment-local; each
//! segment has its own dead bitmap; the locator maps `(table, id)` to the
//! one live row of that id and its version. A version that is masked or
//! held by the [`Visibility`] provider has no row: it is recorded as
//! hidden. Everything lives in [`Kv::Dict`] and [`Kv::IndexMeta`]; nothing
//! is an object and nothing is in the local state.
//!
//! # Keys of `IndexMeta` (first byte is the part, format 1)
//!
//! ```text
//! 0x01                                    stamp
//! 0x02 ‖ table                            manifest
//! 0x03 ‖ table ‖ 0 ‖ seg u32 BE           dead bitmap (absent = empty)
//! 0x04 ‖ table ‖ 0 ‖ seg u32 BE           column directory (`EncodedSegment::manifest`)
//! 0x05 ‖ table ‖ 0 ‖ seg u32 BE ‖ i u32 BE column blob i
//! 0x06 ‖ table ‖ 0 ‖ id                   locator: seg u32 BE ‖ row u32 BE ‖ version
//! 0x07 ‖ table ‖ 0 ‖ id                   hidden row: version
//! 0x08 ‖ hash                             held set as of the stamp
//! ```
//!
//! `Dict` keys are the segment dictionary keys of `super::encode_key`.
//!
//! # Publish
//!
//! [`finish`] is [`seal`] immediately followed by `commit`. `seal` writes a
//! stamp `(kind, t, d, head, held digest, provider id)`, where `(t, d)` is
//! the last `Publish` record the transaction saw when it started. A reader
//! uses the index only when all four coverage conditions hold
//! ([`coverage`]); otherwise it falls back to the brute-force path. When
//! the conditions did not hold at the start of a transaction, `seal`
//! rebuilds every table from the canonical trees instead of updating.
//!
//! # Scan and text columns
//!
//! Scan columns are the spec's scan fields in spec order, then, when the
//! spec declares a validity pair, `valid_from` and `valid_until`: absent or
//! null is `None`, a date is its day number, anything else is
//! [`INVALID_DATE`]. A text cell holds every normalized text of that field
//! (one per `str` value or `str` list element) as `u32 LE length ‖ UTF-8`;
//! [`text_cell_items`] splits it.

#[cfg(feature = "fault-injection")]
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use super::{
    Bitmap, Dict, EncodedSegment, FacetValue, LazySegment, Loc, MAX_SEGMENT_ROWS, ProjRow, Segment, TypeTag, consistent,
    corrupt, decode_key, decode_posting, encode_key, live_rows, unorder_i64,
};
use crate::ce::Value;
use crate::commit::{self, DbRoot};
use crate::diff;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::hashing::StoreNodes;
use crate::prolly;
use crate::query::exec::Visibility;
use crate::query::spec::{FieldType, IndexSpec, SpecSource};
use crate::query::{Key, field_keys, fingerprint_record, lit, ordered_value, text_columns};
use crate::record::{Masked, Record};
use crate::storage::{
    BackendConfig, BackendRead, BackendTxn, DerivedBuilder, EmitKv, KeyRange, Kv, ObjKind, Repr, ScanStep, StepId,
    StepKind, prefix_end,
};
#[cfg(feature = "admin")]
use crate::storage::{CommitReceipt, Durability, Head};

const FORMAT: u8 = 1;
const P_STAMP: u8 = 0x01;
const P_MANIFEST: u8 = 0x02;
const P_DEAD: u8 = 0x03;
const P_SEG: u8 = 0x04;
const P_BLOB: u8 = 0x05;
const P_LOC: u8 = 0x06;
const P_HIDDEN: u8 = 0x07;
const P_HELD: u8 = 0x08;
const DOMAIN_HELD: &[u8] = b"cretula/v1/index-held\0";

/// Scan cell of a validity field whose value is neither absent, null, nor
/// a date. No day number can be this value.
pub const INVALID_DATE: i64 = i64::MIN;

// ---------------------------------------------------------------- test hook

#[cfg(feature = "fault-injection")]
thread_local! {
    static FAULT: Cell<u32> = const { Cell::new(0) };
}

/// Test hook: turns on deliberate bug `n` (0: none) in this thread's index
/// maintenance so tests can show that they catch it. Exists only with the
/// `fault-injection` feature, which no release build enables.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub fn set_fault(n: u32) {
    FAULT.with(|f| f.set(n));
}

#[cfg(feature = "fault-injection")]
pub(crate) fn fault(n: u32) -> bool {
    FAULT.with(|f| f.get() == n)
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
pub(crate) fn fault(_n: u32) -> bool {
    false
}

// ---------------------------------------------------------------- configuration

/// Compaction thresholds for fragment merges and base rebuilds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Fragments are merged when a table has more than this many.
    pub max_fragments: usize,
    /// Lower bound of the base rebuild line.
    pub rebuild_min: u64,
    /// Percent of base rows in the base rebuild line.
    pub rebuild_percent: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_fragments: 16,
            rebuild_min: 4096,
            rebuild_percent: 5,
        }
    }
}

/// Where the index finds specs and visibility.
#[derive(Clone)]
pub struct IndexConfig {
    /// Index specs by data root and table.
    pub specs: Arc<dyn SpecSource + Send + Sync>,
    /// Versions held out of queries beyond masked ones.
    pub vis: Arc<dyn Visibility + Send + Sync>,
    /// A rebuild of more live rows than this writes `NotReady` instead.
    pub rebuild_max_rows: u64,
    /// Compaction thresholds.
    pub policy: Policy,
}

impl IndexConfig {
    /// A configuration with default limits.
    pub fn new(specs: Arc<dyn SpecSource + Send + Sync>, vis: Arc<dyn Visibility + Send + Sync>) -> Self {
        Self {
            specs,
            vis,
            rebuild_max_rows: u64::from(MAX_SEGMENT_ROWS),
            policy: Policy::default(),
        }
    }
}

// ---------------------------------------------------------------- keys and values

fn tkey(p: u8, table: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(table.len() + 2);
    k.push(p);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k
}

fn seg_key(p: u8, table: &str, seg: u32) -> Vec<u8> {
    let mut k = tkey(p, table);
    k.extend_from_slice(&seg.to_be_bytes());
    k
}

fn blob_key(table: &str, seg: u32, i: u32) -> Vec<u8> {
    let mut k = seg_key(P_BLOB, table, seg);
    k.extend_from_slice(&i.to_be_bytes());
    k
}

fn id_key(p: u8, table: &str, id: &[u8]) -> Vec<u8> {
    let mut k = tkey(p, table);
    k.extend_from_slice(id);
    k
}

pub(crate) fn manifest_key(table: &str) -> Vec<u8> {
    let mut k = vec![P_MANIFEST];
    k.extend_from_slice(table.as_bytes());
    k
}

pub(crate) fn dict_prefix(table: &str, seg: Option<u32>) -> Vec<u8> {
    let mut k = table.as_bytes().to_vec();
    k.push(0);
    if let Some(s) = seg {
        k.extend_from_slice(&s.to_be_bytes());
    }
    k
}

struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if self.0.len() < n {
            return Err(corrupt("index value is short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?.first().copied().unwrap_or_default())
    }

    fn u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut b = [0u8; 32];
        b.copy_from_slice(self.take(32)?);
        Ok(Hash(b))
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(corrupt("index value has trailing bytes")) }
    }
}

/// One segment of a manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegInfo {
    /// Segment id: 0 is the base, fragments count up from 1.
    pub id: u32,
    /// Rows written into the segment.
    pub rows: u32,
    /// Rows marked dead.
    pub dead: u32,
}

/// The manifest of one table's index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// `spec_hash` the segments were projected with.
    pub spec_hash: Hash,
    /// Table root the index is current for.
    pub root: Hash,
    /// Next fragment id.
    pub next_seg: u32,
    /// Rows of the table whose version is masked or held.
    pub hidden: u64,
    /// Segments, ids ascending.
    pub segs: Vec<SegInfo>,
}

impl Manifest {
    /// Value bytes: format, spec hash, root, next segment (u32 LE), hidden
    /// (u64 LE), segment count (u32 LE), then `(id, rows, dead)` as u32 LE.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        out.extend_from_slice(&self.spec_hash.0);
        out.extend_from_slice(&self.root.0);
        out.extend_from_slice(&self.next_seg.to_le_bytes());
        out.extend_from_slice(&self.hidden.to_le_bytes());
        out.extend_from_slice(&(self.segs.len() as u32).to_le_bytes());
        for s in &self.segs {
            out.extend_from_slice(&s.id.to_le_bytes());
            out.extend_from_slice(&s.rows.to_le_bytes());
            out.extend_from_slice(&s.dead.to_le_bytes());
        }
        out
    }

    /// Inverse of [`Manifest::encode`], with the segment list checked.
    pub fn decode(b: &[u8]) -> Result<Manifest> {
        let mut r = Rd(b);
        if r.u8()? != FORMAT {
            return Err(corrupt("index manifest format"));
        }
        let spec_hash = r.hash()?;
        let root = r.hash()?;
        let next_seg = r.u32()?;
        let hidden = r.u64()?;
        let n = r.u32()?;
        let mut segs = Vec::new();
        for _ in 0..n {
            let s = SegInfo {
                id: r.u32()?,
                rows: r.u32()?,
                dead: r.u32()?,
            };
            if s.rows == 0 || s.rows > MAX_SEGMENT_ROWS || s.dead > s.rows || (s.id != 0 && s.id >= next_seg) {
                return Err(corrupt("index manifest segment"));
            }
            if segs.last().is_some_and(|p: &SegInfo| p.id >= s.id) {
                return Err(corrupt("index manifest segment order"));
            }
            segs.push(s);
        }
        r.end()?;
        if next_seg == 0 {
            return Err(corrupt("index manifest next segment"));
        }
        Ok(Manifest {
            spec_hash,
            root,
            next_seg,
            hidden,
            segs,
        })
    }

    /// Fragments (segments other than the base).
    #[must_use]
    pub fn fragments(&self) -> usize {
        self.segs.iter().filter(|s| s.id != 0).count()
    }
}

/// Kind of the publish stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampKind {
    /// Written by [`seal`] in a published transaction.
    Sealed,
    /// Written by the derived-table builder.
    Rebuilt,
    /// The index is not usable.
    NotReady,
}

/// The publish stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Kind.
    pub kind: StampKind,
    /// Transaction of the last `Publish` record seen (0: none).
    pub txn: u64,
    /// Digest of that record (zero: none).
    pub digest: Hash,
    /// Head commit the index is current for.
    pub head: Hash,
    /// Digest of the held set and the provider id.
    pub held: Hash,
    /// Visibility provider id.
    pub vis: String,
}

impl Stamp {
    fn encode(&self) -> Vec<u8> {
        let kind = match self.kind {
            StampKind::Sealed => 1u8,
            StampKind::Rebuilt => 2,
            StampKind::NotReady => 3,
        };
        let mut out = vec![FORMAT, kind];
        out.extend_from_slice(&self.txn.to_le_bytes());
        out.extend_from_slice(&self.digest.0);
        out.extend_from_slice(&self.head.0);
        out.extend_from_slice(&self.held.0);
        out.extend_from_slice(&(self.vis.len() as u32).to_le_bytes());
        out.extend_from_slice(self.vis.as_bytes());
        out
    }

    fn decode(b: &[u8]) -> Result<Stamp> {
        let mut r = Rd(b);
        if r.u8()? != FORMAT {
            return Err(corrupt("index stamp format"));
        }
        let kind = match r.u8()? {
            1 => StampKind::Sealed,
            2 => StampKind::Rebuilt,
            3 => StampKind::NotReady,
            _ => return Err(corrupt("index stamp kind")),
        };
        let txn = r.u64()?;
        let digest = r.hash()?;
        let head = r.hash()?;
        let held = r.hash()?;
        let n = r.u32()? as usize;
        let vis = String::from_utf8(r.take(n)?.to_vec()).map_err(|_| corrupt("index stamp provider"))?;
        r.end()?;
        Ok(Stamp {
            kind,
            txn,
            digest,
            head,
            held,
            vis,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocVal {
    seg: u32,
    row: u32,
    version: Hash,
}

fn encode_loc(seg: u32, row: u32, version: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&seg.to_be_bytes());
    out.extend_from_slice(&row.to_be_bytes());
    out.extend_from_slice(&version.0);
    out
}

fn decode_loc(b: &[u8]) -> Result<LocVal> {
    if b.len() != 40 {
        return Err(corrupt("index locator"));
    }
    let mut s = [0u8; 4];
    s.copy_from_slice(b.get(..4).unwrap_or_default());
    let mut r = [0u8; 4];
    r.copy_from_slice(b.get(4..8).unwrap_or_default());
    let mut h = [0u8; 32];
    h.copy_from_slice(b.get(8..).unwrap_or_default());
    Ok(LocVal {
        seg: u32::from_be_bytes(s),
        row: u32::from_be_bytes(r),
        version: Hash(h),
    })
}

fn decode_hash(b: &[u8]) -> Result<Hash> {
    let a: [u8; 32] = b.try_into().map_err(|_| corrupt("index hash value"))?;
    Ok(Hash(a))
}

/// Digest of a held set under provider `vis`.
#[must_use]
pub fn held_digest(vis: &str, held: &BTreeSet<Hash>) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN_HELD);
    h.update(&(vis.len() as u64).to_le_bytes());
    h.update(vis.as_bytes());
    for x in held {
        h.update(&x.0);
    }
    Hash(h.finalize())
}

// ---------------------------------------------------------------- reading and writing key-value pairs

pub(crate) type Visit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;

/// A key-value image of the two index tables, keyed by `(table, key)`.
pub type KvMap = BTreeMap<(Kv, Vec<u8>), Vec<u8>>;

pub(crate) trait KvSrc {
    fn get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn scan(&self, space: Kv, prefix: &[u8], f: &mut Visit<'_>) -> Result<()>;
}

pub(crate) struct Live<'a>(pub(crate) &'a dyn BackendRead);

impl KvSrc for Live<'_> {
    fn get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.0.kv_get(space, key)
    }

    fn scan(&self, space: Kv, prefix: &[u8], f: &mut Visit<'_>) -> Result<()> {
        let end = prefix_end(prefix);
        let start = (!prefix.is_empty()).then_some(prefix);
        let mut err = None;
        self.0.kv_scan(space, KeyRange::new(start, end.as_deref()), &mut |k, v| match f(k, v) {
            Ok(true) => ScanStep::Continue,
            Ok(false) => ScanStep::Stop,
            Err(e) => {
                err = Some(e);
                ScanStep::Stop
            }
        })?;
        err.map_or(Ok(()), Err)
    }
}

pub(crate) struct MapSrc<'a>(pub(crate) &'a KvMap);

impl KvSrc for MapSrc<'_> {
    fn get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.0.get(&(space, key.to_vec())).cloned())
    }

    fn scan(&self, space: Kv, prefix: &[u8], f: &mut Visit<'_>) -> Result<()> {
        for ((s, k), v) in self.0.range((space, prefix.to_vec())..) {
            if *s != space || !k.starts_with(prefix) {
                break;
            }
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }
}

fn keys_with(src: &dyn KvSrc, space: Kv, prefix: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    src.scan(space, prefix, &mut |k, _| {
        out.push(k.to_vec());
        Ok(true)
    })?;
    Ok(out)
}

trait Sink {
    fn put(&mut self, space: Kv, k: &[u8], v: &[u8]) -> Result<()>;
}

struct TxnSink<'a, 'b>(&'a mut (dyn BackendTxn + 'b));

impl Sink for TxnSink<'_, '_> {
    fn put(&mut self, space: Kv, k: &[u8], v: &[u8]) -> Result<()> {
        self.0.kv_put(space, k, v)
    }
}

struct EmitSink<'a, 'b>(&'a mut EmitKv<'b>);

impl Sink for EmitSink<'_, '_> {
    fn put(&mut self, space: Kv, k: &[u8], v: &[u8]) -> Result<()> {
        (self.0)(space, k, v)
    }
}

struct MapSink<'a>(&'a mut KvMap);

impl Sink for MapSink<'_> {
    fn put(&mut self, space: Kv, k: &[u8], v: &[u8]) -> Result<()> {
        self.0.insert((space, k.to_vec()), v.to_vec());
        Ok(())
    }
}

fn rd<'a>(t: &'a (dyn BackendTxn + 'a)) -> &'a dyn BackendRead {
    t
}

fn del_prefix(txn: &mut dyn BackendTxn, space: Kv, prefix: &[u8]) -> Result<()> {
    for k in keys_with(&Live(rd(txn)), space, prefix)? {
        txn.kv_del(space, &k)?;
    }
    Ok(())
}

fn read_manifests(src: &dyn KvSrc) -> Result<BTreeMap<String, Manifest>> {
    let mut out = BTreeMap::new();
    src.scan(Kv::IndexMeta, &[P_MANIFEST], &mut |k, v| {
        let name = std::str::from_utf8(k.get(1..).unwrap_or_default()).map_err(|_| corrupt("index manifest key"))?;
        out.insert(name.to_owned(), Manifest::decode(v)?);
        Ok(true)
    })?;
    Ok(out)
}

fn read_stamp(src: &dyn KvSrc) -> Result<Option<Stamp>> {
    src.get(Kv::IndexMeta, &[P_STAMP])?.map(|v| Stamp::decode(&v)).transpose()
}

fn read_held_keys(src: &dyn KvSrc) -> Result<BTreeSet<Hash>> {
    let mut out = BTreeSet::new();
    src.scan(Kv::IndexMeta, &[P_HELD], &mut |k, v| {
        if !v.is_empty() {
            return Err(corrupt("index held value"));
        }
        out.insert(decode_hash(k.get(1..).unwrap_or_default())?);
        Ok(true)
    })?;
    Ok(out)
}

// ---------------------------------------------------------------- projection

/// Scan columns of `spec`: its scan fields, then the validity pair.
#[must_use]
pub fn scan_width(spec: &IndexSpec) -> usize {
    spec.scans.len() + if spec.valid.is_some() { 2 } else { 0 }
}

fn text_cell(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in items {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// The normalized texts of one text cell, in element order.
pub fn text_cell_items(cell: &[u8]) -> Result<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = cell;
    while !rest.is_empty() {
        let (len, tail) = rest.split_at_checked(4).ok_or(corrupt("text cell"))?;
        let mut b = [0u8; 4];
        b.copy_from_slice(len);
        let n = u32::from_le_bytes(b) as usize;
        let (s, tail) = tail.split_at_checked(n).ok_or(corrupt("text cell"))?;
        out.push(std::str::from_utf8(s).map_err(|_| corrupt("text cell"))?);
        rest = tail;
    }
    Ok(out)
}

fn facet_value(k: Key) -> Option<FacetValue> {
    Some(match k {
        Key::Str(s) => FacetValue::Str(s),
        Key::Ref(s) => FacetValue::Ref(s),
        Key::Int(n) => FacetValue::Int(n),
        Key::Bool(b) => FacetValue::Bool(b),
        Key::Date(d) => FacetValue::Date(d),
        Key::Num(_) => return None,
    })
}

fn facet_from(tag: TypeTag, canon: &[u8]) -> Result<FacetValue> {
    let text = || String::from_utf8(canon.to_vec()).map_err(|_| corrupt("dict value"));
    Ok(match tag {
        TypeTag::Str => FacetValue::Str(text()?),
        TypeTag::Ref => FacetValue::Ref(text()?),
        TypeTag::Int => FacetValue::Int(unorder_i64(canon).ok_or(corrupt("dict value"))?),
        TypeTag::Date => FacetValue::Date(unorder_i64(canon).ok_or(corrupt("dict value"))?),
        TypeTag::Bool => match canon {
            [0] => FacetValue::Bool(false),
            [1] => FacetValue::Bool(true),
            _ => return Err(corrupt("dict value")),
        },
    })
}

/// Facets of one projected row: `(facet, value)`.
pub type RowFacets = Vec<(String, FacetValue)>;

/// The projection of a visible record under `spec`: a pure function of the
/// record and the spec.
#[must_use]
pub fn project(rec: &Record, spec: &IndexSpec) -> (ProjRow, RowFacets) {
    let mut scans = Vec::with_capacity(scan_width(spec));
    for f in &spec.scans {
        let ty = spec.declared(f).unwrap_or(FieldType::Int);
        scans.push(ordered_value(ty, rec.field(f)));
    }
    if let Some((a, b)) = &spec.valid {
        for f in [a, b] {
            scans.push(match rec.field(f) {
                None | Some(Value::Null) => None,
                Some(Value::Str(s)) => Some(lit::parse_date(s).unwrap_or(INVALID_DATE)),
                Some(_) => Some(INVALID_DATE),
            });
        }
    }
    let texts = spec
        .texts
        .iter()
        .map(|f| text_cell(&text_columns(rec, std::slice::from_ref(f))))
        .collect();
    let simhash = fingerprint_record(rec, spec);
    let mut facets = Vec::new();
    for f in &spec.facets {
        if let Some(v) = rec.field(f) {
            for k in field_keys(spec.declared(f), v) {
                if let Some(fv) = facet_value(k) {
                    facets.push((f.clone(), fv));
                }
            }
        }
    }
    let row = ProjRow {
        id: rec.id.as_bytes().to_vec(),
        scans,
        texts,
        simhash,
    };
    (row, facets)
}

struct Entry {
    row: ProjRow,
    facets: RowFacets,
    version: Hash,
}

enum Version {
    Live(Box<Record>),
    Hidden,
}

fn read_version(r: &dyn BackendRead, table: &str, id: &[u8], h: &Hash, held: &BTreeSet<Hash>) -> Result<Version> {
    let obj = r.object(h)?.ok_or(corrupt("record of a table tree is missing"))?;
    if obj.kind != ObjKind::RECORD {
        return Err(corrupt("table tree leaf is not a record"));
    }
    if obj.repr == Repr::Masked || held.contains(h) {
        return Ok(Version::Hidden);
    }
    let rec = Record::decode(&obj.bytes)?;
    if rec.table != table || rec.id.as_bytes() != id {
        return Err(corrupt("record is not under its table and id"));
    }
    Ok(Version::Live(Box::new(rec)))
}

pub(crate) fn head_db(r: &dyn BackendRead) -> Result<(Hash, DbRoot)> {
    let h = r.head();
    if h.commit == Hash::ZERO {
        return Ok((Hash::ZERO, DbRoot::default()));
    }
    Ok((h.db_root, commit::read_db(r, &h.db_root)?))
}

fn leaves(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(Vec<u8>, Hash)>> {
    let mut out = Vec::new();
    prolly::scan(&StoreNodes(r), root, None, &mut |k, h| {
        out.push((k.to_vec(), *h));
        ControlFlow::Continue(())
    })?;
    Ok(out)
}

/// A table projected from its canonical tree.
struct Built {
    entries: Vec<Entry>,
    hidden: Vec<(Vec<u8>, Hash)>,
}

fn canonical_table(r: &dyn BackendRead, table: &str, spec: &IndexSpec, root: &Hash, held: &BTreeSet<Hash>) -> Result<Built> {
    let mut out = Built {
        entries: Vec::new(),
        hidden: Vec::new(),
    };
    for (id, h) in leaves(r, root)? {
        match read_version(r, table, &id, &h, held)? {
            Version::Live(rec) => {
                let (row, facets) = project(&rec, spec);
                out.entries.push(Entry { row, facets, version: h });
            }
            Version::Hidden => out.hidden.push((id, h)),
        }
    }
    Ok(out)
}

fn build_segment(entries: &[Entry], n_scan: usize, n_text: usize) -> Result<(Segment, Dict)> {
    let rows: Vec<ProjRow> = entries.iter().map(|e| e.row.clone()).collect();
    let seg = Segment::build(&rows, n_scan, n_text)?;
    type Group = (FacetValue, Vec<u32>);
    let mut groups: BTreeMap<(String, u8, Vec<u8>), Group> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        for (f, v) in &e.facets {
            let (tag, canon) = v.canonical();
            groups
                .entry((f.clone(), tag.as_u8(), canon))
                .or_insert_with(|| (v.clone(), Vec::new()))
                .1
                .push(i as u32);
        }
    }
    let mut dict = Dict::new();
    for ((f, _, _), (v, rows)) in groups {
        dict.add(&f, &v, &rows)?;
    }
    Ok((seg, dict))
}

fn write_segment(sink: &mut dyn Sink, table: &str, seg_id: u32, entries: &[Entry], n_scan: usize, n_text: usize) -> Result<()> {
    let (seg, dict) = build_segment(entries, n_scan, n_text)?;
    let enc = seg.encode()?;
    sink.put(Kv::IndexMeta, &seg_key(P_SEG, table, seg_id), &enc.manifest)?;
    for (i, b) in enc.blobs.iter().enumerate() {
        sink.put(Kv::IndexMeta, &blob_key(table, seg_id, i as u32), b)?;
    }
    for (k, v) in dict.storage_pairs(table, seg_id)? {
        sink.put(Kv::Dict, &k, &v)?;
    }
    for (row, e) in entries.iter().enumerate() {
        sink.put(Kv::IndexMeta, &id_key(P_LOC, table, &e.row.id), &encode_loc(seg_id, row as u32, &e.version))?;
    }
    Ok(())
}

fn emit_table(sink: &mut dyn Sink, table: &str, spec: &IndexSpec, root: &Hash, built: &Built) -> Result<()> {
    let mut m = Manifest {
        spec_hash: spec.hash()?,
        root: *root,
        next_seg: 1,
        hidden: built.hidden.len() as u64,
        segs: Vec::new(),
    };
    if !built.entries.is_empty() {
        write_segment(sink, table, 0, &built.entries, scan_width(spec), spec.texts.len())?;
        m.segs.push(SegInfo {
            id: 0,
            rows: built.entries.len() as u32,
            dead: 0,
        });
    }
    for (id, h) in &built.hidden {
        sink.put(Kv::IndexMeta, &id_key(P_HIDDEN, table, id), &h.0)?;
    }
    sink.put(Kv::IndexMeta, &manifest_key(table), &m.encode())
}

fn drop_table(txn: &mut dyn BackendTxn, table: &str) -> Result<()> {
    for p in [P_DEAD, P_SEG, P_BLOB, P_LOC, P_HIDDEN] {
        del_prefix(txn, Kv::IndexMeta, &tkey(p, table))?;
    }
    txn.kv_del(Kv::IndexMeta, &manifest_key(table))?;
    del_prefix(txn, Kv::Dict, &dict_prefix(table, None))
}

fn delete_segment(txn: &mut dyn BackendTxn, table: &str, seg: u32) -> Result<()> {
    txn.kv_del(Kv::IndexMeta, &seg_key(P_SEG, table, seg))?;
    txn.kv_del(Kv::IndexMeta, &seg_key(P_DEAD, table, seg))?;
    del_prefix(txn, Kv::IndexMeta, &seg_key(P_BLOB, table, seg))?;
    del_prefix(txn, Kv::Dict, &dict_prefix(table, Some(seg)))
}

// ---------------------------------------------------------------- segment readers

pub(crate) fn load_segment(src: &dyn KvSrc, table: &str, seg: u32) -> Result<Segment> {
    let manifest = src.get(Kv::IndexMeta, &seg_key(P_SEG, table, seg))?.ok_or(corrupt("index segment is missing"))?;
    let prefix = seg_key(P_BLOB, table, seg);
    let mut blobs = Vec::new();
    src.scan(Kv::IndexMeta, &prefix, &mut |k, v| {
        let mut b = [0u8; 4];
        b.copy_from_slice(k.get(prefix.len()..).filter(|t| t.len() == 4).ok_or(corrupt("index blob key"))?);
        if u32::from_be_bytes(b) as usize != blobs.len() {
            return Err(corrupt("index blob numbering"));
        }
        blobs.push(v.to_vec());
        Ok(true)
    })?;
    Segment::decode(&EncodedSegment { manifest, blobs })
}

/// The query reader of a segment: [`load_segment`]'s key checks, then the
/// directory and blob headers; payloads decode on demand so a list output
/// decodes only the blocks it reads.
pub(crate) fn open_segment(src: &dyn KvSrc, table: &str, seg: u32, keep: &dyn Fn(u8, u16) -> bool) -> Result<LazySegment> {
    let manifest = src.get(Kv::IndexMeta, &seg_key(P_SEG, table, seg))?.ok_or(corrupt("index segment is missing"))?;
    let mut lazy = LazySegment::open(&manifest);
    let prefix = seg_key(P_BLOB, table, seg);
    let mut n = 0usize;
    src.scan(Kv::IndexMeta, &prefix, &mut |k, v| {
        let mut b = [0u8; 4];
        b.copy_from_slice(k.get(prefix.len()..).filter(|t| t.len() == 4).ok_or(corrupt("index blob key"))?);
        if u32::from_be_bytes(b) as usize != n {
            return Err(corrupt("index blob numbering"));
        }
        n += 1;
        if let Ok(l) = lazy.as_mut() {
            l.push_blob(v, keep)?;
        }
        Ok(true)
    })?;
    let lazy = lazy?;
    lazy.finish()?;
    Ok(lazy)
}

pub(crate) fn load_dead(src: &dyn KvSrc, table: &str, seg: u32) -> Result<Bitmap> {
    match src.get(Kv::IndexMeta, &seg_key(P_DEAD, table, seg))? {
        Some(v) => Bitmap::decode(&v),
        None => Ok(Bitmap::new()),
    }
}

/// One posting of a segment dictionary: facet, tag, canonical value, rows.
type Posted = (String, TypeTag, Vec<u8>, Bitmap);

fn load_dict(src: &dyn KvSrc, table: &str, seg: u32) -> Result<Vec<Posted>> {
    let mut out = Vec::new();
    src.scan(Kv::Dict, &dict_prefix(table, Some(seg)), &mut |k, v| {
        let dk = decode_key(k)?;
        if dk.table != table || dk.segment != seg {
            return Err(corrupt("dict key segment"));
        }
        let p = decode_posting(v)?;
        consistent(&dk.tail, &p)?;
        let canon = match p.value {
            Some(full) => full,
            None => dk.tail.get(1..).unwrap_or_default().to_vec(),
        };
        out.push((dk.facet, dk.tag, canon, p.bitmap));
        Ok(true)
    })?;
    Ok(out)
}

fn proj_row(seg: &Segment, row: u32) -> Result<ProjRow> {
    let mut scans = Vec::with_capacity(seg.scan_width());
    for c in 0..seg.scan_width() {
        scans.push(seg.scan(c, row)?);
    }
    let mut texts = Vec::with_capacity(seg.text_width());
    for c in 0..seg.text_width() {
        texts.push(seg.text(c, row)?.to_vec());
    }
    Ok(ProjRow {
        id: seg.id(row)?.to_vec(),
        scans,
        texts,
        simhash: seg.simhash(row)?,
    })
}

// ---------------------------------------------------------------- the publish log

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct Pub {
    txn: u64,
    digest: Hash,
    head: Hash,
}

fn publishes(r: &dyn BackendRead, from: u64) -> Result<Vec<Pub>> {
    let mut out = Vec::new();
    r.log_scan(StepId { txn: from, index: 0 }, &mut |rec| {
        if rec.kind == StepKind::Publish {
            out.push(Pub {
                txn: rec.id.txn,
                digest: rec.digest,
                head: rec.head.commit,
            });
        }
        ScanStep::Continue
    })?;
    Ok(out)
}

/// Why the index cannot answer for a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// No stamp (never sealed or built).
    NoStamp,
    /// The stamp or a manifest is of another format, or does not decode.
    Format,
    /// The stamp says `NotReady`.
    NotReady,
    /// Condition 3: a transaction published without sealing.
    Log,
    /// Condition 2: the stamp is for another head.
    Head,
    /// Condition 4: the held set or its provider changed.
    Held,
    /// Condition 1: the table has no spec, or its spec changed.
    Spec,
    /// Condition 2: the manifest is for another table root.
    Root,
    /// The table has rows but no manifest.
    Missing,
}

/// The last publish record and whether the stamp covers it (conditions 1
/// and 3, the stamp head, and the stored held set).
struct Start {
    last: Pub,
    stamp: std::result::Result<Stamp, Reason>,
}

fn start_state(r: &dyn BackendRead, vis_id: &str) -> Result<Start> {
    let src = Live(r);
    let stamp = match read_stamp(&src) {
        Ok(s) => s,
        Err(_) => {
            let pubs = publishes(r, 0)?;
            return Ok(Start {
                last: pubs.last().copied().unwrap_or_default(),
                stamp: Err(Reason::Format),
            });
        }
    };
    let from = stamp.as_ref().map_or(0, |s| s.txn);
    let mut pubs = publishes(r, from)?;
    let scanned_from_zero = from == 0;
    if pubs.is_empty() && from != 0 {
        pubs = publishes(r, 0)?;
    }
    let last = pubs.last().copied().unwrap_or_default();
    let Some(stamp) = stamp else {
        return Ok(Start {
            last,
            stamp: Err(Reason::NoStamp),
        });
    };
    let none_before = stamp.txn == 0 && stamp.digest == Hash::ZERO;
    let first_is = |p: &[Pub]| p.first().is_some_and(|f| f.txn == stamp.txn && f.digest == stamp.digest);
    let log_ok = match stamp.kind {
        StampKind::NotReady => {
            return Ok(Start {
                last,
                stamp: Err(Reason::NotReady),
            });
        }
        StampKind::Sealed if none_before => scanned_from_zero && pubs.len() == 1,
        StampKind::Sealed => first_is(&pubs) && pubs.len() == 2,
        StampKind::Rebuilt if none_before => scanned_from_zero && pubs.is_empty(),
        StampKind::Rebuilt => first_is(&pubs) && pubs.len() == 1,
    };
    let reason = if !log_ok && !fault(3) {
        Some(Reason::Log)
    } else if stamp.head != last.head {
        Some(Reason::Head)
    } else if stamp.vis != vis_id || held_digest(&stamp.vis, &read_held_keys(&src).unwrap_or_default()) != stamp.held {
        Some(Reason::Held)
    } else {
        None
    };
    Ok(Start {
        last,
        stamp: match reason {
            Some(r) => Err(r),
            None => Ok(stamp),
        },
    })
}

// ---------------------------------------------------------------- seal and finish

/// What a [`seal`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SealReport {
    /// Coverage held at transaction start, so the index was updated.
    pub incremental: bool,
    /// Tables rebuilt from their canonical trees.
    pub rebuilt_tables: u32,
    /// `NotReady` was written.
    pub not_ready: bool,
    /// Rows written into new fragments.
    pub rows_added: u64,
    /// Rows marked dead.
    pub rows_killed: u64,
    /// Table indexes dropped (table gone or spec gone).
    pub dropped_tables: u32,
}

enum Target {
    Absent,
    Live(Hash, Box<Record>),
    Hidden(Hash),
}

struct Work {
    spec: IndexSpec,
    manifest: Manifest,
    root: Hash,
    ids: BTreeSet<Vec<u8>>,
}

raw_pub! {
/// Brings the index up to date with everything `txn` has done so far and
/// writes the stamp. Call it last, right before `commit` ([`finish`]).
/// Public with `raw` only.
pub fn seal(txn: &mut dyn BackendTxn, cfg: &IndexConfig) -> Result<SealReport> {
    let mut rep = SealReport::default();
    let start = start_state(rd(txn), cfg.vis.id())?;
    let held = cfg.vis.held(rd(txn))?;
    let (db_root, db) = head_db(rd(txn))?;
    if start.stamp.is_ok() {
        rep.incremental = true;
        incremental(txn, cfg, &db_root, &db, &held, &mut rep)?;
    } else if !full_rebuild(txn, cfg, &db_root, &db, &held, &mut rep)? {
        rep.not_ready = true;
    }
    let stamp = Stamp {
        kind: if rep.not_ready { StampKind::NotReady } else { StampKind::Sealed },
        txn: start.last.txn,
        digest: start.last.digest,
        head: txn.head().commit,
        held: held_digest(cfg.vis.id(), &held),
        vis: cfg.vis.id().to_owned(),
    };
    txn.kv_put(Kv::IndexMeta, &[P_STAMP], &stamp.encode())?;
    Ok(rep)
}
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`seal`], then `commit` with nothing in between: the one publish point
/// of index-aware writers. A `head` other than the transaction's head is
/// stepped to first, as `commit` would. Not in an `agent` build; public
/// with `admin` and `raw`.
pub fn finish(mut txn: Box<dyn BackendTxn + '_>, head: Head, d: Durability, cfg: &IndexConfig) -> Result<CommitReceipt> {
    if !head.same_commit(&txn.head()) {
        txn.step(head)?;
    }
    seal(&mut *txn, cfg)?;
    let h = txn.head();
    txn.commit(h, d)
}
}

fn incremental(
    txn: &mut dyn BackendTxn,
    cfg: &IndexConfig,
    db_root: &Hash,
    db: &DbRoot,
    held: &BTreeSet<Hash>,
    rep: &mut SealReport,
) -> Result<()> {
    let old_held = read_held_keys(&Live(rd(txn)))?;
    let manifests = read_manifests(&Live(rd(txn)))?;
    let mut tables: BTreeSet<String> = manifests.keys().cloned().collect();
    tables.extend(db.tables.iter().map(|(n, _)| n.clone()));
    let empty = prolly::empty_root();
    let mut work: BTreeMap<String, Work> = BTreeMap::new();
    for table in tables {
        let root = db.get(&table).unwrap_or(empty);
        let spec = cfg.specs.spec(rd(txn), db_root, &table)?;
        let m = manifests.get(&table);
        let Some(spec) = spec else {
            if m.is_some() {
                drop_table(txn, &table)?;
                rep.dropped_tables += 1;
            }
            continue;
        };
        let sh = spec.hash()?;
        match m {
            Some(m) if m.spec_hash == sh => {
                if root == empty {
                    drop_table(txn, &table)?;
                    rep.dropped_tables += 1;
                    continue;
                }
                let mut ids = BTreeSet::new();
                if m.root != root {
                    for d in diff::diff_tree(&StoreNodes(rd(txn)), &m.root, &root)? {
                        ids.insert(d.key);
                    }
                }
                work.insert(
                    table,
                    Work {
                        spec,
                        manifest: m.clone(),
                        root,
                        ids,
                    },
                );
            }
            _ => {
                if m.is_some() {
                    drop_table(txn, &table)?;
                }
                if root != empty {
                    let built = canonical_table(rd(txn), &table, &spec, &root, held)?;
                    emit_table(&mut TxnSink(&mut *txn), &table, &spec, &root, &built)?;
                }
                rep.rebuilt_tables += 1;
            }
        }
    }
    let mut touched: Vec<Hash> = if fault(2) { Vec::new() } else { txn.masked() };
    if !fault(4) {
        touched.extend(old_held.symmetric_difference(held).copied());
    }
    for h in touched {
        let Some(obj) = txn.object(&h)? else { continue };
        if obj.kind != ObjKind::RECORD {
            continue;
        }
        let (table, id) = match obj.repr {
            Repr::Masked => {
                let m = Masked::decode(&obj.bytes)?;
                (m.table, m.id)
            }
            Repr::Full => {
                let r = Record::decode(&obj.bytes)?;
                (r.table, r.id)
            }
        };
        if let Some(w) = work.get_mut(&table) {
            w.ids.insert(id.into_bytes());
        }
    }
    for (table, w) in work {
        if w.ids.is_empty() && w.manifest.root == w.root {
            continue;
        }
        apply(txn, &table, w, held, rep)?;
    }
    for h in old_held.difference(held) {
        let mut k = vec![P_HELD];
        k.extend_from_slice(&h.0);
        txn.kv_del(Kv::IndexMeta, &k)?;
    }
    for h in held.difference(&old_held) {
        let mut k = vec![P_HELD];
        k.extend_from_slice(&h.0);
        txn.kv_put(Kv::IndexMeta, &k, &[])?;
    }
    Ok(())
}

fn apply(txn: &mut dyn BackendTxn, table: &str, w: Work, held: &BTreeSet<Hash>, rep: &mut SealReport) -> Result<()> {
    let Work {
        spec,
        manifest: mut m,
        root,
        ids,
    } = w;
    let mut kills: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut fresh: Vec<Entry> = Vec::new();
    for id in &ids {
        let cur = prolly::get(&StoreNodes(rd(txn)), &root, id)?;
        let lk = id_key(P_LOC, table, id);
        let hk = id_key(P_HIDDEN, table, id);
        let loc = txn.kv_get(Kv::IndexMeta, &lk)?.map(|v| decode_loc(&v)).transpose()?;
        let hid = txn.kv_get(Kv::IndexMeta, &hk)?.map(|v| decode_hash(&v)).transpose()?;
        let target = match cur {
            None => Target::Absent,
            Some(h) => match read_version(rd(txn), table, id, &h, held)? {
                Version::Live(rec) => Target::Live(h, rec),
                Version::Hidden => Target::Hidden(h),
            },
        };
        let unchanged = match (&target, loc, hid) {
            (Target::Live(h, _), Some(l), None) => l.version == *h,
            (Target::Hidden(h), None, Some(v)) => v == *h,
            (Target::Absent, None, None) => true,
            _ => false,
        };
        if unchanged {
            continue;
        }
        if let Some(l) = loc {
            if !fault(1) {
                kills.entry(l.seg).or_default().push(l.row);
            }
            txn.kv_del(Kv::IndexMeta, &lk)?;
            rep.rows_killed += 1;
        }
        if hid.is_some() {
            txn.kv_del(Kv::IndexMeta, &hk)?;
            m.hidden = m.hidden.checked_sub(1).ok_or(corrupt("index hidden count"))?;
        }
        match target {
            Target::Live(h, rec) => {
                let (row, mut facets) = project(&rec, &spec);
                if fault(7) {
                    let mut seen = BTreeSet::new();
                    facets.retain(|(f, _)| seen.insert(f.clone()));
                }
                fresh.push(Entry { row, facets, version: h });
            }
            Target::Hidden(h) => {
                txn.kv_put(Kv::IndexMeta, &hk, &h.0)?;
                m.hidden += 1;
            }
            Target::Absent => {}
        }
    }
    for (seg, rows) in kills {
        let info = m
            .segs
            .iter_mut()
            .find(|s| s.id == seg)
            .ok_or(corrupt("index locator names a missing segment"))?;
        let old = load_dead(&Live(rd(txn)), table, seg)?;
        let dead = old.or(&Bitmap::try_from_rows(rows)?);
        if dead.iter_from(info.rows).next().is_some() {
            return Err(corrupt("index locator row is past its segment"));
        }
        info.dead = dead.cardinality() as u32;
        txn.kv_put(Kv::IndexMeta, &seg_key(P_DEAD, table, seg), &dead.encode())?;
    }
    if !fresh.is_empty() {
        fresh.sort_by(|a, b| a.row.id.cmp(&b.row.id));
        let seg_id = m.next_seg;
        m.next_seg = seg_id.checked_add(1).ok_or(Error::Limit {
            what: "index segments",
            max: u64::from(u32::MAX),
        })?;
        write_segment(&mut TxnSink(&mut *txn), table, seg_id, &fresh, scan_width(&spec), spec.texts.len())?;
        m.segs.push(SegInfo {
            id: seg_id,
            rows: fresh.len() as u32,
            dead: 0,
        });
        rep.rows_added += fresh.len() as u64;
    }
    if !fault(8) {
        m.root = root;
    }
    txn.kv_put(Kv::IndexMeta, &manifest_key(table), &m.encode())
}

fn wipe(txn: &mut dyn BackendTxn) -> Result<()> {
    del_prefix(txn, Kv::IndexMeta, &[])?;
    del_prefix(txn, Kv::Dict, &[])
}

/// Builds every table. `Ok(false)`: too many rows, nothing but the wipe
/// was written.
fn full_rebuild(
    txn: &mut dyn BackendTxn,
    cfg: &IndexConfig,
    db_root: &Hash,
    db: &DbRoot,
    held: &BTreeSet<Hash>,
    rep: &mut SealReport,
) -> Result<bool> {
    wipe(txn)?;
    let Some(tables) = build_all(rd(txn), cfg, db_root, db, held)? else {
        return Ok(false);
    };
    for (table, spec, root, built) in &tables {
        emit_table(&mut TxnSink(&mut *txn), table, spec, root, built)?;
        rep.rebuilt_tables += 1;
    }
    for h in held {
        let mut k = vec![P_HELD];
        k.extend_from_slice(&h.0);
        txn.kv_put(Kv::IndexMeta, &k, &[])?;
    }
    Ok(true)
}

type TableBuild = (String, IndexSpec, Hash, Built);

fn build_all(
    r: &dyn BackendRead,
    cfg: &IndexConfig,
    db_root: &Hash,
    db: &DbRoot,
    held: &BTreeSet<Hash>,
) -> Result<Option<Vec<TableBuild>>> {
    let mut out = Vec::new();
    let mut rows = 0u64;
    for (table, root) in &db.tables {
        let Some(spec) = cfg.specs.spec(r, db_root, table)? else { continue };
        let built = canonical_table(r, table, &spec, root, held)?;
        rows += built.entries.len() as u64;
        if rows > cfg.rebuild_max_rows {
            return Ok(None);
        }
        out.push((table.clone(), spec, *root, built));
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------- compaction

/// Which compaction to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Force {
    /// Only what the thresholds call for.
    Auto,
    /// Merge the fragments of every table that has any.
    Merge,
    /// Rebuild the base of every table.
    Rebuild,
}

/// What a [`compact`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    /// Tables whose fragments were merged.
    pub merged_tables: u32,
    /// Tables whose base was rebuilt.
    pub rebuilt_tables: u32,
}

raw_pub! {
/// Merges fragments and rebuilds bases inside the writer's transaction;
/// end it with [`finish`]. Does nothing when coverage did not
/// hold at transaction start (the seal rebuilds then). Public with `raw`
/// only.
pub fn compact(txn: &mut dyn BackendTxn, cfg: &IndexConfig, force: Force) -> Result<CompactReport> {
    let mut rep = CompactReport::default();
    if start_state(rd(txn), cfg.vis.id())?.stamp.is_err() {
        return Ok(rep);
    }
    let held = cfg.vis.held(rd(txn))?;
    let (db_root, _) = head_db(rd(txn))?;
    let p = cfg.policy;
    for (table, m) in read_manifests(&Live(rd(txn)))? {
        let Some(spec) = cfg.specs.spec(rd(txn), &db_root, &table)? else { continue };
        if spec.hash()? != m.spec_hash {
            continue;
        }
        let frags: Vec<SegInfo> = m.segs.iter().filter(|s| s.id != 0).copied().collect();
        let base = m.segs.iter().find(|s| s.id == 0).copied();
        let base_rows = u64::from(base.map_or(0, |b| b.rows));
        let base_dead = u64::from(base.map_or(0, |b| b.dead));
        let frag_rows: u64 = frags.iter().map(|s| u64::from(s.rows)).sum();
        let line = p.rebuild_min.max((base_rows * p.rebuild_percent).div_ceil(100));
        let amount = frag_rows.max(base_dead);
        let over = if fault(6) { amount >= line } else { amount > line };
        if force == Force::Rebuild || (force == Force::Auto && over) {
            drop_table(txn, &table)?;
            let built = canonical_table(rd(txn), &table, &spec, &m.root, &held)?;
            emit_table(&mut TxnSink(&mut *txn), &table, &spec, &m.root, &built)?;
            rep.rebuilt_tables += 1;
        } else if (force == Force::Merge && !frags.is_empty()) || (force == Force::Auto && frags.len() > p.max_fragments) {
            merge(txn, &table, &spec, m, &frags)?;
            rep.merged_tables += 1;
        }
    }
    Ok(rep)
}
}

fn merge(txn: &mut dyn BackendTxn, table: &str, spec: &IndexSpec, mut m: Manifest, frags: &[SegInfo]) -> Result<()> {
    let mut entries = Vec::new();
    for f in frags {
        let src = Live(rd(txn));
        let seg = load_segment(&src, table, f.id)?;
        let dead = load_dead(&src, table, f.id)?;
        let live = live_rows(seg.row_count(), &dead)?;
        let mut facets: BTreeMap<u32, RowFacets> = BTreeMap::new();
        for (facet, tag, canon, bm) in load_dict(&src, table, f.id)? {
            let fv = facet_from(tag, &canon)?;
            for row in bm.and(&live).iter() {
                facets.entry(row).or_default().push((facet.clone(), fv.clone()));
            }
        }
        let rows: Vec<u32> = if fault(5) { (0..seg.row_count()).collect() } else { live.iter().collect() };
        for row in rows {
            let r = proj_row(&seg, row)?;
            let loc = src
                .get(Kv::IndexMeta, &id_key(P_LOC, table, &r.id))?
                .ok_or(corrupt("live row has no locator"))?;
            let version = decode_loc(&loc)?.version;
            entries.push(Entry {
                row: r,
                facets: facets.remove(&row).unwrap_or_default(),
                version,
            });
        }
    }
    entries.sort_by(|a, b| a.row.id.cmp(&b.row.id));
    for f in frags {
        delete_segment(txn, table, f.id)?;
    }
    m.segs.retain(|s| s.id == 0);
    if !entries.is_empty() {
        let seg_id = m.next_seg;
        m.next_seg = seg_id.checked_add(1).ok_or(Error::Limit {
            what: "index segments",
            max: u64::from(u32::MAX),
        })?;
        write_segment(&mut TxnSink(&mut *txn), table, seg_id, &entries, scan_width(spec), spec.texts.len())?;
        m.segs.push(SegInfo {
            id: seg_id,
            rows: entries.len() as u32,
            dead: 0,
        });
    }
    txn.kv_put(Kv::IndexMeta, &manifest_key(table), &m.encode())
}

// ---------------------------------------------------------------- the derived-table builder

fn rebuild_into(src: &dyn BackendRead, cfg: &IndexConfig, sink: &mut dyn Sink) -> Result<()> {
    let pubs = publishes(src, 0)?;
    let last = pubs.last().copied().unwrap_or_default();
    let held = if fault(10) { BTreeSet::new() } else { cfg.vis.held(src)? };
    let (db_root, db) = head_db(src)?;
    let tables = build_all(src, cfg, &db_root, &db, &held)?;
    let kind = if tables.is_some() { StampKind::Rebuilt } else { StampKind::NotReady };
    if let Some(tables) = &tables {
        for (table, spec, root, built) in tables {
            emit_table(sink, table, spec, root, built)?;
        }
        for h in &held {
            let mut k = vec![P_HELD];
            k.extend_from_slice(&h.0);
            sink.put(Kv::IndexMeta, &k, &[])?;
        }
    }
    let held = cfg.vis.held(src)?;
    let stamp = Stamp {
        kind,
        txn: last.txn,
        digest: last.digest,
        head: last.head,
        held: held_digest(cfg.vis.id(), &held),
        vis: cfg.vis.id().to_owned(),
    };
    sink.put(Kv::IndexMeta, &[P_STAMP], &stamp.encode())
}

/// Wraps another derived-table builder and adds the index tables: one
/// clean base segment per table and a `Rebuilt` stamp.
pub struct IndexBuilder {
    inner: Option<Arc<dyn DerivedBuilder>>,
    cfg: IndexConfig,
}

impl IndexBuilder {
    /// The index builder after `inner`.
    pub fn new(inner: Option<Arc<dyn DerivedBuilder>>, cfg: IndexConfig) -> Self {
        Self { inner, cfg }
    }
}

impl DerivedBuilder for IndexBuilder {
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()> {
        if let Some(i) = &self.inner {
            i.rebuild(src, out)?;
        }
        rebuild_into(src, &self.cfg, &mut EmitSink(out))
    }

    fn layout_free(&self, space: Kv) -> bool {
        matches!(space, Kv::Dict | Kv::IndexMeta) || self.inner.as_ref().is_some_and(|i| i.layout_free(space))
    }
}

raw_pub! {
/// `cfg` with [`IndexBuilder`] wrapped around its derived-table builder.
/// Public with `raw` only.
#[must_use]
pub fn with_index(mut cfg: BackendConfig, index: IndexConfig) -> BackendConfig {
    let inner = cfg.derived.take();
    cfg.derived = Some(Arc::new(IndexBuilder::new(inner, index)));
    cfg
}
}

// ---------------------------------------------------------------- logical content

/// One live row of the logical content: its projection and its facet
/// postings `(facet, type tag, canonical value)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LRow {
    /// Id, scan cells, text cells, SimHash.
    pub row: ProjRow,
    /// Facet postings of the row.
    pub facets: BTreeSet<(String, u8, Vec<u8>)>,
}

/// Logical content of one table's index (live rows and hidden count).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableL {
    /// Live rows by id.
    pub rows: Vec<LRow>,
    /// Rows whose version is masked or held.
    pub hidden: u64,
}

/// Logical content of every indexed table with a row or a hidden row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Logical {
    /// Tables by name.
    pub tables: BTreeMap<String, TableL>,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_le_bytes());
    out.extend_from_slice(b);
}

impl Logical {
    /// Canonical bytes: equal contents give equal bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, t) in &self.tables {
            put_bytes(&mut out, name.as_bytes());
            out.extend_from_slice(&t.hidden.to_le_bytes());
            out.extend_from_slice(&(t.rows.len() as u64).to_le_bytes());
            for r in &t.rows {
                put_bytes(&mut out, &r.row.id);
                out.extend_from_slice(&(r.row.scans.len() as u64).to_le_bytes());
                for s in &r.row.scans {
                    match s {
                        None => out.push(0),
                        Some(v) => {
                            out.push(1);
                            out.extend_from_slice(&v.to_le_bytes());
                        }
                    }
                }
                out.extend_from_slice(&(r.row.texts.len() as u64).to_le_bytes());
                for t in &r.row.texts {
                    put_bytes(&mut out, t);
                }
                match r.row.simhash {
                    None => out.push(0),
                    Some(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                }
                out.extend_from_slice(&(r.facets.len() as u64).to_le_bytes());
                for (f, tag, canon) in &r.facets {
                    put_bytes(&mut out, f.as_bytes());
                    out.push(*tag);
                    put_bytes(&mut out, canon);
                }
            }
        }
        out
    }
}

fn lrow(e: &Entry) -> LRow {
    LRow {
        row: e.row.clone(),
        facets: e
            .facets
            .iter()
            .map(|(f, v)| {
                let (tag, canon) = v.canonical();
                (f.clone(), tag.as_u8(), canon)
            })
            .collect(),
    }
}

/// Versions of a table's rows on the tree: live and hidden.
type Versions = BTreeMap<Vec<u8>, (Hash, bool)>;

/// The logical content the index must have for the head of `r`, straight
/// from the canonical trees (no segment code), and the version of every
/// row (`true`: live).
fn expected_full(r: &dyn BackendRead, cfg: &IndexConfig) -> Result<(Logical, BTreeMap<String, Versions>)> {
    let held = cfg.vis.held(r)?;
    let (db_root, db) = head_db(r)?;
    let mut out = Logical::default();
    let mut versions = BTreeMap::new();
    for (table, root) in &db.tables {
        let Some(spec) = cfg.specs.spec(r, &db_root, table)? else { continue };
        let built = canonical_table(r, table, &spec, root, &held)?;
        let mut v = Versions::new();
        for e in &built.entries {
            v.insert(e.row.id.clone(), (e.version, true));
        }
        for (id, h) in &built.hidden {
            v.insert(id.clone(), (*h, false));
        }
        versions.insert(table.clone(), v);
        let t = TableL {
            rows: built.entries.iter().map(lrow).collect(),
            hidden: built.hidden.len() as u64,
        };
        if !t.rows.is_empty() || t.hidden > 0 {
            out.tables.insert(table.clone(), t);
        }
    }
    Ok((out, versions))
}

/// The logical content the index must have for the head of `r`.
pub fn expected(r: &dyn BackendRead, cfg: &IndexConfig) -> Result<Logical> {
    Ok(expected_full(r, cfg)?.0)
}

/// Everything decoded from the index tables, structure checked.
struct Decoded {
    logical: Logical,
    stamp: Option<Stamp>,
    manifests: BTreeMap<String, Manifest>,
    /// Locator and hidden versions by table: `id → (version, live)`.
    versions: BTreeMap<String, Versions>,
    dead_rows: u64,
}

fn decode_index(src: &dyn KvSrc) -> Result<Decoded> {
    let stamp = read_stamp(src)?;
    let manifests = read_manifests(src)?;
    let mut segs_of: BTreeSet<(String, u32)> = BTreeSet::new();
    for (t, m) in &manifests {
        for s in &m.segs {
            segs_of.insert((t.clone(), s.id));
        }
    }
    // No key outside the manifests.
    let mut stray = None;
    src.scan(Kv::IndexMeta, &[], &mut |k, _| {
        let (p, rest) = k.split_first().ok_or(corrupt("index key is empty"))?;
        let ok = match *p {
            P_STAMP => rest.is_empty(),
            P_MANIFEST => true,
            P_HELD => rest.len() == 32,
            P_DEAD | P_SEG | P_BLOB | P_LOC | P_HIDDEN => {
                let cut = rest.iter().position(|b| *b == 0).ok_or(corrupt("index key has no table"))?;
                let table = std::str::from_utf8(rest.get(..cut).unwrap_or_default()).map_err(|_| corrupt("index key"))?;
                let tail = rest.get(cut + 1..).unwrap_or_default();
                match *p {
                    P_LOC | P_HIDDEN => manifests.contains_key(table),
                    _ => {
                        let mut b = [0u8; 4];
                        let seg = tail.get(..4).ok_or(corrupt("index key has no segment"))?;
                        b.copy_from_slice(seg);
                        let len_ok = if *p == P_BLOB { tail.len() == 8 } else { tail.len() == 4 };
                        len_ok && segs_of.contains(&(table.to_owned(), u32::from_be_bytes(b)))
                    }
                }
            }
            _ => false,
        };
        if !ok {
            stray = Some(k.to_vec());
            return Ok(false);
        }
        Ok(true)
    })?;
    if stray.is_some() {
        return Err(corrupt("index key outside the manifests"));
    }
    src.scan(Kv::Dict, &[], &mut |k, _| {
        let dk = decode_key(k)?;
        if !segs_of.contains(&(dk.table, dk.segment)) {
            return Err(corrupt("dict key outside the manifests"));
        }
        Ok(true)
    })?;
    let mut logical = Logical::default();
    let mut versions = BTreeMap::new();
    let mut dead_rows = 0u64;
    for (table, m) in &manifests {
        let mut rows: Vec<LRow> = Vec::new();
        let mut live_ids: BTreeMap<Vec<u8>, Loc> = BTreeMap::new();
        for s in &m.segs {
            let seg = load_segment(src, table, s.id)?;
            if seg.row_count() != s.rows {
                return Err(corrupt("segment rows differ from the manifest"));
            }
            let dead = load_dead(src, table, s.id)?;
            if dead.cardinality() != u64::from(s.dead) {
                return Err(corrupt("dead rows differ from the manifest"));
            }
            dead_rows += u64::from(s.dead);
            let live = live_rows(s.rows, &dead)?;
            let mut facets: BTreeMap<u32, BTreeSet<(String, u8, Vec<u8>)>> = BTreeMap::new();
            for (facet, tag, canon, bm) in load_dict(src, table, s.id)? {
                if bm.iter_from(s.rows).next().is_some() {
                    return Err(corrupt("posting row past its segment"));
                }
                if bm.cardinality() == 0 {
                    return Err(corrupt("empty posting"));
                }
                for row in bm.and(&live).iter() {
                    facets.entry(row).or_default().insert((facet.clone(), tag.as_u8(), canon.clone()));
                }
            }
            for row in live.iter() {
                let r = proj_row(&seg, row)?;
                if live_ids.insert(r.id.clone(), Loc { segment: s.id, row }).is_some() {
                    return Err(corrupt("one id is live in two segments"));
                }
                rows.push(LRow {
                    row: r,
                    facets: facets.remove(&row).unwrap_or_default(),
                });
            }
        }
        rows.sort_by(|a, b| a.row.id.cmp(&b.row.id));
        // Locators: one per live row, pointing at it.
        let mut v = Versions::new();
        let lp = tkey(P_LOC, table);
        let mut locs = 0usize;
        let mut bad = false;
        src.scan(Kv::IndexMeta, &lp, &mut |k, val| {
            let id = k.get(lp.len()..).unwrap_or_default();
            let l = decode_loc(val)?;
            locs += 1;
            if live_ids.get(id) != Some(&Loc { segment: l.seg, row: l.row }) {
                bad = true;
                return Ok(false);
            }
            v.insert(id.to_vec(), (l.version, true));
            Ok(true)
        })?;
        if bad || locs != live_ids.len() {
            return Err(corrupt("locators differ from the live rows"));
        }
        let hp = tkey(P_HIDDEN, table);
        let mut hidden = 0u64;
        let mut dup = false;
        src.scan(Kv::IndexMeta, &hp, &mut |k, val| {
            let id = k.get(hp.len()..).unwrap_or_default();
            hidden += 1;
            if v.insert(id.to_vec(), (decode_hash(val)?, false)).is_some() {
                dup = true;
            }
            Ok(true)
        })?;
        if dup || hidden != m.hidden {
            return Err(corrupt("hidden rows differ from the manifest"));
        }
        versions.insert(table.clone(), v);
        if !rows.is_empty() || m.hidden > 0 {
            logical.tables.insert(table.clone(), TableL { rows, hidden: m.hidden });
        }
    }
    Ok(Decoded {
        logical,
        stamp,
        manifests,
        versions,
        dead_rows,
    })
}

/// The logical content stored in the index tables of `r`. Damage is
/// [`Error::Corrupt`].
pub fn logical(r: &dyn BackendRead) -> Result<Logical> {
    Ok(decode_index(&Live(r))?.logical)
}

/// The index tables of `r`, as key-value pairs.
pub fn index_kv(r: &dyn BackendRead) -> Result<KvMap> {
    let mut out = KvMap::new();
    for space in [Kv::Dict, Kv::IndexMeta] {
        Live(r).scan(space, &[], &mut |k, v| {
            out.insert((space, k.to_vec()), v.to_vec());
            Ok(true)
        })?;
    }
    Ok(out)
}

/// The index tables the builder makes from scratch for `r`.
pub fn rebuilt_kv(r: &dyn BackendRead, cfg: &IndexConfig) -> Result<KvMap> {
    let mut out = KvMap::new();
    rebuild_into(r, cfg, &mut MapSink(&mut out))?;
    Ok(out)
}

/// The index tables of `table` at `root`, built in memory with the held
/// set `held` (as-of queries; never written to the store).
pub(crate) fn snapshot_table_kv(
    r: &dyn BackendRead,
    table: &str,
    spec: &IndexSpec,
    root: &Hash,
    held: &BTreeSet<Hash>,
) -> Result<KvMap> {
    let built = canonical_table(r, table, spec, root, held)?;
    let mut out = KvMap::new();
    emit_table(&mut MapSink(&mut out), table, spec, root, &built)?;
    Ok(out)
}

/// The logical content of a from-scratch rebuild of `r`.
pub fn rebuilt_logical(r: &dyn BackendRead, cfg: &IndexConfig) -> Result<Logical> {
    let kv = rebuilt_kv(r, cfg)?;
    Ok(decode_index(&MapSrc(&kv))?.logical)
}

/// The stamp key, for tools that compare index tables without it.
#[must_use]
pub fn stamp_key() -> Vec<u8> {
    vec![P_STAMP]
}

// ---------------------------------------------------------------- coverage and readers

/// The index of one table, checked against a snapshot by [`coverage`].
#[derive(Clone, Debug)]
pub struct TableView {
    /// Table name.
    pub table: String,
    /// The table's spec.
    pub spec: IndexSpec,
    /// The manifest; `None` when the table has no rows.
    pub manifest: Option<Manifest>,
}

/// Whether the index may answer for a table.
#[derive(Clone, Debug)]
pub enum Coverage {
    /// All four conditions hold.
    Covered(Box<TableView>),
    /// Use the brute-force path.
    NotCovering(Reason),
}

/// Evaluates the four index coverage conditions for `table` at the head of `r`.
pub fn coverage(r: &dyn BackendRead, cfg: &IndexConfig, table: &str) -> Result<Coverage> {
    coverage_in(r, &*cfg.specs, &*cfg.vis, None, table)
}

/// [`coverage`] with the spec source and visibility provider given
/// directly; `held` is the provider's current answer when the caller
/// already has it.
pub fn coverage_in(
    r: &dyn BackendRead,
    specs: &dyn SpecSource,
    vis: &dyn Visibility,
    held: Option<&BTreeSet<Hash>>,
    table: &str,
) -> Result<Coverage> {
    let start = start_state(r, vis.id())?;
    let stamp = match start.stamp {
        Ok(s) => s,
        Err(reason) => return Ok(Coverage::NotCovering(reason)),
    };
    if stamp.head != r.head().commit {
        return Ok(Coverage::NotCovering(Reason::Head));
    }
    let now = match held {
        Some(h) => held_digest(vis.id(), h),
        None => held_digest(vis.id(), &vis.held(r)?),
    };
    if !fault(9) && now != stamp.held {
        return Ok(Coverage::NotCovering(Reason::Held));
    }
    let (db_root, db) = head_db(r)?;
    let Some(spec) = specs.spec(r, &db_root, table)? else {
        return Ok(Coverage::NotCovering(Reason::Spec));
    };
    let manifest = match Live(r).get(Kv::IndexMeta, &manifest_key(table))? {
        Some(v) => match Manifest::decode(&v) {
            Ok(m) => Some(m),
            Err(_) => return Ok(Coverage::NotCovering(Reason::Format)),
        },
        None => None,
    };
    match (&manifest, db.get(table)) {
        (Some(m), _) if m.spec_hash != spec.hash()? => return Ok(Coverage::NotCovering(Reason::Spec)),
        (Some(m), root) if Some(m.root) != root => return Ok(Coverage::NotCovering(Reason::Root)),
        (None, Some(_)) => return Ok(Coverage::NotCovering(Reason::Missing)),
        _ => {}
    }
    Ok(Coverage::Covered(Box::new(TableView {
        table: table.to_owned(),
        spec,
        manifest,
    })))
}

impl TableView {
    /// Whether the table has rows hidden from queries.
    #[must_use]
    pub fn has_hidden(&self) -> bool {
        self.manifest.as_ref().is_some_and(|m| m.hidden > 0)
    }

    /// Segments, ids ascending.
    #[must_use]
    pub fn segments(&self) -> &[SegInfo] {
        self.manifest.as_ref().map_or(&[], |m| m.segs.as_slice())
    }

    /// Column blocks of segment `seg`.
    pub fn segment(&self, r: &dyn BackendRead, seg: u32) -> Result<Segment> {
        load_segment(&Live(r), &self.table, seg)
    }

    /// Live rows of segment `seg`: every row minus the dead bitmap. Every
    /// operator intersects with this first.
    pub fn live(&self, r: &dyn BackendRead, seg: u32) -> Result<Bitmap> {
        let info = self
            .segments()
            .iter()
            .find(|s| s.id == seg)
            .ok_or(corrupt("index segment is not in the manifest"))?;
        live_rows(info.rows, &load_dead(&Live(r), &self.table, seg)?)
    }

    /// Rows of segment `seg` whose `facet` holds `value`, dead rows
    /// included (intersect with [`TableView::live`]).
    pub fn posting(&self, r: &dyn BackendRead, seg: u32, facet: &str, value: &FacetValue) -> Result<Option<Bitmap>> {
        let (tag, canon) = value.canonical();
        let key = encode_key(&self.table, seg, facet, tag, &canon)?;
        let Some(v) = r.kv_get(Kv::Dict, &key)? else { return Ok(None) };
        let p = decode_posting(&v)?;
        let dk = decode_key(&key)?;
        consistent(&dk.tail, &p)?;
        if p.value.as_ref().is_some_and(|full| *full != canon) {
            return Ok(None);
        }
        Ok(Some(p.bitmap))
    }

    /// Every posting of `facet` in segment `seg`, in key order: type tag,
    /// canonical value, rows (dead included). `f` returns `false` to stop.
    pub fn postings(
        &self,
        r: &dyn BackendRead,
        seg: u32,
        facet: &str,
        f: &mut dyn FnMut(TypeTag, &[u8], &Bitmap) -> bool,
    ) -> Result<()> {
        let mut prefix = dict_prefix(&self.table, Some(seg));
        prefix.extend_from_slice(facet.as_bytes());
        prefix.push(0);
        Live(r).scan(Kv::Dict, &prefix, &mut |k, v| {
            let dk = decode_key(k)?;
            let p = decode_posting(v)?;
            consistent(&dk.tail, &p)?;
            let canon = match &p.value {
                Some(full) => full.clone(),
                None => dk.tail.get(1..).unwrap_or_default().to_vec(),
            };
            Ok(f(dk.tag, &canon, &p.bitmap))
        })
    }

    /// Where the live row of `id` is.
    pub fn locate(&self, r: &dyn BackendRead, id: &[u8]) -> Result<Option<Loc>> {
        let Some(v) = r.kv_get(Kv::IndexMeta, &id_key(P_LOC, &self.table, id))? else { return Ok(None) };
        let l = decode_loc(&v)?;
        Ok(Some(Loc {
            segment: l.seg,
            row: l.row,
        }))
    }
}

// ---------------------------------------------------------------- verify

/// State of the index found by [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    /// Covers the head and equals the canonical tables.
    Current,
    /// Does not cover the head; queries already use the brute-force path.
    /// Not damage.
    NotCovering(Reason),
    /// The index tables are damaged; rebuild them. The canonical data is
    /// not affected.
    Damaged(String),
}

/// Result of [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexReport {
    /// Health.
    pub health: Health,
    /// Dead rows still stored (their derived values stay in the tables
    /// until a compaction or a whole-file rewrite).
    pub dead_rows: u64,
}

/// Checks the index of `r`: structure, coverage, equality with the
/// canonical tables, locators and counts. Errors reading the canonical
/// data are returned as errors; problems of the index are
/// [`Health::Damaged`].
pub fn verify(r: &dyn BackendRead, cfg: &IndexConfig) -> Result<IndexReport> {
    let d = match decode_index(&Live(r)) {
        Ok(d) => d,
        Err(e) => {
            return Ok(IndexReport {
                health: Health::Damaged(e.to_string()),
                dead_rows: 0,
            });
        }
    };
    let report = |health| IndexReport {
        health,
        dead_rows: d.dead_rows,
    };
    if d.stamp.is_none() && d.manifests.is_empty() {
        return Ok(report(Health::NotCovering(Reason::NoStamp)));
    }
    let stamp = match start_state(r, cfg.vis.id())?.stamp {
        Ok(s) => s,
        Err(reason) => return Ok(report(Health::NotCovering(reason))),
    };
    if stamp.head != r.head().commit {
        return Ok(report(Health::NotCovering(Reason::Head)));
    }
    if held_digest(cfg.vis.id(), &cfg.vis.held(r)?) != stamp.held {
        return Ok(report(Health::NotCovering(Reason::Held)));
    }
    let (db_root, db) = head_db(r)?;
    for (table, root) in &db.tables {
        if cfg.specs.spec(r, &db_root, table)?.is_none() {
            continue;
        }
        if let Coverage::NotCovering(reason) = coverage(r, cfg, table)? {
            return Ok(report(Health::NotCovering(reason)));
        }
        if d.manifests.get(table).map(|m| m.root) != Some(*root) {
            return Ok(report(Health::NotCovering(Reason::Root)));
        }
    }
    let (want, versions) = expected_full(r, cfg)?;
    if want != d.logical {
        return Ok(report(Health::Damaged("logical content differs from the canonical tables".into())));
    }
    for (table, v) in &versions {
        if d.versions.get(table).map_or(!v.is_empty(), |got| got != v) {
            return Ok(report(Health::Damaged(format!("versions of table {table:?} differ"))));
        }
    }
    for table in d.versions.keys() {
        if !versions.contains_key(table) {
            return Ok(report(Health::Damaged(format!("table {table:?} is indexed but not in the head"))));
        }
    }
    Ok(report(Health::Current))
}
