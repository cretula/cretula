// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Index execution and `EXPLAIN`.
//!
//! A bound query runs on the index when the snapshot is the head and all
//! four coverage conditions hold, or, for an `as of` snapshot, on
//! an index built in memory for that table root (`BuildSnapshotIndex`). It
//! falls back to the brute-force path when the index does not cover the
//! head (`NotCovering`, `NotReady`, a changed held set), when a predicate
//! names a field the spec does not facet or scan, for `session =` and
//! provider predicates, and when an output row read from the canonical
//! tree turns out masked or held (the index is stale). The answer is the
//! same either way; only the work differs.
//!
//! Each segment evaluates the condition to a bitmap of its rows inside the
//! segment's live rows: facet predicates (`=`, `in`, prefix) are postings,
//! range, `valid_at`, and text predicates scan the column blocks of the
//! candidate rows only; `and` narrows the candidates child by child
//! (facets first), `or` unions, `not` is the candidates minus the child.
//! `count` is the sum of cardinalities; groups come from the postings of
//! the group fields; list output takes at most `limit + 1` ids past
//! `after` from each segment, merges them by id, and reads only the rows
//! it returns from the canonical tree.
//!
//! [`explain`] reports the path, why the brute-force path was taken, and,
//! per plan step, the rows it was offered (estimate, after intersecting
//! with live rows) and the rows it kept (actual), summed over segments. It
//! names only predicates of the query text and never reports a dictionary
//! value's raw cardinality.

use std::collections::{BTreeMap, BTreeSet};

use super::maint::{
    self, Coverage, KvMap, KvSrc, Live, Manifest, MapSrc, Reason, SegInfo, dict_prefix, fault, load_dead,
    manifest_key, open_segment, text_cell_items, INVALID_DATE,
};
use super::{Bitmap, FacetValue, LazySegment, TypeTag, consistent, decode_key, decode_posting, encode_key, live_rows};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hashing::StoreNodes;
use crate::prolly;
use crate::query::exec::{self, Answer, Context, Count, Group, Groups, Page, Row, Snapshot, Visibility};
use crate::query::spec::{FieldType, IndexSpec, SpecSource};
use crate::query::{Bound, BoundExpr, BoundPred, ErrorKind, Failure, Key, MAX_GROUPS, QueryError, Shape, parse};
use crate::record::Record;
use crate::storage::{BackendRead, Kv, ObjKind, Repr};
use crate::text;

/// Which path answered a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// The stored index of the head.
    Index,
    /// An index built in memory for an `as of` snapshot.
    SnapshotIndex,
    /// The brute-force path.
    BruteForce,
}

/// One step of a plan, totals over all segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// Depth in the plan tree (0 is the root).
    pub depth: usize,
    /// Operator: `And`, `Or`, `Not`, `DictLookup`, `DictPrefix`,
    /// `ScanColumn`, `ScanValidity`, `ScanText`, or `Empty`.
    pub op: &'static str,
    /// The predicate as the query states it.
    pub what: String,
    /// Rows offered to the step (live candidates; for a dictionary step,
    /// its postings intersected with the live rows).
    pub estimate: u64,
    /// Rows the step kept.
    pub actual: u64,
}

/// What [`explain`] reports.
#[derive(Clone, Debug, PartialEq)]
pub struct Explain {
    /// The path taken.
    pub path: Path,
    /// Why the index was not used (brute force) or abandoned.
    pub fallback: Option<String>,
    /// Plan steps in pre-order; empty on the brute-force path.
    pub steps: Vec<Step>,
    /// Segments read.
    pub segments: usize,
    /// Visible records read from the canonical tree: the output rows on an
    /// index path, every visible record of the table on the brute-force
    /// path. Masked and held rows are never counted: no number in an
    /// answer that leaves the store may depend on hidden rows.
    pub records_read: u64,
    /// The answer.
    pub answer: Answer,
}

// ---------------------------------------------------------------- plan

enum Kind {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Facet { field: String, values: Vec<FacetValue> },
    Prefix { field: String, tag: TypeTag, prefix: Vec<u8> },
    Range { col: usize, lo: i64, hi: i64 },
    Valid { col: usize, day: i64 },
    Text { terms: Vec<String> },
    Empty,
}

struct Node {
    id: usize,
    what: String,
    kind: Kind,
}

fn facet_of(k: &Key) -> Option<FacetValue> {
    Some(match k {
        Key::Str(s) => FacetValue::Str(s.clone()),
        Key::Ref(s) => FacetValue::Ref(s.clone()),
        Key::Int(n) => FacetValue::Int(*n),
        Key::Bool(b) => FacetValue::Bool(*b),
        Key::Date(d) => FacetValue::Date(*d),
        Key::Num(_) => return None,
    })
}

fn key_of(tag: TypeTag, canon: &[u8]) -> Result<Key> {
    let text = || String::from_utf8(canon.to_vec()).map_err(|_| super::corrupt("dict value"));
    Ok(match tag {
        TypeTag::Str => Key::Str(text()?),
        TypeTag::Ref => Key::Ref(text()?),
        TypeTag::Int => Key::Int(super::unorder_i64(canon).ok_or(super::corrupt("dict value"))?),
        TypeTag::Date => Key::Date(super::unorder_i64(canon).ok_or(super::corrupt("dict value"))?),
        TypeTag::Bool => match canon {
            [0] => Key::Bool(false),
            [1] => Key::Bool(true),
            _ => return Err(super::corrupt("dict value")),
        },
    })
}

fn is_facet(spec: &IndexSpec, field: &str, declared: Option<FieldType>) -> bool {
    declared.is_some()
        && spec.declared(field) == declared
        && spec.facets.binary_search_by(|f| f.as_bytes().cmp(field.as_bytes())).is_ok()
}

struct Planner<'a> {
    spec: &'a IndexSpec,
    next: usize,
}

impl Planner<'_> {
    /// The plan of `e`, or why it cannot run on the index.
    fn plan(&mut self, e: &BoundExpr) -> std::result::Result<Node, String> {
        let id = self.next;
        self.next += 1;
        let (what, kind) = match e {
            BoundExpr::And(xs) => {
                let mut kids = xs.iter().map(|x| self.plan(x)).collect::<std::result::Result<Vec<_>, _>>()?;
                kids.sort_by_key(cost);
                ("and".to_owned(), Kind::And(kids))
            }
            BoundExpr::Or(xs) => {
                let kids = xs.iter().map(|x| self.plan(x)).collect::<std::result::Result<Vec<_>, _>>()?;
                ("or".to_owned(), Kind::Or(kids))
            }
            BoundExpr::Not(x) => ("not".to_owned(), Kind::Not(Box::new(self.plan(x)?))),
            BoundExpr::Pred(p) => self.pred(p)?,
        };
        Ok(Node { id, what, kind })
    }

    fn pred(&mut self, p: &BoundPred) -> std::result::Result<(String, Kind), String> {
        let spec = self.spec;
        Ok(match p {
            BoundPred::In { field, declared, keys } => {
                if !is_facet(spec, field, *declared) {
                    return Err(format!("field {field:?} is not a facet"));
                }
                let mut values = Vec::with_capacity(keys.len());
                for k in keys {
                    values.push(facet_of(k).ok_or_else(|| format!("field {field:?} holds num values"))?);
                }
                if fault(112) {
                    values.truncate(1);
                }
                (format!("{field} in {} values", keys.len()), Kind::Facet { field: field.clone(), values })
            }
            BoundPred::Prefix {
                field,
                ty,
                declared,
                prefix,
            } => {
                if !is_facet(spec, field, *declared) {
                    return Err(format!("field {field:?} is not a facet"));
                }
                let tag = match ty {
                    FieldType::Ref => TypeTag::Ref,
                    _ => TypeTag::Str,
                };
                let mut bytes = prefix.as_bytes().to_vec();
                if fault(103) {
                    bytes.pop();
                }
                (format!("{field} = {prefix:?}*"), Kind::Prefix { field: field.clone(), tag, prefix: bytes })
            }
            BoundPred::Range { field, ty, lo, hi } => {
                let col = spec.scans.binary_search_by(|f| f.as_bytes().cmp(field.as_bytes()));
                match col {
                    Ok(col) if spec.declared(field) == Some(*ty) => {
                        (format!("{field} in {lo}..={hi}"), Kind::Range { col, lo: *lo, hi: *hi })
                    }
                    _ => return Err(format!("field {field:?} is not a scan column")),
                }
            }
            BoundPred::ValidAt { day } => match &spec.valid {
                Some(_) => (format!("valid_at day {day}"), Kind::Valid { col: spec.scans.len(), day: *day }),
                None => ("valid_at without validity fields".to_owned(), Kind::Empty),
            },
            BoundPred::Text { terms } => {
                if spec.texts.is_empty() {
                    return Err("no text fields".to_owned());
                }
                (format!("text ~ {} terms", terms.len()), Kind::Text { terms: terms.clone() })
            }
            BoundPred::Session { .. } => return Err("`session =` reads the history".to_owned()),
            BoundPred::Provider { cap, .. } => return Err(format!("`{}` asks a provider", cap.name())),
        })
    }
}

fn cost(n: &Node) -> u8 {
    match n.kind {
        Kind::Empty => 0,
        Kind::Facet { .. } | Kind::Prefix { .. } => 1,
        Kind::And(_) | Kind::Or(_) | Kind::Not(_) => 2,
        Kind::Range { .. } | Kind::Valid { .. } => 3,
        Kind::Text { .. } => 4,
    }
}

fn op_name(k: &Kind) -> &'static str {
    match k {
        Kind::And(_) => "And",
        Kind::Or(_) => "Or",
        Kind::Not(_) => "Not",
        Kind::Facet { .. } => "DictLookup",
        Kind::Prefix { .. } => "DictPrefix",
        Kind::Range { .. } => "ScanColumn",
        Kind::Valid { .. } => "ScanValidity",
        Kind::Text { .. } => "ScanText",
        Kind::Empty => "Empty",
    }
}

fn flatten(n: &Node, depth: usize, out: &mut Vec<Step>) {
    if out.len() <= n.id {
        out.resize(
            n.id + 1,
            Step {
                depth: 0,
                op: "",
                what: String::new(),
                estimate: 0,
                actual: 0,
            },
        );
    }
    if let Some(s) = out.get_mut(n.id) {
        s.depth = depth;
        s.op = op_name(&n.kind);
        s.what.clone_from(&n.what);
    }
    match &n.kind {
        Kind::And(k) | Kind::Or(k) => k.iter().for_each(|c| flatten(c, depth + 1, out)),
        Kind::Not(c) => flatten(c, depth + 1, out),
        _ => {}
    }
}

// ---------------------------------------------------------------- work counters

/// Work the index path did, summed since the last [`take_work`] on this
/// thread: column blocks decoded per kind, and segments whose groups came
/// from posting intersections or from the row walk. Test hook; exists
/// only with the `fault-injection` feature.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    /// Id blocks decoded.
    pub id_blocks: u64,
    /// Scan column blocks decoded.
    pub scan_blocks: u64,
    /// Text column blocks decoded.
    pub text_blocks: u64,
    /// Segments grouped by posting intersections.
    pub group_bitmap: u64,
    /// Segments grouped by the row walk.
    pub group_walk: u64,
}

#[cfg(feature = "fault-injection")]
thread_local! {
    static WORK: std::cell::Cell<Work> = const {
        std::cell::Cell::new(Work { id_blocks: 0, scan_blocks: 0, text_blocks: 0, group_bitmap: 0, group_walk: 0 })
    };
}

/// Returns and clears this thread's [`Work`]. Test hook.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub fn take_work() -> Work {
    WORK.with(|w| w.replace(Work::default()))
}

#[cfg(feature = "fault-injection")]
fn note_work(decoded: [u64; 3], bitmap: u64, walk: u64) {
    WORK.with(|w| {
        let mut v = w.get();
        v.id_blocks += decoded[0];
        v.scan_blocks += decoded[1];
        v.text_blocks += decoded[2];
        v.group_bitmap += bitmap;
        v.group_walk += walk;
        w.set(v);
    });
}

#[cfg(not(feature = "fault-injection"))]
#[inline(always)]
fn note_work(_decoded: [u64; 3], _bitmap: u64, _walk: u64) {}

// ---------------------------------------------------------------- per segment

/// Called with a posting's tag, full canonical value, and rows.
type PostingFn<'a> = dyn FnMut(TypeTag, &[u8], Bitmap) -> Result<()> + 'a;

/// Column payloads a query may decode: ids for a page, the scan columns of
/// its range and `valid_at` steps, the text columns of its text steps.
#[derive(Default)]
struct Want {
    ids: bool,
    scans: Vec<u16>,
    texts: bool,
}

impl Want {
    fn add(&mut self, n: &Node) {
        match &n.kind {
            Kind::And(k) | Kind::Or(k) => k.iter().for_each(|c| self.add(c)),
            Kind::Not(c) => self.add(c),
            Kind::Range { col, .. } => self.scans.push(*col as u16),
            Kind::Valid { col, .. } => self.scans.extend([*col as u16, *col as u16 + 1]),
            Kind::Text { .. } => self.texts = true,
            Kind::Facet { .. } | Kind::Prefix { .. } | Kind::Empty => {}
        }
    }

    fn keeps(&self, kind: u8, col: u16) -> bool {
        match kind {
            1 => self.ids,
            2 => self.scans.contains(&col),
            3 => self.texts,
            _ => false,
        }
    }
}

/// Groups of one segment from posting intersections, when every group
/// field has at most this many keys among the hits and two fields have at
/// most this many key pairs; otherwise the row walk.
const GROUP_BITMAP_KEYS: usize = 8192;

struct Seg<'a> {
    src: &'a dyn KvSrc,
    table: &'a str,
    info: SegInfo,
    live: Bitmap,
    want: &'a Want,
    segment: Option<LazySegment>,
    steps: &'a mut Vec<Step>,
}

impl Seg<'_> {
    fn columns(&mut self) -> Result<&mut LazySegment> {
        if self.segment.is_none() {
            let want = self.want;
            self.segment = Some(open_segment(self.src, self.table, self.info.id, &|k, c| want.keeps(k, c))?);
        }
        self.segment.as_mut().ok_or(super::corrupt("segment"))
    }

    fn decoded(&self) -> [u64; 3] {
        self.segment.as_ref().map_or([0; 3], |s| s.decoded)
    }

    fn posting(&self, facet: &str, value: &FacetValue) -> Result<Option<Bitmap>> {
        let (tag, canon) = value.canonical();
        let key = encode_key(self.table, self.info.id, facet, tag, &canon)?;
        let Some(v) = self.src.get(Kv::Dict, &key)? else { return Ok(None) };
        let p = decode_posting(&v)?;
        consistent(&decode_key(&key)?.tail, &p)?;
        if p.value.as_ref().is_some_and(|full| *full != canon) {
            return Ok(None);
        }
        Ok(Some(p.bitmap))
    }

    /// Every posting of `facet` whose key starts with `tag ‖ start`, plus
    /// every long value of that tag; `f` gets the tag, the full canonical
    /// value, and the rows.
    fn postings(&self, facet: &str, tag: Option<TypeTag>, f: &mut PostingFn<'_>) -> Result<()> {
        let mut prefix = dict_prefix(self.table, Some(self.info.id));
        prefix.extend_from_slice(facet.as_bytes());
        prefix.push(0);
        if let Some(t) = tag {
            prefix.push(t.as_u8());
        }
        self.src.scan(Kv::Dict, &prefix, &mut |k, v| {
            let dk = decode_key(k)?;
            let p = decode_posting(v)?;
            consistent(&dk.tail, &p)?;
            let canon = match p.value {
                Some(full) => full,
                None => dk.tail.get(1..).unwrap_or_default().to_vec(),
            };
            f(dk.tag, &canon, p.bitmap)?;
            Ok(true)
        })
    }

    fn record(&mut self, n: &Node, estimate: u64, actual: u64) {
        if let Some(s) = self.steps.get_mut(n.id) {
            s.estimate += estimate;
            s.actual += actual;
        }
    }

    fn eval(&mut self, n: &Node, dom: &Bitmap) -> Result<Bitmap> {
        let out = match &n.kind {
            Kind::And(kids) => {
                let mut cur = dom.clone();
                for k in kids {
                    if cur.cardinality() == 0 {
                        break;
                    }
                    cur = self.eval(k, &cur)?;
                }
                cur
            }
            Kind::Or(kids) => {
                let mut acc = Bitmap::new();
                let n = if fault(115) { kids.len().min(2) } else { kids.len() };
                for k in kids.iter().take(n) {
                    let rest = dom.andnot(&acc);
                    acc = acc.or(&self.eval(k, &rest)?);
                }
                acc
            }
            Kind::Not(k) => {
                let inner = self.eval(k, dom)?;
                if fault(101) {
                    let all = live_rows(self.info.rows, &Bitmap::new())?;
                    all.andnot(&inner)
                } else {
                    dom.andnot(&inner)
                }
            }
            Kind::Facet { field, values } => {
                let mut u = Bitmap::new();
                for v in values {
                    if let Some(b) = self.posting(field, v)? {
                        u = u.or(&b);
                    }
                }
                let est = u.and(&self.live).cardinality();
                let out = u.and(dom);
                self.record(n, est, out.cardinality());
                return Ok(out);
            }
            Kind::Prefix { field, tag, prefix } => {
                let mut u = Bitmap::new();
                self.postings(field, Some(*tag), &mut |_, canon, b| {
                    if canon.starts_with(prefix) {
                        u = u.or(&b);
                    }
                    Ok(())
                })?;
                let est = u.and(&self.live).cardinality();
                let out = u.and(dom);
                self.record(n, est, out.cardinality());
                return Ok(out);
            }
            Kind::Range { col, lo, hi } => {
                let seg = self.columns()?;
                let low_ok = |v: i64| if fault(104) { *lo < v } else { *lo <= v };
                let mut keep = Vec::new();
                let mut rows = dom.iter().peekable();
                while let Some(&first) = rows.peek() {
                    let b = seg.block_of(first)?;
                    let (start, end) = (seg.block_start(b), seg.block_end(b));
                    let vals = seg.scan_block(*col, b)?;
                    while let Some(row) = rows.next_if(|r| *r < end) {
                        if vals.get((row - start) as usize).copied().flatten().is_some_and(|v| low_ok(v) && v <= *hi) {
                            keep.push(row);
                        }
                    }
                }
                Bitmap::try_from_sorted(&keep)?
            }
            Kind::Valid { col, day } => {
                let seg = self.columns()?;
                let mut keep = Vec::new();
                for row in dom.iter() {
                    let from = seg.scan(*col, row)?;
                    let until = seg.scan(*col + 1, row)?;
                    let bad = |v: Option<i64>| v == Some(INVALID_DATE) && !fault(105);
                    if bad(from) || bad(until) {
                        continue;
                    }
                    let from_ok = from.is_none_or(|a| a == INVALID_DATE || a <= *day);
                    let until_ok = until.is_none_or(|b| b == INVALID_DATE || *day < b);
                    if from_ok && until_ok {
                        keep.push(row);
                    }
                }
                Bitmap::from_values(keep)
            }
            Kind::Text { terms } => {
                let seg = self.columns()?;
                let mut keep = Vec::new();
                for row in dom.iter() {
                    let mut cols: Vec<String> = Vec::new();
                    for c in 0..seg.text_width() {
                        if fault(111) && c > 0 {
                            break;
                        }
                        let cell = seg.text(c, row)?;
                    for s in text_cell_items(cell)? {
                            cols.push(s.to_owned());
                        }
                    }
                    if text::matches_all(terms, &cols) {
                        keep.push(row);
                    }
                }
                Bitmap::from_values(keep)
            }
            Kind::Empty => Bitmap::new(),
        };
        self.record(n, dom.cardinality(), out.cardinality());
        Ok(out)
    }
}

/// First row of `cols` past the cursor `after` (seek to at least `after`,
/// then strictly greater): the directory names the block, and only the
/// block before it is decoded to see whether the cursor falls inside it.
fn seek_after(cols: &mut LazySegment, after: &[u8], rows: u32) -> Result<u32> {
    let b = cols.blocks_before(after);
    if b > 0 && !fault(118) {
        let start = cols.block_start(b - 1);
        let ids = cols.block_ids(b - 1)?;
        let i = ids.partition_point(|x| x.as_slice() < after);
        if let Some(id) = ids.get(i) {
            let row = start + i as u32;
            return Ok(if id.as_slice() == after && !fault(102) { row + 1 } else { row });
        }
    }
    if b < cols.block_count() {
        let row = cols.block_start(b);
        return Ok(if cols.block_first(b) == after && !fault(102) { row + 1 } else { row });
    }
    Ok(rows)
}

/// Groups of one segment computed via posting bitmap intersections, added to
/// `groups` and `ungrouped`; `false`, with
/// nothing added, when the keys among the hits pass
/// [`GROUP_BITMAP_KEYS`] and the row walk must count instead. The counts
/// are the walk's: a multi-valued row counts under each of its values, two
/// fields count every key pair, and a row without a value in some group
/// field counts once as ungrouped and in no group.
fn group_bitmaps(
    seg: &Seg<'_>,
    fields: &[(String, Option<FieldType>)],
    hits: &Bitmap,
    groups: &mut BTreeMap<Vec<Key>, u64>,
    ungrouped: &mut u64,
) -> Result<bool> {
    let mut per: Vec<Vec<(Key, Bitmap)>> = Vec::with_capacity(fields.len());
    for (f, _) in fields {
        let mut keys: Vec<(Key, Bitmap)> = Vec::new();
        let mut in_dict = 0usize;
        let mut seen = Bitmap::new();
        seg.postings(f, None, &mut |tag, canon, b| {
            in_dict += 1;
            if keys.len() > GROUP_BITMAP_KEYS {
                return Ok(());
            }
            let mut rows = b.and(hits);
            if fault(121) {
                rows = rows.andnot(&seen);
                seen = seen.or(&rows);
            }
            if rows.cardinality() > 0 {
                keys.push((key_of(tag, canon)?, rows));
            }
            Ok(())
        })?;
        let n = if fault(120) { in_dict } else { keys.len() };
        let cap = if fault(125) { GROUP_BITMAP_KEYS - 1 } else { GROUP_BITMAP_KEYS };
        if n > cap {
            return Ok(false);
        }
        per.push(keys);
    }
    match per.as_slice() {
        [a] => {
            let mut any = Bitmap::new();
            for (k, rows) in a {
                *groups.entry(vec![k.clone()]).or_insert(0) += rows.cardinality();
                any = any.or(rows);
            }
            if !fault(108) {
                *ungrouped += hits.cardinality() - any.cardinality();
            }
        }
        [a, b] => {
            let pairs = if fault(124) { a.len().max(b.len()) } else { a.len() * b.len() };
            if pairs > GROUP_BITMAP_KEYS {
                return Ok(false);
            }
            let union = |xs: &[(Key, Bitmap)]| xs.iter().fold(Bitmap::new(), |u, (_, r)| u.or(r));
            let (ua, ub) = (union(a), union(b));
            let both = if fault(119) { ua.or(&ub).cardinality() } else { ua.and_cardinality(&ub) };
            for (ka, ra) in a {
                for (kb, rb) in b {
                    let n = ra.and_cardinality(rb);
                    if n > 0 {
                        *groups.entry(vec![ka.clone(), kb.clone()]).or_insert(0) += n;
                    }
                }
            }
            if !fault(108) {
                *ungrouped += hits.cardinality() - both;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// ---------------------------------------------------------------- running

/// Why the index cannot answer, or the answer.
enum Outcome {
    Done { answer: Answer, hidden: u64, explain: Box<Explain> },
    Fallback(String),
}

struct Source<'a> {
    src: &'a dyn KvSrc,
    manifest: Option<Manifest>,
    path: Path,
}

fn reason_text(r: Reason) -> String {
    format!("index does not cover the head: {r:?}")
}

fn qerr(kind: ErrorKind, span: (usize, usize), msg: String) -> Failure {
    Failure::Query(QueryError::new(kind, span, msg))
}

/// Runs `bound` on the index. The caller has checked the spec and read
/// `held` from `vis`; `root` is the table root in `snap`.
#[allow(clippy::too_many_arguments)]
fn run_index(
    r: &dyn BackendRead,
    snap: &Snapshot,
    table: &str,
    bound: &Bound,
    specs: &dyn SpecSource,
    vis: &dyn Visibility,
    held: &BTreeSet<Hash>,
    root: Option<&Hash>,
) -> std::result::Result<Outcome, Failure> {
    let Some(spec) = bound.spec.as_ref() else {
        return Ok(Outcome::Fallback("the table has no index spec".to_owned()));
    };
    let mut planner = Planner { spec, next: 0 };
    let plan = match bound.expr.as_ref().map(|e| planner.plan(e)).transpose() {
        Ok(p) => p,
        Err(why) => return Ok(Outcome::Fallback(why)),
    };
    if let Shape::Groups(fields) = &bound.shape {
        for (f, t) in fields {
            if !is_facet(spec, f, *t) {
                return Ok(Outcome::Fallback(format!("group field {f:?} is not a facet")));
            }
        }
    }
    let mem: KvMap;
    let live_src = Live(r);
    let map_src;
    let source = if snap.head && !fault(110) {
        match maint::coverage_in(r, specs, vis, Some(held), table)? {
            Coverage::Covered(view) => Source {
                src: &live_src,
                manifest: view.manifest,
                path: Path::Index,
            },
            Coverage::NotCovering(reason) => return Ok(Outcome::Fallback(reason_text(reason))),
        }
    } else if snap.head {
        let m = live_src.get(Kv::IndexMeta, &manifest_key(table))?.map(|v| Manifest::decode(&v)).transpose()?;
        Source {
            src: &live_src,
            manifest: m,
            path: Path::Index,
        }
    } else {
        mem = match root {
            Some(root) => {
                let none = BTreeSet::new();
                maint::snapshot_table_kv(r, table, spec, root, if fault(113) { &none } else { held })?
            }
            None => KvMap::new(),
        };
        map_src = MapSrc(&mem);
        let m = map_src.get(Kv::IndexMeta, &manifest_key(table))?.map(|v| Manifest::decode(&v)).transpose()?;
        Source {
            src: &map_src,
            manifest: m,
            path: Path::SnapshotIndex,
        }
    };
    let mut steps = Vec::new();
    if let Some(p) = &plan {
        flatten(p, 0, &mut steps);
    }
    let segs: Vec<SegInfo> = source.manifest.as_ref().map(|m| m.segs.clone()).unwrap_or_default();
    let hidden = source.manifest.as_ref().map_or(0, |m| m.hidden);
    let has_hidden = hidden > 0 && !fault(106);
    let (after, limit) = match &bound.shape {
        Shape::Rows { after, limit } => (after.as_deref(), *limit as usize),
        _ => (None, 0),
    };
    let take = if fault(114) { limit } else { limit + 1 };
    let mut want = Want {
        ids: matches!(bound.shape, Shape::Rows { .. }),
        ..Want::default()
    };
    if let Some(p) = &plan {
        want.add(p);
    }
    let mut matched = 0u64;
    let mut ids: Vec<Vec<u8>> = Vec::new();
    let mut groups: BTreeMap<Vec<Key>, u64> = BTreeMap::new();
    let mut ungrouped = 0u64;
    let too_many = || qerr(ErrorKind::Limit, bound.group_span, format!("more than {MAX_GROUPS} groups"));
    for info in &segs {
        let dead = load_dead(source.src, table, info.id)?;
        let live = live_rows(info.rows, &dead)?;
        let mut seg = Seg {
            src: source.src,
            table,
            info: *info,
            live: live.clone(),
            want: &want,
            segment: None,
            steps: &mut steps,
        };
        let domain = if fault(107) { live_rows(info.rows, &Bitmap::new())? } else { live.clone() };
        let hits = match &plan {
            Some(p) => seg.eval(p, &live)?,
            None => domain,
        };
        matched += hits.cardinality();
        let mut routes = (0u64, 0u64);
        match &bound.shape {
            Shape::Count => {}
            Shape::Rows { .. } => {
                let cols = seg.columns()?;
                let start = match after {
                    None => 0,
                    Some(a) => seek_after(cols, a.as_bytes(), info.rows)?,
                };
                let mut first_block = None;
                for row in hits.iter_from(start).take(take) {
                    let b = cols.block_of(row)?;
                    if fault(123) && *first_block.get_or_insert(b) != b {
                        break;
                    }
                    let local = (row - cols.block_start(b)) as usize;
                    let wrong = if fault(117) && b + 1 < cols.block_count() {
                        cols.block_ids(b + 1)?.get(local).cloned()
                    } else {
                        None
                    };
                    ids.push(match wrong {
                        Some(id) => id,
                        None => cols.id(row)?.to_vec(),
                    });
                }
            }
            Shape::Groups(fields) if fields.len() <= 2 && group_bitmaps(&seg, fields, &hits, &mut groups, &mut ungrouped)? => {
                if groups.len() > MAX_GROUPS {
                    return Err(too_many());
                }
                routes.0 = 1;
            }
            Shape::Groups(fields) => {
                routes.1 = 1;
                let mut per: Vec<BTreeMap<u32, Vec<Key>>> = Vec::with_capacity(fields.len());
                for (f, _) in fields {
                    let mut m: BTreeMap<u32, Vec<Key>> = BTreeMap::new();
                    seg.postings(f, None, &mut |tag, canon, b| {
                        let rows = b.and(&hits);
                        if rows.cardinality() > 0 {
                            let k = key_of(tag, canon)?;
                            for row in rows.iter() {
                                m.entry(row).or_default().push(k.clone());
                            }
                        }
                        Ok(())
                    })?;
                    per.push(m);
                }
                for row in hits.iter() {
                    let mut sets: Vec<Vec<Key>> = Vec::with_capacity(per.len());
                    for m in &per {
                        match m.get(&row) {
                            Some(keys) => {
                                let mut ks = keys.clone();
                                ks.sort();
                                sets.push(ks);
                            }
                            None => break,
                        }
                    }
                    if sets.len() < per.len() {
                        if !fault(108) {
                            ungrouped += 1;
                        }
                        continue;
                    }
                    let mut n: usize = 1;
                    for s in &sets {
                        match n.checked_mul(s.len()) {
                            Some(m) if m <= MAX_GROUPS => n = m,
                            _ => return Err(too_many()),
                        }
                    }
                    let mut combos: Vec<Vec<Key>> = vec![Vec::new()];
                    for keys in sets {
                        combos = combos
                            .iter()
                            .flat_map(|c| {
                                keys.iter().map(move |k| {
                                    let mut v = c.clone();
                                    v.push(k.clone());
                                    v
                                })
                            })
                            .collect();
                    }
                    for c in combos {
                        *groups.entry(c).or_insert(0) += 1;
                    }
                    if groups.len() > MAX_GROUPS {
                        return Err(too_many());
                    }
                }
            }
        }
        note_work(seg.decoded(), routes.0, routes.1);
    }
    let mut records_read = 0u64;
    let answer = match &bound.shape {
        Shape::Count => Answer::Count(Count {
            count: matched,
            snapshot: snap.commit,
            has_hidden,
        }),
        Shape::Groups(_) => Answer::Groups(Groups {
            groups: groups.into_iter().map(|(keys, count)| Group { keys, count }).collect(),
            total: matched,
            ungrouped,
            snapshot: snap.commit,
            has_hidden,
        }),
        Shape::Rows { .. } => {
            if !fault(109) {
                ids.sort();
            }
            let more = ids.len() > limit;
            ids.truncate(limit);
            let mut rows = Vec::with_capacity(ids.len());
            let Some(root) = root else {
                if ids.is_empty() {
                    return Ok(Outcome::Done {
                        answer: Answer::Rows(Page {
                            rows,
                            next_after: None,
                            snapshot: snap.commit,
                            has_hidden,
                        }),
                        hidden,
                        explain: Box::new(explain_of(source.path, steps, segs.len(), 0)),
                    });
                }
                return Ok(Outcome::Fallback("index rows for an empty table".to_owned()));
            };
            let nodes = StoreNodes(r);
            for id in &ids {
                records_read += 1;
                let Some(h) = prolly::get(&nodes, root, id)? else {
                    return Ok(Outcome::Fallback("index row is not in the table (stale index)".to_owned()));
                };
                let obj = r.object(&h)?.ok_or(Error::Corrupt {
                    page: None,
                    what: "record of a table tree is missing",
                })?;
                if obj.kind != ObjKind::RECORD {
                    return Err(Error::Corrupt {
                        page: None,
                        what: "table tree leaf is not a record",
                    }
                    .into());
                }
                if obj.repr == Repr::Masked || held.contains(&h) {
                    return Ok(Outcome::Fallback("index row is hidden (stale index)".to_owned()));
                }
                let record = Record::decode(&obj.bytes)?;
                if record.table != table || record.id.as_bytes() != id.as_slice() {
                    return Err(Error::Corrupt {
                        page: None,
                        what: "record is not under its table and id",
                    }
                    .into());
                }
                rows.push(Row {
                    id: record.id.clone(),
                    version: h,
                    record,
                });
            }
            Answer::Rows(Page {
                next_after: if more { rows.last().map(|r| r.id.clone()) } else { None },
                rows,
                snapshot: snap.commit,
                has_hidden,
            })
        }
    };
    Ok(Outcome::Done {
        answer,
        hidden,
        explain: Box::new(explain_of(source.path, steps, segs.len(), records_read)),
    })
}

fn explain_of(path: Path, steps: Vec<Step>, segments: usize, records_read: u64) -> Explain {
    Explain {
        path,
        fallback: None,
        steps,
        segments,
        records_read,
        answer: Answer::Count(Count {
            count: 0,
            snapshot: Hash::ZERO,
            has_hidden: false,
        }),
    }
}

/// The index path of [`exec::execute`]: `Some((answer, hidden rows))` when
/// the index answered, `None` when the brute-force path must run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn indexed(
    r: &dyn BackendRead,
    snap: &Snapshot,
    table: &str,
    bound: &Bound,
    specs: &dyn SpecSource,
    vis: &dyn Visibility,
    held: &BTreeSet<Hash>,
    root: Option<&Hash>,
) -> std::result::Result<Option<(Answer, u64)>, Failure> {
    Ok(match run_index(r, snap, table, bound, specs, vis, held, root)? {
        Outcome::Done { answer, hidden, .. } => Some((answer, hidden)),
        Outcome::Fallback(_) => None,
    })
}

/// Runs `text` on `table` like [`exec::run`] and reports how: the path,
/// why the index was not used, and the plan steps with their row counts.
/// Same visibility as a query ([`exec::ReplayHolds`]).
pub fn explain(r: &dyn BackendRead, table: &str, text: &str, ctx: &Context<'_>) -> std::result::Result<Explain, Failure> {
    explain_with(r, table, text, ctx, &exec::ReplayHolds)
}

/// [`explain`] with another visibility provider (local owner and tests).
pub fn explain_with(
    r: &dyn BackendRead,
    table: &str,
    text: &str,
    ctx: &Context<'_>,
    vis: &dyn Visibility,
) -> std::result::Result<Explain, Failure> {
    let ast = parse(text)?;
    let snap = exec::resolve(r, ast.at.as_ref(), ctx.providers)?;
    let spec = ctx.specs.spec(r, &snap.db_root, table)?;
    let root = exec::table_root(r, &snap, table)?;
    if spec.is_none() && root.is_none() {
        return Err(qerr(ErrorKind::UnknownTable, (0, 0), format!("no table {table:?}")));
    }
    let bound = ast.bind(spec.as_ref())?;
    let held = vis.held(r)?;
    let brute = |why: String| -> std::result::Result<Explain, Failure> {
        let counted = exec::owner::execute(r, &snap, table, &bound, ctx, &BruteOnly(vis))?;
        let records_read = match root {
            Some(root) => {
                let mut n = 0u64;
                prolly::scan(&StoreNodes(r), &root, None, &mut |_, _| {
                    n += 1;
                    std::ops::ControlFlow::Continue(())
                })?;
                if fault(116) { n } else { n.saturating_sub(counted.hidden_rows) }
            }
            None => 0,
        };
        Ok(Explain {
            path: Path::BruteForce,
            fallback: Some(why),
            steps: Vec::new(),
            segments: 0,
            records_read,
            answer: counted.answer,
        })
    };
    match run_index(r, &snap, table, &bound, ctx.specs, vis, &held, root.as_ref())? {
        Outcome::Done { answer, explain, .. } => Ok(Explain { answer, ..*explain }),
        Outcome::Fallback(why) => brute(why),
    }
}

/// The same held set under a provider id no stamp carries, so the
/// brute-force path runs.
struct BruteOnly<'a>(&'a dyn Visibility);

impl Visibility for BruteOnly<'_> {
    fn id(&self) -> &str {
        "explain-brute-force"
    }

    fn held(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        self.0.held(r)
    }
}
