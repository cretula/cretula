// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Column blocks for one segment.
//!
//! Rows are in id byte order. A block ends at [`BLOCK_ROWS`] rows or
//! [`BLOCK_RAW_BYTES`] of raw field bytes, whichever comes first. One row
//! heavier than that limit is a block by itself; it is not dropped.
//!
//! Each column is its own blob, so a scan of one column does not decode
//! the others. Ids are prefix-compressed with a full restart every 16
//! rows. A scan column is the minimum `i64`, a fixed-width unsigned delta
//! (1, 2, 4, or 8 bytes, the narrowest that fits), and a presence bitset.
//! Dates are days as `i64`, not a truncated `u16`. Text is a length-prefixed
//! frame, VLZ-compressed when that is smaller. SimHash is a presence
//! bitset plus one `u64` per present row. There is no summary column.
//!
//! [`Segment::seek_id`] finds an id. [`Segment::seek_id_at_least`] finds
//! the first id that is greater than or equal, for a cursor.

use crate::index::roaring::Bitmap;
use crate::index::{corrupt, limit, MAX_SEGMENT_ROWS};
use crate::vlz;
use crate::Result;

/// Most rows in one block.
pub const BLOCK_ROWS: usize = 1024;

/// Raw field bytes that close a block. The next row starts a new block.
pub const BLOCK_RAW_BYTES: usize = 4 * 1024 * 1024;

/// Longest id, matching the store key cap.
pub const MAX_ID_LEN: usize = 1024;

/// Longest text stored in one row.
pub const MAX_TEXT_LEN: usize = 16 * 1024 * 1024;

const RESTART: usize = 16;

/// One projected row. Text is already normalized. SimHash is already hashed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjRow {
    /// Id bytes. Compared as unsigned bytes.
    pub id: Vec<u8>,
    /// Scan columns, missing where the field is absent.
    pub scans: Vec<Option<i64>>,
    /// Text columns, in spec order.
    pub texts: Vec<Vec<u8>>,
    /// Fingerprint, when the row has one.
    pub simhash: Option<u64>,
}

/// Where a live id sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loc {
    /// Segment id.
    pub segment: u32,
    /// Row inside that segment.
    pub row: u32,
}

#[derive(Clone, Debug)]
struct Block {
    start_row: u32,
    ids: Vec<Vec<u8>>,
    scans: Vec<Vec<Option<i64>>>,
    texts: Vec<Vec<Vec<u8>>>,
    simhash: Vec<Option<u64>>,
}

/// A segment's column blocks, decoded.
#[derive(Clone, Debug)]
pub struct Segment {
    n_scan: usize,
    n_text: usize,
    blocks: Vec<Block>,
}

/// Manifest plus one blob per column per block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedSegment {
    /// Block directory.
    pub manifest: Vec<u8>,
    /// Column blobs, block by block: id, scans, texts, simhash.
    pub blobs: Vec<Vec<u8>>,
}

/// A segment read for one query: the directory and every blob header are
/// checked when it opens; a block's payload of one
/// kind is decoded the first time the query asks for it, with the same
/// checks and error names as [`Segment::decode`]. A payload never asked
/// for is not decoded, so damage there is reported by `verify`, not by
/// this query. Only the kinds `keep` accepted at open are held.
#[cfg(feature = "store")]
#[derive(Debug)]
pub(crate) struct LazySegment {
    n_scan: usize,
    n_text: usize,
    dirs: Vec<Dir>,
    blobs: Vec<Option<Vec<u8>>>,
    ids: Vec<Option<Vec<Vec<u8>>>>,
    scans: Vec<Option<Vec<Option<i64>>>>,
    texts: Vec<Option<Vec<Vec<u8>>>>,
    hashes: Vec<Option<Vec<Option<u64>>>>,
    hint: usize,
    /// Blocks decoded so far: ids, scan columns, text columns.
    pub(crate) decoded: [u64; 3],
}

#[cfg(feature = "store")]
#[derive(Debug)]
struct Dir {
    start_row: u32,
    n_rows: u32,
    first: Vec<u8>,
}

#[cfg(feature = "store")]
impl LazySegment {
    /// Checks the directory: magic, row limit, entries, start rows, and
    /// the first ids in strictly increasing order.
    pub(crate) fn open(m: &[u8]) -> Result<Self> {
        if m.len() < 4 + 4 + 2 + 2 + 4 || &m[..4] != b"SEG1" {
            return Err(corrupt("column magic"));
        }
        let mut i = 4;
        let row_count = read_u32(m, &mut i)?;
        if row_count > MAX_SEGMENT_ROWS {
            return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
        }
        let n_scan = read_u16(m, &mut i)? as usize;
        let n_text = read_u16(m, &mut i)? as usize;
        let n_blocks = read_u32(m, &mut i)? as usize;
        let mut dirs: Vec<Dir> = Vec::new();
        for _ in 0..n_blocks {
            let start_row = read_u32(m, &mut i)?;
            let n_rows = read_u32(m, &mut i)? as usize;
            let id_len = read_u16(m, &mut i)? as usize;
            if n_rows == 0 || n_rows > BLOCK_ROWS || m.len() < i + id_len {
                return Err(corrupt("column row count"));
            }
            let first = m[i..i + id_len].to_vec();
            i += id_len;
            dirs.push(Dir { start_row, n_rows: n_rows as u32, first });
        }
        if i != m.len() {
            return Err(corrupt("column trailing"));
        }
        let mut seen = 0u32;
        for (k, d) in dirs.iter().enumerate() {
            if d.start_row != seen {
                return Err(corrupt("column row count"));
            }
            if k > 0 && dirs[k - 1].first.as_slice() >= d.first.as_slice() {
                return Err(corrupt("column id order"));
            }
            seen = match seen.checked_add(d.n_rows) {
                Some(n) if n <= MAX_SEGMENT_ROWS => n,
                _ => return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS))),
            };
        }
        if seen != row_count {
            return Err(corrupt("column row count"));
        }
        let n = dirs.len();
        Ok(Self {
            n_scan,
            n_text,
            dirs,
            blobs: Vec::new(),
            ids: vec![None; n],
            scans: vec![None; n * n_scan],
            texts: vec![None; n * n_text],
            hashes: vec![None; n],
            hint: 0,
            decoded: [0; 3],
        })
    }

    fn per_block(&self) -> usize {
        2 + self.n_scan + self.n_text
    }

    fn expected(&self, index: usize) -> Option<(u8, u16, u32)> {
        let per = self.per_block();
        let dir = self.dirs.get(index / per)?;
        let off = index % per;
        Some(if off == 0 {
            (1, 0, dir.start_row)
        } else if off <= self.n_scan {
            (2, (off - 1) as u16, dir.start_row)
        } else if off <= self.n_scan + self.n_text {
            (3, (off - 1 - self.n_scan) as u16, dir.start_row)
        } else {
            (4, 0, dir.start_row)
        })
    }

    /// The next blob in key order: its 7-byte header must be the one the
    /// directory expects. The payload is held only when `keep(kind, col)`.
    pub(crate) fn push_blob(&mut self, blob: &[u8], keep: &dyn Fn(u8, u16) -> bool) -> Result<()> {
        let Some((kind, col, start_row)) = self.expected(self.blobs.len()) else {
            return Err(corrupt("column row count"));
        };
        if blob.len() < 7 {
            return Err(corrupt("column truncated"));
        }
        if blob[0] != kind {
            return Err(corrupt("column magic"));
        }
        let got_col = u16::from_le_bytes([blob[1], blob[2]]);
        let got_row = u32::from_le_bytes([blob[3], blob[4], blob[5], blob[6]]);
        if got_col != col || got_row != start_row {
            return Err(corrupt("column row count"));
        }
        self.blobs.push(keep(kind, col).then(|| blob[7..].to_vec()));
        Ok(())
    }

    /// After the last blob: the count must match the directory.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.blobs.len() != self.dirs.len() * self.per_block() {
            return Err(corrupt("column row count"));
        }
        Ok(())
    }

    /// Blocks.
    pub(crate) fn block_count(&self) -> usize {
        self.dirs.len()
    }

    /// First row of block `b`.
    pub(crate) fn block_start(&self, b: usize) -> u32 {
        self.dirs.get(b).map_or(0, |d| d.start_row)
    }

    /// First id of block `b`, from the directory.
    pub(crate) fn block_first(&self, b: usize) -> &[u8] {
        self.dirs.get(b).map_or(b"", |d| d.first.as_slice())
    }

    /// Blocks whose directory first id is `< id`.
    pub(crate) fn blocks_before(&self, id: &[u8]) -> usize {
        self.dirs.partition_point(|d| d.first.as_slice() < id)
    }

    /// Text columns declared for this segment.
    pub(crate) fn text_width(&self) -> usize {
        self.n_text
    }

    /// Block of `row`.
    pub(crate) fn block_of(&mut self, row: u32) -> Result<usize> {
        let in_block = |d: &Dir| d.start_row <= row && row - d.start_row < d.n_rows;
        if self.dirs.get(self.hint).is_some_and(in_block) {
            return Ok(self.hint);
        }
        let b = self.dirs.partition_point(|d| d.start_row <= row);
        if b == 0 || !in_block(&self.dirs[b - 1]) {
            return Err(crate::Error::invalid("row"));
        }
        self.hint = b - 1;
        Ok(b - 1)
    }

    fn payload(&self, index: usize) -> Result<&[u8]> {
        match self.blobs.get(index) {
            Some(Some(p)) => Ok(p),
            _ => Err(crate::Error::invalid("column not loaded")),
        }
    }

    /// Ids of block `b`.
    pub(crate) fn block_ids(&mut self, b: usize) -> Result<&[Vec<u8>]> {
        if b >= self.dirs.len() {
            return Err(crate::Error::invalid("block"));
        }
        if self.ids[b].is_none() {
            let ids = decode_ids(self.payload(b * self.per_block())?)?;
            let dir = &self.dirs[b];
            if ids.len() != dir.n_rows as usize || ids.first() != Some(&dir.first) {
                return Err(corrupt("column id order"));
            }
            if let (Some(last), Some(next)) = (ids.last(), self.dirs.get(b + 1))
                && last.as_slice() >= next.first.as_slice()
            {
                return Err(corrupt("column id order"));
            }
            self.decoded[0] += 1;
            self.ids[b] = Some(ids);
        }
        Ok(self.ids[b].as_deref().unwrap_or_default())
    }

    /// Id of a row.
    pub(crate) fn id(&mut self, row: u32) -> Result<&[u8]> {
        let b = self.block_of(row)?;
        let local = (row - self.dirs[b].start_row) as usize;
        Ok(&self.block_ids(b)?[local])
    }

    /// One past the last row of block `b`.
    pub(crate) fn block_end(&self, b: usize) -> u32 {
        self.dirs.get(b).map_or(0, |d| d.start_row + d.n_rows)
    }

    /// Scan column `col` of block `b`, one slot per row of the block.
    pub(crate) fn scan_block(&mut self, col: usize, b: usize) -> Result<&[Option<i64>]> {
        if col >= self.n_scan {
            return Err(crate::Error::invalid("scan column"));
        }
        if b >= self.dirs.len() {
            return Err(crate::Error::invalid("block"));
        }
        let slot = b * self.n_scan + col;
        if self.scans[slot].is_none() {
            let vals = decode_scan(self.payload(b * self.per_block() + 1 + col)?)?;
            if vals.len() != self.dirs[b].n_rows as usize {
                return Err(corrupt("column row count"));
            }
            self.decoded[1] += 1;
            self.scans[slot] = Some(vals);
        }
        Ok(self.scans[slot].as_deref().unwrap_or_default())
    }

    /// Scan value at `(col, row)`, as [`Segment::scan`].
    pub(crate) fn scan(&mut self, col: usize, row: u32) -> Result<Option<i64>> {
        if col >= self.n_scan {
            return Err(crate::Error::invalid("scan column"));
        }
        let b = self.block_of(row)?;
        let local = (row - self.dirs[b].start_row) as usize;
        Ok(self.scan_block(col, b)?.get(local).copied().flatten())
    }

    /// Text at `(col, row)`, as [`Segment::text`].
    pub(crate) fn text(&mut self, col: usize, row: u32) -> Result<&[u8]> {
        if col >= self.n_text {
            return Err(crate::Error::invalid("text column"));
        }
        let b = self.block_of(row)?;
        let local = (row - self.dirs[b].start_row) as usize;
        let slot = b * self.n_text + col;
        if self.texts[slot].is_none() {
            let vals = decode_texts(self.payload(b * self.per_block() + 1 + self.n_scan + col)?)?;
            if vals.len() != self.dirs[b].n_rows as usize {
                return Err(corrupt("column row count"));
            }
            self.decoded[2] += 1;
            self.texts[slot] = Some(vals);
        }
        Ok(self.texts[slot].as_ref().and_then(|v| v.get(local)).map_or(&[][..], Vec::as_slice))
    }

    /// SimHash column of block `b`, one slot per row of the block.
    pub(crate) fn simhash_block(&mut self, b: usize) -> Result<&[Option<u64>]> {
        if b >= self.dirs.len() {
            return Err(crate::Error::invalid("block"));
        }
        if self.hashes[b].is_none() {
            let vals = decode_simhash(self.payload((b + 1) * self.per_block() - 1)?)?;
            if vals.len() != self.dirs[b].n_rows as usize {
                return Err(corrupt("column row count"));
            }
            self.hashes[b] = Some(vals);
        }
        Ok(self.hashes[b].as_deref().unwrap_or_default())
    }
}

/// Live ids of one or more segments. Dead rows are absent.
#[derive(Clone, Debug, Default)]
pub struct Locator {
    ids: Vec<Vec<u8>>,
    segs: Vec<u32>,
    rows: Vec<u32>,
}

impl Segment {
    /// Builds a segment. Ids must be strictly increasing. More than
    /// [`MAX_SEGMENT_ROWS`] rows is [`crate::Error::Limit`].
    pub fn build(rows: &[ProjRow], n_scan: usize, n_text: usize) -> Result<Self> {
        if rows.len() as u64 > u64::from(MAX_SEGMENT_ROWS) {
            return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
        }
        for w in rows.windows(2) {
            if w[0].id.as_slice() >= w[1].id.as_slice() {
                return Err(crate::Error::invalid("segment ids are not strictly sorted"));
            }
        }
        for row in rows {
            if row.scans.len() != n_scan || row.texts.len() != n_text {
                return Err(crate::Error::invalid("segment row width"));
            }
            if row.id.len() > MAX_ID_LEN {
                return Err(limit("id length", MAX_ID_LEN as u64));
            }
            for text in &row.texts {
                if text.len() > MAX_TEXT_LEN {
                    return Err(limit("text bytes", MAX_TEXT_LEN as u64));
                }
            }
        }
        let mut blocks = Vec::new();
        let mut start = 0;
        let mut acc = 0usize;
        for i in 0..rows.len() {
            let w = raw_weight(&rows[i]);
            let split = i > start && (i - start >= BLOCK_ROWS || acc.saturating_add(w) > BLOCK_RAW_BYTES);
            if split {
                blocks.push(make_block(rows, start, i)?);
                start = i;
                acc = 0;
            }
            acc = acc.saturating_add(raw_weight(&rows[i]));
        }
        if start < rows.len() {
            blocks.push(make_block(rows, start, rows.len())?);
        }
        Ok(Self { n_scan, n_text, blocks })
    }

    /// Rows in the segment.
    #[must_use]
    pub fn row_count(&self) -> u32 {
        match self.blocks.last() {
            Some(b) => b.start_row + b.ids.len() as u32,
            None => 0,
        }
    }

    /// Blocks.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// First row of block `index`.
    #[must_use]
    pub fn block_start(&self, index: usize) -> Option<u32> {
        self.blocks.get(index).map(|b| b.start_row)
    }

    /// Scan columns declared for this segment.
    #[must_use]
    pub fn scan_width(&self) -> usize {
        self.n_scan
    }

    /// Text columns declared for this segment.
    #[must_use]
    pub fn text_width(&self) -> usize {
        self.n_text
    }

    /// Row whose id is `id`.
    pub fn seek_id(&self, id: &[u8]) -> Result<Option<u32>> {
        let Some(row) = self.seek_id_at_least(id)? else {
            return Ok(None);
        };
        Ok(if self.id(row)? == id { Some(row) } else { None })
    }

    /// First row whose id is `≥ id`.
    pub fn seek_id_at_least(&self, id: &[u8]) -> Result<Option<u32>> {
        if self.blocks.is_empty() {
            return Ok(None);
        }
        let b = self.blocks.partition_point(|bl| bl.ids[0].as_slice() < id);
        if b > 0 {
            let prev = &self.blocks[b - 1];
            let i = prev.ids.partition_point(|x| x.as_slice() < id);
            if i < prev.ids.len() {
                return Ok(Some(prev.start_row + i as u32));
            }
        }
        if b < self.blocks.len() {
            return Ok(Some(self.blocks[b].start_row));
        }
        Ok(None)
    }

    /// Id of a row.
    pub fn id(&self, row: u32) -> Result<&[u8]> {
        let (block, local) = self.locate(row)?;
        Ok(&block.ids[local])
    }

    /// Scan value at `(col, row)`. The outer error is a bad index. The
    /// inner `None` is an absent field.
    pub fn scan(&self, col: usize, row: u32) -> Result<Option<i64>> {
        if col >= self.n_scan {
            return Err(crate::Error::invalid("scan column"));
        }
        let (block, local) = self.locate(row)?;
        Ok(block.scans[col][local])
    }

    /// Text at `(col, row)`.
    pub fn text(&self, col: usize, row: u32) -> Result<&[u8]> {
        if col >= self.n_text {
            return Err(crate::Error::invalid("text column"));
        }
        let (block, local) = self.locate(row)?;
        Ok(&block.texts[col][local])
    }

    /// SimHash at `row`.
    pub fn simhash(&self, row: u32) -> Result<Option<u64>> {
        let (block, local) = self.locate(row)?;
        Ok(block.simhash[local])
    }

    /// Encodes the manifest and one blob per column.
    pub fn encode(&self) -> Result<EncodedSegment> {
        let mut manifest = Vec::new();
        manifest.extend_from_slice(b"SEG1");
        manifest.extend_from_slice(&self.row_count().to_le_bytes());
        manifest.extend_from_slice(&(self.n_scan as u16).to_le_bytes());
        manifest.extend_from_slice(&(self.n_text as u16).to_le_bytes());
        manifest.extend_from_slice(&(self.blocks.len() as u32).to_le_bytes());
        let mut blobs = Vec::new();
        for block in &self.blocks {
            manifest.extend_from_slice(&block.start_row.to_le_bytes());
            manifest.extend_from_slice(&(block.ids.len() as u32).to_le_bytes());
            let first = block.ids.first().map(Vec::as_slice).unwrap_or(b"");
            manifest.extend_from_slice(&(first.len() as u16).to_le_bytes());
            manifest.extend_from_slice(first);
            blobs.push(wrap(1, 0, block.start_row, &encode_ids(&block.ids)?));
            for (col, scan) in block.scans.iter().enumerate() {
                blobs.push(wrap(2, col as u16, block.start_row, &encode_scan(scan)?));
            }
            for (col, text) in block.texts.iter().enumerate() {
                blobs.push(wrap(3, col as u16, block.start_row, &encode_texts(text)?));
            }
            blobs.push(wrap(4, 0, block.start_row, &encode_simhash(&block.simhash)?));
        }
        Ok(EncodedSegment { manifest, blobs })
    }

    /// Inverse of [`Segment::encode`].
    pub fn decode(encoded: &EncodedSegment) -> Result<Self> {
        let m = &encoded.manifest;
        if m.len() < 4 + 4 + 2 + 2 + 4 || &m[..4] != b"SEG1" {
            return Err(corrupt("column magic"));
        }
        let mut i = 4;
        let row_count = read_u32(m, &mut i)?;
        if row_count > MAX_SEGMENT_ROWS {
            return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
        }
        let n_scan = read_u16(m, &mut i)? as usize;
        let n_text = read_u16(m, &mut i)? as usize;
        let n_blocks = read_u32(m, &mut i)? as usize;
        let mut expect_blobs = Vec::new();
        let mut dirs = Vec::new();
        for _ in 0..n_blocks {
            let start_row = read_u32(m, &mut i)?;
            let n_rows = read_u32(m, &mut i)? as usize;
            let id_len = read_u16(m, &mut i)? as usize;
            if n_rows == 0 || n_rows > BLOCK_ROWS || m.len() < i + id_len {
                return Err(corrupt("column row count"));
            }
            let first = m[i..i + id_len].to_vec();
            i += id_len;
            dirs.push((start_row, n_rows, first));
            expect_blobs.push((1u8, 0u16, start_row));
            for col in 0..n_scan {
                expect_blobs.push((2, col as u16, start_row));
            }
            for col in 0..n_text {
                expect_blobs.push((3, col as u16, start_row));
            }
            expect_blobs.push((4, 0, start_row));
        }
        if i != m.len() {
            return Err(corrupt("column trailing"));
        }
        if encoded.blobs.len() != expect_blobs.len() {
            return Err(corrupt("column row count"));
        }
        let mut blocks = Vec::with_capacity(n_blocks);
        let mut blob_i = 0;
        let mut seen_rows = 0u32;
        let mut prev_last: Option<Vec<u8>> = None;
        for (start_row, n_rows, first) in dirs {
            if start_row != seen_rows {
                return Err(corrupt("column row count"));
            }
            let (_, ids) = take_blob(&encoded.blobs, &mut blob_i, 1, 0, start_row)?;
            let ids = decode_ids(&ids)?;
            if ids.len() != n_rows || ids.first() != Some(&first) {
                return Err(corrupt("column id order"));
            }
            if let Some(prev) = &prev_last
                && prev.as_slice() >= ids[0].as_slice()
            {
                return Err(corrupt("column id order"));
            }
            let Some(last) = ids.last() else {
                return Err(corrupt("column id order"));
            };
            prev_last = Some(last.clone());
            let mut scans = Vec::with_capacity(n_scan);
            for col in 0..n_scan {
                let (_, raw) = take_blob(&encoded.blobs, &mut blob_i, 2, col as u16, start_row)?;
                let col_vals = decode_scan(&raw)?;
                if col_vals.len() != n_rows {
                    return Err(corrupt("column row count"));
                }
                scans.push(col_vals);
            }
            let mut texts = Vec::with_capacity(n_text);
            for col in 0..n_text {
                let (_, raw) = take_blob(&encoded.blobs, &mut blob_i, 3, col as u16, start_row)?;
                let col_vals = decode_texts(&raw)?;
                if col_vals.len() != n_rows {
                    return Err(corrupt("column row count"));
                }
                texts.push(col_vals);
            }
            let (_, raw) = take_blob(&encoded.blobs, &mut blob_i, 4, 0, start_row)?;
            let simhash = decode_simhash(&raw)?;
            if simhash.len() != n_rows {
                return Err(corrupt("column row count"));
            }
            let Some(next) = seen_rows.checked_add(n_rows as u32) else {
                return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
            };
            if next > MAX_SEGMENT_ROWS {
                return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
            }
            seen_rows = next;
            blocks.push(Block { start_row, ids, scans, texts, simhash });
        }
        if seen_rows != row_count || blob_i != encoded.blobs.len() {
            return Err(corrupt("column row count"));
        }
        Ok(Self { n_scan, n_text, blocks })
    }

    fn locate(&self, row: u32) -> Result<(&Block, usize)> {
        let b = self.blocks.partition_point(|bl| bl.start_row <= row);
        if b == 0 {
            return Err(crate::Error::invalid("row"));
        }
        let block = &self.blocks[b - 1];
        let local = (row - block.start_row) as usize;
        if local >= block.ids.len() {
            return Err(crate::Error::invalid("row"));
        }
        Ok((block, local))
    }
}

impl Locator {
    /// Live rows of one segment. `ids` is in row order and strictly
    /// increasing. A dead row at or past `ids.len()` is corrupt.
    pub fn from_live(segment: u32, ids: &[Vec<u8>], dead: &Bitmap) -> Result<Self> {
        if ids.len() as u64 > u64::from(MAX_SEGMENT_ROWS) {
            return Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)));
        }
        for w in ids.windows(2) {
            if w[0].as_slice() >= w[1].as_slice() {
                return Err(crate::Error::invalid("segment ids are not strictly sorted"));
            }
        }
        if dead.iter_from(ids.len() as u32).next().is_some() {
            return Err(corrupt("dead row"));
        }
        let mut out = Self::default();
        for (row, id) in ids.iter().enumerate() {
            if !dead.contains(row as u32) {
                out.ids.push(id.clone());
                out.segs.push(segment);
                out.rows.push(row as u32);
            }
        }
        Ok(out)
    }

    /// Id lookup.
    #[must_use]
    pub fn seek(&self, id: &[u8]) -> Option<Loc> {
        let i = self.ids.binary_search_by(|x| x.as_slice().cmp(id)).ok()?;
        Some(Loc { segment: self.segs[i], row: self.rows[i] })
    }

    /// Entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// No entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Merges two locators. The same id in both is
    /// [`crate::Error::Invalid`].
    pub fn merge(a: &Self, b: &Self) -> Result<Self> {
        let mut out = Self::default();
        let mut i = 0;
        let mut j = 0;
        while i < a.ids.len() && j < b.ids.len() {
            match a.ids[i].as_slice().cmp(b.ids[j].as_slice()) {
                std::cmp::Ordering::Equal => {
                    return Err(crate::Error::invalid("locator id"));
                }
                std::cmp::Ordering::Less => {
                    out.push_from(a, i);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    out.push_from(b, j);
                    j += 1;
                }
            }
        }
        while i < a.ids.len() {
            out.push_from(a, i);
            i += 1;
        }
        while j < b.ids.len() {
            out.push_from(b, j);
            j += 1;
        }
        Ok(out)
    }

    fn push_from(&mut self, other: &Self, i: usize) {
        self.ids.push(other.ids[i].clone());
        self.segs.push(other.segs[i]);
        self.rows.push(other.rows[i]);
    }
}

fn raw_weight(row: &ProjRow) -> usize {
    let mut n = row.id.len();
    for slot in &row.scans {
        if slot.is_some() {
            n += 8;
        }
    }
    for text in &row.texts {
        n += text.len();
    }
    if row.simhash.is_some() {
        n += 8;
    }
    n
}

fn make_block(rows: &[ProjRow], start: usize, end: usize) -> Result<Block> {
    let slice = &rows[start..end];
    let n_scan = slice.first().map(|r| r.scans.len()).unwrap_or(0);
    let n_text = slice.first().map(|r| r.texts.len()).unwrap_or(0);
    let mut scans = vec![Vec::with_capacity(slice.len()); n_scan];
    let mut texts = vec![Vec::with_capacity(slice.len()); n_text];
    let mut ids = Vec::with_capacity(slice.len());
    let mut simhash = Vec::with_capacity(slice.len());
    for row in slice {
        ids.push(row.id.clone());
        for (col, slot) in row.scans.iter().enumerate() {
            scans[col].push(*slot);
        }
        for (col, text) in row.texts.iter().enumerate() {
            texts[col].push(text.clone());
        }
        simhash.push(row.simhash);
    }
    Ok(Block { start_row: start as u32, ids, scans, texts, simhash })
}

fn wrap(kind: u8, col: u16, start_row: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.push(kind);
    out.extend_from_slice(&col.to_le_bytes());
    out.extend_from_slice(&start_row.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn take_blob(blobs: &[Vec<u8>], i: &mut usize, kind: u8, col: u16, start_row: u32) -> Result<(u16, Vec<u8>)> {
    let blob = blobs.get(*i).ok_or_else(|| corrupt("column truncated"))?;
    *i += 1;
    if blob.len() < 7 {
        return Err(corrupt("column truncated"));
    }
    if blob[0] != kind {
        return Err(corrupt("column magic"));
    }
    let got_col = u16::from_le_bytes([blob[1], blob[2]]);
    let got_row = u32::from_le_bytes([blob[3], blob[4], blob[5], blob[6]]);
    if got_col != col || got_row != start_row {
        return Err(corrupt("column row count"));
    }
    Ok((got_col, blob[7..].to_vec()))
}

fn encode_ids(ids: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"IDC1");
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    out.extend_from_slice(&(RESTART as u16).to_le_bytes());
    let mut prev: &[u8] = b"";
    for (i, id) in ids.iter().enumerate() {
        let shared = if i % RESTART == 0 { 0 } else { common_prefix(prev, id) };
        let suffix = &id[shared..];
        out.extend_from_slice(&(shared as u16).to_le_bytes());
        out.extend_from_slice(&(suffix.len() as u32).to_le_bytes());
        out.extend_from_slice(suffix);
        prev = id;
    }
    Ok(out)
}

fn decode_ids(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.len() < 10 || &bytes[..4] != b"IDC1" {
        return Err(corrupt("column magic"));
    }
    let mut i = 4;
    let n = read_u32(bytes, &mut i)? as usize;
    let restart = read_u16(bytes, &mut i)? as usize;
    if restart != RESTART || n > BLOCK_ROWS {
        return Err(corrupt("column row count"));
    }
    let mut ids = Vec::with_capacity(n);
    let mut prev = Vec::new();
    for row in 0..n {
        let shared = read_u16(bytes, &mut i)? as usize;
        let suffix_len = read_u32(bytes, &mut i)? as usize;
        if (row == 0 || row % RESTART == 0) && shared != 0 {
            return Err(corrupt("column id order"));
        }
        if shared > prev.len() || suffix_len > MAX_ID_LEN || bytes.len() < i + suffix_len {
            return Err(corrupt("column truncated"));
        }
        let mut id = prev[..shared].to_vec();
        id.extend_from_slice(&bytes[i..i + suffix_len]);
        i += suffix_len;
        if id.len() > MAX_ID_LEN || (!prev.is_empty() && prev.as_slice() >= id.as_slice()) {
            return Err(corrupt("column id order"));
        }
        prev = id.clone();
        ids.push(id);
    }
    if i != bytes.len() {
        return Err(corrupt("column trailing"));
    }
    Ok(ids)
}

fn encode_scan(col: &[Option<i64>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SCN1");
    out.extend_from_slice(&(col.len() as u32).to_le_bytes());
    let present: Vec<i64> = col.iter().copied().flatten().collect();
    let bits = presence(col.len(), col.iter().map(Option::is_some));
    if present.is_empty() {
        out.push(0);
        out.extend_from_slice(&bits);
        return Ok(out);
    }
    let min = present.iter().copied().min().unwrap_or(0);
    let max = present.iter().copied().max().unwrap_or(min);
    let width = width_of(min, max);
    out.push(width);
    out.extend_from_slice(&min.to_le_bytes());
    out.extend_from_slice(&bits);
    for v in col.iter().flatten() {
        let delta = (*v as i128) - (min as i128);
        write_delta(&mut out, delta, width);
    }
    Ok(out)
}

fn decode_scan(bytes: &[u8]) -> Result<Vec<Option<i64>>> {
    if bytes.len() < 9 || &bytes[..4] != b"SCN1" {
        return Err(corrupt("column magic"));
    }
    let mut i = 4;
    let n = read_u32(bytes, &mut i)? as usize;
    if n == 0 || n > BLOCK_ROWS || i >= bytes.len() {
        return Err(corrupt("column row count"));
    }
    let width = bytes[i];
    i += 1;
    if !matches!(width, 0 | 1 | 2 | 4 | 8) {
        return Err(corrupt("column width"));
    }
    let min = if width == 0 {
        None
    } else {
        if bytes.len() < i + 8 {
            return Err(corrupt("column truncated"));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i..i + 8]);
        i += 8;
        Some(i64::from_le_bytes(b))
    };
    let bit_len = n.div_ceil(8);
    if bytes.len() < i + bit_len {
        return Err(corrupt("column truncated"));
    }
    let bits = &bytes[i..i + bit_len];
    i += bit_len;
    check_unused(bits, n)?;
    let mut rows = Vec::new();
    for row in 0..n {
        if bit(bits, row) {
            rows.push(row);
        }
    }
    if width == 0 {
        if !rows.is_empty() || i != bytes.len() {
            return Err(corrupt("column width"));
        }
        return Ok(vec![None; n]);
    }
    let min = min.unwrap_or(0);
    let need = rows.len() * width as usize;
    if bytes.len() != i + need {
        return Err(corrupt("column truncated"));
    }
    let mut values = Vec::with_capacity(rows.len());
    for _ in &rows {
        let delta = read_delta(&bytes[i..i + width as usize], width)?;
        i += width as usize;
        let wide = (min as i128) + delta;
        if wide < i64::MIN as i128 || wide > i64::MAX as i128 {
            return Err(corrupt("column width"));
        }
        values.push(wide as i64);
    }
    let actual_min = values.iter().copied().min().unwrap_or(min);
    let actual_max = values.iter().copied().max().unwrap_or(min);
    if actual_min != min || width_of(actual_min, actual_max) != width {
        return Err(corrupt("column width"));
    }
    let mut out = vec![None; n];
    for (row, value) in rows.into_iter().zip(values) {
        out[row] = Some(value);
    }
    Ok(out)
}

fn encode_texts(texts: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    for text in texts {
        if text.len() > MAX_TEXT_LEN {
            return Err(limit("text bytes", MAX_TEXT_LEN as u64));
        }
        frame.extend_from_slice(&(text.len() as u32).to_le_bytes());
        frame.extend_from_slice(text);
    }
    let cap = MAX_TEXT_LEN.saturating_add(4 * texts.len());
    if frame.len() > cap {
        return Err(limit("text bytes", MAX_TEXT_LEN as u64));
    }
    let packed = vlz::compress(&frame);
    let mut out = Vec::new();
    out.extend_from_slice(b"TXT1");
    out.extend_from_slice(&(texts.len() as u32).to_le_bytes());
    if packed.len() < frame.len() {
        out.push(1);
        out.extend_from_slice(&packed);
    } else {
        out.push(0);
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

fn decode_texts(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.len() < 9 || &bytes[..4] != b"TXT1" {
        return Err(corrupt("column magic"));
    }
    let mut i = 4;
    let n = read_u32(bytes, &mut i)? as usize;
    if n == 0 || n > BLOCK_ROWS || i >= bytes.len() {
        return Err(corrupt("column row count"));
    }
    let flag = bytes[i];
    i += 1;
    let cap = MAX_TEXT_LEN.saturating_add(4 * n);
    let frame = if flag == 1 {
        vlz::decompress(&bytes[i..], cap).map_err(|_| corrupt("column text"))?
    } else if flag == 0 {
        if bytes.len() - i > cap {
            return Err(limit("text bytes", MAX_TEXT_LEN as u64));
        }
        bytes[i..].to_vec()
    } else {
        return Err(corrupt("column magic"));
    };
    let mut out = Vec::with_capacity(n);
    let mut j = 0;
    for _ in 0..n {
        if frame.len() < j + 4 {
            return Err(corrupt("column truncated"));
        }
        let len = u32::from_le_bytes(frame[j..j + 4].try_into().unwrap_or([0; 4])) as usize;
        j += 4;
        if len > MAX_TEXT_LEN || frame.len() < j + len {
            return Err(corrupt("column truncated"));
        }
        out.push(frame[j..j + len].to_vec());
        j += len;
    }
    if j != frame.len() {
        return Err(corrupt("column trailing"));
    }
    Ok(out)
}

fn encode_simhash(vals: &[Option<u64>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SMH1");
    out.extend_from_slice(&(vals.len() as u32).to_le_bytes());
    out.extend_from_slice(&presence(vals.len(), vals.iter().map(Option::is_some)));
    for h in vals.iter().flatten() {
        out.extend_from_slice(&h.to_le_bytes());
    }
    Ok(out)
}

fn decode_simhash(bytes: &[u8]) -> Result<Vec<Option<u64>>> {
    if bytes.len() < 8 || &bytes[..4] != b"SMH1" {
        return Err(corrupt("column magic"));
    }
    let mut i = 4;
    let n = read_u32(bytes, &mut i)? as usize;
    if n == 0 || n > BLOCK_ROWS {
        return Err(corrupt("column row count"));
    }
    let bit_len = n.div_ceil(8);
    if bytes.len() < i + bit_len {
        return Err(corrupt("column truncated"));
    }
    let bits = &bytes[i..i + bit_len];
    i += bit_len;
    check_unused(bits, n)?;
    let mut rows = Vec::new();
    for row in 0..n {
        if bit(bits, row) {
            rows.push(row);
        }
    }
    if bytes.len() != i + rows.len() * 8 {
        return Err(corrupt("column truncated"));
    }
    let mut values = Vec::with_capacity(rows.len());
    for _ in &rows {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i..i + 8]);
        i += 8;
        values.push(u64::from_le_bytes(b));
    }
    let mut out = vec![None; n];
    for (row, value) in rows.into_iter().zip(values) {
        out[row] = Some(value);
    }
    Ok(out)
}

fn width_of(min: i64, max: i64) -> u8 {
    let delta = (max as i128) - (min as i128);
    if delta <= 0xFF {
        1
    } else if delta <= 0xFFFF {
        2
    } else if delta <= 0xFFFF_FFFF {
        4
    } else {
        8
    }
}

fn write_delta(out: &mut Vec<u8>, delta: i128, width: u8) {
    let bytes = (delta as u64).to_le_bytes();
    out.extend_from_slice(&bytes[..width as usize]);
}

fn read_delta(bytes: &[u8], width: u8) -> Result<i128> {
    if bytes.len() < width as usize {
        return Err(corrupt("column truncated"));
    }
    let mut buf = [0u8; 8];
    buf[..width as usize].copy_from_slice(&bytes[..width as usize]);
    Ok(i128::from(u64::from_le_bytes(buf)))
}

fn presence(n: usize, flags: impl Iterator<Item = bool>) -> Vec<u8> {
    let mut bits = vec![0u8; n.div_ceil(8)];
    for (row, on) in flags.enumerate() {
        if on {
            bits[row / 8] |= 1 << (row % 8);
        }
    }
    bits
}

fn bit(bits: &[u8], row: usize) -> bool {
    bits.get(row / 8).is_some_and(|b| b & (1 << (row % 8)) != 0)
}

fn check_unused(bits: &[u8], n: usize) -> Result<()> {
    let used = n % 8;
    if used != 0
        && let Some(last) = bits.last()
        && last & !((1u8 << used) - 1) != 0
    {
        return Err(corrupt("column bitset"));
    }
    Ok(())
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn read_u16(bytes: &[u8], i: &mut usize) -> Result<u16> {
    if bytes.len() < *i + 2 {
        return Err(corrupt("column truncated"));
    }
    let v = u16::from_le_bytes([bytes[*i], bytes[*i + 1]]);
    *i += 2;
    Ok(v)
}

fn read_u32(bytes: &[u8], i: &mut usize) -> Result<u32> {
    if bytes.len() < *i + 4 {
        return Err(corrupt("column truncated"));
    }
    let v = u32::from_le_bytes([bytes[*i], bytes[*i + 1], bytes[*i + 2], bytes[*i + 3]]);
    *i += 4;
    Ok(v)
}
