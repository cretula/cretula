// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Segment index pieces: roaring bitmaps, one segment's dictionary, and
//! column blocks (no store); and, with the `store` feature, their
//! maintenance in transactions ([`maint`]).
//!
//! Each bitmap is one key-value pair; nothing splits a bitmap across keys.
//! Row numbers are segment-local and stop at [`MAX_SEGMENT_ROWS`] (`2^24`).

mod colblock;
mod dict;
/// Near duplicates: SimHash buckets and `near_dups`.
#[cfg(feature = "store")]
pub mod dups;
/// Manifests, dead bitmaps, locators, the publish stamp, seal,
/// compaction, the derived-table builder, and verify.
#[cfg(feature = "store")]
pub mod maint;
/// Index execution, falling back to brute force, and `EXPLAIN`.
#[cfg(feature = "store")]
pub mod plan;
mod roaring;

pub use colblock::{
    BLOCK_RAW_BYTES, BLOCK_ROWS, EncodedSegment, Locator, Loc, ProjRow, Segment, MAX_ID_LEN,
    MAX_TEXT_LEN,
};
#[cfg(feature = "store")]
pub(crate) use colblock::LazySegment;
pub use dict::{
    consistent, decode_key, decode_posting, encode_key, encode_posting, order_i64, prefix_end,
    unorder_i64, Dict, DictKey, FacetValue, Posting, PrefixHit, TypeTag, DICT_INLINE_MAX,
    MAX_DICT_KEY,
};
pub use roaring::{live_rows, Bitmap, ContainerInfo, ContainerKind};

/// Most rows one segment may hold. Row numbers are `0..n` with `n` at most
/// this. A larger `n`, or a row number this large, is [`crate::Error::Limit`].
pub const MAX_SEGMENT_ROWS: u32 = 1 << 24;

pub(crate) fn corrupt(what: &'static str) -> crate::Error {
    crate::Error::Corrupt { page: None, what }
}

pub(crate) fn limit(what: &'static str, max: u64) -> crate::Error {
    crate::Error::Limit { what, max }
}

pub(crate) fn rows_ok(row: u32) -> crate::Result<()> {
    if row >= MAX_SEGMENT_ROWS {
        Err(limit("segment rows", u64::from(MAX_SEGMENT_ROWS)))
    } else {
        Ok(())
    }
}
