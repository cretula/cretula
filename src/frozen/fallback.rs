// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Cold-start matcher used before an automaton cache exists.
//!
//! The pattern list is the authority. This matcher reads that list and
//! keeps no cache. The DKAC section is only a rebuildable cache of the
//! same list, bound to a view and a normalization version.
//!
//! Patterns are grouped by their first byte. A query walks the text once
//! and compares the patterns in that byte's bucket. The set of hits is the
//! same set [`crate::frozen::automaton::Automaton`] reports for the same
//! patterns. Hit order is not the same: this matcher emits by increasing
//! start, then pattern index. The call writes into a buffer the caller owns
//! and does not allocate.

use crate::frozen::automaton::Hit;
use crate::{Error, Result};

/// First-byte buckets over borrowed patterns.
#[derive(Debug)]
pub struct FallbackMatcher<'a> {
    pats: Vec<&'a [u8]>,
    heads: [u32; 257],
    order: Vec<u32>,
}

impl<'a> FallbackMatcher<'a> {
    /// Groups `patterns` by their first byte.
    ///
    /// An empty pattern is rejected. Pattern bytes are borrowed, not copied.
    /// The index stored in each [`Hit`] is the position in `patterns`.
    pub fn build(patterns: &[&'a [u8]]) -> Result<Self> {
        if patterns.len() > u32::MAX as usize {
            return Err(Error::Limit {
                what: "patterns",
                max: u32::MAX as u64,
            });
        }
        for pat in patterns {
            if pat.is_empty() {
                return Err(Error::invalid("empty pattern"));
            }
            if pat.len() > u32::MAX as usize {
                return Err(Error::Limit {
                    what: "pattern bytes",
                    max: u32::MAX as u64,
                });
            }
        }
        let mut order: Vec<u32> = (0..patterns.len() as u32).collect();
        order.sort_by(|&a, &b| {
            let ba = patterns[a as usize][0];
            let bb = patterns[b as usize][0];
            ba.cmp(&bb).then(a.cmp(&b))
        });
        let mut heads = [0u32; 257];
        let mut cursor = 0u32;
        for (byte, head) in heads.iter_mut().enumerate().take(256) {
            *head = cursor;
            while (cursor as usize) < order.len()
                && patterns[order[cursor as usize] as usize][0] as usize == byte
            {
                cursor += 1;
            }
        }
        heads[256] = cursor;
        Ok(Self {
            pats: patterns.to_vec(),
            heads,
            order,
        })
    }

    /// Searches `text` and writes hits into `out`.
    ///
    /// Returns how many hits were written. When a hit does not fit, returns
    /// [`Error::Truncated`] after filling `out`. Does not allocate.
    pub fn find(&self, text: &[u8], out: &mut [Hit]) -> Result<usize> {
        if text.len() > u32::MAX as usize {
            return Err(Error::Limit {
                what: "text bytes",
                max: u32::MAX as u64,
            });
        }
        let mut written = 0usize;
        for start in 0..text.len() {
            let byte = usize::from(text[start]);
            let from = self.heads[byte] as usize;
            let to = self.heads[byte + 1] as usize;
            for &id in &self.order[from..to] {
                let Some(pat) = self.pats.get(id as usize) else {
                    return Err(Error::Corrupt {
                        page: None,
                        what: "fallback pattern",
                    });
                };
                let Some(end) = start.checked_add(pat.len()) else {
                    continue;
                };
                if end > text.len() || &text[start..end] != *pat {
                    continue;
                }
                if written >= out.len() {
                    return Err(Error::Truncated);
                }
                out[written] = Hit {
                    pattern: id,
                    start: u32::try_from(start).map_err(|_| Error::Limit {
                        what: "text bytes",
                        max: u32::MAX as u64,
                    })?,
                    end: u32::try_from(end).map_err(|_| Error::Limit {
                        what: "text bytes",
                        max: u32::MAX as u64,
                    })?,
                };
                written += 1;
            }
        }
        Ok(written)
    }
}
