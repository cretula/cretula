// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SimHash fingerprint version 1, shared by the index and the
//! brute-force near-duplicate check.
//!
//! Input: the normalized texts ([`crate::text::normalize`]) of the declared
//! near-duplicate fields, one entry per field value or list element.
//! Features never span two entries.
//!
//! - **Features.** Each run of dense scalars gives every scalar (class
//!   byte `0x01`) and every pair of adjacent scalars (`0x02`). Each word of
//!   at most 3 scalars gives the whole word (`0x04`); a longer word gives
//!   every run of 3 consecutive scalars (`0x03`). Separators give nothing.
//! - **Feature hash.** FNV-1a 64 (offset `0xcbf29ce484222325`, prime
//!   `0x100000001b3`) of `class byte ‖ UTF-8 of the feature`, then the
//!   SplitMix64 finalizer ([`mix`]).
//! - **Votes.** Every occurrence votes once. Bit `i` (0 is the lowest) of
//!   the fingerprint is 1 when more occurrences have bit `i` set than
//!   clear; a tie gives 0.
//! - No feature at all gives no fingerprint.
//!
//! This is not a cryptographic hash: changing a few words moves a
//! fingerprint on purpose.

use crate::text::{Class, class};

/// Version of the fingerprint definition.
pub const SIMHASH_VERSION: u32 = 1;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Class byte of a single dense scalar.
pub const DENSE_ONE: u8 = 0x01;
/// Class byte of two adjacent dense scalars.
pub const DENSE_TWO: u8 = 0x02;
/// Class byte of three consecutive scalars of a longer word.
pub const WORD_TRI: u8 = 0x03;
/// Class byte of a whole word of at most three scalars.
pub const WORD_SHORT: u8 = 0x04;

/// FNV-1a 64 of `bytes`.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// The SplitMix64 finalizer (no increment).
#[must_use]
pub fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Hash of one feature: [`mix`] of [`fnv1a64`] of `class ‖ feature`.
#[must_use]
pub fn feature_hash(class: u8, feature: &str) -> u64 {
    let mut h = FNV_OFFSET;
    for &b in std::iter::once(&class).chain(feature.as_bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    mix(h)
}

/// Calls `f` with `(class byte, feature)` for each feature occurrence of
/// one normalized text, in text order.
pub fn features(text: &str, f: &mut dyn FnMut(u8, &str)) {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let end_of = |i: usize| chars.get(i).map_or(text.len(), |&(b, _)| b);
    let mut i = 0;
    while i < chars.len() {
        let kind = class(chars[i].1);
        let mut j = i + 1;
        while j < chars.len() && class(chars[j].1) == kind {
            j += 1;
        }
        match kind {
            Class::Dense => {
                let mut k = i;
                while k < j {
                    let start = chars[k].0;
                    f(DENSE_ONE, &text[start..end_of(k + 1)]);
                    if k + 1 < j {
                        f(DENSE_TWO, &text[start..end_of(k + 2)]);
                    }
                    k += 1;
                }
            }
            Class::Word if j - i <= 3 => f(WORD_SHORT, &text[chars[i].0..end_of(j)]),
            Class::Word => {
                let mut k = i;
                while k + 3 <= j {
                    f(WORD_TRI, &text[chars[k].0..end_of(k + 3)]);
                    k += 1;
                }
            }
            Class::Separator => {}
        }
        i = j;
    }
}

/// Fingerprint version 1 of normalized `texts`, or `None` when they have
/// no feature.
#[must_use]
pub fn fingerprint(texts: &[String]) -> Option<u64> {
    let mut votes = [0i64; 64];
    let mut any = false;
    for t in texts {
        features(t, &mut |c, feat| {
            any = true;
            let h = feature_hash(c, feat);
            for (bit, v) in votes.iter_mut().enumerate() {
                if (h >> bit) & 1 == 1 {
                    *v += 1;
                } else {
                    *v -= 1;
                }
            }
        });
    }
    if !any {
        return None;
    }
    Some(votes.iter().enumerate().filter(|(_, v)| **v > 0).fold(0u64, |acc, (bit, _)| acc | (1 << bit)))
}

/// Hamming distance of two fingerprints.
#[must_use]
pub fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}
