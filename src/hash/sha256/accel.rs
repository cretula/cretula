// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SHA-256 compression on the ARMv8 SHA-256 instructions (`accel` feature,
//! aarch64 only).
//!
//! [`Sha2Cpu::detect`] is the only way to obtain a [`Sha2Cpu`], and it
//! returns one only when `is_aarch64_feature_detected!("sha2")` is true.
//! The one `unsafe` block in this module calls the `#[target_feature]`
//! function on the strength of that value. The function body itself uses
//! no pointers: words go in and out of vector registers lane by lane.

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, vgetq_lane_u32, vsetq_lane_u32, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32,
};

use super::K;

/// Evidence that this CPU executes the SHA-256 instructions.
#[derive(Clone, Copy)]
pub(super) struct Sha2Cpu(());

impl Sha2Cpu {
    /// `Some` when the CPU reports FEAT_SHA256 (Rust feature `sha2`).
    pub(super) fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha2").then_some(Self(()))
    }

    /// One compression of `block` into `state`.
    #[allow(unsafe_code)]
    #[inline]
    pub(super) fn compress(self, state: &mut [u32; 8], block: &[u8; 64]) {
        // SAFETY: a `Sha2Cpu` exists only after `detect` saw
        // `is_aarch64_feature_detected!("sha2")` return true, so this CPU
        // has the `sha2` and `neon` features `compress_sha2` is built for.
        unsafe { compress_sha2(state, block) }
    }
}

#[target_feature(enable = "neon")]
#[inline]
fn vector(w: [u32; 4]) -> uint32x4_t {
    let v = vdupq_n_u32(w[0]);
    let v = vsetq_lane_u32::<1>(w[1], v);
    let v = vsetq_lane_u32::<2>(w[2], v);
    vsetq_lane_u32::<3>(w[3], v)
}

#[target_feature(enable = "neon")]
#[inline]
fn lanes(v: uint32x4_t) -> [u32; 4] {
    [
        vgetq_lane_u32::<0>(v),
        vgetq_lane_u32::<1>(v),
        vgetq_lane_u32::<2>(v),
        vgetq_lane_u32::<3>(v),
    ]
}

#[target_feature(enable = "neon,sha2")]
fn compress_sha2(state: &mut [u32; 8], block: &[u8; 64]) {
    let (words, _) = block.as_chunks::<4>();
    let w = |i: usize| u32::from_be_bytes(words[i]);
    let k = |i: usize| vector([K[i], K[i + 1], K[i + 2], K[i + 3]]);

    let abcd_in = vector([state[0], state[1], state[2], state[3]]);
    let efgh_in = vector([state[4], state[5], state[6], state[7]]);
    let mut abcd = abcd_in;
    let mut efgh = efgh_in;
    // m0..m3 hold message words W[t..t+16] in groups of four.
    let mut m0 = vector([w(0), w(1), w(2), w(3)]);
    let mut m1 = vector([w(4), w(5), w(6), w(7)]);
    let mut m2 = vector([w(8), w(9), w(10), w(11)]);
    let mut m3 = vector([w(12), w(13), w(14), w(15)]);

    // Four rounds on the four words in `m`, with round constants from `t`.
    let mut rounds = |m: uint32x4_t, t: usize| {
        let wk = vaddq_u32(m, k(t));
        let abcd_prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, abcd_prev, wk);
    };
    // W[t+16..t+20] from W[t..t+16].
    let next = |a, b, c, d| vsha256su1q_u32(vsha256su0q_u32(a, b), c, d);

    for g in 0..4 {
        let t = g * 16;
        rounds(m0, t);
        rounds(m1, t + 4);
        rounds(m2, t + 8);
        rounds(m3, t + 12);
        if g < 3 {
            m0 = next(m0, m1, m2, m3);
            m1 = next(m1, m2, m3, m0);
            m2 = next(m2, m3, m0, m1);
            m3 = next(m3, m0, m1, m2);
        }
    }

    let [a, b, c, d] = lanes(vaddq_u32(abcd, abcd_in));
    let [e, f, g, h] = lanes(vaddq_u32(efgh, efgh_in));
    *state = [a, b, c, d, e, f, g, h];
}
