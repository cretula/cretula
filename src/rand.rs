// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SplitMix64, the fixed-increment generator from Sebastiano Vigna.
//!
//! This is the algorithm in the public-domain reference
//! `splitmix64.c` (state starts at the seed; each step adds
//! `0x9E3779B97F4A7C15` and then applies the Stafford mix).

/// Golden-ratio increment used by the reference generator.
const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// A SplitMix64 generator.
///
/// `state` is the value *before* the next increment, matching the `x`
/// variable in the reference C file.
#[derive(Clone, Copy, Debug)]
pub struct SplitMix64 {
    /// Current state, before the next increment.
    pub state: u64,
}

impl SplitMix64 {
    /// Builds a generator whose state is `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next 64-bit output.
    ///
    /// The stream is a permutation of all `u64` values, so a given state
    /// never repeats an output inside one full period.
    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform value in `0..n`, by rejection sampling.
    ///
    /// Values that would make `x % n` hit the incomplete residue class at
    /// the top of the `u64` range are discarded, so every residue is equally
    /// likely. `n == 0` has an empty range and returns `0`.
    #[must_use]
    pub fn next_below(&mut self, n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        // `threshold` is `2^64 % n`. Accepting only `x >= threshold` leaves
        // a span whose length is a multiple of `n`.
        let threshold = n.wrapping_neg() % n;
        loop {
            let x = self.next_u64();
            if x >= threshold {
                return x % n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SplitMix64;

    #[test]
    fn seed_zero_matches_reference_c() {
        // First five outputs of Vigna's reference splitmix64.c with the
        // state (seed) starting at 0.
        const EXPECTED: [u64; 5] = [
            0xE220_A839_7B1D_CDAF,
            0x6E78_9E6A_A1B9_65F4,
            0x06C4_5D18_8009_454F,
            0xF88B_B8A8_724C_81EC,
            0x1B39_896A_51A8_749B,
        ];
        let mut rng = SplitMix64::new(0);
        for (i, expected) in EXPECTED.iter().enumerate() {
            assert_eq!(rng.next_u64(), *expected, "output {i}");
        }
    }

    #[test]
    fn next_below_stays_in_range() {
        let mut rng = SplitMix64::new(1);
        assert_eq!(rng.next_below(0), 0);
        for n in [1u64, 2, 3, 10, 127, 128, 255, 256, 1000, u64::MAX] {
            for _ in 0..64 {
                assert!(rng.next_below(n) < n);
            }
        }
    }

    #[test]
    fn same_seed_repeats() {
        let mut a = SplitMix64::new(0x1234_5678_9ABC_DEF0);
        let mut b = SplitMix64::new(0x1234_5678_9ABC_DEF0);
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }
}
