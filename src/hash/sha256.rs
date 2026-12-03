// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SHA-256 as specified by FIPS 180-4.
//!
//! [`sha256`] hashes a buffer in one call. [`Sha256`] is the same function
//! fed a piece at a time; both return the identical digest.
//!
//! With the `accel` feature on aarch64, the compression function runs on
//! the ARMv8 SHA-256 instructions when the CPU reports them at run time and
//! a start-up self-test gives the same digests as the portable code.
//! Otherwise every digest comes from the portable code. [`implementation`]
//! tells which one this process uses and why.

#[cfg(all(feature = "accel", target_arch = "aarch64"))]
mod accel;

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Starts a new hash.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: H0,
            buf: [0; 64],
            buf_len: 0,
            bytes: 0,
        }
    }

    /// Absorbs `data`. Empty slices are a no-op.
    pub fn update(&mut self, data: &[u8]) {
        self.absorb(Compressor::current(), data);
    }

    /// Pads the message and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.finish(Compressor::current())
    }

    fn absorb(&mut self, c: Compressor, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..].copy_from_slice(&data[..need]);
            c.compress(&mut self.state, &self.buf);
            self.buf_len = 0;
            data = &data[need..];
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            c.compress(&mut self.state, block);
        }
        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    fn finish(mut self, c: Compressor) -> [u8; 32] {
        let bits = self.bytes << 3;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            c.compress(&mut self.state, &self.buf);
            self.buf.fill(0);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..].copy_from_slice(&bits.to_be_bytes());
        c.compress(&mut self.state, &self.buf);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// SHA-256 of `data` in one call.
///
/// # Examples
///
/// ```
/// let digest = cretula::hash::sha256::sha256(b"abc");
/// assert_eq!(digest[0], 0xba);
/// ```
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// SHA-256 of `data` computed by the portable code, whatever
/// [`implementation`] reports. The digest equals [`sha256`]; it is the
/// reference the hardware path is checked against.
#[must_use]
pub fn sha256_software(data: &[u8]) -> [u8; 32] {
    digest_with(Compressor::Software, data)
}

fn digest_with(c: Compressor, data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.absorb(c, data);
    hasher.finish(c)
}

/// Where this process computes SHA-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Implementation {
    /// The ARMv8 SHA-256 instructions (`accel` feature on aarch64): the CPU
    /// reported them and the start-up self-test matched the portable code.
    Hardware,
    /// The portable code, for the given reason.
    Software(Fallback),
}

/// Why SHA-256 runs on the portable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Built without the `accel` feature, or for a CPU other than aarch64.
    NotBuilt,
    /// The CPU does not report the SHA-256 instructions.
    NotDetected,
    /// The `CRETULA_OFF` environment variable contains `H` (read once).
    Forced,
    /// The instructions gave a digest different from the portable code on
    /// the start-up self-test. A message is written to standard error once.
    SelfTestFailed,
}

/// Where this process computes SHA-256. Decided on first use and fixed for
/// the life of the process.
#[must_use]
pub fn implementation() -> Implementation {
    #[cfg(all(feature = "accel", target_arch = "aarch64"))]
    {
        chosen().0
    }
    #[cfg(not(all(feature = "accel", target_arch = "aarch64")))]
    {
        Implementation::Software(Fallback::NotBuilt)
    }
}

/// The compression function one digest runs on.
#[derive(Clone, Copy)]
enum Compressor {
    Software,
    #[cfg(all(feature = "accel", target_arch = "aarch64"))]
    Hardware(accel::Sha2Cpu),
}

impl Compressor {
    #[inline(always)]
    fn current() -> Self {
        #[cfg(all(feature = "accel", target_arch = "aarch64"))]
        {
            chosen().1
        }
        #[cfg(not(all(feature = "accel", target_arch = "aarch64")))]
        {
            Self::Software
        }
    }

    #[inline(always)]
    fn compress(self, state: &mut [u32; 8], block: &[u8; 64]) {
        match self {
            Self::Software => compress(state, block),
            #[cfg(all(feature = "accel", target_arch = "aarch64"))]
            Self::Hardware(cpu) => cpu.compress(state, block),
        }
    }
}

#[cfg(all(feature = "accel", target_arch = "aarch64"))]
fn chosen() -> (Implementation, Compressor) {
    static CHOSEN: std::sync::OnceLock<(Implementation, Compressor)> = std::sync::OnceLock::new();
    *CHOSEN.get_or_init(choose)
}

#[cfg(all(feature = "accel", target_arch = "aarch64"))]
fn choose() -> (Implementation, Compressor) {
    let software = |why| (Implementation::Software(why), Compressor::Software);
    if std::env::var("CRETULA_OFF").is_ok_and(|v| v.contains('H')) {
        return software(Fallback::Forced);
    }
    let Some(cpu) = accel::Sha2Cpu::detect() else {
        return software(Fallback::NotDetected);
    };
    let hardware = Compressor::Hardware(cpu);
    let pattern: Vec<u8> = (0..1000u32).map(|i| (i.wrapping_mul(167) >> 2) as u8).collect();
    let vectors: [&[u8]; 4] = [
        b"",
        b"abc",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        &pattern,
    ];
    if !forced_self_test_failure()
        && vectors
            .iter()
            .all(|v| digest_with(hardware, v) == digest_with(Compressor::Software, v))
    {
        (Implementation::Hardware, hardware)
    } else {
        // Best effort only: a closed stderr must not stop the fallback.
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr().lock(),
            "cretula: hardware SHA-256 failed its start-up self-test; \
             this process hashes with the portable code"
        );
        software(Fallback::SelfTestFailed)
    }
}

/// `CRETULA_OFF` containing `T` makes the start-up self-test fail
/// (fault-injection builds only).
#[cfg(all(feature = "accel", target_arch = "aarch64", feature = "fault-injection"))]
fn forced_self_test_failure() -> bool {
    std::env::var("CRETULA_OFF").is_ok_and(|v| v.contains('T'))
}

#[cfg(all(feature = "accel", target_arch = "aarch64", not(feature = "fault-injection")))]
fn forced_self_test_failure() -> bool {
    false
}

#[inline(always)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0u32; 64];
    for (i, word) in schedule.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = schedule[i - 15].rotate_right(7)
            ^ schedule[i - 15].rotate_right(18)
            ^ (schedule[i - 15] >> 3);
        let s1 = schedule[i - 2].rotate_right(17)
            ^ schedule[i - 2].rotate_right(19)
            ^ (schedule[i - 2] >> 10);
        schedule[i] = schedule[i - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(schedule[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::{sha256, Sha256};
    use crate::rand::SplitMix64;

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        fn nibble(byte: u8) -> u8 {
            match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("bad hex"),
            }
        }
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = (nibble(bytes[i * 2]) << 4) | nibble(bytes[i * 2 + 1]);
        }
        out
    }

    fn assert_digest(data: &[u8], hex: &str) {
        let expect: [u8; 32] = decode_hex(hex);
        assert_eq!(sha256(data), expect);
        let mut hasher = Sha256::new();
        hasher.update(data);
        assert_eq!(hasher.finalize(), expect);
    }

    #[test]
    fn nist_fips_180_4() {
        assert_digest(
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
        assert_digest(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(msg_448.len() * 8, 448);
        assert_digest(
            msg_448,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        );
        let msg_896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(msg_896.len() * 8, 896);
        assert_digest(
            msg_896,
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        );
        let million = vec![b'a'; 1_000_000];
        assert_digest(
            &million,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        );
    }

    #[test]
    fn oneshot_matches_random_chunks_for_every_length() {
        let mut rng = SplitMix64::new(0x5A25_6001);
        assert_eq!(Sha256::default().finalize(), sha256(b""));
        for len in 1..=300 {
            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = rng.next_u64() as u8;
            }
            let once = sha256(&data);
            let mut hasher = Sha256::new();
            let mut off = 0;
            while off < data.len() {
                let remain = data.len() - off;
                let take = 1 + rng.next_below(remain as u64) as usize;
                hasher.update(&data[off..off + take]);
                off += take;
            }
            assert_eq!(hasher.finalize(), once, "len {len}");
        }
    }
}
