// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Ed25519 signature verification (RFC 8032), verify only.
//!
//! There is no signing function. A signature is produced outside this
//! crate, for example by `ssh-keygen`, and only checked here.
//!
//! Field elements of GF(2^255 − 19) are five 51-bit limbs
//! (`limb_i * 2^(51*i)`). Products are computed with `u128`.
//!
//! # Verification equation
//!
//! RFC 8032 §5.1.7 requires `[8][S]B = [8]R + [8][k]A`, and says the
//! cofactorless check `[S]B = R + [k]A` is sufficient. This module uses
//! that cofactorless check. Decoding follows §5.1.3 and then rejects any
//! point `P` (the public key or `R`) for which `[8]P` is the identity.
//! Those are the points whose order divides the cofactor 8. `S` must
//! satisfy `0 <= S < L`.
//!
//! Cofactorless verification is the stricter of the two equations in
//! §5.1.7. A small-order public key is rejected at decode, because under
//! the cofactored equation `[8][k]A` is the identity and an
//! attacker-chosen `R` with `[8]R = [8][S]B` would pass. `S = 1` and
//! `R = B` make both sides the non-zero point `[8]B`. Signatures from
//! `ssh-keygen` lie in the prime-order subgroup, so they still satisfy
//! `[S]B = R + [k]A`.
//!
//! `k` is the full 64-byte little-endian integer SHA-512(`R || A || M`).
//! It is not reduced modulo `L`. That reduction is sound only when
//! `[L]A = 0`, or when the check is multiplied by the cofactor. For a
//! mixed-order point `A = A0 + T` and `k = qL + k'`, reducing `k` drops
//! `[qL]T`, while `[k']T` can remain. Pure Ed25519 uses an empty domain
//! string; this module does not implement Ed25519ctx or Ed25519ph.
//!
//! # OpenSSH backends
//!
//! What this module accepts also verifies on OpenSSH 10.6p1's built-in
//! ref10 (the default when `ED25519_COMPAT` is unset): that backend
//! rejects `S >= L` and small-order `A` and `R`. It differs by reducing
//! `k` modulo `L` and by accepting a difference of any small-order point,
//! which is the cofactored equation. A signature this module accepts
//! therefore passes that backend. The converse does not: a mixed-order
//! point can leave a non-zero torsion difference. ref10 also checks a
//! canonical representative only for `A`. An `R` with sign bit 0 and
//! `y = p + 3` decodes there as the ordinary point `y = 3` and is then
//! checked; this module rejects it while decoding. Those ref10 limits
//! do not apply to an OpenSSL build, which verifies through EVP.
//!
//! OpenSSH 10.1p1's built-in ref re-encodes `R` and compares bytes, so it
//! rejects a non-canonical `R`, but it reduces `S` modulo `L` and does
//! not reject a small-order public key. RFC TEST 1 with `S + L` in place
//! of `S` fails here and is accepted there. `S = L` is out of range here
//! and in 10.6p1 ref10; that older ref treats it as zero.
//!
//! The arithmetic is not constant-time. Verification has no secret scalar.

use std::sync::OnceLock;

use crate::hash::sha512::Sha512;

const MASK51: u128 = (1u128 << 51) - 1;
const MASK51_U64: u64 = (1u64 << 51) - 1;

/// `L = 2^252 + 27742317777372353535851937790883648493`, little-endian.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Compressed Edwards base point (y = 4/5, positive x).
const BASE_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Why [`verify`] rejected an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The public key is not 32 bytes.
    PublicKeyLength,
    /// The signature is not 64 bytes.
    SignatureLength,
    /// Public-key y is `>= p`, or x is 0 with the sign bit set.
    NonCanonicalPublicKey,
    /// The public key is not a point of the curve.
    PublicKeyNotOnCurve,
    /// `[8]A` is the identity.
    SmallOrderPublicKey,
    /// `R`'s y is `>= p`, or x is 0 with the sign bit set.
    NonCanonicalR,
    /// `R` is not a point of the curve.
    RNotOnCurve,
    /// `[8]R` is the identity.
    SmallOrderR,
    /// `S >= L`.
    ScalarNotInRange,
    /// `[S]B` is not `R + [k]A`.
    EquationFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PublicKeyLength => "Ed25519 public key must be 32 bytes",
            Self::SignatureLength => "Ed25519 signature must be 64 bytes",
            Self::NonCanonicalPublicKey => "Ed25519 public key encoding is not canonical",
            Self::PublicKeyNotOnCurve => "Ed25519 public key is not on the curve",
            Self::SmallOrderPublicKey => "Ed25519 public key has small order",
            Self::NonCanonicalR => "Ed25519 R encoding is not canonical",
            Self::RNotOnCurve => "Ed25519 R is not on the curve",
            Self::SmallOrderR => "Ed25519 R has small order",
            Self::ScalarNotInRange => "Ed25519 S is not in the range 0 <= S < L",
            Self::EquationFailed => "Ed25519 verification equation failed",
        })
    }
}

impl std::error::Error for Error {}

/// Checks a pure Ed25519 signature on `message`.
///
/// `public_key` is the 32-byte encoding of `A`. `signature` is `R || S`,
/// each 32 bytes, little-endian as in RFC 8032. A wrong length, a
/// non-canonical encoding, a small-order point, `S >= L`, or a failed
/// equation is an error. The function does not panic on any byte string.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public_key.len() != 32 {
        return Err(Error::PublicKeyLength);
    }
    if signature.len() != 64 {
        return Err(Error::SignatureLength);
    }
    let mut public_key_bytes = [0u8; 32];
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    public_key_bytes.copy_from_slice(public_key);
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);
    if !scalar_in_range(&s_bytes) {
        return Err(Error::ScalarNotInRange);
    }
    let r = decode_point(&r_bytes).map_err(map_r_error)?;
    let a = decode_point(&public_key_bytes).map_err(map_public_error)?;

    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(&public_key_bytes);
    hasher.update(message);
    // Full 64-byte integer. Reducing modulo L would drop [qL]T for a
    // mixed-order A = A0 + T.
    let k = hasher.finalize();

    let sb = point_mul(basepoint(), &s_bytes);
    let ka = point_mul(&a, &k);
    let rhs = point_add(&r, &ka);
    if point_eq(&sb, &rhs) {
        Ok(())
    } else {
        Err(Error::EquationFailed)
    }
}

fn map_r_error(err: DecodeError) -> Error {
    match err {
        DecodeError::NonCanonical => Error::NonCanonicalR,
        DecodeError::NotOnCurve => Error::RNotOnCurve,
        DecodeError::SmallOrder => Error::SmallOrderR,
    }
}

fn map_public_error(err: DecodeError) -> Error {
    match err {
        DecodeError::NonCanonical => Error::NonCanonicalPublicKey,
        DecodeError::NotOnCurve => Error::PublicKeyNotOnCurve,
        DecodeError::SmallOrder => Error::SmallOrderPublicKey,
    }
}

/// `true` when `0 <= S < L`. `S = L` is rejected. OpenSSH 10.1's built-in
/// ref would reduce such an `S` and continue.
fn scalar_in_range(s: &[u8; 32]) -> bool {
    for (byte, bound) in s.iter().rev().zip(GROUP_ORDER.iter().rev()) {
        if byte < bound {
            return true;
        }
        if byte > bound {
            return false;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fe([u64; 5]);

fn fe_zero() -> Fe {
    Fe([0, 0, 0, 0, 0])
}

fn fe_one() -> Fe {
    Fe([1, 0, 0, 0, 0])
}

fn fe_from_u64(n: u64) -> Fe {
    Fe([n & MASK51_U64, n >> 51, 0, 0, 0])
}

fn fe_is_zero(fe: &Fe) -> bool {
    *fe == fe_zero()
}

fn fe_is_odd(fe: &Fe) -> bool {
    fe.0[0] & 1 == 1
}

/// `true` when the canonical 255-bit limb form is `>= p`.
fn fe_ge_p(fe: &Fe) -> bool {
    const P0: u64 = (1 << 51) - 19;
    const PM: u64 = (1 << 51) - 1;
    let p = [P0, PM, PM, PM, PM];
    for (limb, bound) in fe.0.iter().rev().zip(p.iter().rev()) {
        if limb > bound {
            return true;
        }
        if limb < bound {
            return false;
        }
    }
    true
}

fn fe_sub_p(fe: Fe) -> Fe {
    const P0: u64 = (1 << 51) - 19;
    const PM: u64 = (1 << 51) - 1;
    let p = [P0, PM, PM, PM, PM];
    let mut out = [0u64; 5];
    let mut borrow = 0i64;
    for (slot, (limb, bound)) in out.iter_mut().zip(fe.0.iter().zip(p)) {
        let diff = *limb as i64 - bound as i64 - borrow;
        if diff < 0 {
            *slot = (diff + (1i64 << 51)) as u64;
            borrow = 1;
        } else {
            *slot = diff as u64;
            borrow = 0;
        }
    }
    Fe(out)
}

/// Folds wide limbs into the unique representative in `0..p`.
///
/// Each pass is exact modulo `p` because `2^255 ≡ 19`. Inputs from
/// addition and the 51-bit product fit in a few passes. If a value ever
/// failed to settle, the result is zero so a later equation check fails
/// closed instead of accepting a truncated limb.
fn fe_from_wide(mut limb: [u128; 5]) -> Fe {
    for _ in 0..16 {
        let mut carry = 0u128;
        for slot in &mut limb {
            let sum = *slot + carry;
            *slot = sum & MASK51;
            carry = sum >> 51;
        }
        if carry == 0 {
            let fe = Fe([
                limb[0] as u64,
                limb[1] as u64,
                limb[2] as u64,
                limb[3] as u64,
                limb[4] as u64,
            ]);
            return if fe_ge_p(&fe) { fe_sub_p(fe) } else { fe };
        }
        limb[0] += carry * 19;
    }
    fe_zero()
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_from_wide([
        u128::from(a.0[0]) + u128::from(b.0[0]),
        u128::from(a.0[1]) + u128::from(b.0[1]),
        u128::from(a.0[2]) + u128::from(b.0[2]),
        u128::from(a.0[3]) + u128::from(b.0[3]),
        u128::from(a.0[4]) + u128::from(b.0[4]),
    ])
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 5];
    let mut borrow = 0i64;
    for (slot, (left, right)) in out.iter_mut().zip(a.0.iter().zip(b.0)) {
        let diff = *left as i64 - right as i64 - borrow;
        if diff < 0 {
            *slot = (diff + (1i64 << 51)) as u64;
            borrow = 1;
        } else {
            *slot = diff as u64;
            borrow = 0;
        }
    }
    if borrow == 0 {
        return Fe(out);
    }
    // `a - b = value(out) - 2^255 ≡ value(out) - 19 (mod p)`, and
    // `value(out) >= 20` because `a - b > -p`.
    if out[0] >= 19 {
        out[0] -= 19;
    } else {
        out[0] = out[0] + (1u64 << 51) - 19;
        let mut i = 1;
        while i < 5 {
            if out[i] > 0 {
                out[i] -= 1;
                break;
            }
            out[i] = MASK51_U64;
            i += 1;
        }
    }
    Fe(out)
}

fn fe_neg(fe: &Fe) -> Fe {
    fe_sub(&fe_zero(), fe)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let a0 = u128::from(a.0[0]);
    let a1 = u128::from(a.0[1]);
    let a2 = u128::from(a.0[2]);
    let a3 = u128::from(a.0[3]);
    let a4 = u128::from(a.0[4]);
    let b0 = u128::from(b.0[0]);
    let b1 = u128::from(b.0[1]);
    let b2 = u128::from(b.0[2]);
    let b3 = u128::from(b.0[3]);
    let b4 = u128::from(b.0[4]);
    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;
    fe_from_wide([
        a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19,
        a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19,
        a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19,
        a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19,
        a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0,
    ])
}

fn fe_sqr(fe: &Fe) -> Fe {
    fe_mul(fe, fe)
}

fn fe_pow(base: &Fe, exp: &[u8; 32]) -> Fe {
    let mut result = fe_one();
    for &byte in exp.iter().rev() {
        for bit in (0..8).rev() {
            result = fe_sqr(&result);
            if (byte >> bit) & 1 == 1 {
                result = fe_mul(&result, base);
            }
        }
    }
    result
}

fn fe_invert(fe: &Fe) -> Fe {
    // p - 2 = 2^255 - 21.
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb;
    exp[31] = 0x7f;
    fe_pow(fe, &exp)
}

fn edwards_d() -> &'static Fe {
    static CACHED: OnceLock<Fe> = OnceLock::new();
    CACHED.get_or_init(|| {
        let inv = fe_invert(&fe_from_u64(121_666));
        fe_neg(&fe_mul(&fe_from_u64(121_665), &inv))
    })
}

fn two_d() -> &'static Fe {
    static CACHED: OnceLock<Fe> = OnceLock::new();
    CACHED.get_or_init(|| fe_add(edwards_d(), edwards_d()))
}

fn sqrt_minus_one() -> &'static Fe {
    static CACHED: OnceLock<Fe> = OnceLock::new();
    CACHED.get_or_init(|| {
        // 2^((p-1)/4) = 2^(2^253 - 5).
        let mut exp = [0xffu8; 32];
        exp[0] = 0xfb;
        exp[31] = 0x1f;
        fe_pow(&fe_from_u64(2), &exp)
    })
}

fn load8(src: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&src[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

/// Loads 255 bits. `None` when the integer is `>= p` (not canonical).
fn fe_from_y_bytes(s: &[u8; 32]) -> Option<Fe> {
    let mut cleared = *s;
    cleared[31] &= 0x7f;
    let b0 = load8(&cleared, 0);
    let b6 = load8(&cleared, 6);
    let b12 = load8(&cleared, 12);
    let b19 = load8(&cleared, 19);
    let b24 = load8(&cleared, 24);
    let fe = Fe([
        b0 & MASK51_U64,
        (b6 >> 3) & MASK51_U64,
        (b12 >> 6) & MASK51_U64,
        (b19 >> 1) & MASK51_U64,
        (b24 >> 12) & MASK51_U64,
    ]);
    if fe_ge_p(&fe) { None } else { Some(fe) }
}

#[cfg(test)]
fn fe_to_bytes(fe: &Fe) -> [u8; 32] {
    let h0 = fe.0[0];
    let h1 = fe.0[1];
    let h2 = fe.0[2];
    let h3 = fe.0[3];
    let h4 = fe.0[4];
    let mut s = [0u8; 32];
    s[0] = h0 as u8;
    s[1] = (h0 >> 8) as u8;
    s[2] = (h0 >> 16) as u8;
    s[3] = (h0 >> 24) as u8;
    s[4] = (h0 >> 32) as u8;
    s[5] = (h0 >> 40) as u8;
    s[6] = ((h0 >> 48) | (h1 << 3)) as u8;
    s[7] = (h1 >> 5) as u8;
    s[8] = (h1 >> 13) as u8;
    s[9] = (h1 >> 21) as u8;
    s[10] = (h1 >> 29) as u8;
    s[11] = (h1 >> 37) as u8;
    s[12] = ((h1 >> 45) | (h2 << 6)) as u8;
    s[13] = (h2 >> 2) as u8;
    s[14] = (h2 >> 10) as u8;
    s[15] = (h2 >> 18) as u8;
    s[16] = (h2 >> 26) as u8;
    s[17] = (h2 >> 34) as u8;
    s[18] = (h2 >> 42) as u8;
    s[19] = ((h2 >> 50) | (h3 << 1)) as u8;
    s[20] = (h3 >> 7) as u8;
    s[21] = (h3 >> 15) as u8;
    s[22] = (h3 >> 23) as u8;
    s[23] = (h3 >> 31) as u8;
    s[24] = (h3 >> 39) as u8;
    s[25] = ((h3 >> 47) | (h4 << 4)) as u8;
    s[26] = (h4 >> 4) as u8;
    s[27] = (h4 >> 12) as u8;
    s[28] = (h4 >> 20) as u8;
    s[29] = (h4 >> 28) as u8;
    s[30] = (h4 >> 36) as u8;
    s[31] = (h4 >> 44) as u8;
    s
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn point_identity() -> Point {
    Point {
        x: fe_zero(),
        y: fe_one(),
        z: fe_one(),
        t: fe_zero(),
    }
}

fn point_affine(x: Fe, y: Fe) -> Point {
    Point {
        x,
        y,
        z: fe_one(),
        t: fe_mul(&x, &y),
    }
}

fn point_is_identity(p: &Point) -> bool {
    fe_is_zero(&p.x) && !fe_is_zero(&p.z) && p.y == p.z
}

/// RFC 8032 §5.1.4 addition, twisted Edwards with a = −1.
fn point_add(p: &Point, q: &Point) -> Point {
    let d2 = two_d();
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, d2), &q.t);
    let d = fe_mul(&fe_add(&p.z, &p.z), &q.z);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        t: fe_mul(&e, &h),
        z: fe_mul(&f, &g),
    }
}

/// RFC 8032 §5.1.4 doubling.
fn point_double(p: &Point) -> Point {
    let a = fe_sqr(&p.x);
    let b = fe_sqr(&p.y);
    let c = fe_add(&fe_sqr(&p.z), &fe_sqr(&p.z));
    let h = fe_add(&a, &b);
    let e = fe_sub(&h, &fe_sqr(&fe_add(&p.x, &p.y)));
    let g = fe_sub(&a, &b);
    let f = fe_add(&c, &g);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        t: fe_mul(&e, &h),
        z: fe_mul(&f, &g),
    }
}

fn point_eq(p: &Point, q: &Point) -> bool {
    if fe_is_zero(&p.z) || fe_is_zero(&q.z) {
        return false;
    }
    fe_mul(&p.x, &q.z) == fe_mul(&q.x, &p.z) && fe_mul(&p.y, &q.z) == fe_mul(&q.y, &p.z)
}

fn shift_nibble(mut p: Point) -> Point {
    for _ in 0..4 {
        p = point_double(&p);
    }
    p
}

/// Variable-base multiplication. `scalar` is little-endian, any length.
fn point_mul(point: &Point, scalar: &[u8]) -> Point {
    let mut table = [point_identity(); 16];
    table[1] = *point;
    let mut prev = table[1];
    for slot in table.iter_mut().skip(2) {
        prev = point_add(&prev, point);
        *slot = prev;
    }
    let mut result = point_identity();
    for &byte in scalar.iter().rev() {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        result = shift_nibble(result);
        result = point_add(&result, &table[hi]);
        result = shift_nibble(result);
        result = point_add(&result, &table[lo]);
    }
    result
}

fn is_small_order(p: &Point) -> bool {
    let p2 = point_double(p);
    let p4 = point_double(&p2);
    let p8 = point_double(&p4);
    point_is_identity(&p8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodeError {
    NonCanonical,
    NotOnCurve,
    SmallOrder,
}

/// Decodes a canonical Edwards point and rejects small order.
///
/// `y >= p` is an error. OpenSSH 10.6 ref10 applies that canonical check
/// to `A` only; a non-canonical `R` can survive there and fail here.
fn decode_point(bytes: &[u8; 32]) -> Result<Point, DecodeError> {
    let sign = (bytes[31] >> 7) & 1;
    let Some(y) = fe_from_y_bytes(bytes) else {
        return Err(DecodeError::NonCanonical);
    };
    let y2 = fe_sqr(&y);
    let u = fe_sub(&y2, &fe_one());
    let v = fe_add(&fe_mul(edwards_d(), &y2), &fe_one());
    // x = u v^3 (u v^7)^((p-5)/8)
    let v2 = fe_sqr(&v);
    let v3 = fe_mul(&v2, &v);
    let uv3 = fe_mul(&u, &v3);
    let v7 = fe_mul(&fe_sqr(&v3), &v);
    let uv7 = fe_mul(&u, &v7);
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfd;
    exp[31] = 0x0f;
    let x = fe_mul(&uv3, &fe_pow(&uv7, &exp));
    let v_x2 = fe_mul(&v, &fe_sqr(&x));
    let x = if v_x2 == u {
        x
    } else if v_x2 == fe_neg(&u) {
        fe_mul(&x, sqrt_minus_one())
    } else {
        return Err(DecodeError::NotOnCurve);
    };
    if fe_is_zero(&x) && sign == 1 {
        return Err(DecodeError::NonCanonical);
    }
    let x = if u8::from(fe_is_odd(&x)) == sign { x } else { fe_neg(&x) };
    // Fail closed if the recovered x does not satisfy the curve equation.
    let check = fe_mul(&v, &fe_sqr(&x));
    if check != u {
        return Err(DecodeError::NotOnCurve);
    }
    let point = point_affine(x, y);
    if is_small_order(&point) {
        return Err(DecodeError::SmallOrder);
    }
    Ok(point)
}

fn basepoint() -> &'static Point {
    static CACHED: OnceLock<Point> = OnceLock::new();
    CACHED.get_or_init(|| match decode_point(&BASE_BYTES) {
        Ok(point) => point,
        // The constant is the RFC base point. A decode failure means the
        // field code is wrong; every later equation check then fails.
        Err(_) => point_identity(),
    })
}

#[cfg(test)]
fn point_encode(p: &Point) -> Option<[u8; 32]> {
    if fe_is_zero(&p.z) {
        return None;
    }
    let zinv = fe_invert(&p.z);
    let x = fe_mul(&p.x, &zinv);
    let y = fe_mul(&p.y, &zinv);
    let mut bytes = fe_to_bytes(&y);
    if fe_is_odd(&x) {
        bytes[31] |= 0x80;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        basepoint, fe_add, fe_from_u64, fe_from_wide, fe_invert, fe_mul, fe_neg, fe_one, fe_sub,
        fe_to_bytes, fe_zero, point_add, point_double, point_encode, point_eq, point_identity,
        point_mul, sqrt_minus_one, BASE_BYTES, GROUP_ORDER,
    };

    #[test]
    fn field_identities() {
        let one = fe_one();
        let two = fe_from_u64(2);
        assert_eq!(fe_add(&fe_neg(&one), &two), one);
        assert_eq!(fe_mul(&fe_neg(&one), &two), fe_neg(&two));
        assert_eq!(fe_mul(&fe_invert(&two), &two), one);
        assert_eq!(fe_neg(&fe_neg(&two)), two);
        assert_eq!(fe_sub(&fe_from_u64(5), &fe_from_u64(3)), two);
        assert_eq!(fe_sub(&fe_from_u64(3), &fe_from_u64(5)), fe_neg(&two));
        assert_eq!(fe_add(&one, &fe_neg(&one)), fe_zero());
        let d_times = fe_mul(super::edwards_d(), &fe_from_u64(121_666));
        assert_eq!(d_times, fe_neg(&fe_from_u64(121_665)));
    }

    #[test]
    fn reduction_wraps_2_255_to_19() {
        // 2^254 lives in limb 4, bit 50. Doubling it is 2^255 ≡ 19.
        let two_254 = fe_from_wide([0, 0, 0, 0, 1u128 << 50]);
        assert_eq!(fe_add(&two_254, &two_254), fe_from_u64(19));
    }

    #[test]
    fn sqrt_minus_one_squares_to_minus_one() {
        let i = sqrt_minus_one();
        assert_eq!(fe_mul(i, i), fe_neg(&fe_one()));
    }

    #[test]
    fn byte_codec_roundtrip_and_low_limb() {
        assert_eq!(fe_to_bytes(&fe_one())[0], 1);
        assert!(fe_to_bytes(&fe_one())[1..].iter().all(|b| *b == 0));
        let bit51 = fe_from_wide([0, 1, 0, 0, 0]);
        let bytes = fe_to_bytes(&bit51);
        assert_eq!(bytes[6], 0x08);
        assert_eq!(super::fe_from_y_bytes(&bytes), Some(bit51));

        let mut sample = [0u8; 32];
        for (i, slot) in sample.iter_mut().enumerate().take(31) {
            *slot = (i as u8).wrapping_mul(17);
        }
        let fe = super::fe_from_y_bytes(&sample).expect("sample is below p");
        assert_eq!(fe_to_bytes(&fe), sample);
    }

    #[test]
    fn base_point_is_four_over_five_and_has_order_l() {
        let y = fe_mul(&fe_from_u64(4), &fe_invert(&fe_from_u64(5)));
        let encoded = point_encode(basepoint()).expect("base point");
        assert_eq!(encoded, BASE_BYTES);
        assert_eq!(fe_to_bytes(&y), {
            let mut y_bytes = encoded;
            y_bytes[31] &= 0x7f;
            y_bytes
        });
        let got = point_mul(basepoint(), &GROUP_ORDER);
        assert!(point_eq(&got, &point_identity()));
        assert!(point_eq(&point_double(basepoint()), &point_add(basepoint(), basepoint())));
        let one = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(point_encode(&point_mul(basepoint(), &one)).expect("1*B"), BASE_BYTES);
    }

    #[test]
    fn field_bounds_are_canonical() {
        let pm1 = fe_sub(&fe_zero(), &fe_one());
        let limb = 1u64 << 51;
        assert_eq!(pm1.0[0], limb - 20);
        assert!(pm1.0[1..].iter().all(|slot| *slot == limb - 1));
        assert_eq!(fe_mul(&pm1, &pm1), fe_one());
        assert_eq!(fe_add(&pm1, &fe_one()), fe_zero());
        assert_eq!(fe_sub(&fe_zero(), &fe_one()), pm1);
    }

    #[test]
    fn scalar_bounds() {
        let mut just_below = GROUP_ORDER;
        just_below[0] -= 1;
        let mut just_above = GROUP_ORDER;
        let (low, carry) = just_above[0].overflowing_add(1);
        just_above[0] = low;
        assert!(!carry);
        assert!(super::scalar_in_range(&[0u8; 32]));
        assert!(super::scalar_in_range(&just_below));
        assert!(!super::scalar_in_range(&just_above));
        assert!(!super::scalar_in_range(&GROUP_ORDER));
    }

    #[test]
    fn mixed_order_keeps_torsion_under_group_order() {
        // T = (0, -1) has order 2. P = B + T is not small order: [8]P = [8]B.
        // [L]P = T, so multiplying by L does not clear the torsion component.
        let torsion = super::point_affine(fe_zero(), fe_neg(&fe_one()));
        let mixed = point_add(basepoint(), &torsion);
        let mut times8 = mixed;
        let mut base8 = *basepoint();
        for _ in 0..3 {
            times8 = point_double(&times8);
            base8 = point_double(&base8);
        }
        assert!(point_eq(&times8, &base8));
        assert!(!super::point_is_identity(&times8));
        assert!(point_eq(&point_mul(&mixed, &GROUP_ORDER), &torsion));
        assert!(point_eq(&point_mul(&mixed, &[0u8; 32]), &point_identity()));
    }
}
