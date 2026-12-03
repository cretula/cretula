// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! RSASSA-PKCS1-v1_5 verification for one shape only: a 4096-bit modulus,
//! public exponent 65537, SHA-512 (SSHSIG `rsa-sha2-512`).
//! Verify only; there is no signing code.
//!
//! [`verify`] takes the modulus `n`, the signed bytes, and the signature
//! `s`, each key and signature exactly 512 bytes big-endian:
//!
//! 1. `n` must have its top and bottom bits set (exactly 4096 bits, odd).
//!    Checked here again, whatever the caller already checked.
//! 2. `s ≥ n` is refused before any arithmetic, so `s` and `s + n` are not
//!    both accepted.
//! 3. `m = s^65537 mod n`, written as exactly 512 bytes.
//! 4. `m` must equal [`expected_encoding`] in all 512 bytes:
//!    `00 01 ‖ FF × 426 ‖ 00 ‖ DigestInfo(SHA-512) ‖ SHA-512(signed)`.
//!    Nothing is parsed or stripped, so no other padding or DigestInfo
//!    form can match.
//!
//! The arithmetic is 64 little-endian `u64` limbs with Montgomery
//! multiplication (`R = 2^4096`): 6 squarings to make `R² mod n`, one
//! multiplication into Montgomery form, 16 squarings, and one
//! multiplication by `s` that also leaves Montgomery form. All values are
//! fixed-size arrays; nothing allocates in proportion to the input except
//! the hash over `signed`, and no input makes it panic. It is not constant
//! time: every input is public.

#![forbid(unsafe_code)]

use crate::hash::sha512;
use crate::sshsig;

/// Length of the modulus and of a signature, in bytes.
pub const LEN: usize = 512;

const LIMBS: usize = LEN / 8;

type Limbs = [u64; LIMBS];

/// DER `DigestInfo` prefix for SHA-512 with a NULL parameter, through the
/// OCTET STRING header (RFC 8017, section 9.2, note 1).
const DIGEST_INFO_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
];

/// Why an RSA signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The modulus is not exactly 4096 bits, or it is even.
    BadModulus,
    /// The signature integer is not below the modulus.
    SignatureNotBelowModulus,
    /// `s^65537 mod n` is not the one accepted encoding.
    EncodingMismatch,
    /// The SSHSIG signed data could not be built (empty namespace).
    SignedData(sshsig::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadModulus => f.write_str("RSA modulus is not an odd 4096-bit number"),
            Self::SignatureNotBelowModulus => f.write_str("RSA signature is not below the modulus"),
            Self::EncodingMismatch => f.write_str("RSA signature does not verify"),
            Self::SignedData(err) => write!(f, "RSA signed data: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SignedData(err) => Some(err),
            _ => None,
        }
    }
}

/// Checks the RSA-4096 / SHA-512 PKCS#1 v1.5 signature `sig` over `signed`
/// for modulus `n` (both big-endian), exponent 65537.
///
/// # Errors
///
/// [`Error::BadModulus`], [`Error::SignatureNotBelowModulus`], or
/// [`Error::EncodingMismatch`].
pub fn verify(n: &[u8; LEN], signed: &[u8], sig: &[u8; LEN]) -> Result<(), Error> {
    let m = public_op(n, sig)?;
    check_encoding(&m, signed)
}

/// Step 4: the recovered `m` must equal [`expected_encoding`] in all 512
/// bytes.
fn check_encoding(m: &[u8; LEN], signed: &[u8]) -> Result<(), Error> {
    if *m == expected_encoding(signed) {
        Ok(())
    } else {
        Err(Error::EncodingMismatch)
    }
}

/// [`verify`] over the SSHSIG signed data for `message` in `namespace`
/// (empty reserved string, `sha512`; [`sshsig::signed_data`]).
///
/// # Errors
///
/// As [`verify`], or [`Error::SignedData`] for an empty namespace.
pub fn verify_sshsig(n: &[u8; LEN], namespace: &[u8], message: &[u8], sig: &[u8; LEN]) -> Result<(), Error> {
    let signed = sshsig::signed_data(namespace, message).map_err(Error::SignedData)?;
    verify(n, &signed, sig)
}

/// The only 512-byte EMSA-PKCS1-v1_5 SHA-512 encoding [`verify`] accepts
/// for `signed`.
#[must_use]
pub fn expected_encoding(signed: &[u8]) -> [u8; LEN] {
    let mut em = [0xff; LEN];
    em[0] = 0x00;
    em[1] = 0x01;
    em[428] = 0x00;
    em[429..448].copy_from_slice(&DIGEST_INFO_SHA512);
    em[448..].copy_from_slice(&sha512::sha512(signed));
    em
}

/// The RSA public operation `s^65537 mod n`, as 512 big-endian bytes, after
/// the modulus check and the `s < n` check of [`verify`].
///
/// # Errors
///
/// [`Error::BadModulus`] or [`Error::SignatureNotBelowModulus`].
pub fn public_op(n: &[u8; LEN], s: &[u8; LEN]) -> Result<[u8; LEN], Error> {
    if n[0] & 0x80 == 0 || n[LEN - 1] & 1 == 0 {
        return Err(Error::BadModulus);
    }
    let n = to_limbs(n);
    let s = to_limbs(s);
    if !less(&s, &n) {
        return Err(Error::SignatureNotBelowModulus);
    }
    let n0inv = neg_inv(n[0]);
    let r2 = r_squared(&n, n0inv);
    let mut x = mont_mul(&s, &r2, &n, n0inv);
    for _ in 0..16 {
        x = mont_mul(&x, &x, &n, n0inv);
    }
    // x = s^65536·R; one more product with plain s gives s^65537.
    Ok(to_bytes(&mont_mul(&x, &s, &n, n0inv)))
}

fn to_limbs(b: &[u8; LEN]) -> Limbs {
    let mut out = [0u64; LIMBS];
    for (limb, chunk) in out.iter_mut().zip(b.rchunks_exact(8)) {
        *limb = chunk.iter().fold(0, |acc, &byte| (acc << 8) | u64::from(byte));
    }
    out
}

fn to_bytes(x: &Limbs) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    for (chunk, limb) in out.rchunks_exact_mut(8).zip(x) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// `a < b`.
fn less(a: &Limbs, b: &Limbs) -> bool {
    for (x, y) in a.iter().zip(b).rev() {
        if x != y {
            return x < y;
        }
    }
    false
}

/// `a -= b` modulo `2^4096`.
fn sub_assign(a: &mut Limbs, b: &Limbs) {
    let mut borrow = false;
    for (x, &y) in a.iter_mut().zip(b) {
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        *x = d2;
        borrow = b1 || b2;
    }
}

/// `-n[0]^-1 mod 2^64` for odd `n[0]`. Newton's step doubles the number of
/// correct low bits; an odd number is its own inverse modulo 8.
fn neg_inv(n0: u64) -> u64 {
    let mut x = n0;
    for _ in 0..5 {
        x = x.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// `R² mod n` for `R = 2^4096` and `2^4095 < n < 2^4096`.
fn r_squared(n: &Limbs, n0inv: u64) -> Limbs {
    // R mod n = 2^4096 − n, which is below n.
    let mut x = [0u64; LIMBS];
    sub_assign(&mut x, n);
    // 64 modular doublings: x = 2^64·R mod n.
    for _ in 0..64 {
        let mut carry = 0u64;
        for limb in &mut x {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry != 0 || !less(&x, n) {
            sub_assign(&mut x, n);
        }
    }
    // Squaring 2^k·R gives 2^2k·R: k = 64 → 4096 in 6 steps.
    for _ in 0..6 {
        x = mont_mul(&x, &x, n, n0inv);
    }
    x
}

/// `a·b·R^-1 mod n` for `a, b < n` (CIOS); the result is below `n`.
fn mont_mul(a: &Limbs, b: &Limbs, n: &Limbs, n0inv: u64) -> Limbs {
    // t < 2n throughout, so its top two limbs hold at most a carry each.
    let mut t = [0u64; LIMBS + 2];
    for &bi in b {
        let mut carry = 0u64;
        for (tj, &aj) in t.iter_mut().zip(a) {
            let v = u128::from(*tj) + u128::from(aj) * u128::from(bi) + u128::from(carry);
            *tj = v as u64;
            carry = (v >> 64) as u64;
        }
        let v = u128::from(t[LIMBS]) + u128::from(carry);
        t[LIMBS] = v as u64;
        t[LIMBS + 1] = (v >> 64) as u64;

        // Add m·n so the low limb becomes zero, and shift down one limb.
        let m = t[0].wrapping_mul(n0inv);
        let v = u128::from(t[0]) + u128::from(m) * u128::from(n[0]);
        let mut carry = (v >> 64) as u64;
        for j in 1..LIMBS {
            let v = u128::from(t[j]) + u128::from(m) * u128::from(n[j]) + u128::from(carry);
            t[j - 1] = v as u64;
            carry = (v >> 64) as u64;
        }
        let v = u128::from(t[LIMBS]) + u128::from(carry);
        t[LIMBS - 1] = v as u64;
        t[LIMBS] = t[LIMBS + 1].wrapping_add((v >> 64) as u64);
    }
    let mut out = [0u64; LIMBS];
    out.copy_from_slice(&t[..LIMBS]);
    if t[LIMBS] != 0 || !less(&out, n) {
        sub_assign(&mut out, n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neg_inv_is_the_negated_inverse() {
        for n0 in [1u64, 3, 5, 0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0001, 0x1234_5678_9abc_def1] {
            assert_eq!(n0.wrapping_mul(neg_inv(n0)), u64::MAX, "{n0:x}");
        }
    }

    /// Every byte of `m` counts: changing any one of the 512 bytes, in any
    /// way, is refused. `m` is given directly, so no signing is needed.
    #[test]
    fn every_byte_of_the_encoding_is_compared() {
        let mut tried = 0;
        for signed in [&b""[..], b"cretula", &[0xa5; 300]] {
            let em = expected_encoding(signed);
            assert_eq!(check_encoding(&em, signed), Ok(()));
            for at in 0..LEN {
                for flip in [0x01u8, 0x80, 0xff] {
                    let mut m = em;
                    m[at] ^= flip;
                    assert_eq!(check_encoding(&m, signed), Err(Error::EncodingMismatch), "byte {at} ^ {flip:#04x}");
                    tried += 1;
                }
            }
        }
        assert_eq!(tried, 3 * LEN * 3);
        assert_eq!(check_encoding(&[0; LEN], b""), Err(Error::EncodingMismatch));
    }

    #[test]
    fn encoding_layout() {
        let em = expected_encoding(b"");
        assert_eq!(&em[..2], &[0, 1]);
        assert!(em[2..428].iter().all(|&b| b == 0xff));
        assert_eq!(em[428], 0);
        assert_eq!(&em[429..448], &DIGEST_INFO_SHA512);
        assert_eq!(&em[448..], &sha512::sha512(b""));
    }
}
