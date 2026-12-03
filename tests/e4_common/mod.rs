// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! 測試用 (test only): a slow, plain Ed25519 signer (RFC 8032) for keys made
//! from fixed seeds inside the tests. The engine itself only verifies; no
//! real key is ever read or made here.

#![allow(dead_code, clippy::needless_range_loop)]

use cretula::hash::sha512::sha512;

type Fe = [u64; 5];
const MASK: u64 = (1 << 51) - 1;

fn fe(n: u64) -> Fe {
    [n, 0, 0, 0, 0]
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut x = *b;
    x[31] &= 127;
    let load = |i: usize| u64::from_le_bytes(x[i..i + 8].try_into().expect("8 bytes"));
    [
        load(0) & MASK,
        (load(6) >> 3) & MASK,
        (load(12) >> 6) & MASK,
        (load(19) >> 1) & MASK,
        (load(24) >> 12) & MASK,
    ]
}

fn carry(mut a: Fe) -> Fe {
    for i in 0..4 {
        let c = a[i] >> 51;
        a[i] &= MASK;
        a[i + 1] += c;
    }
    let c = a[4] >> 51;
    a[4] &= MASK;
    a[0] += c * 19;
    let c = a[0] >> 51;
    a[0] &= MASK;
    a[1] += c;
    a
}

fn add(a: &Fe, b: &Fe) -> Fe {
    carry([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    // a + 2p - b
    const P2: [u64; 5] = [0xF_FFFF_FFFF_FFDA, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE];
    let b = carry(*b);
    carry([
        a[0] + P2[0] - b[0],
        a[1] + P2[1] - b[1],
        a[2] + P2[2] - b[2],
        a[3] + P2[3] - b[3],
        a[4] + P2[4] - b[4],
    ])
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let a = a.map(u128::from);
    let b = b.map(u128::from);
    let (b1, b2, b3, b4) = (b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19);
    let mut r = [
        a[0] * b[0] + a[1] * b4 + a[2] * b3 + a[3] * b2 + a[4] * b1,
        a[0] * b[1] + a[1] * b[0] + a[2] * b4 + a[3] * b3 + a[4] * b2,
        a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4 + a[4] * b3,
        a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4,
        a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
    ];
    let m = u128::from(MASK);
    for i in 0..4 {
        let c = r[i] >> 51;
        r[i] &= m;
        r[i + 1] += c;
    }
    let c = r[4] >> 51;
    r[4] &= m;
    r[0] += c * 19;
    let c = r[0] >> 51;
    r[0] &= m;
    r[1] += c;
    r.map(|x| u64::try_from(x).expect("carried limb"))
}

fn invert(a: &Fe) -> Fe {
    // a^(p-2), p - 2 = 2^255 - 21
    let mut e = [0xffu8; 32];
    e[0] = 0xeb;
    e[31] = 0x7f;
    let mut r = fe(1);
    for i in (0..255).rev() {
        r = mul(&r, &r);
        if (e[i / 8] >> (i % 8)) & 1 == 1 {
            r = mul(&r, a);
        }
    }
    r
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut h = carry(carry(*a));
    let mut q = (h[0] + 19) >> 51;
    for limb in &h[1..] {
        q = (limb + q) >> 51;
    }
    h[0] += 19 * q;
    for i in 0..4 {
        let c = h[i] >> 51;
        h[i] &= MASK;
        h[i + 1] += c;
    }
    h[4] &= MASK;
    let mut acc: u128 = 0;
    let mut bits = 0;
    let mut out = [0u8; 32];
    let mut k = 0;
    for limb in h {
        acc |= u128::from(limb) << bits;
        bits += 51;
        while bits >= 8 && k < 32 {
            out[k] = (acc & 0xff) as u8;
            acc >>= 8;
            bits -= 8;
            k += 1;
        }
    }
    if k < 32 {
        out[k] = (acc & 0xff) as u8;
    }
    out
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn d2() -> Fe {
    let d = mul(&sub(&fe(0), &fe(121_665)), &invert(&fe(121_666)));
    add(&d, &d)
}

fn padd(p: &Point, q: &Point, d2: &Fe) -> Point {
    let a = mul(&sub(&p.y, &p.x), &sub(&q.y, &q.x));
    let b = mul(&add(&p.y, &p.x), &add(&q.y, &q.x));
    let c = mul(&mul(&p.t, d2), &q.t);
    let d = mul(&add(&p.z, &p.z), &q.z);
    let (e, f, g, h) = (sub(&b, &a), sub(&d, &c), add(&d, &c), add(&b, &a));
    Point {
        x: mul(&e, &f),
        y: mul(&g, &h),
        z: mul(&f, &g),
        t: mul(&e, &h),
    }
}

fn base() -> Point {
    let hex = |s: &str| -> [u8; 32] {
        let mut o = [0u8; 32];
        for (i, b) in o.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
        }
        o
    };
    let x = fe_from_bytes(&hex("1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921"));
    let y = fe_from_bytes(&hex("5866666666666666666666666666666666666666666666666666666666666666"));
    Point {
        x,
        y,
        z: fe(1),
        t: mul(&x, &y),
    }
}

fn scalar_mult(s: &[u8; 32]) -> [u8; 32] {
    let d2 = d2();
    let b = base();
    let mut r = Point {
        x: fe(0),
        y: fe(1),
        z: fe(1),
        t: fe(0),
    };
    for i in (0..256).rev() {
        r = padd(&r, &r, &d2);
        if (s[i / 8] >> (i % 8)) & 1 == 1 {
            r = padd(&r, &b, &d2);
        }
    }
    let zi = invert(&r.z);
    let mut out = fe_to_bytes(&mul(&r.y, &zi));
    out[31] |= (fe_to_bytes(&mul(&r.x, &zi))[0] & 1) << 7;
    out
}

// ---------------------------------------------------------------- scalars mod l

type Sc = [u64; 4];
const L: Sc = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];

fn sc_ge(a: &Sc, b: &Sc) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sc_sub(a: &Sc, b: &Sc) -> Sc {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, o1) = a[i].overflowing_sub(b[i]);
        let (d2, o2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(o1 || o2);
    }
    out
}

fn sc_add_mod(a: &Sc, b: &Sc) -> Sc {
    let mut out = [0u64; 4];
    let mut c = 0u64;
    for i in 0..4 {
        let (s1, o1) = a[i].overflowing_add(b[i]);
        let (s2, o2) = s1.overflowing_add(c);
        out[i] = s2;
        c = u64::from(o1 || o2);
    }
    if sc_ge(&out, &L) { sc_sub(&out, &L) } else { out }
}

/// `bytes` (little-endian, any length) mod l.
fn sc_reduce(bytes: &[u8]) -> Sc {
    let mut r: Sc = [0; 4];
    for byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            r = sc_add_mod(&r, &r);
            if (byte >> bit) & 1 == 1 {
                r = sc_add_mod(&r, &[1, 0, 0, 0]);
            }
        }
    }
    r
}

fn sc_mul(a: &Sc, b: &Sc) -> Sc {
    let mut r: Sc = [0; 4];
    for i in (0..256).rev() {
        r = sc_add_mod(&r, &r);
        if (b[i / 64] >> (i % 64)) & 1 == 1 {
            r = sc_add_mod(&r, a);
        }
    }
    r
}

fn sc_bytes(a: &Sc) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in a.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Public key of a test seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    scalar_mult(&a)
}

/// Ed25519 signature of `msg` by the test seed `seed` (RFC 8032).
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let pk = scalar_mult(&a);
    let mut buf = h[32..].to_vec();
    buf.extend_from_slice(msg);
    let r = sc_reduce(&sha512(&buf));
    let big_r = scalar_mult(&sc_bytes(&r));
    let mut buf = big_r.to_vec();
    buf.extend_from_slice(&pk);
    buf.extend_from_slice(msg);
    let k = sc_reduce(&sha512(&buf));
    let s = sc_add_mod(&r, &sc_mul(&k, &sc_reduce(&a)));
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&big_r);
    out[32..].copy_from_slice(&sc_bytes(&s));
    out
}

/// The SSHSIG signed data for `message` in `namespace` (sha512), what an
/// SSH signature's Ed25519 signature covers.
pub fn sshsig_data(namespace: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    for part in [namespace, b"".as_slice(), b"sha512".as_slice(), sha512(message).as_slice()] {
        out.extend_from_slice(&u32::try_from(part.len()).expect("len").to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// A test key's SSHSIG signature (bare 64 bytes) over `message` in
/// `namespace`.
pub fn sshsig_sign(seed: &[u8; 32], namespace: &[u8], message: &[u8]) -> [u8; 64] {
    sign(seed, &sshsig_data(namespace, message))
}

/// A fixed test seed: 32 copies of `n`. Test only.
pub fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}
