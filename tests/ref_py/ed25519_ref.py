# -*- coding: utf-8 -*-
"""RFC 8032 Ed25519 signature verification, standard library only.

Scope: verification only.  There is no signing code here.

Public API
----------
verify(public_key: bytes, message: bytes, signature: bytes) -> bool
    True only if the signature is valid under the strict rules below.

verify_with_reason(public_key, message, signature) -> str | None
    Same checks, but returns an error code string instead of a bool.
    None means the signature is valid.  The codes mirror the Rust test
    material (Error::PublicKeyLength, Error::NonCanonicalR, ...), so the
    Python tests can assert the *reason* a vector is rejected, not just
    that it is rejected.

Strictness rules, and where they come from
------------------------------------------
1. Lengths.  A public key is 32 bytes and a signature is 64 bytes
   (RFC 8032 §5.1.2 / §5.1.6).  The message is arbitrary length.
2. Point decoding is canonical (RFC 8032 §5.1.3):
   - y must satisfy 0 <= y < p, else decoding fails.  y >= p is a
     non-canonical encoding of a curve point ("y_eq_p" test).
   - if x == 0 then the sign bit must be 0, else decoding fails.  This
     rejects the non-canonical encoding of the identity ("neg_zero").
   - the recovered x must satisfy the curve equation, else decoding fails.
3. S must satisfy 0 <= S < L (RFC 8032 §5.1.7 step 1).  Accepting S >= L
   would make signatures malleable (S and S + L would both verify), so
   this is a hard rejection.
4. Small-order public keys and small-order R are rejected outright.  This
   is stricter than RFC 8032 §5.1.7 (which only requires the cofactored
   equation and leaves torsion handling to the implementation).
5. The group equation is checked without the cofactor:
   [S]B == R + [k]A, with k = SHA-512(R || A || M) mod L.

All arithmetic is over GF(p), p = 2^255 - 19.  Points use extended
twisted-Edwards coordinates (X : Y : Z : T), so no per-operation field
inversion is needed.
"""

from __future__ import annotations

import hashlib
from typing import Optional

__all__ = ["verify", "verify_with_reason", "P", "L"]

# ---------------------------------------------------------------------------
# Field and group constants
# ---------------------------------------------------------------------------

P = 2**255 - 19  # field prime, p = 2^255 - 19

# Order of the prime-order subgroup, L = 2^252 + 27742317777372353535851937790883648493
L = 2**252 + 27742317777372353535851937790883648493

# d = -121665 / 121666 mod p, the twisted-Edwards parameter.
_D = (-121665 * pow(121666, P - 2, P)) % P

# 2*d, used by the extended-coordinate addition formula.
_D2 = (2 * _D) % P

# sqrt(-1) mod p, needed when the first square-root candidate is -x.
_SQRT_M1 = pow(2, (P - 1) // 4, P)

# Base point B: y = 4/5 with the sign bit clear (RFC 8032 §5.1).
_B_ENCODING = bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class Ed25519Error(ValueError):
    """Raised internally when a signature must be rejected."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# Point arithmetic (extended coordinates)
# ---------------------------------------------------------------------------
# A point is a tuple (X, Y, Z, T) with x = X/Z, y = Y/Z and X*Y = Z*T.
# The neutral element (identity) is (0, 1, 1, 0).

Point = tuple


def _add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (_D2 * t1 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _double(p1: Point) -> Point:
    x1, y1, z1, _ = p1
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = (a + b) % P
    e = (h - (x1 + y1) * (x1 + y1)) % P
    g = (a - b) % P
    f = (c + g) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(scalar: int, point: Point) -> Point:
    """[scalar] * point, left-to-right double-and-add on the low bits."""
    if scalar < 0:
        raise ValueError("negative scalar")
    result = (0, 1, 1, 0)
    for bit in bin(scalar)[2:]:
        result = _double(result)
        if bit == "1":
            result = _add(result, point)
    return result


def _equal(p1: Point, p2: Point) -> bool:
    """Projective equality: X1/Z1 == X2/Z2 and Y1/Z1 == Y2/Z2."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _is_small_order(point: Point) -> bool:
    """True for points of order 1, 2, 4 or 8.

    Every such point is killed by the cofactor 8, and every point with a
    non-trivial torsion component has order divisible by one of 2, 4 or 8.
    Multiplying by 8 is therefore an exact test for "small order" here.
    """
    return _equal(_scalar_mult(8, point), (0, 1, 1, 0))


# ---------------------------------------------------------------------------
# Point decoding
# ---------------------------------------------------------------------------


def _recover_x(y: int, sign: int) -> int:
    """Recover x from y and the sign bit, or raise if y is not on the curve.

    Curve: -x^2 + y^2 = 1 + d*x^2*y^2  =>  x^2 = (y^2 - 1) / (d*y^2 + 1).
    Since p = 5 (mod 8), a square root is obtained with the candidate
    x = u*v^3*(u*v^7)^((p-5)/8); if that fails, try x*sqrt(-1), else the
    point is not on the curve.
    """
    u = (y * y - 1) % P
    v = (_D * y * y + 1) % P

    # v == 0 has no valid x; guard the inverse by treating it as off-curve.
    if v == 0:
        raise Ed25519Error("__not_on_curve__")

    x = (u * pow(v, 3, P) * pow((u * pow(v, 7, P)) % P, (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 != u % P:
        if vx2 == (-u) % P:
            x = (x * _SQRT_M1) % P
        else:
            raise Ed25519Error("__not_on_curve__")

    if x == 0 and sign == 1:
        # RFC 8032 §5.1.3: "If x = 0 and x_0 = 1, decoding fails."
        # That is the non-canonical encoding of the identity (y = 1, sign 1).
        raise Ed25519Error("__non_canonical__")

    if (x & 1) != sign:
        x = P - x
    return x


def _decode_point(encoded: bytes, side: str) -> Point:
    """Decode a 32-byte point encoding; `side` is "PublicKey" or "R".

    Raises Ed25519Error with the side-specific code on failure.
    """
    # The sign bit lives in the top bit of the last byte; the rest is y.
    sign = encoded[31] >> 7
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)

    # Rule 2a: canonical y range.  y >= p is a non-canonical encoding of
    # the point with that reduced y-coordinate.
    if y >= P:
        raise Ed25519Error("NonCanonical" + side)

    try:
        x = _recover_x(y, sign)
    except Ed25519Error as exc:
        if exc.code == "__non_canonical__":
            raise Ed25519Error("NonCanonical" + side) from None
        raise Ed25519Error(side + "NotOnCurve") from None

    point = (x, y, 1, (x * y) % P)

    # Rule 4: refuse small-order points (identity, order 2, order 4, order 8).
    if _is_small_order(point):
        raise Ed25519Error("SmallOrder" + side)

    return point


# ---------------------------------------------------------------------------
# Hash-to-scalar
# ---------------------------------------------------------------------------


def _sha512_int(*chunks: bytes) -> int:
    h = hashlib.sha512()
    for chunk in chunks:
        h.update(chunk)
    return int.from_bytes(h.digest(), "little")


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def verify_with_reason(
    public_key: bytes, message: bytes, signature: bytes
) -> Optional[str]:
    """Return None if valid, else a rejection code (see module docstring)."""
    public_key = bytes(public_key)
    message = bytes(message)
    signature = bytes(signature)

    # Rule 1: fixed lengths.  RFC 8032 §5.1.7 step 1: 32-byte A, and a
    # 64-byte signature made of R (32) and S (32).
    if len(public_key) != 32:
        return "PublicKeyLength"
    if len(signature) != 64:
        return "SignatureLength"

    r_encoded = signature[:32]
    s_encoded = signature[32:]

    # Rule 3: S must be canonical and in range.  RFC 8032 §5.1.7 step 1
    # requires 0 <= S < L; S + L would otherwise verify as well.
    s = int.from_bytes(s_encoded, "little")
    if s >= L:
        return "ScalarNotInRange"

    # Rule 2 / 4: canonical, on-curve, non-small-order points.
    # Public key is decoded first, matching the Rust material's precedence.
    try:
        a_point = _decode_point(public_key, "PublicKey")
    except Ed25519Error as exc:
        return exc.code

    try:
        r_point = _decode_point(r_encoded, "R")
    except Ed25519Error as exc:
        return exc.code

    # Rule 5: [S]B == R + [k]A, with k = SHA-512(R || A || M) mod L.
    k = _sha512_int(r_encoded, public_key, message) % L

    lhs = _scalar_mult(s, _BASE_POINT)
    rhs = _add(r_point, _scalar_mult(k, a_point))

    if not _equal(lhs, rhs):
        return "SignatureMismatch"
    return None


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff `signature` is a valid Ed25519 signature of `message`."""
    try:
        return verify_with_reason(public_key, message, signature) is None
    except TypeError:
        # Non-bytes input is a usage error, not a signature verdict.
        raise


# Decode the standard base point once, through the same strict decoder used
# for untrusted input (it is a valid non-small-order point).
_BASE_POINT = _decode_point(_B_ENCODING, "PublicKey")
