# -*- coding: utf-8 -*-
"""RSASSA-PKCS1-v1_5 SHA-512 and OpenSSH SSHSIG verification.

Scope: verification only.  There is no signing code here.  The arithmetic
is ``pow(s, 65537, n)`` from the Python standard library, then a byte
compare against one fixed encoding.  DigestInfo is not parsed.

This is the independent reference for ``src/rsa.rs``.  It is not the
engine, and it does not target the engine's sub-millisecond release budget.

Wire format
-----------
SSHSIG blob (PROTOCOL.sshsig), big-endian SSH strings::

    byte[6]  "SSHSIG"
    uint32   version, only 1
    string   public key
    string   namespace
    string   reserved, must be empty (stricter than OpenSSH, which ignores it)
    string   hash algorithm, only "sha512"
    string   signature: string "rsa-sha2-512" || string 512-byte s

The public key is the OpenSSH ``ssh-rsa`` blob, exactly 535 bytes for the
one accepted shape (algorithm registry code 2). Any other stored length, and any
signature type other than ``rsa-sha2-512`` (including
``ssh-mldsa44-ed25519`` and ``ssh-ed448``), is refused. Codes 3 and 4
are reserved and have no byte layout here::

    string "ssh-rsa"
    mpint  e = 65537          (body 01 00 01)
    mpint  n, 4096 bits       (body 00 || 512-byte big-endian n)

The 23-byte prefix of that blob is fixed:
``00 00 00 07 "ssh-rsa" 00 00 00 03 01 00 01 00 00 02 01 00``.
``n`` must have its high bit set (so the bit length is 4096) and its low
bit set (odd).  ``e`` is not a parameter of the modular exponentiation:
after the key check, the exponent is the constant 65537.

Signed data (the same bytes Ed25519 SSHSIG already uses)::

    "SSHSIG" || string namespace || string "" || string "sha512"
             || string SHA-512(message)

``message`` is the caller's raw message.  The reserved string in the blob
is not part of the signed data.  The RSA encoding is then EMSA-PKCS1-v1_5
over SHA-512(signed data), 512 bytes::

    00 01 || FF * 426 || 00
          || 30 51 30 0d 06 09 60 86 48 01 65 03 04 02 03 05 00 04 40
          || SHA-512(signed data)

Check order
-----------
``verify_with_reason`` returns the first of these codes:

1. ``Truncated`` — the outer blob ended inside a length or a value.
   A buffer shorter than magic + version is truncated even if the magic
   bytes are wrong.
2. ``BadMagic`` — the six-byte magic is not ``SSHSIG``.
3. ``BadVersion`` — the version integer is not 1.
4. ``TrailingBytes`` — bytes remain after the five outer strings.
5. ``BadSignature`` — the signature string is not exactly
   ``string type || string bytes``.
6. ``EmptyNamespace`` — the namespace in the blob is empty.
7. ``ReservedNotEmpty`` — reserved is not the empty string.
8. ``UnsupportedHash`` — the hash name is not ``sha512``.
9. ``SigTypeSshRsa`` — signature type ``ssh-rsa`` (the SSH SHA-1 name).
   The key type ``ssh-rsa`` is required and is a different field.
10. ``SigTypeRsaSha256`` — signature type ``rsa-sha2-256``.
11. ``UnexpectedSigType`` — any other signature type.
12. ``SignatureLength`` — the signature integer is not 512 bytes.
    Shorter values are not zero-padded on the left.
13. ``UnexpectedKeyType`` — the key blob's type is not ``ssh-rsa``.
14. ``BadPublicKey`` — the key blob is not two canonical mpints after the type.
15. ``NonCanonicalPublicKey`` — an mpint has an unnecessary leading 0x00,
    or zero encoded as a single 0x00.  SSH integer 0 is an empty mpint.
16. ``ExponentNot65537`` — ``e`` is not 65537.
17. ``ModulusBitLength`` — ``n.bit_length()`` is not 4096.
18. ``ModulusEven`` — ``n`` is even.  Checked only after the bit length.
19. ``EmptyNamespace`` — the caller's namespace is empty.
20. ``NamespaceMismatch`` — the caller's namespace differs from the blob.
21. ``KeyMismatch`` — the caller's public-key blob differs from the blob.
22. ``SignatureGeModulus`` — the unsigned integer ``s`` is greater than
    or equal to ``n``.  Checked before the exponentiation, so ``s + n``
    is not reduced into range.
23. ``EncodingMismatch`` — ``s^65537 mod n``, written as 512 bytes, is
    not identical to the encoding above.

A wrong message, a swapped key that was written into the blob, a swapped
namespace that was written into both sides, or a one-bit signature change
all fail at step 23.  They are not given separate codes: the encoding
compare is the whole mathematical check.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import names
from typing import Optional, Tuple

__all__ = [
    "DIGESTINFO_SHA512_PREFIX",
    "PUBLIC_EXPONENT",
    "PUBKEY_PREFIX",
    "Frame",
    "emsa_pkcs1_v1_5_sha512",
    "invalid_em_ff_byte",
    "invalid_em_sha256_digestinfo",
    "invalid_em_short_padding",
    "parse_frame",
    "parse_rsa_numbers",
    "rsa_public_policy",
    "signed_message",
    "verify",
    "verify_pkcs1_v15_sha512",
    "verify_with_reason",
]

# string "ssh-rsa" || mpint 65537 || mpint header for a 4096-bit modulus.
PUBKEY_PREFIX = bytes.fromhex(
    "000000077373682d727361000000030100010000020100"
)
# DigestInfo prefix for SHA-512 with a NULL parameter, through the
# OCTET STRING length 0x40.  The 64-byte digest follows.  RFC 8017.
DIGESTINFO_SHA512_PREFIX = bytes.fromhex(
    "3051300d060960864801650304020305000440"
)
_DIGESTINFO_SHA256_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)

PUBLIC_EXPONENT = 65537
_MODULUS_BYTES = 512
_SIGNATURE_BYTES = 512
_HASH_NAME = b"sha512"
_KEY_TYPE = b"ssh-rsa"
_SIG_TYPE = b"rsa-sha2-512"
_MAGIC = names.SSHSIG_MAGIC

if len(PUBKEY_PREFIX) != 23:
    raise RuntimeError("RSA public-key prefix is not 23 bytes")
if len(DIGESTINFO_SHA512_PREFIX) != 19:
    raise RuntimeError("SHA-512 DigestInfo prefix is not 19 bytes")
if len(_DIGESTINFO_SHA256_PREFIX) != 19:
    raise RuntimeError("SHA-256 DigestInfo prefix is not 19 bytes")


class _Reject(Exception):
    """Internal only.  Public functions return the code string."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _as_bytes(name: str, value: bytes) -> bytes:
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, bytes):
        return value
    raise TypeError("%s must be bytes" % name)


def _read_u32(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos + 4 > len(buf):
        raise _Reject("Truncated")
    return int.from_bytes(buf[pos:pos + 4], "big"), pos + 4


def _read_string(buf: bytes, pos: int) -> Tuple[bytes, int]:
    length, pos = _read_u32(buf, pos)
    if length > len(buf) - pos:
        raise _Reject("Truncated")
    return buf[pos:pos + length], pos + length


def _ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def signed_message(namespace: bytes, message: bytes) -> bytes:
    """The SSHSIG signed bytes for ``message`` in ``namespace``.

    The reserved string is always empty and the hash name is always
    ``sha512``.  This does not inspect a blob.  An empty namespace is
    encoded here; ``verify_with_reason`` rejects it before verifying.
    """
    namespace = _as_bytes("namespace", namespace)
    message = _as_bytes("message", message)
    digest = hashlib.sha512(message).digest()
    return b"".join((
        _MAGIC,
        _ssh_string(namespace),
        _ssh_string(b""),
        _ssh_string(_HASH_NAME),
        _ssh_string(digest),
    ))


def emsa_pkcs1_v1_5_sha512(signed_data: bytes) -> bytes:
    """The only 512-byte encoding this verifier accepts for ``signed_data``."""
    signed_data = _as_bytes("signed_data", signed_data)
    digest = hashlib.sha512(signed_data).digest()
    info = DIGESTINFO_SHA512_PREFIX + digest
    if len(info) != 83:
        raise RuntimeError("DigestInfo length")
    pad_len = _MODULUS_BYTES - 3 - len(info)
    if pad_len != 426:
        raise RuntimeError("PKCS#1 padding length")
    return b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + info


def invalid_em_ff_byte(signed_data: bytes) -> bytes:
    """Strict encoding with padding byte 10 changed from 0xFF to 0xFE.

    Not a signature and not accepted.  The vector tests sign this encoding
    with a throwaway key so a verifier that skips a padding byte still fails
    the full 512-byte compare.
    """
    em = bytearray(emsa_pkcs1_v1_5_sha512(signed_data))
    if em[10] != 0xFF:
        raise RuntimeError("padding layout")
    em[10] = 0xFE
    return bytes(em)


def invalid_em_short_padding(signed_data: bytes) -> bytes:
    """0x00 separator moved 20 bytes earlier, with 0x11 filling the gap.

    The last 83 bytes are still the SHA-512 DigestInfo.  A check that only
    compares the digest, or that parses ASN.1 after a short FF run, is the
    case this encoding is meant to reject.  Not accepted.
    """
    em = emsa_pkcs1_v1_5_sha512(signed_data)
    info = em[-83:]
    bad = b"\x00\x01" + (b"\xff" * 406) + b"\x00" + (b"\x11" * 20) + info
    if len(bad) != _MODULUS_BYTES or bad == em:
        raise RuntimeError("short-padding layout")
    return bad


def invalid_em_sha256_digestinfo(signed_data: bytes) -> bytes:
    """A well-formed PKCS#1 v1.5 SHA-256 encoding of the same bytes.

    Not accepted.  The SHA-512 encoding is the only match, including the
    algorithm OID.  Parsing DigestInfo and honouring a SHA-256 OID would
    be a bug.
    """
    signed_data = _as_bytes("signed_data", signed_data)
    info = _DIGESTINFO_SHA256_PREFIX + hashlib.sha256(signed_data).digest()
    if len(info) != 51:
        raise RuntimeError("SHA-256 DigestInfo length")
    pad_len = _MODULUS_BYTES - 3 - len(info)
    if pad_len != 458:
        raise RuntimeError("SHA-256 padding length")
    return b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + info


@dataclass(frozen=True)
class Frame:
    """Structural fields of one SSHSIG blob.  Policy is not applied."""

    key_blob: bytes
    namespace: bytes
    reserved: bytes
    hash_algorithm: bytes
    sig_type: bytes
    signature: bytes


def parse_frame(blob: bytes) -> Tuple[Optional[Frame], Optional[str]]:
    """Split a blob into fields.

    Returns ``(frame, None)`` or ``(None, reason)``.  The reason is one of
    ``Truncated``, ``BadMagic``, ``BadVersion``, ``TrailingBytes``,
    ``BadSignature``.  Namespace, reserved, hash name, signature type, and
    key contents are not judged here.
    """
    blob = _as_bytes("blob", blob)
    # Magic and the version integer together are 10 bytes.  Shorter input
    # is truncated before the magic is judged, matching sshsig.rs.
    if len(blob) < len(_MAGIC) + 4:
        return None, "Truncated"
    if blob[:len(_MAGIC)] != _MAGIC:
        return None, "BadMagic"
    pos = len(_MAGIC)
    try:
        version, pos = _read_u32(blob, pos)
    except _Reject as exc:
        return None, exc.code
    if version != 1:
        return None, "BadVersion"
    try:
        key_blob, pos = _read_string(blob, pos)
        namespace, pos = _read_string(blob, pos)
        reserved, pos = _read_string(blob, pos)
        hash_algorithm, pos = _read_string(blob, pos)
        sig_blob, pos = _read_string(blob, pos)
    except _Reject as exc:
        return None, exc.code
    if pos != len(blob):
        return None, "TrailingBytes"
    try:
        sig_type, signature = _parse_sig_blob(sig_blob)
    except _Reject as exc:
        return None, exc.code
    frame = Frame(
        key_blob=key_blob,
        namespace=namespace,
        reserved=reserved,
        hash_algorithm=hash_algorithm,
        sig_type=sig_type,
        signature=signature,
    )
    return frame, None


def _parse_sig_blob(blob: bytes) -> Tuple[bytes, bytes]:
    try:
        pos = 0
        sig_type, pos = _read_string(blob, pos)
        signature, pos = _read_string(blob, pos)
    except _Reject:
        raise _Reject("BadSignature") from None
    if pos != len(blob):
        raise _Reject("BadSignature")
    return sig_type, signature


def _parse_mpint(body: bytes) -> Tuple[Optional[int], Optional[str]]:
    """Decode one SSH mpint body.  Zero is an empty body (RFC 4251)."""
    if len(body) == 0:
        return 0, None
    if body[0] & 0x80:
        return None, "BadPublicKey"
    if body[0] == 0x00 and (len(body) == 1 or (body[1] & 0x80) == 0):
        return None, "NonCanonicalPublicKey"
    return int.from_bytes(body, "big"), None


def parse_rsa_numbers(key_blob: bytes) -> Tuple[Optional[Tuple[int, int]], Optional[str]]:
    """Return ``((e, n), None)`` or ``(None, reason)``.

    Structural only: type ``ssh-rsa``, two canonical non-negative mpints,
    nothing after them.  The exponent, the bit length, and the low bit are
    ``rsa_public_policy``.
    """
    key_blob = _as_bytes("key_blob", key_blob)
    try:
        pos = 0
        key_type, pos = _read_string(key_blob, pos)
        e_body, pos = _read_string(key_blob, pos)
        n_body, pos = _read_string(key_blob, pos)
    except _Reject:
        return None, "BadPublicKey"
    if pos != len(key_blob):
        return None, "BadPublicKey"
    if key_type != _KEY_TYPE:
        return None, "UnexpectedKeyType"
    exponent, err = _parse_mpint(e_body)
    if err is not None:
        return None, err
    modulus, err = _parse_mpint(n_body)
    if err is not None:
        return None, err
    return (exponent, modulus), None


def rsa_public_policy(exponent: int, modulus: int) -> Optional[str]:
    """``None`` when ``(e, n)`` is the one accepted RSA-4096 shape."""
    if not isinstance(exponent, int) or not isinstance(modulus, int):
        raise TypeError("exponent and modulus must be int")
    if exponent != PUBLIC_EXPONENT:
        return "ExponentNot65537"
    if modulus.bit_length() != 4096:
        return "ModulusBitLength"
    if modulus % 2 == 0:
        return "ModulusEven"
    return None


def verify_pkcs1_v15_sha512(
    modulus: bytes, signed_data: bytes, signature: bytes
) -> Optional[str]:
    """PKCS#1 v1.5 SHA-512 check of an already-built signed message.

    ``modulus`` and ``signature`` are unsigned big-endian, 512 bytes each.
    The public exponent is the constant 65537.  Returns ``None`` on success.
    """
    modulus = _as_bytes("modulus", modulus)
    signed_data = _as_bytes("signed_data", signed_data)
    signature = _as_bytes("signature", signature)
    if len(signature) != _SIGNATURE_BYTES:
        return "SignatureLength"
    if len(modulus) != _MODULUS_BYTES or (modulus[0] & 0x80) == 0:
        return "ModulusBitLength"
    if (modulus[-1] & 1) == 0:
        return "ModulusEven"
    s = int.from_bytes(signature, "big")
    n = int.from_bytes(modulus, "big")
    if s >= n:
        return "SignatureGeModulus"
    m = pow(s, PUBLIC_EXPONENT, n)
    if m.to_bytes(_MODULUS_BYTES, "big") != emsa_pkcs1_v1_5_sha512(signed_data):
        return "EncodingMismatch"
    return None


def _sig_type_reason(sig_type: bytes) -> Optional[str]:
    if sig_type == _SIG_TYPE:
        return None
    if sig_type == b"ssh-rsa":
        return "SigTypeSshRsa"
    if sig_type == b"rsa-sha2-256":
        return "SigTypeRsaSha256"
    return "UnexpectedSigType"


def verify_with_reason(
    public_key: bytes, namespace: bytes, message: bytes, blob: bytes
) -> Optional[str]:
    """Return ``None`` if ``blob`` is a valid signature, else a reason code.

    ``public_key`` is the 535-byte OpenSSH key blob the caller expects.
    ``namespace`` and ``message`` are raw bytes.  See the module docstring
    for the code order.
    """
    public_key = _as_bytes("public_key", public_key)
    namespace = _as_bytes("namespace", namespace)
    message = _as_bytes("message", message)
    frame, err = parse_frame(blob)
    if err is not None:
        return err
    if frame is None:
        return "Truncated"
    if len(frame.namespace) == 0:
        return "EmptyNamespace"
    if len(frame.reserved) != 0:
        return "ReservedNotEmpty"
    if frame.hash_algorithm != _HASH_NAME:
        return "UnsupportedHash"
    sig_err = _sig_type_reason(frame.sig_type)
    if sig_err is not None:
        return sig_err
    if len(frame.signature) != _SIGNATURE_BYTES:
        return "SignatureLength"
    numbers, key_err = parse_rsa_numbers(frame.key_blob)
    if key_err is not None:
        return key_err
    if numbers is None:
        return "BadPublicKey"
    exponent, modulus = numbers
    policy = rsa_public_policy(exponent, modulus)
    if policy is not None:
        return policy
    if len(namespace) == 0:
        return "EmptyNamespace"
    if namespace != frame.namespace:
        return "NamespaceMismatch"
    if public_key != frame.key_blob:
        return "KeyMismatch"
    signed = signed_message(namespace, message)
    n_bytes = modulus.to_bytes(_MODULUS_BYTES, "big")
    return verify_pkcs1_v15_sha512(n_bytes, signed, frame.signature)


def verify(
    public_key: bytes, namespace: bytes, message: bytes, blob: bytes
) -> bool:
    """Return True only when ``verify_with_reason`` returns ``None``."""
    return verify_with_reason(public_key, namespace, message, blob) is None
