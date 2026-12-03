# -*- coding: utf-8 -*-
"""Vectors for rsa_sshsig_ref.

Each object in rsa_vectors.json is one caller view: public key, namespace,
message, and SSHSIG blob.  ``reason`` is null when the signature must be
accepted.  Otherwise it is the code from verify_with_reason.

Proof tags recompute the public half of a negative case (the value of
``s^e mod n``) so the expected code is not only a label in the file.
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest

from names import SSHSIG_MAGIC
from rsa_sshsig_ref import (
    PUBKEY_PREFIX,
    Frame,
    emsa_pkcs1_v1_5_sha512,
    invalid_em_ff_byte,
    invalid_em_sha256_digestinfo,
    invalid_em_short_padding,
    _sig_type_reason,
    parse_frame,
    parse_rsa_numbers,
    signed_message,
    verify,
    verify_with_reason,
)

_HERE = os.path.dirname(os.path.abspath(__file__))
_PATH = os.path.join(_HERE, "rsa_vectors.json")

with open(_PATH, encoding="utf-8") as _fh:
    DATA = json.load(_fh)

# Every rejection the reference promises, and that the vector file must hit.
_REQUIRED_REASONS = (
    "BadMagic",
    "BadVersion",
    "Truncated",
    "TrailingBytes",
    "BadSignature",
    "EmptyNamespace",
    "ReservedNotEmpty",
    "UnsupportedHash",
    "SigTypeSshRsa",
    "SigTypeRsaSha256",
    "UnexpectedSigType",
    "SignatureLength",
    "UnexpectedKeyType",
    "BadPublicKey",
    "NonCanonicalPublicKey",
    "ExponentNot65537",
    "ModulusBitLength",
    "ModulusEven",
    "NamespaceMismatch",
    "KeyMismatch",
    "SignatureGeModulus",
    "EncodingMismatch",
)


def _caller(vector):
    return (
        bytes.fromhex(vector["public_key_hex"]),
        bytes.fromhex(vector["namespace_hex"]),
        bytes.fromhex(vector["message_hex"]),
        bytes.fromhex(vector["blob_hex"]),
    )


def _frame(vector) -> Frame:
    frame, err = parse_frame(bytes.fromhex(vector["blob_hex"]))
    if err is not None or frame is None:
        raise AssertionError("%s does not parse: %s" % (vector["name"], err))
    return frame


def _numbers(key_blob: bytes):
    numbers, err = parse_rsa_numbers(key_blob)
    if err is not None or numbers is None:
        raise AssertionError(err)
    return numbers


class TestConstants(unittest.TestCase):
    def test_design_prefix_and_encoding(self):
        self.assertEqual(len(PUBKEY_PREFIX), 23)
        self.assertEqual(
            PUBKEY_PREFIX,
            bytes.fromhex("000000077373682d727361000000030100010000020100"),
        )
        signed = b"signed-data"
        em = emsa_pkcs1_v1_5_sha512(signed)
        self.assertEqual(len(em), 512)
        self.assertEqual(em[:2], b"\x00\x01")
        self.assertEqual(em[2:428], b"\xff" * 426)
        self.assertEqual(em[428], 0)
        self.assertEqual(
            em[429:448],
            bytes.fromhex("3051300d060960864801650304020305000440"),
        )
        self.assertEqual(em[448:], hashlib.sha512(signed).digest())

    def test_signed_message_layout(self):
        # "SSHSIG" || string "file" || string "" || string "sha512" || string digest
        got = signed_message(b"file", b"")
        self.assertEqual(got[:6], SSHSIG_MAGIC)
        self.assertEqual(got[6:10], b"\x00\x00\x00\x04")
        self.assertEqual(got[10:14], b"file")
        self.assertEqual(got[14:18], b"\x00\x00\x00\x00")
        self.assertEqual(got[18:22], (6).to_bytes(4, "big"))
        self.assertEqual(got[22:28], b"sha512")
        self.assertEqual(got[28:32], (64).to_bytes(4, "big"))
        self.assertEqual(got[32:], hashlib.sha512(b"").digest())
        self.assertEqual(len(got), 96)


class TestVectorFile(unittest.TestCase):
    def test_no_private_material_markers(self):
        with open(_PATH, encoding="utf-8") as handle:
            raw = handle.read()
        for marker in (
            "PRIVATE" + " KEY",
            "OPENSSH " + "PRIVATE",
            "private" + "Exponent",
            "BEGIN " + "RSA",
        ):
            self.assertNotIn(marker, raw)

    def test_counts_and_reasons(self):
        vectors = DATA["vectors"]
        accept = [v for v in vectors if v["reason"] is None]
        reject = [v for v in vectors if v["reason"] is not None]
        self.assertGreaterEqual(len(accept), 4)
        self.assertGreaterEqual(len(reject), 20)
        self.assertTrue(any(v["message_hex"] == "" for v in accept))
        namespaces = {v["namespace_hex"] for v in accept}
        self.assertGreaterEqual(len(namespaces), 2)
        self.assertIn("preimage-zeros-1mib", {v.get("proof") for v in accept})
        seen = {v["reason"] for v in reject}
        missing = [code for code in _REQUIRED_REASONS if code not in seen]
        self.assertEqual(missing, [])
        bit_lengths = {
            v["name"] for v in reject if v["reason"] == "ModulusBitLength"
        }
        self.assertTrue(any("4095" in name for name in bit_lengths))
        self.assertTrue(any("4097" in name for name in bit_lengths))
        lengths = {
            v["name"] for v in reject if v["reason"] == "SignatureLength"
        }
        self.assertTrue(any("511" in name for name in lengths))
        self.assertTrue(any("513" in name for name in lengths))

    def test_crosscheck_recorded_for_every_positive(self):
        by_name = {row["name"]: row for row in DATA["crosscheck"]["positives"]}
        for vector in DATA["vectors"]:
            if vector["reason"] is not None:
                continue
            row = by_name[vector["name"]]
            self.assertEqual(row["ssh_keygen_exit"], 0, vector["name"])
            self.assertEqual(row["openssl_exit"], 0, vector["name"])
            self.assertTrue(row["ssh_keygen_good"])
            self.assertTrue(row["openssl_verified"])

    def test_each_vector(self):
        for vector in DATA["vectors"]:
            with self.subTest(name=vector["name"]):
                key, namespace, message, blob = _caller(vector)
                got = verify_with_reason(key, namespace, message, blob)
                self.assertEqual(got, vector["reason"])
                if vector["reason"] is None:
                    self.assertEqual(vector["expect"], "accept")
                else:
                    self.assertEqual(vector["expect"], "reject")
                self.assertEqual(verify(key, namespace, message, blob), got is None)

    def test_positive_shape(self):
        for vector in DATA["vectors"]:
            if vector["reason"] is not None:
                continue
            with self.subTest(name=vector["name"]):
                key, namespace, message, blob = _caller(vector)
                self.assertEqual(len(key), 535)
                self.assertTrue(key.startswith(PUBKEY_PREFIX))
                self.assertEqual(key[-512] & 0x80, 0x80)
                self.assertEqual(key[-1] & 1, 1)
                frame = _frame(vector)
                self.assertEqual(frame.key_blob, key)
                self.assertEqual(frame.namespace, namespace)
                self.assertEqual(frame.reserved, b"")
                self.assertEqual(frame.hash_algorithm, b"sha512")
                self.assertEqual(frame.sig_type, b"rsa-sha2-512")
                self.assertEqual(len(frame.signature), 512)
                signed = signed_message(namespace, message)
                exponent, modulus = _numbers(key)
                self.assertEqual(exponent, 65537)
                s = int.from_bytes(frame.signature, "big")
                self.assertLess(s, modulus)
                em = pow(s, 65537, modulus).to_bytes(512, "big")
                self.assertEqual(em, emsa_pkcs1_v1_5_sha512(signed))


class TestProofs(unittest.TestCase):
    def _one(self, proof: str):
        found = [v for v in DATA["vectors"] if v.get("proof") == proof]
        self.assertEqual(len(found), 1, proof)
        return found[0]

    def test_mib_preimage(self):
        vector = self._one("preimage-zeros-1mib")
        digest = hashlib.sha512(b"\x00" * (1 << 20)).digest()
        self.assertEqual(bytes.fromhex(vector["message_hex"]), digest)
        self.assertIsNone(verify_with_reason(*_caller(vector)))

    def test_exponent_3_would_verify_under_e_3(self):
        vector = self._one("e3")
        frame = _frame(vector)
        exponent, modulus = _numbers(frame.key_blob)
        self.assertEqual(exponent, 3)
        self.assertEqual(modulus.bit_length(), 4096)
        signed = signed_message(
            bytes.fromhex(vector["namespace_hex"]),
            bytes.fromhex(vector["message_hex"]),
        )
        s = int.from_bytes(frame.signature, "big")
        self.assertLess(s, modulus)
        got = pow(s, 3, modulus).to_bytes(512, "big")
        self.assertEqual(got, emsa_pkcs1_v1_5_sha512(signed))
        self.assertEqual(verify_with_reason(*_caller(vector)), "ExponentNot65537")

    def test_malleable_s_plus_n(self):
        vector = self._one("malleable")
        frame = _frame(vector)
        exponent, modulus = _numbers(frame.key_blob)
        self.assertEqual(exponent, 65537)
        s = int.from_bytes(frame.signature, "big")
        self.assertGreaterEqual(s, modulus)
        self.assertLess(s, 1 << 4096)
        signed = signed_message(
            bytes.fromhex(vector["namespace_hex"]),
            bytes.fromhex(vector["message_hex"]),
        )
        reduced = pow(s % modulus, 65537, modulus).to_bytes(512, "big")
        self.assertEqual(reduced, emsa_pkcs1_v1_5_sha512(signed))
        self.assertEqual(verify_with_reason(*_caller(vector)), "SignatureGeModulus")

    def _encoding(self, proof: str, build):
        vector = self._one(proof)
        frame = _frame(vector)
        exponent, modulus = _numbers(frame.key_blob)
        self.assertEqual(exponent, 65537)
        signed = signed_message(frame.namespace, bytes.fromhex(vector["message_hex"]))
        bad = build(signed)
        s = int.from_bytes(frame.signature, "big")
        self.assertLess(s, modulus)
        self.assertEqual(pow(s, 65537, modulus).to_bytes(512, "big"), bad)
        self.assertNotEqual(bad, emsa_pkcs1_v1_5_sha512(signed))
        self.assertEqual(verify_with_reason(*_caller(vector)), "EncodingMismatch")

    def test_ff_byte_is_not_parsed_away(self):
        self._encoding("ff-byte", invalid_em_ff_byte)

    def test_short_padding_is_not_parsed_away(self):
        self._encoding("short-padding", invalid_em_short_padding)

    def test_sha256_digestinfo_is_not_parsed(self):
        self._encoding("sha256-digestinfo", invalid_em_sha256_digestinfo)

    def test_sha256_signature_type_rejected_before_the_integer(self):
        vector = self._one("sha256-sigtype")
        frame = _frame(vector)
        self.assertEqual(frame.sig_type, b"rsa-sha2-256")
        self.assertEqual(frame.hash_algorithm, b"sha512")
        exponent, modulus = _numbers(frame.key_blob)
        signed = signed_message(frame.namespace, bytes.fromhex(vector["message_hex"]))
        bad = invalid_em_sha256_digestinfo(signed)
        s = int.from_bytes(frame.signature, "big")
        self.assertEqual(pow(s, exponent, modulus).to_bytes(512, "big"), bad)
        self.assertEqual(verify_with_reason(*_caller(vector)), "SigTypeRsaSha256")


class TestN95OutsideRegistry(unittest.TestCase):
    """Key lengths and alg strings outside the algorithm registry are refused."""

    def test_outside_lengths_are_not_rsa4096(self):
        for n in (31, 33, 534, 536, 1344, 1847, 1984, 2487):
            got, err = parse_rsa_numbers(b"\x80" * n)
            self.assertIsNone(got, n)
            self.assertEqual(err, "BadPublicKey", n)

    def test_outside_alg_names_are_refused(self):
        self.assertIsNone(_sig_type_reason(b"rsa-sha2-512"))
        for name in (b"ssh-mldsa44-ed25519", b"ssh-ed448", b"ssh-ed25519"):
            self.assertEqual(_sig_type_reason(name), "UnexpectedSigType", name)
            # Three SSH strings, so parsing reaches the type check.
            blob = b"".join(
                len(part).to_bytes(4, "big") + part
                for part in (name, b"\x01\x00\x01", b"\x11" * 8)
            )
            got, err = parse_rsa_numbers(blob)
            self.assertIsNone(got, name)
            self.assertEqual(err, "UnexpectedKeyType", name)


if __name__ == "__main__":
    unittest.main()
