# -*- coding: utf-8 -*-
"""Wycheproof signature vectors, judged with the engine's stricter rules.

Standard library only, plus the Ed25519 field arithmetic already in
ed25519_ref.py. There is no signing code.

Supported shape
---------------
* Ed25519: a 32-byte public key. The check is the cofactorless equation
  [S]B = R + [k]A. k is the full 64-byte little-endian SHA-512 integer.
  Reducing k modulo L is used only when [L]A is the identity, which is
  the case where that reduction does not change the product.
* RSA PKCS#1 v1.5: modulus exactly 512 bytes, top bit set, odd, public
  exponent 65537, hash SHA-512. The recovered block must equal the one
  encoding 00 01 || FF*426 || 00 || DigestInfo(SHA-512, NULL) || SHA-512.

Everything else in the converted files (other RSA lengths, other hashes,
other exponents) is counted as skipped. A skipped case whose modulus is
not the one 4096-bit shape is rejected. A skipped case whose only
difference is the hash may still verify: Wycheproof WrongHash vectors in
the other hash files are real SHA-512 signatures, and this verifier
accepts them. Any other skipped accept is a failure.

Wycheproof labels
------------------
* valid on a supported shape must verify.
* invalid on a supported shape must be rejected.
* acceptable on a supported shape is decided by the rules below, one line
  per case id.
* valid and acceptable (and invalid) on any other shape are skipped from
  those three counts. Their number is the recorded skip count. Other
  modulus lengths are rejected. WrongHash signatures that are real
  SHA-512 signatures are accepted and listed as skipped-accept.

Acceptable rules
----------------
* Small-order public keys and small-order R are rejected. A cofactored
  equation is not used, so a torsion key that only satisfies
  [8][S]B = [8]R + [8][k]A is not accepted.
* A mixed-order public key is accepted only when the cofactorless
  equation holds. There is no extra prime-order-subgroup rejection.
* Non-canonical points and S >= L are rejected.
* RSA is accepted only for the one encoding above. A DigestInfo without
  NULL (Wycheproof flag MissingNull) is rejected.
"""

from __future__ import annotations

import hashlib
import os
import sys

import ed25519_ref as ed

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SOURCE = os.path.join(ROOT, "testdata", "wycheproof", "SOURCE.txt")
VECTORS = os.path.join(ROOT, "testdata", "wycheproof", "vectors.txt")

# DER DigestInfo for SHA-512 with a NULL parameter, through the octet
# string header. 19 bytes, same as the Rust verifier.
DIGEST_INFO_SHA512 = bytes.fromhex("3051300d060960864801650304020305000440")

ED_REJECT = {
    "PublicKeyLength": "reject-public-key-length",
    "SignatureLength": "reject-signature-length",
    "NonCanonicalPublicKey": "reject-noncanonical-public-key",
    "PublicKeyNotOnCurve": "reject-public-key-not-on-curve",
    "SmallOrderPublicKey": "reject-small-order-public-key",
    "NonCanonicalR": "reject-noncanonical-r",
    "RNotOnCurve": "reject-r-not-on-curve",
    "SmallOrderR": "reject-small-order-r",
    "ScalarNotInRange": "reject-scalar-not-in-range",
    "EquationFailed": "reject-cofactorless-equation",
}

RSA_REJECT = {
    "BadModulus": "reject-bad-modulus",
    "SignatureNotBelowModulus": "reject-signature-not-below-modulus",
    "EncodingMismatch": "reject-not-one-encoding",
    "SignatureLength": "reject-signature-length",
}

IDENTITY = (0, 1, 1, 0)


class Group(object):
    def __init__(self, group_id, family, sha, bits, exponent, modulus, public, source_file):
        self.group_id = group_id
        self.family = family
        self.sha = sha
        self.bits = bits
        self.exponent = exponent
        self.modulus = modulus
        self.public = public
        self.source_file = source_file
        self.tests = []


class Case(object):
    def __init__(self, case_id, result, flags, message, signature):
        self.case_id = case_id
        self.result = result
        self.flags = flags
        self.message = message
        self.signature = signature


def unhex(text):
    if text == "-":
        return b""
    if any(c in "ABCDEF" for c in text):
        raise ValueError("uppercase hex")
    return bytes.fromhex(text)


def modulus_bytes(text):
    raw = unhex(text)
    stripped = raw.lstrip(b"\x00")
    if not stripped:
        return b"\x00"
    return stripped


def one_modulus(n):
    return len(n) == 512 and (n[0] & 0x80) != 0 and (n[-1] & 1) == 1


def shape_skip(group):
    """Reason this group is outside the one supported shape, or None."""
    if group.family == "ed25519":
        try:
            pk = unhex(group.public)
        except ValueError:
            return "ed25519-shape pk_bytes=0"
        if len(pk) == 32:
            return None
        return "ed25519-shape pk_bytes=%d" % len(pk)
    if group.family != "rsa":
        return "unsupported-family %s" % group.family
    try:
        n = modulus_bytes(group.modulus)
        e = int(group.exponent)
    except ValueError:
        return "rsa-shape modulus n_bytes=0 sha=%s e=0" % group.sha
    parts = []
    if group.sha != "SHA-512":
        parts.append("hash")
    if e != 65537:
        parts.append("exponent")
    if not one_modulus(n):
        parts.append("modulus")
    if not parts:
        return None
    return "rsa-shape %s n_bytes=%d sha=%s e=%d" % ("+".join(parts), len(n), group.sha, e)


def engine_ed25519(public_key, message, signature):
    """Same accept/reject order as cretula::ed25519::verify."""
    if len(public_key) != 32:
        return "PublicKeyLength"
    if len(signature) != 64:
        return "SignatureLength"
    r_encoded = signature[:32]
    s_encoded = signature[32:]
    if int.from_bytes(s_encoded, "little") >= ed.L:
        return "ScalarNotInRange"
    try:
        r_point = ed._decode_point(r_encoded, "R")
    except ed.Ed25519Error as exc:
        return exc.code
    try:
        a_point = ed._decode_point(public_key, "PublicKey")
    except ed.Ed25519Error as exc:
        return exc.code
    k_full = ed._sha512_int(r_encoded, public_key, message)
    # Reducing k is sound only when [L]A is the identity. Mixed-order A
    # keeps the full integer, matching the Rust verifier.
    if ed._equal(ed._scalar_mult(ed.L, a_point), IDENTITY):
        k = k_full % ed.L
    else:
        k = k_full
    lhs = ed._scalar_mult(int.from_bytes(s_encoded, "little"), ed._BASE_POINT)
    rhs = ed._add(r_point, ed._scalar_mult(k, a_point))
    if not ed._equal(lhs, rhs):
        return "EquationFailed"
    return None


def expected_encoding(message):
    block = bytearray(b"\xff" * 512)
    block[0] = 0x00
    block[1] = 0x01
    block[428] = 0x00
    block[429:448] = DIGEST_INFO_SHA512
    block[448:] = hashlib.sha512(message).digest()
    return bytes(block)


def signature_bytes(text):
    """512-byte big-endian signature integer, or an error name."""
    try:
        raw = unhex(text)
    except ValueError:
        return "SignatureLength"
    stripped = raw.lstrip(b"\x00")
    if not stripped:
        stripped = b"\x00"
    if len(stripped) > 512:
        return "SignatureLength"
    return stripped.rjust(512, b"\x00")


def engine_rsa(modulus, message, signature):
    """Same checks as cretula::rsa::verify for a 512-byte modulus."""
    if not one_modulus(modulus):
        return "BadModulus"
    sig = signature_bytes(signature) if isinstance(signature, str) else signature
    if isinstance(sig, str):
        return sig
    n_int = int.from_bytes(modulus, "big")
    s_int = int.from_bytes(sig, "big")
    if s_int >= n_int:
        return "SignatureNotBelowModulus"
    recovered = pow(s_int, 65537, n_int).to_bytes(512, "big")
    if recovered != expected_encoding(message):
        return "EncodingMismatch"
    return None


def load():
    commit = None
    original = None
    files = []
    with open(SOURCE, "r", encoding="utf-8") as handle:
        for raw in handle:
            parts = raw.strip().split(" ")
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0] == "source_commit" and len(parts) == 2:
                commit = parts[1]
            elif parts[0] == "original_tests" and len(parts) == 2:
                original = int(parts[1])
            elif parts[0] == "file":
                if len(parts) != 4 or not parts[2].startswith("sha256=") or not parts[3].startswith("tests="):
                    raise SystemExit("bad source file line: %s" % raw.strip())
                digest = parts[2][len("sha256="):]
                if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                    raise SystemExit("bad sha256")
                files.append((parts[1], digest, int(parts[3][len("tests="):])))
    if commit is None or original is None or not files:
        raise SystemExit("SOURCE.txt is missing commit, count, or files")
    if sum(item[2] for item in files) != original:
        raise SystemExit("file test counts do not add up to original_tests")

    groups = []
    current = None
    test_count = 0
    with open(VECTORS, "r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(" ")
            if parts[0] == "G":
                if len(parts) != 9:
                    raise SystemExit("bad group line")
                current = Group(*parts[1:])
                groups.append(current)
            elif parts[0] == "T":
                if current is None or len(parts) != 6:
                    raise SystemExit("bad test line")
                if parts[2] not in ("valid", "invalid", "acceptable"):
                    raise SystemExit("bad result")
                flags = () if parts[3] == "-" else tuple(parts[3].split(","))
                current.tests.append(Case(parts[1], parts[2], flags, parts[4], parts[5]))
                test_count += 1
            else:
                raise SystemExit("bad vector line")
    if test_count != original:
        raise SystemExit("vector lines %d != original_tests %d" % (test_count, original))
    return commit, original, files, groups


def rule_of(family, error):
    if error is None:
        if family == "ed25519":
            return "accept", "accept-cofactorless-equation"
        return "accept", "accept-one-encoding"
    table = ED_REJECT if family == "ed25519" else RSA_REJECT
    name = table.get(error)
    if name is None:
        raise SystemExit("unknown error %s" % error)
    return "reject", name


def judge_case(group, case):
    """Return (accepted, error_name or None)."""
    if group.family == "ed25519":
        try:
            pk = unhex(group.public)
            msg = unhex(case.message)
            sig = unhex(case.signature)
        except ValueError:
            return False, "SignatureLength"
        error = engine_ed25519(pk, msg, sig)
        return error is None, error
    n = modulus_bytes(group.modulus)
    if not one_modulus(n):
        return False, "BadModulus"
    try:
        msg = unhex(case.message)
    except ValueError:
        return False, "EncodingMismatch"
    error = engine_rsa(n, msg, case.signature)
    return error is None, error


def self_check():
    """RFC 8032 TEST 1 must verify. The one RSA encoding is 512 bytes."""
    pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    if engine_ed25519(pk, b"", sig) is not None:
        raise SystemExit("RFC 8032 TEST 1 was rejected")
    block = expected_encoding(b"")
    if len(block) != 512 or block[0:2] != b"\x00\x01" or block[428] != 0:
        raise SystemExit("RSA encoding layout is wrong")
    if block[2:428] != b"\xff" * 426:
        raise SystemExit("RSA padding run is wrong")
    if block[429:448] != DIGEST_INFO_SHA512:
        raise SystemExit("DigestInfo mismatch")


def main():
    self_check()
    commit, original, files, groups = load()
    counts = {"valid": 0, "invalid": 0, "acceptable": 0, "skipped": 0}
    per_file = {}
    acceptable_lines = []
    skipped_lines = []
    skipped_accept = []
    rejected_valid = []
    problems = []

    for group in groups:
        skip = shape_skip(group)
        file_counts = per_file.setdefault(
            group.source_file, {"valid": 0, "invalid": 0, "acceptable": 0, "skipped": 0}
        )
        if skip is not None:
            skipped_lines.append((group.group_id, len(group.tests), skip))
        for case in group.tests:
            accepted, error = judge_case(group, case)
            if skip is not None:
                counts["skipped"] += 1
                file_counts["skipped"] += 1
                if accepted:
                    why = skip.split(" ")[1] if skip.startswith("rsa-shape ") else ""
                    flags = ",".join(case.flags) if case.flags else "-"
                    if why == "hash" and "WrongHash" in case.flags:
                        skipped_accept.append("skipped-accept %s %s %s" % (case.case_id, flags, skip))
                    else:
                        problems.append("skipped case accepted %s" % case.case_id)
                continue
            counts[case.result] += 1
            file_counts[case.result] += 1
            if case.result == "valid":
                if not accepted:
                    _decision, rule = rule_of(group.family, error)
                    rejected_valid.append((case.case_id, rule))
            elif case.result == "invalid":
                if accepted:
                    problems.append("invalid case accepted %s" % case.case_id)
            elif case.result == "acceptable":
                decision, rule = rule_of(group.family, error)
                flags = ",".join(case.flags) if case.flags else "-"
                if "SmallOrderPublicKey" in case.flags and rule not in (
                    "reject-small-order-public-key",
                    "reject-small-order-r",
                ):
                    problems.append("small-order case %s judged %s" % (case.case_id, rule))
                if "MissingNull" in case.flags and decision != "reject":
                    problems.append("MissingNull case accepted %s" % case.case_id)
                if "MixedOrderPublicKey" in case.flags and decision == "accept" and rule != "accept-cofactorless-equation":
                    problems.append("mixed-order accept rule %s" % case.case_id)
                acceptable_lines.append(
                    "acceptable %s %s %s %s" % (case.case_id, decision, rule, flags)
                )
            else:
                problems.append("bad result %s" % case.case_id)

    n = counts["valid"]
    m = counts["invalid"]
    k = counts["acceptable"]
    s = counts["skipped"]
    lines = ["source_commit %s" % commit]
    for path, digest, tests in files:
        lines.append("source-file %s sha256=%s tests=%d" % (path, digest, tests))
    lines.append("valid %d 全過、invalid %d 全拒、acceptable %d 依規則" % (n, m, k))
    lines.append("skipped %d" % s)
    lines.append("original %d" % original)
    lines.append("sum %d" % (n + m + k + s))
    for path, _digest, _tests in files:
        got = per_file.get(path, {"valid": 0, "invalid": 0, "acceptable": 0, "skipped": 0})
        lines.append(
            "file-result %s valid=%d invalid=%d acceptable=%d skipped=%d"
            % (path, got["valid"], got["invalid"], got["acceptable"], got["skipped"])
        )
    lines.extend(acceptable_lines)
    for group_id, count, reason in skipped_lines:
        lines.append("skipped-group %s %d %s" % (group_id, count, reason))
    lines.extend(skipped_accept)
    if rejected_valid:
        for case_id, error in rejected_valid:
            lines.append("valid-rejected %s %s" % (case_id, error))
    else:
        lines.append("valid-rejected none")

    sys.stdout.write("\n".join(lines) + "\n")
    if n + m + k + s != original:
        problems.append("sum != original")
    if rejected_valid:
        problems.append("valid cases rejected: %d" % len(rejected_valid))
    if problems:
        sys.stderr.write("\n".join(problems) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
