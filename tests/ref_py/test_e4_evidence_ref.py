# -*- coding: utf-8 -*-
"""Runs e4_evidence_ref.py and compares its NAME=value lines with the golden
constants in tests/e4_evidence.rs and tests/e4_chain.rs.

Standard library only. Python 3.9 or newer.
"""

import base64
import contextlib
import io
import os
import re
import sys
import unittest

import e4_evidence_ref
import names

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.normpath(os.path.join(HERE, ".."))
RUST_FILES = ("e4_evidence.rs", "e4_chain.rs")
CONST = re.compile(r'^const ([A-Z0-9_]+): &str = "([^"]*)";', re.M)
BN_ROW = re.compile(r'^\s*\((\d+), "([0-9a-f]{64})"\),', re.M)


def reference():
    saved = sys.argv
    sys.argv = [saved[0]]
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            e4_evidence_ref.main()
    finally:
        sys.argv = saved
    out = {}
    for line in buf.getvalue().splitlines():
        name, sep, value = line.partition("=")
        if sep:
            out[name] = value
    return out


def rust_constants(name):
    with open(os.path.join(TESTS, name), "r", encoding="utf-8") as handle:
        text = handle.read()
    found = dict(CONST.findall(text))
    parts = text.split("const BN:", 1)
    if len(parts) == 2:
        for n, value in BN_ROW.findall(parts[1].split("];", 1)[0]):
            found["BN_" + n] = value
    return found


class RustGoldenValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = reference()
        cls.rust = {name: rust_constants(name) for name in RUST_FILES}

    def test_every_rust_constant_matches_the_reference(self):
        for name, consts in self.rust.items():
            self.assertTrue(consts, name)
            for key, value in consts.items():
                with self.subTest(file=name, const=key):
                    self.assertIn(key, self.ref)
                    self.assertEqual(value, self.ref[key])

    def test_every_reference_value_is_asserted_in_rust(self):
        seen = set()
        for consts in self.rust.values():
            seen.update(consts)
        self.assertEqual(sorted(set(self.ref) - seen), [])

    def test_messages_and_blob_carry_the_product_name(self):
        self.assertTrue(self.ref["C1_MSG"].startswith(names.DOM_CLAIM_SIG.hex()))
        self.assertTrue(self.ref["FREEZE_MSG"].startswith(names.DOM_FREEZE_SIG.hex()))
        self.assertTrue(self.ref["GRANT_MSG"].startswith(names.DOM_GRANT_SIG.hex()))
        blob = base64.b64decode(self.ref["C1_BLOB_B64"])
        ns = len(names.NS).to_bytes(4, "big") + names.NS
        self.assertIn(ns, blob)


if __name__ == "__main__":
    unittest.main()
