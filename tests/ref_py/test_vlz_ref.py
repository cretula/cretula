# -*- coding: utf-8 -*-
"""Python VLZ1 must match the Rust blocks in vlz_vectors.json and decompress to the raw bytes.

    python3 test_vlz_ref.py
"""

from __future__ import annotations

import json
import os
import unittest

import vlz_ref

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_PATH = os.path.join(HERE, "vlz_vectors.json")


def load_vectors():
    with open(VECTOR_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


class TestVlzRef(unittest.TestCase):
    def test_python_matches_rust_bytes_and_roundtrips(self):
        payload = load_vectors()
        vectors = payload["vectors"]
        self.assertGreater(len(vectors), 0)
        for vec in vectors:
            name = vec["name"]
            raw = bytes.fromhex(vec["raw_hex"])
            packed = bytes.fromhex(vec["packed_hex"])
            with self.subTest(name=name):
                self.assertEqual(vlz_ref.compress(raw), packed)
                self.assertEqual(vlz_ref.decompress(packed, len(raw)), raw)


if __name__ == "__main__":
    unittest.main()
