# -*- coding: utf-8 -*-
"""unittest for index_ref.py (index layout and scan payloads).

    python3 test_index_ref.py

Key invariants checked here: an empty facet is rejected, scan payloads are SCN1
with the width before the minimum, an all-absent column has width 0, and rows_0
is an empty SEG1 segment. See README.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import unittest

import index_ref as ref
import names as ref_names

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_PATH = os.path.join(HERE, "index_vectors.json")


def load_vectors():
    with open(VECTOR_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


def expand_case(case):
    if "values" in case:
        return list(case["values"])
    out = []
    for spec in case.get("ranges", []):
        if len(spec) == 2:
            out.extend(range(spec[0], spec[1]))
        else:
            out.extend(range(spec[0], spec[1], spec[2]))
    return out


def bitmap_of(case):
    ranges = case.get("ranges")
    if ranges is not None and len(ranges) == 1 and len(ranges[0]) == 2:
        return ref.Bitmap.from_range(ranges[0][0], ranges[0][1])
    return ref.Bitmap.from_values(expand_case(case))


def vals(bm):
    out = []
    for start, end in bm.runs:
        out.extend(range(start, end + 1))
    return out


def bm(values):
    return ref.Bitmap.from_values(values)


def canonical(tag, value):
    if tag in (ref.TypeTag.Str, ref.TypeTag.Ref):
        return value.encode("utf-8")
    if tag in (ref.TypeTag.Int, ref.TypeTag.Date):
        return ref.order_i64(int(value))
    return b"\x01" if value else b"\x00"


def column_bytes(values):
    if len(values) == 0:
        return ref.Segment.build([], 1, 0).encode().manifest
    rows = [
        ref.ProjRow(("%08d" % i).encode("ascii"), [value], [], None)
        for i, value in enumerate(values)
    ]
    return ref.Segment.build(rows, 1, 0).encode().blobs[1][7:]


def scan_rows(values):
    return [
        ref.ProjRow(("%08d" % i).encode("ascii"), [value], [], None)
        for i, value in enumerate(values)
    ]


class RoaringFormatTests(unittest.TestCase):
    def test_empty_encoding(self):
        self.assertEqual(bm([]).encode().hex(), "3a30000000000000")
        self.assertEqual(len(bm([]).encode()), 8)

    def test_single_value_encoding(self):
        self.assertEqual(bm([0]).encode().hex(), "3a3000000100000000000000100000000000")
        self.assertEqual(bm([1000]).encode().hex(), "3a300000010000000000000010000000e803")

    def test_array_vs_run_same_length(self):
        encoded = bm([1, 2, 3]).encode()
        self.assertEqual(encoded[0:4], struct.pack("<I", ref.COOKIE_ARRAY))
        self.assertEqual(encoded.hex(), "3a300000010000000000020010000000010002000300")

    def test_run_container_encoding(self):
        encoded = bm([1, 2, 3, 4]).encode()
        self.assertEqual(encoded.hex(), "3b3000000100000300010001000300")
        self.assertEqual(struct.unpack_from("<I", encoded, 0)[0] & 0xFFFF, ref.COOKIE_RUN)

    def test_array_container_at_4096(self):
        values = list(range(0, 8192, 2))
        encoded = bm(values).encode()
        self.assertEqual(len(values), 4096)
        self.assertEqual(len(encoded), 8 + 4 + 4 + 8192)
        self.assertEqual(struct.unpack_from("<H", encoded, 10)[0], 4095)
        self.assertEqual(encoded[0:4], struct.pack("<I", ref.COOKIE_ARRAY))

    def test_run_container_at_4096(self):
        encoded = ref.Bitmap.from_range(0, 4096).encode()
        self.assertEqual(len(encoded), 15)
        self.assertEqual(encoded[0:4][0:2], struct.pack("<H", ref.COOKIE_RUN))

    def test_run_container_at_4097(self):
        encoded = ref.Bitmap.from_range(0, 4097).encode()
        self.assertEqual(len(encoded), 15)
        self.assertEqual(ref.Bitmap.decode(encoded).cardinality(), 4097)

    def test_bitmap_container_at_4097(self):
        values = list(range(0, 8194, 2))
        encoded = bm(values).encode()
        self.assertEqual(len(values), 4097)
        self.assertEqual(len(encoded), 8 + 4 + 4 + 8192)
        self.assertEqual(struct.unpack_from("<H", encoded, 10)[0], 4096)
        self.assertEqual(encoded[0:4], struct.pack("<I", ref.COOKIE_ARRAY))
        self.assertEqual(encoded[16], 0x55)
        self.assertEqual(encoded[16 + 1024], 0x01)

    def test_full_container_65536_cardinality(self):
        encoded = ref.Bitmap.from_range(0, 65536).encode()
        self.assertEqual(len(encoded), 15)
        self.assertEqual(struct.unpack_from("<H", encoded, 7)[0], 0xFFFF)
        self.assertEqual(ref.Bitmap.decode(encoded).cardinality(), 65536)

    def test_65535_boundary_cardinality(self):
        encoded = ref.Bitmap.from_range(0, 65535).encode()
        self.assertEqual(struct.unpack_from("<H", encoded, 7)[0], 0xFFFE)
        self.assertEqual(ref.Bitmap.decode(encoded).cardinality(), 65535)

    def test_container_key_boundary_65535_65536(self):
        encoded = bm([65535, 65536]).encode()
        self.assertEqual(struct.unpack_from("<H", encoded, 8)[0], 0)
        self.assertEqual(struct.unpack_from("<H", encoded, 12)[0], 1)
        self.assertEqual(struct.unpack_from("<II", encoded, 16), (24, 26))
        self.assertEqual(encoded[24:26], b"\xff\xff")
        self.assertEqual(encoded[26:28], b"\x00\x00")

    def test_max_u32_value(self):
        encoded = bm([0xFFFFFFFF]).encode()
        self.assertEqual(struct.unpack_from("<H", encoded, 8)[0], 0xFFFF)
        self.assertEqual(encoded[16:18], b"\xff\xff")

    def test_run_format_offsets_four_containers(self):
        values = []
        for key in range(4):
            values.extend(range(key * 65536, key * 65536 + 4))
        encoded = bm(values).encode()
        self.assertEqual(struct.unpack_from("<I", encoded, 0)[0], 12347 | (3 << 16))
        self.assertEqual(encoded[4], 0x0F)
        self.assertEqual(struct.unpack_from("<IIII", encoded, 21), (37, 43, 49, 55))
        self.assertEqual(len(encoded), 61)

    def test_adjacent_runs_merged(self):
        encoded = bm([0, 1, 2, 100, 101, 102]).encode()
        self.assertEqual(struct.unpack_from("<H", encoded, 9)[0], 2)
        self.assertEqual(ref.Bitmap.decode(encoded).cardinality(), 6)

    def test_mixed_container_flags(self):
        values = list(range(3)) + list(range(65536, 65540)) + list(range(131072, 139264))
        encoded = bm(values).encode()
        self.assertEqual(struct.unpack_from("<I", encoded, 0)[0], 12347 | (2 << 16))
        self.assertEqual(encoded[4], 0x06)
        self.assertEqual(len(encoded), 4 + 1 + 12 + 6 + 6 + 6)

    def test_unique_encoding_order_independent(self):
        values = list(range(0, 1000)) + list(range(65536, 66000))
        expect = bm(values).encode()
        rng = random.Random(7)
        for _ in range(10):
            shuffled = values[:]
            rng.shuffle(shuffled)
            self.assertEqual(bm(shuffled).encode(), expect)

    def test_empty_roundtrip(self):
        self.assertEqual(ref.Bitmap.decode(bm([]).encode()).cardinality(), 0)

    def test_roundtrip_random(self):
        rng = random.Random(1234)
        for _ in range(20):
            values = sorted(rng.sample(range(0, 300000), rng.randrange(0, 2500)))
            encoded = bm(values).encode()
            self.assertEqual(vals(ref.Bitmap.decode(encoded)), values)
            self.assertEqual(ref.Bitmap.decode(encoded).encode(), encoded)


class RoaringSetTests(unittest.TestCase):
    def setUp(self):
        self.a = bm([0, 1, 2, 3, 10, 65536, 70000])
        self.b = bm([2, 3, 4, 65536, 80000])

    def test_and_or_andnot(self):
        self.assertEqual(vals(self.a.and_bm(self.b)), [2, 3, 65536])
        self.assertEqual(vals(bm([]).and_bm(self.a)), [])
        self.assertEqual(
            vals(self.a.or_bm(self.b)),
            [0, 1, 2, 3, 4, 10, 65536, 70000, 80000],
        )
        self.assertEqual(vals(self.a.andnot(self.b)), [0, 1, 10, 70000])
        self.assertEqual(vals(self.b.andnot(self.a)), [4, 80000])

    def test_cardinality_contains_select_iter(self):
        self.assertEqual(self.a.cardinality(), 7)
        self.assertTrue(self.a.contains(65536))
        self.assertFalse(self.a.contains(65537))
        self.assertEqual(bm([]).cardinality(), 0)
        chosen = bm([0, 2, 5, 65536, 70000])
        self.assertEqual(
            [chosen.select(i) for i in range(5)],
            [0, 2, 5, 65536, 70000],
        )
        self.assertIsNone(chosen.select(5))
        self.assertIsNone(chosen.select(-1))
        self.assertEqual(list(chosen.iter_from(3)), [5, 65536, 70000])
        self.assertEqual(list(chosen.iter_from(80000)), [])

    def test_range_union_crosses_container(self):
        merged = ref.Bitmap.from_range(0, 10).or_bm(ref.Bitmap.from_range(65530, 65540))
        self.assertEqual(merged.cardinality(), 20)
        self.assertEqual(merged.select(10), 65530)

    def test_equality(self):
        self.assertEqual(bm([1, 2]), bm([2, 1]))
        self.assertNotEqual(bm([1]), bm([2]))


class RoaringErrorTests(unittest.TestCase):
    def _base(self):
        return bm([1, 2, 3]).encode()

    def test_truncated_and_cookie(self):
        with self.assertRaisesRegex(ref.SpecError, "roaring truncated"):
            ref.Bitmap.decode(b"\x3a\x30\x00")
        with self.assertRaisesRegex(ref.SpecError, "roaring truncated"):
            ref.Bitmap.decode(self._base()[:-1])
        bad = bytearray(self._base())
        bad[0:4] = struct.pack("<I", 12345)
        with self.assertRaisesRegex(ref.SpecError, "roaring cookie"):
            ref.Bitmap.decode(bytes(bad))

    def test_unsorted_keys_and_array_values(self):
        bad = bytearray(bm([1, 65537]).encode())
        bad[8:10], bad[12:14] = bad[12:14], bad[8:10]
        with self.assertRaisesRegex(ref.SpecError, "roaring key order"):
            ref.Bitmap.decode(bytes(bad))
        bad = bytearray(self._base())
        bad[16:18], bad[18:20] = bad[18:20], bad[16:18]
        with self.assertRaisesRegex(ref.SpecError, "roaring array order"):
            ref.Bitmap.decode(bytes(bad))

    def test_overlapping_runs(self):
        bad = bytearray(bm([1, 2, 3, 4]).encode())
        bad[9:11] = struct.pack("<H", 2)
        bad[7:9] = struct.pack("<H", 4)
        bad += struct.pack("<HH", 3, 0)
        with self.assertRaisesRegex(ref.SpecError, "roaring run overlap"):
            ref.Bitmap.decode(bytes(bad))

    def test_run_length_bitmap_card_offset_flags_trailing(self):
        bad = bytearray(bm([1, 2, 3, 4]).encode())
        bad[7:9] = struct.pack("<H", 1)
        bad[11:13] = struct.pack("<H", 0xFFFF)
        bad[13:15] = struct.pack("<H", 1)
        with self.assertRaisesRegex(ref.SpecError, "roaring run length"):
            ref.Bitmap.decode(bytes(bad))
        bad = bytearray(bm(range(0, 8194, 2)).encode())
        bad[-1] ^= 0x01
        with self.assertRaisesRegex(ref.SpecError, "roaring bitmap cardinality"):
            ref.Bitmap.decode(bytes(bad))
        bad = bytearray(self._base())
        bad[12:16] = struct.pack("<I", 17)
        with self.assertRaisesRegex(ref.SpecError, "roaring offset"):
            ref.Bitmap.decode(bytes(bad))
        bad = bytearray(bm([1, 2, 3, 4]).encode())
        bad[4] = 0x81
        with self.assertRaisesRegex(ref.SpecError, "roaring run flags"):
            ref.Bitmap.decode(bytes(bad))
        with self.assertRaisesRegex(ref.SpecError, "roaring trailing"):
            ref.Bitmap.decode(self._base() + b"\x00")

    def test_adjacent_runs_decode_then_merge(self):
        raw = bytearray(struct.pack("<I", ref.COOKIE_RUN | (0 << 16)))
        raw += b"\x01"
        raw += struct.pack("<HH", 0, 1)
        raw += struct.pack("<H", 2)
        raw += struct.pack("<HH", 0, 0)
        raw += struct.pack("<HH", 1, 0)
        decoded = ref.Bitmap.decode(bytes(raw))
        self.assertEqual(vals(decoded), [0, 1])
        out = decoded.encode()
        self.assertEqual(struct.unpack_from("<I", out, 0)[0], ref.COOKIE_ARRAY)
        self.assertEqual(len(out), 20)
        self.assertNotEqual(out, bytes(raw))


class LiveRowsTests(unittest.TestCase):
    def test_live_rows_basic(self):
        live = ref.live_rows(10, bm([0, 3, 9]))
        self.assertEqual(vals(live), [1, 2, 4, 5, 6, 7, 8])

    def test_live_rows_empty_and_limit(self):
        empty = ref.Bitmap([])
        self.assertEqual(ref.live_rows(0, empty).cardinality(), 0)
        self.assertEqual(ref.live_rows(3, empty).cardinality(), 3)
        with self.assertRaisesRegex(ref.SpecError, "segment rows"):
            ref.live_rows((1 << 24) + 1, empty)
        self.assertEqual(ref.live_rows(1 << 24, empty).cardinality(), 1 << 24)

    def test_dead_row_only_when_index_is_past_the_count(self):
        # Every in-range row may be dead. That is an empty live set.
        self.assertEqual(vals(ref.live_rows(3, bm([0, 1, 2]))), [])
        with self.assertRaisesRegex(ref.SpecError, "dead row"):
            ref.live_rows(3, bm([0, 5]))
        with self.assertRaisesRegex(ref.SpecError, "dead row"):
            ref.live_rows(0, bm([0]))


class DictKeyTests(unittest.TestCase):
    def test_key_str_layout(self):
        key = ref.encode_key("posts", 0, "region", ref.TypeTag.Str, b"gb")
        self.assertEqual(key.hex(), "706f7374730000000000726567696f6e0001006762")
        self.assertEqual(key, b"posts\x00\x00\x00\x00\x00region\x00\x01\x00gb")

    def test_key_int_sign_flip_orders_numerically(self):
        tails = {
            0: "8000000000000000",
            -1: "7fffffffffffffff",
            42: "800000000000002a",
            -(1 << 63): "0000000000000000",
            (1 << 63) - 1: "ffffffffffffffff",
        }
        for value, tail in tails.items():
            canon = ref.order_i64(value)
            self.assertEqual(canon.hex(), tail)
            key = ref.encode_key("t", 0, "x", ref.TypeTag.Int, canon)
            self.assertEqual(key[-8:].hex(), tail)
        ordered = [-(1 << 63), -1000, -1, 0, 1, 1000, (1 << 63) - 1]
        encoded = [ref.order_i64(value) for value in ordered]
        self.assertEqual(encoded, sorted(encoded))

    def test_bool_ref_date_and_segment(self):
        false_key = ref.encode_key("t", 0, "flag", ref.TypeTag.Bool, b"\x00")
        true_key = ref.encode_key("t", 0, "flag", ref.TypeTag.Bool, b"\x01")
        self.assertTrue(false_key.endswith(b"\x04\x00\x00"))
        self.assertTrue(true_key.endswith(b"\x04\x00\x01"))
        ref_key = ref.encode_key("e", 0, "to", ref.TypeTag.Ref, b"n/1")
        date_key = ref.encode_key("e", 0, "day", ref.TypeTag.Date, ref.order_i64(0))
        self.assertTrue(ref_key.endswith(b"\x02\x00n/1"))
        self.assertTrue(date_key.endswith(b"\x05\x00" + bytes.fromhex("8000000000000000")))
        key = ref.encode_key("t", 0x01020304, "x", ref.TypeTag.Str, b"v")
        self.assertEqual(key[2:6], b"\x01\x02\x03\x04")
        self.assertEqual(ref.decode_key(key).segment, 0x01020304)

    def test_inline_versus_hash(self):
        inline = ref.encode_key("posts", 0, "body", ref.TypeTag.Str, b"a" * 512)
        self.assertEqual(len(inline), 16 + 1 + 512)
        self.assertEqual(inline[-513], 0x00)
        parts = ref.decode_key(inline)
        self.assertEqual(parts.tail, b"\x00" + b"a" * 512)
        hashed = ref.encode_key("t", 0, "x", ref.TypeTag.Str, b"a" * 513)
        self.assertEqual(len(hashed), 9 + 33)
        self.assertEqual(hashed[-33], 0xFF)
        self.assertEqual(hashed[-32:], hashlib.sha256(b"a" * 513).digest())

    def test_utf8_roundtrip_and_limits(self):
        key = ref.encode_key("文章", 7, "標題", ref.TypeTag.Str, "臺灣".encode("utf-8"))
        parts = ref.decode_key(key)
        self.assertEqual(parts.table, "文章")
        self.assertEqual(parts.facet, "標題")
        self.assertEqual(parts.tag, ref.TypeTag.Str)
        self.assertEqual(parts.tail[1:], "臺灣".encode("utf-8"))
        exact = ref.encode_key("t", 0, "f" * 1015, ref.TypeTag.Str, b"")
        self.assertEqual(len(exact), 1024)
        with self.assertRaisesRegex(ref.SpecError, "dict key"):
            ref.encode_key("t", 0, "f" * 1016, ref.TypeTag.Str, b"")

    def test_names_and_empty_facet_are_rejected(self):
        with self.assertRaisesRegex(ref.SpecError, "table name"):
            ref.encode_key("a\x00b", 0, "x", ref.TypeTag.Str, b"v")
        with self.assertRaisesRegex(ref.SpecError, "facet name"):
            ref.encode_key("t", 0, "x\x00y", ref.TypeTag.Str, b"v")
        with self.assertRaisesRegex(ref.SpecError, "facet name"):
            ref.encode_key("t", 0, "", ref.TypeTag.Str, b"v")
        # The pre-spec vector treated this hex as a successful empty-facet key.
        old = bytes.fromhex("74000000000000010076")
        with self.assertRaisesRegex(ref.SpecError, "dict key"):
            ref.decode_key(old)

    def test_bad_tag_is_rejected_on_decode(self):
        key = ref.encode_key("t", 0, "x", 0, b"v")
        with self.assertRaisesRegex(ref.SpecError, "dict tag"):
            ref.decode_key(key)

    def test_tail_form_is_checked_by_consistent(self):
        posting = ref.decode_posting(ref.encode_posting(bm([0]), b"v"))
        with self.assertRaisesRegex(ref.SpecError, "dict key"):
            ref.consistent(b"\x7f", posting)


class DictTests(unittest.TestCase):
    def setUp(self):
        self.d = ref.Dict()
        self.d.add("region", ref.FacetValue.Str("gb"), [0, 5, 9])
        self.d.add("region", ref.FacetValue.Str("us"), [1, 7])
        self.d.add("region", ref.FacetValue.Str("gb-sct"), [3])

    def test_get_and_prefix(self):
        self.assertEqual(vals(self.d.get("region", ref.FacetValue.Str("gb"))), [0, 5, 9])
        self.assertIsNone(self.d.get("region", ref.FacetValue.Str("zz")))
        self.assertEqual(len(self.d), 3)
        hit = self.d.prefix("region", "gb")
        self.assertFalse(hit.overflow_scan)
        self.assertEqual(vals(hit.union), [0, 3, 5, 9])
        self.assertEqual(self.d.prefix("region", "").union.cardinality(), 6)
        self.assertEqual(vals(self.d.prefix("region", "gb-").union), [3])
        self.assertEqual(self.d.prefix("region", "G").union.cardinality(), 0)

    def test_segment_rows_and_storage_limit(self):
        store = ref.Dict()
        store.add("x", ref.FacetValue.Int(1), [(1 << 24) - 1])
        with self.assertRaisesRegex(ref.SpecError, "segment rows"):
            store.add("x", ref.FacetValue.Int(2), [1 << 24])
        wide = ref.Dict()
        wide.add("f" * 700, ref.FacetValue.Bool(False), [0])
        with self.assertRaisesRegex(ref.SpecError, "dict key"):
            wide.storage_pairs("t" * 400, 0)

    def test_storage_pairs_are_sorted_postings(self):
        pairs = self.d.storage_pairs("posts", 0)
        self.assertEqual([key for key, _payload in pairs], sorted(key for key, _payload in pairs))
        want = {b"gb": [0, 5, 9], b"us": [1, 7], b"gb-sct": [3]}
        for key, payload in pairs:
            parts = ref.decode_key(key)
            self.assertEqual(parts.table, "posts")
            self.assertEqual(parts.tag, ref.TypeTag.Str)
            post = ref.decode_posting(payload)
            self.assertEqual(vals(post.bitmap), want[parts.tail[1:]])

    def test_long_string_stays_in_the_prefix_union(self):
        store = ref.Dict()
        store.add("body", ref.FacetValue.Str("a" * 513), [0])
        store.add("body", ref.FacetValue.Str("abc"), [1])
        hit = store.prefix("body", "a")
        self.assertTrue(hit.overflow_scan)
        self.assertEqual(vals(hit.union), [0, 1])


class ColumnTests(unittest.TestCase):
    def test_width_byte_follows_scn1_and_the_row_count(self):
        samples = [
            ([0, 0], 1),
            ([0, 255], 1),
            ([0, 256], 2),
            ([0, 65535], 2),
            ([0, 65536], 4),
            ([0, 0xFFFFFFFF], 4),
            ([0, 0x100000000], 8),
            ([-(1 << 63), (1 << 63) - 1], 8),
            ([-5, -5], 1),
            ([None, None, None], 0),
        ]
        for values, width in samples:
            payload = column_bytes(values)
            self.assertEqual(payload[:4], ref_names.MAGIC_SCN1, values)
            self.assertEqual(payload[8], width, values)

    def test_rows_0_is_an_empty_segment(self):
        encoded = ref.Segment.build([], 1, 0).encode()
        self.assertEqual(encoded.manifest[:4], ref_names.MAGIC_SEG1)
        self.assertEqual(len(encoded.manifest), 16)
        self.assertEqual(encoded.blobs, [])
        self.assertNotEqual(encoded.manifest, bytes.fromhex("000000000000000001"))

    def test_all_absent_has_no_minimum(self):
        payload = column_bytes([None, None, None])
        self.assertEqual(payload, ref_names.MAGIC_SCN1 + struct.pack("<IB", 3, 0) + b"\x00")
        self.assertNotEqual(payload, bytes.fromhex("00000000000000000100"))

    def test_single_and_mixed_layout(self):
        one = column_bytes([0])
        self.assertEqual(one[:4], ref_names.MAGIC_SCN1)
        self.assertEqual(int.from_bytes(one[4:8], "little"), 1)
        self.assertEqual(one[8], 1)
        self.assertEqual(int.from_bytes(one[9:17], "little", signed=True), 0)
        self.assertEqual(one[17:], b"\x01\x00")
        mixed = column_bytes([1, None, 3, 4])
        self.assertEqual(int.from_bytes(mixed[9:17], "little", signed=True), 1)
        self.assertEqual(mixed[17], 0x0D)
        self.assertEqual(mixed[18:], b"\x00\x02\x03")

    def test_roundtrip_extremes_and_dates(self):
        for values in (
            [-(1 << 63), 0, (1 << 63) - 1],
            [-1, 0, 1],
            list(range(1024)),
        ):
            encoded = ref.Segment.build(scan_rows(values), 1, 0).encode()
            back = ref.Segment.decode(encoded)
            self.assertEqual([back.scan(0, i) for i in range(len(values))], values)

    def test_width_and_bitset_rejects(self):
        # Two equal values are width 1. Claiming width 2 is not the narrowest.
        rows = scan_rows([1, 1])
        encoded = ref.Segment.build(rows, 1, 0).encode()
        blob = bytearray(encoded.blobs[1])
        blob[15] = 2
        blob += b"\x00\x00"
        encoded.blobs[1] = bytes(blob)
        with self.assertRaisesRegex(ref.SpecError, "column width"):
            ref.Segment.decode(encoded)
        lone = ref.Segment.build(scan_rows([3]), 1, 0).encode()
        blob = bytearray(lone.blobs[1])
        blob[24] = 0x81
        lone.blobs[1] = bytes(blob)
        with self.assertRaisesRegex(ref.SpecError, "column bitset"):
            ref.Segment.decode(lone)


class VectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = load_vectors()

    def test_vectors_meta(self):
        self.assertEqual(self.doc["format"], ref_names.INDEX_FORMAT)
        self.assertGreaterEqual(len(self.doc["roaring"]), 15)
        self.assertGreaterEqual(len(self.doc["dict_keys"]), 12)
        self.assertGreaterEqual(len(self.doc["columns"]), 10)
        names = {case["name"] for case in self.doc["dict_keys"]}
        names.update(case["name"] for case in self.doc["columns"])
        self.assertIn("facet_empty", names)
        for retired in (
            "rows_0", "single_zero", "mixed_none", "all_none", "width1_max",
            "width2_min", "width2_max", "width4_min", "width4_max",
            "width8_min", "i64_extremes", "dates", "dense_1024",
        ):
            self.assertIn(retired, names)

    def test_vectors_roaring(self):
        for case in self.doc["roaring"]:
            expect = bytes.fromhex(case["hex"])
            with self.subTest(case=case["name"]):
                got = bitmap_of(case)
                self.assertEqual(got.encode(), expect)
                back = ref.Bitmap.decode(expect)
                self.assertEqual(back.cardinality(), case["cardinality"])
                self.assertEqual(vals(back), sorted(set(expand_case(case))))
                self.assertEqual(back.encode(), expect)

    def test_vectors_dict(self):
        for case in self.doc["dict_keys"]:
            canon = canonical(case["tag"], case["value"])
            with self.subTest(case=case["name"]):
                self.assertEqual(canon.hex(), case["canonical_hex"])
                if "reject" in case:
                    with self.assertRaises(ref.SpecError) as ctx:
                        ref.encode_key(
                            case["table"], case["segment"], case["facet"],
                            case["tag"], canon,
                        )
                    self.assertEqual(
                        ctx.exception.kind + ":" + ctx.exception.what,
                        case["reject"],
                    )
                else:
                    key = ref.encode_key(
                        case["table"], case["segment"], case["facet"],
                        case["tag"], canon,
                    )
                    self.assertEqual(key, bytes.fromhex(case["hex"]))
                    parts = ref.decode_key(key)
                    self.assertEqual(parts.table, case["table"])
                    self.assertEqual(parts.facet, case["facet"])
                    self.assertEqual(parts.segment, case["segment"])

    def test_vectors_columns(self):
        for case in self.doc["columns"]:
            values = expand_case(case)
            with self.subTest(case=case["name"]):
                self.assertEqual(column_bytes(values), bytes.fromhex(case["hex"]))
                if values:
                    back = ref.Segment.decode(
                        ref.Segment.build(scan_rows(values), 1, 0).encode()
                    )
                    self.assertEqual(
                        [back.scan(0, i) for i in range(len(values))],
                        values,
                    )


if __name__ == "__main__":
    unittest.main()
