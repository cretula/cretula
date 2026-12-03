# -*- coding: utf-8 -*-
"""test_profile_ref.py -- ReleaseProfile 參考與向量。

重產：python3 test_profile_ref.py --emit > profile_vectors.json
schema_version 是發佈方宣告，不是來源見證。
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest

import cretula_ref as V
import profile_ref as P

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "profile_vectors.json")
DOMAIN = b"cretula/v1/release-profile\0"
EMPTY_LEVEL = "f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7"
PROFILE_KEYS = ("version", "tree", "tables")
TABLE_KEYS = ("name", "schema_version", "columns", "cut_prefixes", "cut_fields")
I64_MAX = 2 ** 63 - 1


def table(name, schema, columns, prefixes=(), fields=()):
    return {
        "name": name,
        "schema_version": schema,
        "columns": list(columns),
        "cut_prefixes": list(prefixes),
        "cut_fields": list(fields),
    }


def places():
    return table("places", 1, ["name", "region"], ["zz"], ["secret"])


def multi():
    return [
        table("places", 1, ["name", "region"]),
        table("routes", 2, ["code", "via"], ["q"], ["note"]),
    ]


def run_case(case):
    kind = case["kind"]
    try:
        if kind == "root":
            got = P.empty_level_root().hex()
            return {"ok": True, "hex": got}
        if kind == "profile":
            ce = P.encode_profile(case["tree"], case["tables"])
            decoded = P.decode_profile(ce)
            if decoded["tree"] != case["tree"] or decoded["tables"] != case["tables"]:
                raise AssertionError("roundtrip")
            digest = hashlib.sha256(DOMAIN + ce).digest()
            if P.profile_hash(ce) != digest:
                raise AssertionError("hash")
            return {"ok": True, "ce": ce.hex(), "profile_hash": digest.hex()}
        if kind == "decode":
            P.decode_profile(bytes.fromhex(case["ce"]))
            return {"ok": True}
        if kind == "minor":
            P.check_formal_minor(case["minor"])
            return {"ok": True}
        if kind == "sections":
            P.check_section_count(case["count"])
            return {"ok": True}
        if kind == "section":
            action = P.check_section(case["section_kind"], case["required"])
            return {"ok": True, "action": action}
        if kind == "level":
            P.check_can_pack_level(case["level"], case["policy"])
            return {"ok": True}
        if kind == "recs":
            P.check_recs_columns(case["tables"], case["recs"])
            return {"ok": True}
        if kind == "encode":
            P.encode_profile(case["tree"], case["tables"])
            return {"ok": True}
        raise AssertionError(kind)
    except P.ProfileError as exc:
        return {"ok": False, "error": exc.kind}


def cases():
    rows = [
        {"name": "empty_level_root", "kind": "root"},
        {"name": "empty_level_profile", "kind": "profile", "tree": ("level", 0), "tables": []},
        {"name": "single_table", "kind": "profile", "tree": ("db",), "tables": [places()]},
        {"name": "multi_table_column_order", "kind": "profile", "tree": ("db",), "tables": multi()},
        {"name": "level_one_table", "kind": "profile", "tree": ("level", 1), "tables": [places()]},
        {"name": "schema_version_1", "kind": "profile", "tree": ("db",), "tables": [table("t", 1, ["a"])]},
        {
            "name": "schema_version_i64_max",
            "kind": "profile",
            "tree": ("db",),
            "tables": [table("t", I64_MAX, ["a"])],
        },
        {"name": "level_255", "kind": "profile", "tree": ("level", 255), "tables": []},
        {"name": "prefixes_side_by_side", "kind": "profile", "tree": ("db",), "tables": [
            table("t", 1, ["a"], ["aa", "ab"], ["m", "z"]),
        ]},
        {"name": "minor_1", "kind": "minor", "minor": 1},
        {"name": "section_count_64", "kind": "sections", "count": 64},
        {"name": "section_count_0", "kind": "sections", "count": 0},
        {"name": "known_required", "kind": "section", "section_kind": 15, "required": True},
        {"name": "unknown_optional", "kind": "section", "section_kind": 16, "required": False},
        {"name": "level_in_policy", "kind": "level", "level": 0, "policy": [0]},
        {"name": "recs_covered", "kind": "recs", "tables": [places()], "recs": {"places": ["name"]}},
        {"name": "minor_2", "kind": "minor", "minor": 2},
        {"name": "minor_0", "kind": "minor", "minor": 0},
        {"name": "unknown_required", "kind": "section", "section_kind": 16, "required": True},
        {"name": "known_flag_clear", "kind": "section", "section_kind": 4, "required": False},
        {"name": "section_count_65", "kind": "sections", "count": 65},
        {"name": "schema_version_0", "kind": "encode", "tree": ("db",), "tables": [table("t", 0, ["a"])]},
        {"name": "schema_version_negative", "kind": "encode", "tree": ("db",), "tables": [table("t", -1, ["a"])]},
        {"name": "schema_past_i64", "kind": "encode", "tree": ("db",), "tables": [table("t", I64_MAX + 1, ["a"])]},
        {"name": "columns_reversed", "kind": "encode", "tree": ("db",), "tables": [table("t", 1, ["b", "a"])]},
        {"name": "tables_reversed", "kind": "encode", "tree": ("db",), "tables": list(reversed(multi()))},
        {"name": "prefix_overlap", "kind": "encode", "tree": ("db",), "tables": [table("t", 1, ["a"], ["a", "ab"])]},
        {"name": "cut_fields_reversed", "kind": "encode", "tree": ("db",), "tables": [table("t", 1, ["a"], [], ["z", "m"])]},
        {"name": "empty_prefix", "kind": "encode", "tree": ("db",), "tables": [table("t", 1, ["a"], [""])]},
        {"name": "level_256", "kind": "encode", "tree": ("level", 256), "tables": []},
        {"name": "no_policy", "kind": "level", "level": 0, "policy": []},
        {"name": "recs_extra_column", "kind": "recs", "tables": [places()], "recs": {"places": ["name", "extra"]}},
        {"name": "recs_unknown_table", "kind": "recs", "tables": [places()], "recs": {"other": ["name"]}},
        {"name": "duplicate_column", "kind": "encode", "tree": ("db",), "tables": [table("t", 1, ["a", "a"])]},
    ]
    out = []
    for case in rows:
        result = run_case(case)
        item = {"name": case["name"], "kind": case["kind"], "ok": result["ok"]}
        if result["ok"]:
            for key in ("hex", "ce", "profile_hash", "action"):
                if key in result:
                    item[key] = result[key]
        else:
            item["error"] = result["error"]
        out.append(item)
    out.extend(byte_cases())
    return out


def byte_cases():
    good = P.encode_profile(("db",), [places()])
    made = []

    def add(name, ce, expect):
        result = run_case({"kind": "decode", "ce": ce.hex()})
        if result["ok"] != (expect is None):
            raise AssertionError(name)
        if expect is not None and result.get("error") != expect:
            raise AssertionError(name)
        item = {"name": name, "kind": "decode", "ok": result["ok"], "ce": ce.hex()}
        if not result["ok"]:
            item["error"] = result["error"]
        made.append(item)

    add("canonical_roundtrip_bytes", good, None)
    add("trailing_byte", good + b"\x00", "corrupt")
    # Map of two copies of the key "version": count 2, then the same key twice.
    # Tag map is 0x08. This is not a profile; it only checks non-canonical CE.
    dup = bytearray(b"\x08\x02")
    key = b"version"
    dup += V.leb128(len(key)) + key + b"\x03\x02"
    dup += V.leb128(len(key)) + key + b"\x03\x02"
    add("duplicate_key", bytes(dup), "corrupt")
    # Int tag with a non-shortest zero (0x80 0x00 instead of 0x00).
    add("noncanonical_leb", b"\x03\x80\x00", "corrupt")
    flipped = _flip_top_keys(good)
    add("profile_keys_reversed", flipped, "reject")
    flipped_table = _flip_table_keys(good)
    add("table_keys_reversed", flipped_table, "reject")
    # Version 1 has exactly three top keys. A fourth key, a missing key,
    # and a swapped order are all refused.
    add("four_keys_with_accel", _with_accel(good), "reject")
    add("two_keys_no_tables", _drop_top_key(good, "tables"), "reject")
    add("top_keys_version_tree_swapped", _swap_first_two_top_keys(good), "reject")
    return made


def _top_entries(ce):
    value, pos = V.ce_decode(ce)
    if pos != len(ce) or not isinstance(value, V.Map):
        raise AssertionError("top")
    return list(value.entries)


def _with_accel(ce):
    names = ("bundles", "letters", "pools", "tries", "groups")
    accel = V.Map([(name, V.List([])) for name in names])
    return V.ce_encode(V.Map(_top_entries(ce) + [("accel", accel)]))


def _drop_top_key(ce, drop):
    return V.ce_encode(V.Map([(key, val) for key, val in _top_entries(ce) if key != drop]))


def _swap_first_two_top_keys(ce):
    entries = _top_entries(ce)
    entries[0], entries[1] = entries[1], entries[0]
    return V.ce_encode(V.Map(entries))


def _flip_top_keys(ce):
    value, pos = V.ce_decode(ce)
    if pos != len(ce) or not isinstance(value, V.Map):
        raise AssertionError("flip")
    entries = list(value.entries)
    entries.reverse()
    return V.ce_encode(V.Map(entries))


def _flip_table_keys(ce):
    value, _pos = V.ce_decode(ce)
    entries = list(value.entries)
    tables = None
    for key, val in entries:
        if key == "tables":
            tables = val
    row = tables.items[0]
    flipped = V.Map(list(reversed(row.entries)))
    new_tables = V.List([flipped] + list(tables.items[1:]))
    new_entries = [(key, new_tables if key == "tables" else val) for key, val in entries]
    return V.ce_encode(V.Map(new_entries))


def emit_obj():
    return {
        "note": (
            "schema_version 是發佈方宣告，不是來源見證。"
            "profile_hash = SHA256(cretula/v1/release-profile NUL || CE)。"
            "空級別根是 db_root 的空清單。正式 reader 只收 minor = 1。"
        ),
        "domain_ascii": "cretula/v1/release-profile\\0",
        "profile_keys": list(PROFILE_KEYS),
        "table_keys": list(TABLE_KEYS),
        "cases": cases(),
    }


def emit_text():
    text = json.dumps(emit_obj(), ensure_ascii=True, indent=2, sort_keys=True)
    return text + "\n"


class ProfileTest(unittest.TestCase):
    def test_key_order(self):
        self.assertEqual(P.PROFILE_KEYS, PROFILE_KEYS)
        self.assertEqual(P.TABLE_KEYS, TABLE_KEYS)

    def test_domain(self):
        self.assertEqual(P.DOMAIN, DOMAIN)
        ce = P.encode_profile(("db",), [places()])
        self.assertEqual(P.profile_hash(ce), hashlib.sha256(DOMAIN + ce).digest())

    def test_minor(self):
        P.check_formal_minor(1)
        with self.assertRaises(P.ProfileError) as caught:
            P.check_formal_minor(2)
        self.assertEqual(caught.exception.kind, "unsupported")

    def test_empty_level_root(self):
        self.assertEqual(P.empty_level_root().hex(), EMPTY_LEVEL)

    def test_multi_table_key_bytes(self):
        ce = P.encode_profile(("db",), multi())
        previous = -1
        for key in TABLE_KEYS:
            at = ce.find(key.encode("ascii"))
            self.assertGreater(at, previous)
            previous = at

    def test_emit_stable(self):
        self.assertEqual(emit_text(), emit_text())

    def test_vectors(self):
        with open(VECTORS_PATH, "r", encoding="utf-8", newline="\n") as handle:
            stored = handle.read()
        self.assertEqual(stored, emit_text())
        payload = json.loads(stored)
        self.assertGreaterEqual(len(payload["cases"]), 20)
        names = [item["name"] for item in payload["cases"]]
        for required in (
            "empty_level_root",
            "single_table",
            "multi_table_column_order",
            "minor_1",
            "minor_2",
            "unknown_required",
            "section_count_64",
            "section_count_65",
            "profile_keys_reversed",
            "noncanonical_leb",
            "four_keys_with_accel",
        ):
            self.assertIn(required, names)
        for item in payload["cases"]:
            if item["name"] == "minor_2":
                self.assertFalse(item["ok"])
                self.assertEqual(item["error"], "unsupported")
            if item["name"] == "empty_level_root":
                self.assertEqual(item["hex"], EMPTY_LEVEL)
            if item["name"] in (
                "profile_keys_reversed",
                "four_keys_with_accel",
                "two_keys_no_tables",
                "top_keys_version_tree_swapped",
            ):
                self.assertFalse(item["ok"])
                self.assertEqual(item["error"], "reject")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--emit":
        sys.stdout.write(emit_text())
    else:
        unittest.main()
