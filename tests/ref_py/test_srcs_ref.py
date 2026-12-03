# -*- coding: utf-8 -*-
"""test_srcs_ref.py -- SRCS 與發佈閘門的向量。

重產：python3 test_srcs_ref.py --emit > srcs_vectors.json
Rust 的 tests/e6b_source.rs 逐筆讀同一份向量交叉比對。
"""

from __future__ import annotations

import json
import os
import sys
import unittest

import cretula_ref as V
import srcs_ref as S
from names import DOM_STATE

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "srcs_vectors.json")

DB = bytes(range(1, 33))
GIT20 = bytes(range(20))
GIT32 = bytes(range(100, 132))
POLICY = bytes([0x44]) * 32
LEVEL0 = bytes([0x70]) * 32
LEVEL4 = bytes([0x74]) * 32
OTHER = bytes([0xAB]) * 32


def db_ce():
    return S.encode_srcs(("db",), {"db_root": DB, "level_roots": ()}, GIT20, POLICY, DB)


def replace(ce, key, value):
    decoded, pos = V.ce_decode(ce)
    if pos != len(ce):
        raise AssertionError("replace")
    entries = [(name, value if name == key else item) for name, item in decoded.entries]
    return V.ce_encode(V.Map(entries))


def append_key(ce, name):
    decoded, _pos = V.ce_decode(ce)
    return V.ce_encode(V.Map(list(decoded.entries) + [(name, V.Int(1))]))


def append_state_key(ce, name):
    decoded, _pos = V.ce_decode(ce)
    entries = []
    for key, item in decoded.entries:
        if key == "state":
            item = V.Map(list(item.entries) + [(name, V.Int(1))])
        entries.append((key, item))
    return V.ce_encode(V.Map(entries))


def swap_last_two(ce):
    decoded, _pos = V.ce_decode(ce)
    entries = list(decoded.entries)
    entries[3], entries[4] = entries[4], entries[3]
    return V.ce_encode(V.Map(entries))


def reverse_map(ce):
    decoded, _pos = V.ce_decode(ce)
    return V.ce_encode(V.Map(list(reversed(decoded.entries))))


def reverse_state(ce):
    decoded, _pos = V.ce_decode(ce)
    entries = []
    for name, item in decoded.entries:
        if name == "state":
            item = V.Map(list(reversed(item.entries)))
        entries.append((name, item))
    return V.ce_encode(V.Map(entries))


def noncanonical(ce):
    if ce[0] != 0x08 or ce[1] != 0x05:
        raise AssertionError(ce[:2].hex())
    return bytes([0x08, 0x85, 0x00]) + ce[2:]


def deep(count):
    buf = bytes([0x08, 0x00])
    for _ in range(count - 1):
        buf = bytes([0x08, 0x01, 0x01, ord("k")]) + buf
    return buf


def tree_text(tree):
    return "db" if tree[0] == "db" else "level:%d" % tree[1]


def levels_text(levels):
    return ",".join("%d:%s" % (n, root.hex()) for n, root in levels)


def result_of(call):
    try:
        out = call()
    except S.SrcsError as exc:
        out = {"ok": False, "error": exc.kind, "what": exc.what}
        if exc.limit_max is not None:
            out["max"] = exc.limit_max
        return out
    out["ok"] = True
    return out


def encode_row(name, tree, db, levels, git, policy, header):
    state = {"db_root": db, "level_roots": tuple(levels)}

    def call():
        ce = S.encode_srcs(tree, state, git, policy, header)
        got = S.check_srcs(ce, header)
        if S.encode_srcs(tree, state, git, policy, header) != ce:
            raise AssertionError(name)
        return {"ce": ce.hex(), "state_hash": got["state_hash"].hex()}

    row = {
        "name": name,
        "kind": "encode",
        "tree": tree_text(tree),
        "db": db.hex(),
        "levels": levels_text(levels),
        "git": git.hex(),
        "policy": policy.hex(),
        "header": header.hex(),
    }
    row.update(result_of(call))
    return row


def raw_row(name, payload, header):
    row = {"name": name, "kind": "raw", "payload": payload.hex(), "header": header.hex()}
    row.update(result_of(lambda: {"state_hash": S.check_srcs(payload, header)["state_hash"].hex()}))
    return row


def gate_row(entry, held, ticket):
    name = "gate_%s_held%d_%s" % (entry, held, ticket)

    def call():
        S.gate(entry, held, ticket != "none", ticket != "bad_state", ticket != "bad_hash")
        return {}

    row = {"name": name, "kind": "gate", "entry": entry, "held": held, "ticket": ticket}
    row.update(result_of(call))
    return row


def cases():
    two = ((0, LEVEL0), (4, LEVEL4))
    wide_root = bytes([0x44]) * 32
    wide = tuple((i, wide_root) for i in range(256))
    base = db_ce()
    out = [
        encode_row("db_empty", ("db",), DB, (), GIT20, POLICY, DB),
        encode_row("db_two_levels", ("db",), DB, two, GIT20, POLICY, DB),
        encode_row("level_zero", ("level", 0), DB, ((0, LEVEL0),), GIT20, POLICY, LEVEL0),
        encode_row("level_255", ("level", 255), DB, ((255, OTHER),), GIT32, POLICY, OTHER),
        encode_row("git32", ("db",), DB, (), GIT32, POLICY, DB),
        encode_row("wide_256_levels", ("level", 255), bytes([0x33]) * 32, wide, GIT32, POLICY, wide_root),
        encode_row("level_256", ("level", 256), DB, (), GIT20, POLICY, DB),
        encode_row("level_negative", ("level", -1), DB, (), GIT20, POLICY, DB),
        encode_row("levels_not_increasing", ("db",), DB, ((2, LEVEL0), (1, LEVEL4)), GIT20, POLICY, DB),
        encode_row("git_19", ("db",), DB, (), bytes(19), POLICY, DB),
        encode_row("git_21", ("db",), DB, (), bytes(21), POLICY, DB),
        encode_row("branch_name_git", ("db",), DB, (), b"main", POLICY, DB),
        encode_row("policy_31", ("db",), DB, (), GIT20, bytes(31), DB),
        encode_row("level_missing", ("level", 1), DB, ((0, LEVEL0),), GIT20, POLICY, LEVEL0),
        encode_row("db_header_mismatch", ("db",), DB, (), GIT20, POLICY, OTHER),
        encode_row("level_header_mismatch", ("level", 0), DB, ((0, LEVEL0),), GIT20, POLICY, OTHER),
        encode_row("level_zero_not_db", ("level", 0), DB, ((0, LEVEL0),), GIT20, POLICY, DB),
        encode_row("cap_levels_257", ("db",), DB, tuple((i, wide_root) for i in range(257)), GIT20, POLICY, DB),
        raw_row("version_0", replace(base, "version", V.Int(0)), DB),
        raw_row("version_2", replace(base, "version", V.Int(2)), DB),
        raw_row("version_bool", replace(base, "version", V.Bool(True)), DB),
        raw_row("timing_as_of_ms", append_key(base, "as_of_ms"), DB),
        raw_row("timing_seen", append_key(base, "seen"), DB),
        raw_row("sixth_key_other", append_key(base, "extra"), DB),
        raw_row("state_extra_key", append_state_key(base, "as_of_ms"), DB),
        raw_row("keys_reversed", reverse_map(base), DB),
        raw_row("git_policy_swapped", swap_last_two(base), DB),
        raw_row("null_state", replace(base, "state", V.NULL), DB),
        raw_row("state_keys_reversed", reverse_state(base), DB),
        raw_row("tree_not_list", replace(base, "tree", V.Str("db")), DB),
        raw_row("header_db_mismatch", base, OTHER),
        raw_row("trailing_byte", base + b"\x00", DB),
        raw_row("noncanonical_leb", noncanonical(base), DB),
        raw_row("duplicate_key", b"\x08\x02\x07version\x03\x02\x07version\x03\x02", DB),
        raw_row("empty_payload", b"", DB),
        raw_row("unknown_tag", b"\x0a", DB),
        raw_row("cap_len", bytes(12289), DB),
        raw_row("cap_len_exact", bytes(12288), DB),
        raw_row("cap_count", bytes([0x08, 0x81, 0x02]), DB),
        raw_row("count_noncanonical", bytes([0x08, 0x81, 0x82, 0x00]), DB),
        raw_row("cap_nested_count", bytes([0x08, 0x01, 0x01, ord("k"), 0x08, 0x81, 0x02]), DB),
        raw_row("deep_65", deep(65), DB),
    ]
    for entry in S.ENTRANCES:
        for held in (0, 1, 2):
            for ticket in ("none", "good", "bad_state", "bad_hash"):
                out.append(gate_row(entry, held, ticket))
    names = [item["name"] for item in out]
    if len(names) != len(set(names)):
        raise AssertionError("duplicate case name")
    _must(out)
    return out


def _must(rows):
    by_name = {item["name"]: item for item in rows}
    expect = {
        "db_empty": ("ok", None, None),
        "level_zero": ("ok", None, None),
        "wide_256_levels": ("ok", None, None),
        "level_missing": ("tampered", "header root", None),
        "db_header_mismatch": ("tampered", "header root", None),
        "level_zero_not_db": ("tampered", "header root", None),
        "version_0": ("unsupported", "source version", None),
        "version_2": ("unsupported", "source version", None),
        "version_bool": ("tampered", "source section", None),
        "timing_as_of_ms": ("tampered", "source section", None),
        "timing_seen": ("tampered", "source section", None),
        "sixth_key_other": ("tampered", "source section", None),
        "state_extra_key": ("tampered", "source section", None),
        "noncanonical_leb": ("tampered", "source section", None),
        "cap_len": ("limit", "source section", 12288),
        "cap_len_exact": ("tampered", "source section", None),
        "cap_count": ("limit", "source section", 256),
        "count_noncanonical": ("tampered", "source section", None),
        "cap_nested_count": ("limit", "source section", 256),
        "cap_levels_257": ("limit", "source section", 256),
        "deep_65": ("tampered", "source section", None),
        "branch_name_git": ("tampered", "source section", None),
        "gate_build_held0_none": ("invalid", "no ticket", None),
        "gate_snapshot_held1_good": ("pending", "1", None),
        "gate_release_held2_none": ("pending", "2", None),
        "gate_build_held0_good": ("ok", None, None),
        "gate_snapshot_held0_bad_state": ("tampered", "ticket state", None),
        "gate_release_held0_bad_hash": ("tampered", "ticket state hash", None),
    }
    for name, (kind, what, limit_max) in expect.items():
        item = by_name[name]
        if kind == "ok":
            if not item["ok"]:
                raise AssertionError(name)
            continue
        if item["ok"] or item["error"] != kind or item["what"] != what:
            raise AssertionError("%s %s" % (name, item))
        if limit_max is not None and item.get("max") != limit_max:
            raise AssertionError(name)


def emit_obj():
    return {
        "note": (
            "SRCS keys are version, tree, state, git, policy. "
            "version is int 1; another int version is unsupported. No as_of_ms and no seen. "
            "state_hash is SHA256(cretula/v1/state NUL || db_root || LEB128(count) || levels). "
            "Gate order: held, ticket present, ticket state, ticket state hash."
        ),
        "srcs_keys": list(S.SRCS_KEYS),
        "cases": cases(),
    }


def emit_text():
    return json.dumps(emit_obj(), ensure_ascii=True, indent=2, sort_keys=True) + "\n"


class SrcsTest(unittest.TestCase):
    def test_key_order(self):
        self.assertEqual(S.SRCS_KEYS, ("version", "tree", "state", "git", "policy"))
        self.assertEqual(S.SRCS_MAX, 12288)
        self.assertEqual(S.SRCS_COUNT_MAX, 256)

    def test_state_hash_domain(self):
        self.assertEqual(S.state_hash(DB, ()), V.sha256(DOM_STATE + S.state_bytes(DB, ())))
        marked = S.state_bytes(DB, ((4, LEVEL4),))
        self.assertIn(bytes([4]) + LEVEL4, marked)

    def test_rejects_timing_key(self):
        with self.assertRaises(S.SrcsError) as caught:
            S.check_srcs(append_key(db_ce(), "as_of_ms"), DB)
        self.assertEqual(caught.exception.kind, "tampered")
        self.assertEqual(caught.exception.what, "source section")
        self.assertIsNone(caught.exception.limit_max)

    def test_held_beats_missing_ticket(self):
        with self.assertRaises(S.SrcsError) as caught:
            S.gate("build", 3, False, True, True)
        self.assertEqual((caught.exception.kind, caught.exception.what), ("pending", "3"))

    def test_emit_stable(self):
        self.assertEqual(emit_text(), emit_text())

    def test_vectors(self):
        with open(VECTORS_PATH, "r", encoding="utf-8", newline="\n") as handle:
            stored = handle.read()
        self.assertEqual(stored, emit_text())
        payload = json.loads(stored)
        self.assertEqual(payload["srcs_keys"], ["version", "tree", "state", "git", "policy"])
        by_name = {item["name"]: item for item in payload["cases"]}
        self.assertEqual(by_name["db_empty"]["state_hash"], S.state_hash(DB, ()).hex())
        self.assertEqual(by_name["cap_len"]["max"], 12288)
        self.assertGreaterEqual(len(payload["cases"]), 70)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--emit":
        sys.stdout.write(emit_text())
    else:
        unittest.main()
