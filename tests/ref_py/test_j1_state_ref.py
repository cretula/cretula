# -*- coding: utf-8 -*-
"""unittest for j1_state_ref, and the vectors Rust compares.

python3 test_j1_state_ref.py --emit
    writes j1_state_vectors.json
python3 test_j1_state_ref.py
    checks the module and that the file matches this generator
"""

from __future__ import annotations

import json
import os
import sys
import unittest

import j1_state_ref as J

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "j1_state_vectors.json")
NOTE = (
    "Vectors from j1_state_ref.py. "
    "tests/j1_state_vectors.rs compares each case with the engine. "
    "ASCII only; no escapes."
)


def H(n):
    return bytes([n]) * 32


def hx(blob):
    return blob.hex()


def case(name, op, expect, **kw):
    row = {"name": name, "op": op, "expect": expect}
    for key, value in kw.items():
        if isinstance(value, bytes):
            row[key] = value.hex()
        else:
            row[key] = str(value)
    return row


def state(gate, id_len=20, rule=2):
    return J.State(
        id_len,
        bytes([0xC1]) * id_len,
        H(0xC2),
        rule,
        H(0xC3),
        H(0xD1),
        H(0xD2),
        H(0xD3),
        H(0xD4),
        H(0xD5),
        gate,
    )


def kids(items):
    return ",".join(hx(x) for x in items)


def grab(fn):
    try:
        return fn(), "ok"
    except J.Refused as exc:
        return None, exc.kind


def raw_stamp(verdict, at, reason, tail):
    return bytes([J.STAMP_TAG, J.BLOB_VERSION, verdict]) + J.be_i64(at) + J.ce.leb128(len(reason)) + reason + tail


def build_cases():
    rows = []
    empty = J.empty_root()
    rows.append(case("empty_root", "empty_root", "ok", bytes=empty))

    st = state(H(0xD6))
    blob = J.encode_state(st)
    rows.append(case(
        "state_sha1", "state_encode", "ok",
        id_len=20, cursor=st.cursor, commit=st.commit, rule_version=2,
        config=st.config, files=st.files, paths=st.paths, open=st.open,
        closed=st.closed, purged=st.purged, gate=st.gate,
        bytes=blob, object_id=J.state_id(st),
    ))
    wide = state(H(0xD6), id_len=32)
    blob = J.encode_state(wide)
    rows.append(case(
        "state_sha256", "state_encode", "ok",
        id_len=32, cursor=wide.cursor, commit=wide.commit, rule_version=2,
        config=wide.config, files=wide.files, paths=wide.paths, open=wide.open,
        closed=wide.closed, purged=wide.purged, gate=wide.gate,
        bytes=blob, object_id=J.state_id(wide),
    ))
    leb = state(H(0xD6), rule=300)
    blob = J.encode_state(leb)
    rows.append(case(
        "state_rule_300", "state_encode", "ok",
        id_len=20, cursor=leb.cursor, commit=leb.commit, rule_version=300,
        config=leb.config, files=leb.files, paths=leb.paths, open=leb.open,
        closed=leb.closed, purged=leb.purged, gate=leb.gate,
        bytes=blob, object_id=J.state_id(leb),
    ))
    rows.append(case("state_id_len_21", "state_encode", "invalid", id_len=21, cursor=bytes([0xC1]) * 21,
                      commit=H(1), rule_version=2, config=H(2), files=H(3), paths=H(4),
                      open=H(5), closed=H(6), purged=H(7), gate=H(8)))
    rows.append(case("state_cursor_short", "state_encode", "invalid", id_len=20, cursor=bytes([0xC1]) * 19,
                      commit=H(1), rule_version=2, config=H(2), files=H(3), paths=H(4),
                      open=H(5), closed=H(6), purged=H(7), gate=H(8)))

    good = J.encode_state(st)
    rows.append(case("state_trailing", "state_decode", "corrupt", bytes=good + b"\x00"))
    rows.append(case("state_truncated", "state_decode", "corrupt", bytes=good[:-1]))
    rows.append(case("state_empty", "state_decode", "corrupt", bytes=b""))
    rows.append(case("state_just_format", "state_decode", "corrupt", bytes=b"\x04"))
    rows.append(case("state_bad_format", "state_decode", "corrupt", bytes=b"\x00"))
    rows.append(case("state_id_len_byte", "state_decode", "corrupt", bytes=b"\x04\x15"))
    rows.append(case("state_pointer_tag", "state_decode", "corrupt", bytes=b"\x02"))
    rows.append(case("state_checkpoint_tag", "state_decode", "corrupt", bytes=b"\x03"))
    rows.append(case("state_legacy_tag", "state_decode", "rebuild", bytes=b"\x01"))
    legacy = J.encode_legacy(20, bytes([0xC1]) * 20, H(0xC2), 2, H(0xC3), [H(0xD1), H(0xD2), H(0xD3), H(0xD4), H(0xD5)])
    rows.append(case("state_legacy_full", "state_decode", "rebuild", bytes=legacy))
    rows.append(case("state_legacy_garbage", "state_decode", "rebuild", bytes=b"\x01\xff"))
    bumped = bytearray(good)
    # rule version sits at 2 + 20 + 32
    bumped[54:55] = b"\x82\x00"
    rows.append(case("state_leb_long", "state_decode", "corrupt", bytes=bytes(bumped)))

    rows.append(case("key_anchor", "key_encode", "ok", kind="anchor", bytes=J.encode_key(("anchor",))))
    for code in (1, 2, 3, 4, 5):
        raw = J.encode_key(("stamp", code, H(0x10 + code)))
        rows.append(case("key_stamp_%d" % code, "key_encode", "ok", kind="stamp", code=code,
                          obj=H(0x10 + code), bytes=raw))
    rows.append(case("key_grant", "key_encode", "ok", kind="grant", grant=H(0x21),
                      bytes=J.encode_key(("grant", H(0x21)))))
    rows.append(case("key_control", "key_encode", "ok", kind="control", table="_guard", id="limits",
                      bytes=J.encode_key(("control", "_guard", "limits"))))
    t100 = "t" * 100
    i512 = "i" * 512
    rows.append(case("key_table_100_id_512", "key_encode", "ok", kind="control", table=t100, id=i512,
                      bytes=J.encode_key(("control", t100, i512))))
    rows.append(case("key_id_512", "key_encode", "ok", kind="control", table="t", id=i512,
                      bytes=J.encode_key(("control", "t", i512))))
    rows.append(case("key_table_101", "key_encode", "invalid", kind="control", table="t" * 101, id="x"))
    rows.append(case("key_id_513", "key_encode", "invalid", kind="control", table="t", id="i" * 513))
    rows.append(case("key_table_empty", "key_encode", "invalid", kind="control", table="", id="x"))
    rows.append(case("key_actor_empty", "key_encode", "invalid", kind="window", event_ms=1, actor="", change=H(1)))
    actor = "a" * J.MAX_WINDOW_ACTOR
    rows.append(case("key_actor_982", "key_encode", "ok", kind="window", event_ms=1700000000000, actor=actor,
                      change=H(0x22), bytes=J.encode_key(("window", 1700000000000, actor, H(0x22)))))
    rows.append(case("key_actor_983", "key_encode", "invalid", kind="window", event_ms=1,
                      actor="a" * (J.MAX_WINDOW_ACTOR + 1), change=H(1)))
    rows.append(case("key_window", "key_encode", "ok", kind="window", event_ms=9, actor="kim", change=H(0x33),
                      bytes=J.encode_key(("window", 9, "kim", H(0x33)))))

    def kdec(name, blob):
        rows.append(case(name, "key_decode", "corrupt", bytes=blob))

    kdec("key_empty", b"")
    kdec("key_space_00", b"\x00")
    kdec("key_space_06", b"\x06")
    kdec("key_anchor_tail", b"\x01\x00")
    kdec("key_control_no_nul", b"\x02_guard")
    kdec("key_control_empty_table", b"\x02\x00id")
    kdec("key_control_empty_id", b"\x02t\x00")
    kdec("key_control_id_nul", b"\x02t\x00a\x00b")
    kdec("key_control_101", bytes([0x02]) + b"t" * 101 + b"\x00id")
    kdec("key_id_513_raw", bytes([0x02]) + b"t\x00" + b"i" * 513)
    kdec("key_table_bad_utf8", b"\x02\xff\x00id")
    kdec("key_code_00", bytes([0x03, 0x00]) + H(1))
    kdec("key_code_06", bytes([0x03, 0x06]) + H(1))
    kdec("key_stamp_short", bytes([0x03, 0x01]) + b"\x01" * 31)
    kdec("key_grant_long", bytes([0x04]) + b"\x01" * 33)
    kdec("key_window_empty_actor", bytes([0x05]) + b"\x00" * 8 + b"\x00" + H(1))
    kdec("key_window_no_nul", bytes([0x05]) + b"\x00" * 8 + b"ab" + b"\x01" + H(1))
    kdec("key_actor_983_raw", bytes([0x05]) + J.be_u64(1) + b"a" * (J.MAX_WINDOW_ACTOR + 1) + b"\x00" + H(1))

    counted = (True, 5000, "", None)
    plain = (False, 5000, "key-revoked", None)
    carried = (False, 5000, "key-revoked", (H(9), 5000))
    for name, stamp in (("stamp_counts", counted), ("stamp_reason", plain), ("stamp_carry", carried)):
        raw = J.encode_stamp(*stamp)
        rows.append(case(
            name, "stamp_encode", "ok",
            verdict=1 if stamp[0] else 0, event_ms=stamp[1], reason=stamp[2],
            seal="" if stamp[3] is None else hx(stamp[3][0]),
            carry_ms="" if stamp[3] is None else stamp[3][1],
            counts=1 if J.stamp_counts(stamp[0], stamp[3]) else 0,
            bytes=raw,
        ))
    rows.append(case("stamp_reason_32", "stamp_encode", "ok", verdict=0, event_ms=5000,
                      reason="a" * 32, seal="", carry_ms="", counts=0,
                      bytes=J.encode_stamp(False, 5000, "a" * 32, None)))
    rows.append(case("stamp_event_0", "stamp_encode", "invalid", verdict=1, event_ms=0, reason="", seal="", carry_ms=""))
    rows.append(case("stamp_reason_when_count", "stamp_encode", "invalid", verdict=1, event_ms=5000,
                      reason="malformed", seal="", carry_ms=""))
    rows.append(case("stamp_empty_reason", "stamp_encode", "invalid", verdict=0, event_ms=5000, reason="", seal="", carry_ms=""))
    rows.append(case("stamp_bad_reason", "stamp_encode", "invalid", verdict=0, event_ms=5000, reason="Bad", seal="", carry_ms=""))
    rows.append(case("stamp_reason_33", "stamp_encode", "invalid", verdict=0, event_ms=5000,
                      reason="a" * 33, seal="", carry_ms=""))
    rows.append(case("stamp_carry_on_count", "stamp_encode", "invalid", verdict=1, event_ms=5000, reason="",
                      seal=hx(H(9)), carry_ms=5000))
    rows.append(case("stamp_carry_early", "stamp_encode", "invalid", verdict=0, event_ms=5000, reason="unsigned",
                      seal=hx(H(9)), carry_ms=4999))

    def sdec(name, blob):
        rows.append(case(name, "stamp_decode", "corrupt", bytes=blob))

    sdec("stamp_verdict_2", raw_stamp(2, 5000, b"", b"\x00"))
    sdec("stamp_event_0_raw", raw_stamp(1, 0, b"", b"\x00"))
    sdec("stamp_reason_on_count_raw", raw_stamp(1, 5000, b"x", b"\x00"))
    sdec("stamp_flag_2", raw_stamp(0, 5000, b"x", b"\x02"))
    sdec("stamp_trailing", J.encode_stamp(*counted) + b"\x00")
    sdec("stamp_truncated", J.encode_stamp(*counted)[:-1])
    sdec("stamp_bad_version", b"\x05\x02" + J.encode_stamp(*counted)[2:])
    sdec("stamp_wrong_tag", J.encode_usage(0, 0, 0, 0, 0))
    noncanon = bytearray(raw_stamp(0, 5000, b"x", b"\x00"))
    # reason length is the byte after the i64; replace 0x01 with 0x81 0x00
    at = 3 + 8
    noncanon[at:at + 1] = b"\x81\x00"
    sdec("stamp_leb_long", bytes(noncanon))

    rows.append(case("stamp_same", "stamp_replace", "yes",
                      old_verdict=0, old_event_ms=10, old_reason="unknown-actor", old_seal="", old_carry_ms="",
                      new_verdict=0, new_event_ms=10, new_reason="unknown-actor", new_seal="", new_carry_ms=""))
    rows.append(case("stamp_fill_carry", "stamp_replace", "yes",
                      old_verdict=0, old_event_ms=10, old_reason="unknown-actor", old_seal="", old_carry_ms="",
                      new_verdict=0, new_event_ms=10, new_reason="unknown-actor", new_seal=hx(H(4)), new_carry_ms=10))
    rows.append(case("stamp_drop_carry", "stamp_replace", "no",
                      old_verdict=0, old_event_ms=10, old_reason="unknown-actor", old_seal=hx(H(4)), old_carry_ms=11,
                      new_verdict=0, new_event_ms=10, new_reason="unknown-actor", new_seal="", new_carry_ms=""))
    rows.append(case("stamp_change_ms", "stamp_replace", "no",
                      old_verdict=0, old_event_ms=10, old_reason="unknown-actor", old_seal="", old_carry_ms="",
                      new_verdict=0, new_event_ms=11, new_reason="unknown-actor", new_seal=hx(H(4)), new_carry_ms=11))

    usage = J.encode_usage(1, 2, 3, 4, 5)
    rows.append(case("usage_small", "usage_encode", "ok", insert=1, modify=2, delete=3, level=4, loss=5, bytes=usage))
    rows.append(case("usage_max", "usage_encode", "ok", insert=J.U64_MAX, modify=0, delete=0, level=255, loss=J.U64_MAX,
                      bytes=J.encode_usage(J.U64_MAX, 0, 0, 255, J.U64_MAX)))
    rows.append(case("usage_zero", "usage_encode", "ok", insert=0, modify=0, delete=0, level=0, loss=0,
                      bytes=J.encode_usage(0, 0, 0, 0, 0)))
    rows.append(case("usage_trailing", "usage_decode", "corrupt", bytes=usage + b"\x00"))
    rows.append(case("usage_truncated", "usage_decode", "corrupt", bytes=usage[:-1]))
    rows.append(case("usage_wrong_tag", "usage_decode", "corrupt", bytes=J.encode_window(7)))
    rows.append(case("usage_same", "usage_replace", "yes",
                      old_insert=1, old_modify=2, old_delete=3, old_level=4, old_loss=5,
                      new_insert=1, new_modify=2, new_delete=3, new_level=4, new_loss=5))
    rows.append(case("usage_grow", "usage_replace", "yes",
                      old_insert=1, old_modify=2, old_delete=3, old_level=4, old_loss=5,
                      new_insert=6, new_modify=2, new_delete=3, new_level=4, new_loss=5))
    rows.append(case("usage_shrink", "usage_replace", "no",
                      old_insert=1, old_modify=2, old_delete=3, old_level=4, old_loss=5,
                      new_insert=1, new_modify=2, new_delete=3, new_level=4, new_loss=4))

    rows.append(case("window_score", "window_encode", "ok", score=7, bytes=J.encode_window(7)))
    rows.append(case("window_score_max", "window_encode", "ok", score=J.U64_MAX, bytes=J.encode_window(J.U64_MAX)))
    rows.append(case("window_trailing", "window_decode", "corrupt", bytes=J.encode_window(7) + b"\x00"))
    rows.append(case("window_truncated", "window_decode", "corrupt", bytes=J.encode_window(7)[:-1]))
    rows.append(case("window_bad_version", "window_decode", "corrupt", bytes=b"\x07\x02" + J.be_u64(7)))
    rows.append(case("window_wrong_tag", "window_decode", "corrupt", bytes=J.encode_stamp(*counted)))

    leaf = J.encode_anchor([0x10])
    tail, _parts = J.decode_anchor(leaf)
    rows.append(case("anchor_one", "anchor_encode", "ok", owners="16", bytes=leaf, tail=tail))
    leaf2 = J.encode_anchor([0x10, 0x11])
    tail2, parts2 = J.decode_anchor(leaf2)
    rows.append(case("anchor_two", "anchor_encode", "ok", owners="16,17", bytes=leaf2, tail=tail2))
    rows.append(case("anchor_empty", "anchor_encode", "invalid", owners=""))
    rows.append(case("anchor_empty_raw", "anchor_decode", "corrupt",
                      bytes=bytes([0x04, 0x01]) + H(1) + J.ce.leb128(0)))
    swapped = bytearray([0x04, 0x01])
    swapped += J.anchor_id(parts2[0])
    swapped += J.ce.leb128(2)
    for raw in (parts2[1], parts2[0]):
        swapped += J.ce.leb128(len(raw))
        swapped += raw
    rows.append(case("anchor_swapped", "anchor_decode", "corrupt", bytes=bytes(swapped)))
    bad_tail = bytearray(leaf)
    bad_tail[2] ^= 0x01
    rows.append(case("anchor_bad_tail", "anchor_decode", "corrupt", bytes=bytes(bad_tail)))
    rows.append(case("anchor_trailing", "anchor_decode", "corrupt", bytes=leaf + b"\x00"))
    long_n = bytearray([0x04, 0x01])
    long_n += tail
    long_n += b"\x81\x00"
    long_n += leaf[2 + 32 + 1:]
    rows.append(case("anchor_leb_long", "anchor_decode", "corrupt", bytes=bytes(long_n)))

    ptr = J.encode_pointer(H(0x06), H(3), H(4), H(5))
    rows.append(case("pointer_with_state", "pointer_encode", "ok", state=H(0x06),
                      checkpoints=H(3), erased=H(4), imports=H(5), bytes=ptr))
    ptr0 = J.encode_pointer(None, H(3), H(4), H(5))
    rows.append(case("pointer_no_state", "pointer_encode", "ok", state="",
                      checkpoints=H(3), erased=H(4), imports=H(5), bytes=ptr0))
    zeros = J.encode_pointer(None, H(0), H(0), H(0))
    rows.append(case("pointer_zero_roots", "pointer_encode", "ok", state="",
                      checkpoints=H(0), erased=H(0), imports=H(0), bytes=zeros))
    bare = J.encode_pointer(None, empty, empty, empty)
    rows.append(case("pointer_empty_roots", "pointer_encode", "corrupt", state="",
                      checkpoints=empty, erased=empty, imports=empty, bytes=bare))
    rows.append(case("pointer_bad_version", "pointer_decode", "corrupt", bytes=b"\x02\x09"))
    rows.append(case("pointer_bad_flag", "pointer_decode", "corrupt", bytes=b"\x02\x01\x02"))
    rows.append(case("pointer_trailing", "pointer_decode", "corrupt", bytes=ptr + b"\x00"))
    rows.append(case("pointer_truncated", "pointer_decode", "corrupt", bytes=ptr[:-1]))

    cp = J.encode_checkpoint(H(1), H(2))
    rows.append(case("checkpoint", "checkpoint_encode", "ok", state=H(1), commit=H(2), bytes=cp))
    rows.append(case("checkpoint_trailing", "checkpoint_decode", "corrupt", bytes=cp + b"\x00"))
    rows.append(case("checkpoint_truncated", "checkpoint_decode", "corrupt", bytes=cp[:-1]))
    rows.append(case("checkpoint_tag", "checkpoint_decode", "corrupt", bytes=b"\x04" + H(1) + H(2)))

    rows.append(case("walk_state", "walk", "ok", bytes=good, children=kids(st.roots())))
    rows.append(case("walk_legacy", "walk", "ok", bytes=legacy,
                      children=kids([H(0xD1), H(0xD2), H(0xD3), H(0xD4), H(0xD5)])))
    rows.append(case("walk_legacy_garbage", "walk", "corrupt", bytes=b"\x01"))
    rows.append(case("walk_legacy_tail", "walk", "corrupt", bytes=legacy + b"\x00"))
    rows.append(case("walk_pointer", "walk", "ok", bytes=ptr, children=kids([H(0x06), H(3), H(4), H(5)])))
    rows.append(case("walk_pointer_no_state", "walk", "ok", bytes=ptr0, children=kids([H(3), H(4), H(5)])))
    rows.append(case("walk_checkpoint", "walk", "ok", bytes=cp, children=kids([H(1), H(2)])))
    rows.append(case("walk_unknown", "walk", "corrupt", bytes=b"\x05"))
    rows.append(case("walk_empty", "walk", "corrupt", bytes=b""))
    rows.append(case("walk_masked", "walk", "invalid", bytes=good, repr="masked"))
    return rows


def document(rows):
    text = json.dumps({"cases": rows, "note": NOTE}, indent=2, sort_keys=True) + "\n"
    if "\\" in text:
        raise SystemExit("json contains an escape")
    text.encode("ascii")
    return text


def emit():
    rows = build_cases()
    if len(rows) < 40:
        raise SystemExit("need at least 40 cases, got %d" % len(rows))
    with open(VECTORS, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(document(rows))
    print("wrote %d cases" % len(rows))


def _need(row, key):
    if key not in row:
        raise AssertionError("%s missing %s" % (row["name"], key))
    return row[key]


def _stamp_of(row, prefix):
    seal = row[prefix + "seal"]
    carry = None if seal == "" else (bytes.fromhex(seal), int(row[prefix + "carry_ms"]))
    return row[prefix + "verdict"] == "1", int(row[prefix + "event_ms"]), row[prefix + "reason"], carry


def _usage_of(row, prefix):
    return (
        int(row[prefix + "insert"]),
        int(row[prefix + "modify"]),
        int(row[prefix + "delete"]),
        int(row[prefix + "level"]),
        int(row[prefix + "loss"]),
    )


def _state_of(row):
    return J.State(
        int(row["id_len"]),
        bytes.fromhex(row["cursor"]),
        bytes.fromhex(row["commit"]),
        int(row["rule_version"]),
        bytes.fromhex(row["config"]),
        bytes.fromhex(row["files"]),
        bytes.fromhex(row["paths"]),
        bytes.fromhex(row["open"]),
        bytes.fromhex(row["closed"]),
        bytes.fromhex(row["purged"]),
        bytes.fromhex(row["gate"]),
    )


def _key_of(row):
    kind = row["kind"]
    if kind == "anchor":
        return ("anchor",)
    if kind == "control":
        return ("control", row["table"], row["id"])
    if kind == "stamp":
        return ("stamp", int(row["code"]), bytes.fromhex(row["obj"]))
    if kind == "grant":
        return ("grant", bytes.fromhex(row["grant"]))
    if kind == "window":
        return ("window", int(row["event_ms"]), row["actor"], bytes.fromhex(row["change"]))
    raise AssertionError(kind)


def run_case(row):
    op = row["op"]
    name = row["name"]
    expect = row["expect"]
    if op == "empty_root":
        if hx(J.empty_root()) != row["bytes"]:
            raise AssertionError(name)
        return
    if op == "state_encode":
        st = _state_of(row)
        _value, kind = grab(lambda: J.encode_state(st))
        if kind != "ok":
            if kind != expect:
                raise AssertionError("%s %s" % (name, kind))
            return
        blob = J.encode_state(st)
        if kind != expect or hx(blob) != row["bytes"] or hx(J.state_id(st)) != row["object_id"]:
            raise AssertionError(name)
        if J.decode_state(blob) != st:
            raise AssertionError(name)
        return
    if op == "state_decode":
        _value, kind = grab(lambda: J.decode_state(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "key_encode":
        key = _key_of(row)
        _value, kind = grab(lambda: J.encode_key(key))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        if kind == "ok" and (hx(J.encode_key(key)) != row["bytes"] or J.decode_key(J.encode_key(key)) != key):
            raise AssertionError(name)
        return
    if op == "key_decode":
        _value, kind = grab(lambda: J.decode_key(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "stamp_encode":
        stamp = _stamp_of(row, "")
        _value, kind = grab(lambda: J.encode_stamp(*stamp))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        if kind == "ok":
            blob = J.encode_stamp(*stamp)
            if hx(blob) != row["bytes"] or J.decode_stamp(blob) != stamp:
                raise AssertionError(name)
            if ("1" if J.stamp_counts(stamp[0], stamp[3]) else "0") != row["counts"]:
                raise AssertionError(name)
        return
    if op == "stamp_decode":
        _value, kind = grab(lambda: J.decode_stamp(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "stamp_replace":
        got = J.stamp_may_replace(_stamp_of(row, "old_"), _stamp_of(row, "new_"))
        if ("yes" if got else "no") != expect:
            raise AssertionError(name)
        return
    if op == "usage_encode":
        row5 = (int(row["insert"]), int(row["modify"]), int(row["delete"]), int(row["level"]), int(row["loss"]))
        blob = J.encode_usage(*row5)
        if hx(blob) != row["bytes"] or J.decode_usage(blob) != row5:
            raise AssertionError(name)
        return
    if op == "usage_decode":
        _value, kind = grab(lambda: J.decode_usage(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "usage_replace":
        got = J.usage_may_replace(_usage_of(row, "old_"), _usage_of(row, "new_"))
        if ("yes" if got else "no") != expect:
            raise AssertionError(name)
        return
    if op == "window_encode":
        blob = J.encode_window(int(row["score"]))
        if hx(blob) != row["bytes"] or J.decode_window(blob) != int(row["score"]):
            raise AssertionError(name)
        return
    if op == "window_decode":
        _value, kind = grab(lambda: J.decode_window(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "anchor_encode":
        owners = [] if row["owners"] == "" else [int(x) for x in row["owners"].split(",")]
        _value, kind = grab(lambda: J.encode_anchor(owners))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        if kind == "ok":
            blob = J.encode_anchor(owners)
            tail, _parts = J.decode_anchor(blob)
            if hx(blob) != row["bytes"] or hx(tail) != row["tail"]:
                raise AssertionError(name)
        return
    if op == "anchor_decode":
        _value, kind = grab(lambda: J.decode_anchor(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "pointer_encode":
        state_hex = row["state"]
        state = None if state_hex == "" else bytes.fromhex(state_hex)
        blob = J.encode_pointer(state, bytes.fromhex(row["checkpoints"]), bytes.fromhex(row["erased"]),
                                 bytes.fromhex(row["imports"]))
        _value, kind = grab(lambda: J.decode_pointer(blob))
        if hx(blob) != row["bytes"] or kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "pointer_decode":
        _value, kind = grab(lambda: J.decode_pointer(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "checkpoint_encode":
        blob = J.encode_checkpoint(bytes.fromhex(row["state"]), bytes.fromhex(row["commit"]))
        if hx(blob) != row["bytes"] or J.decode_checkpoint(blob) != (bytes.fromhex(row["state"]), bytes.fromhex(row["commit"])):
            raise AssertionError(name)
        return
    if op == "checkpoint_decode":
        _value, kind = grab(lambda: J.decode_checkpoint(bytes.fromhex(row["bytes"])))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        return
    if op == "walk":
        blob = bytes.fromhex(row["bytes"]) if row["bytes"] else b""
        if row.get("repr") == "masked":
            if expect != "invalid":
                raise AssertionError(name)
            return
        _value, kind = grab(lambda: J.walk(blob))
        if kind != expect:
            raise AssertionError("%s %s" % (name, kind))
        if kind == "ok" and kids(J.walk(blob)) != row["children"]:
            raise AssertionError(name)
        return
    raise AssertionError("unknown op " + op)


class J1StateRefTest(unittest.TestCase):
    def test_vector_file_matches_generator(self):
        rows = build_cases()
        self.assertGreaterEqual(len(rows), 40)
        with open(VECTORS, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(text, document(rows))
        names = [row["name"] for row in rows]
        self.assertEqual(len(names), len(set(names)))

    def test_each_case_roundtrips_in_python(self):
        for row in build_cases():
            run_case(row)

    def test_nul_in_control_id_is_invalid(self):
        _value, kind = grab(lambda: J.encode_key(("control", "t", "a\x00b")))
        self.assertEqual(kind, "invalid")

    def test_state_layout_offsets(self):
        blob = J.encode_state(state(H(0xD6)))
        self.assertEqual(len(blob), 2 + 20 + 32 + 1 + 32 + 6 * 32)
        self.assertEqual(blob[0], 0x04)
        self.assertEqual(blob[1], 20)
        self.assertEqual(blob[54], 0x02)

    def test_void_subject_names(self):
        ident = "ab" * 32
        self.assertEqual(J.void_subject("claim:" + ident), 1)
        self.assertEqual(J.void_subject("grant:" + ident), 2)
        self.assertEqual(J.void_subject("adopt:" + ident), 3)
        self.assertEqual(J.void_subject("revert:" + ident), 4)
        self.assertEqual(J.void_subject("seal:" + ident), 5)
        self.assertIsNone(J.void_subject("audit:" + ident))
        for bad in ("1:" + ident, "Claim:" + ident, "claim:" + "AB" * 32, "claim:" + "a" * 63, "claim" + ident):
            _value, kind = grab(lambda b=bad: J.void_subject(b))
            self.assertEqual(kind, "invalid", bad)

    def test_window_horizon_and_usage_cap(self):
        now = 86_400_000
        self.assertTrue(J.window_expired(0, now))
        self.assertTrue(J.window_expired(now - J.WINDOW_HORIZON_MS, now))
        self.assertFalse(J.window_expired(now - J.WINDOW_HORIZON_MS + 1, now))
        self.assertEqual(J.saturating_add(J.U64_MAX, 1), J.U64_MAX)
        self.assertEqual(J.saturating_add(3, 4), 7)
        self.assertTrue(J.carry_fits(1, True))
        self.assertTrue(J.carry_fits(2, True))
        self.assertFalse(J.carry_fits(3, True))
        self.assertTrue(J.carry_fits(5, False))


if __name__ == "__main__":
    if "--emit" in sys.argv:
        emit()
    else:
        unittest.main()
