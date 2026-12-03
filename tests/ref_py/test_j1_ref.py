# -*- coding: utf-8 -*-
"""test_j1_ref.py -- j1_ref.py 的 unittest 與向量。

向量由參考自己算出。重產：python3 j1_ref.py --emit > j1_vectors.json
語意斷言為固定輸入與期望值，所以下面四個改動即使重產向量也要失敗：

- apply_window 的 `event_ms <= cutoff` 改成 `<`（截止時刻被留在窗內）
- 拿掉 a1_fifths 的 HEADER_FIFTHS（1100.2 變 1100.0）
- 拿掉 replace_usage 的用量下降檢查
- parts_18 把 grant_id 與 session_id 對調
"""

from __future__ import annotations

import json
import os
import unittest

import cretula_ref as V
import e8_ref as E
import j1_ref as J
import names

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS_PATH = os.path.join(HERE, "j1_vectors.json")
T = J.DEMO_T


def H(n):
    return bytes([n]) * 32


def load_vectors():
    with open(VECTORS_PATH, "rb") as handle:
        raw = handle.read()
    text = raw.decode("ascii")
    return raw, json.loads(text)


class TestVectors(unittest.TestCase):
    def test_file_matches_emit(self):
        raw, _doc = load_vectors()
        self.assertEqual(raw, J.emit_text().encode("ascii"))

    def test_two_vectors_per_kind(self):
        _raw, doc = load_vectors()
        counts = {}
        for row in doc["pending"]:
            counts[row["kind"]] = counts.get(row["kind"], 0) + 1
        for kind in range(16, 22):
            self.assertGreaterEqual(counts.get(kind, 0), 2, kind)

    def test_pending_roundtrip(self):
        _raw, doc = load_vectors()
        seen = set()
        for row in doc["pending"]:
            blob = bytes.fromhex(row["entry"])
            issue = J.decode_entry(blob)
            self.assertEqual(issue.entry(), blob)
            self.assertEqual(issue.ident().hex(), row["id"])
            self.assertEqual(issue.kind, row["kind"])
            self.assertIsNone(issue.closed)
            seen.add(row["name"])
            obj = J.decode_parts(bytes.fromhex(row["object"]), 0)
            self.assertEqual(obj[0], issue.parts)
            self.assertEqual(obj[1], len(bytes.fromhex(row["object"])))
        self.assertEqual(
            seen,
            {
                "k16_open",
                "k16_reopen",
                "k17_a",
                "k17_b",
                "k18_insert",
                "k18_loss",
                "k19_claim",
                "k19_seal",
                "k20_a",
                "k20_b",
                "k21_open",
                "k21_reopen",
            },
        )

    def test_reopen_keeps_origin_in_id(self):
        _raw, doc = load_vectors()
        rows = {row["name"]: row for row in doc["pending"]}
        again = J.decode_entry(bytes.fromhex(rows["k16_reopen"]["entry"]))
        self.assertEqual(again.origin_ms, T)
        self.assertEqual(again.first_ms, T + 5)
        self.assertNotEqual(again.origin_ms, again.first_ms)
        self.assertNotEqual(rows["k16_open"]["id"], rows["k16_reopen"]["id"])
        fresh = J.pending_id(16, again.first_ms, again.first_ms, again.parts)
        self.assertNotEqual(fresh, again.ident())


class TestA14(unittest.TestCase):
    def test_boundary_drops_equal_cutoff(self):
        _raw, doc = load_vectors()
        a14 = doc["a14"]
        cutoff = T - J.WINDOW_MS
        live = J.apply_window(
            [(cutoff, "clerk-1", H(0x01), 9000), (cutoff + 1, "clerk-1", H(0x02), 1)],
            T,
            "clerk-1",
            [],
            H(0x09),
        )
        self.assertEqual(live["total"], 2)
        self.assertEqual([row[0] for row in live["events"]], [cutoff + 1, T])
        self.assertEqual(a14["boundary_sum"], 2)
        self.assertEqual(a14["boundary_times"], [cutoff + 1, T])
        self.assertNotIn(cutoff, a14["boundary_times"])

    def test_own_header_and_same_actor(self):
        _raw, doc = load_vectors()
        a14 = doc["a14"]
        self.assertEqual(J.a1_fifths([("modify", 0, 1100)]), 5501)
        self.assertEqual(J.fifths_text(5501), "1100.2")
        self.assertEqual(a14["own_fifths"], 5501)
        self.assertEqual(a14["own_text"], "1100.2")
        self.assertEqual(a14["cumulative_fifths"], 11002)
        self.assertEqual(a14["cumulative_text"], "2200.4")
        self.assertEqual(a14["cumulative_severity"], "high")
        self.assertEqual(a14["other_actor_sum"], 5501)

    def test_level_four_keeps_header_at_d0(self):
        self.assertEqual(J.a1_fifths([("modify", 4, 1)]), 81)

    def test_stored_score_is_not_reweighted(self):
        out = J.apply_window(
            [(T - 1000, "clerk-1", H(1), 100)],
            T,
            "clerk-1",
            [],
            H(2),
        )
        self.assertEqual(out["own"], 1)
        self.assertEqual(out["total"], 101)

    def test_header_on_stored_limit_is_high(self):
        out = J.apply_window(
            [(T - 1, "clerk-1", H(1), 10000)],
            T,
            "clerk-1",
            [],
            H(2),
        )
        self.assertEqual(out["total"], 10001)
        self.assertEqual(out["severity"], "high")

    def test_same_millisecond_and_future_are_invalid(self):
        with self.assertRaises(J.J1Error) as same:
            J.apply_window(
                [(T - 1, "clerk-1", H(1), 1), (T - 1, "other", H(2), 1)],
                T,
                "clerk-1",
                [],
                H(3),
            )
        self.assertEqual(same.exception.kind, "invalid")
        with self.assertRaises(J.J1Error) as future:
            J.apply_window([(T, "clerk-1", H(1), 1)], T, "clerk-1", [], H(2))
        self.assertEqual(future.exception.kind, "invalid")

    def test_window_bytes(self):
        _raw, doc = load_vectors()
        blob = bytes.fromhex(doc["a14"]["own_blob"])
        key = bytes.fromhex(doc["a14"]["own_key"])
        self.assertEqual(blob, b"\x07\x01" + (5501).to_bytes(8, "big"))
        self.assertEqual(J.blob_hash(blob), V.sha256(names.DOM_OBJECT + b"\x06" + blob))
        self.assertEqual(blob.hex(), doc["a14"]["own_blob"])
        self.assertEqual(J.blob_hash(blob).hex(), doc["a14"]["own_blob_hash"])
        self.assertEqual(key[0], 0x05)
        self.assertEqual(int.from_bytes(key[1:9], "big"), T)
        self.assertEqual(key[9:16], b"clerk-1")
        self.assertEqual(key[16], 0)
        self.assertEqual(key[17:], H(0x11))


class TestA15(unittest.TestCase):
    def _steps(self):
        return [(1, None, H(0x10)), (2, "second", H(0x22))]

    def test_thresholds(self):
        self.assertIsNone(J.ratio_severity(100, 3, 0))
        self.assertEqual(J.ratio_severity(100, 4, 0), "low")
        self.assertEqual(J.ratio_severity(100, 0, 10), "low")
        self.assertEqual(J.ratio_severity(100, 0, 11), "high")
        self.assertIsNone(J.ratio_severity(19, 19, 0))

    def test_vectors_and_baseline(self):
        _raw, doc = load_vectors()
        a15 = doc["a15"]
        self.assertEqual(a15["early_status"], "ok")
        self.assertEqual(a15["bound_low"], "low")
        self.assertFalse(a15["bound_block"])
        self.assertEqual(a15["exact_status"], "ok")
        self.assertEqual(a15["high_status"], "high")
        self.assertEqual(a15["small_group"], "ok")
        self.assertEqual(a15["no_baseline_status"], "no-baseline")
        self.assertFalse(a15["no_baseline_block"])
        self.assertTrue(a15["missing_block"])
        self.assertEqual(a15["unbound_status"], "no-baseline")
        self.assertEqual(a15["unbound_diagnostic"], "seal-unbound")
        self.assertFalse(a15["unbound_block"])
        self.assertEqual(a15["this_step_diagnostic"], "seal-unbound")
        self.assertFalse(a15["this_step_block"])
        steps = self._steps()
        seal = [{"db_root": H(0x10), "verified": True}]
        early = J.judge_a15(3, steps, seal, [("note", ["zone"], 55000, 0, 1100)])
        bound = J.judge_a15(3, steps, seal, [("note", ["zone"], 55000, 0, 2200)])
        self.assertEqual(early["status"], "ok")
        self.assertFalse(early["needs_confirm"])
        self.assertEqual(bound["status"], "low")
        self.assertTrue(bound["needs_confirm"])
        self.assertEqual(bound["baseline_seq"], 1)
        unknown = J.judge_a15(3, steps, seal, [("note", None, 100, 0, 50)])
        self.assertEqual(unknown["status"], "ok")
        self.assertIsNone(unknown["groups"][0]["severity"])
        missing = J.judge_a15(3, steps, [], [], material_missing=True)
        self.assertEqual(missing["status"], "unverified")
        self.assertEqual(missing["cause"], "missing-input")
        self.assertTrue(missing["publish_block"])

    def test_ci_hour(self):
        _raw, doc = load_vectors()
        self.assertTrue(doc["ci"]["normal_inside_hour"])
        self.assertFalse(doc["ci"]["ci_inside_hour"])
        self.assertTrue(doc["ci"]["ci_after_hour"])
        self.assertTrue(J.within_deadline(T + J.HOUR_MS, T, False))
        self.assertFalse(J.within_deadline(T + J.HOUR_MS, T, True))
        self.assertTrue(J.within_deadline(T + J.HOUR_MS + 1, T, True))
        self.assertFalse(J.within_deadline(T, T, False))
        self.assertFalse(J.within_deadline(T, T, True))


class TestPending(unittest.TestCase):
    def test_parts_18_grant_then_session(self):
        grant = H(0x31)
        session = H(0x41)
        parts = J.parts_18(grant, session, "insert")
        self.assertEqual(parts, (grant, session, b"insert"))
        _raw, doc = load_vectors()
        row = [item for item in doc["pending"] if item["name"] == "k18_insert"][0]
        decoded, end = J.decode_parts(bytes.fromhex(row["object"]), 0)
        self.assertEqual(end, len(bytes.fromhex(row["object"])))
        self.assertEqual(decoded[0], grant)
        self.assertEqual(decoded[1], session)
        self.assertEqual(decoded[2], b"insert")

    def test_kind_16_close_and_relapse(self):
        inst = E.inv_instance_key([V.Str("note"), V.Str("zone"), V.Bytes(V.sha256(b"east"))])
        issue = J.open_issue(16, T, J.parts_16("notes-unique", inst), J.detail_magnitude(1))
        self.assertEqual(J.transition(issue, T + 1)[0], "stay")
        self.assertEqual(J.transition(issue, T + 1, holds=False)[0], "stay")
        action, closed = J.transition(issue, T + 1, holds=True)
        self.assertEqual(action, "close")
        self.assertEqual(closed.closed, (T + 1, True))
        action, again = J.transition(closed, T + 2, cover_gone=True)
        self.assertEqual(action, "relapse")
        self.assertEqual(again.origin_ms, T)
        self.assertEqual(again.first_ms, T + 2)
        self.assertIsNone(again.closed)
        self.assertNotEqual(again.ident(), issue.ident())

    def test_kind_17_same_step_does_not_close(self):
        issue = J.open_issue(17, T, J.parts_17(H(0x11), H(0x21)), J.detail_event(0, [], (0, 1, 0, 0)))
        self.assertEqual(J.transition(issue, T, remedy_ms=T, confirm_valid=True)[0], "stay")
        action, closed = J.transition(issue, T + 1, confirm_valid=True)
        self.assertEqual(action, "close")
        self.assertEqual(closed.entry()[0], J.CLOSED_TAG)
        back = J.decode_entry(closed.entry())
        self.assertEqual(back.closed, (T + 1, True))
        self.assertEqual(back.entry(), closed.entry())

    def test_kind_18_only_empty_impact(self):
        issue = J.open_issue(
            18,
            T,
            J.parts_18(H(0x31), H(0x41), "insert"),
            J.detail_event(0, [], (1, 0, 0, 0)),
        )
        usage = J.merge_usage(None, 4, 0, 0, 0, 0)
        before = usage.encode()
        self.assertEqual(J.transition(issue, T + 10, confirm_valid=True)[0], "stay")
        self.assertEqual(J.transition(issue, T, remedy_ms=T, impact_empty=True)[0], "stay")
        action, closed = J.transition(issue, T + 10, impact_empty=True)
        self.assertEqual(action, "close")
        self.assertEqual(usage.encode(), before)
        action, again = J.transition(closed, T + 20, impact_returned=True)
        self.assertEqual(action, "relapse")
        self.assertEqual(again.origin_ms, issue.origin_ms)
        self.assertEqual(len(J.blocking_ids([issue])), 1)
        self.assertEqual(J.blocking_ids([closed]), ())
        self.assertEqual(len(J.blocking_ids([again])), 1)
        self.assertNotEqual(J.blocking_ids([issue]), J.blocking_ids([again]))
        self.assertEqual(usage.encode(), before)

    def test_kind_19_void_names_and_carry(self):
        oid = H(0x51)
        claim = J.open_issue(19, T, J.parts_19(1, oid))
        seal = J.open_issue(19, T, J.parts_19(5, oid))
        hex_id = oid.hex()
        self.assertEqual(J.transition(claim, T + 1, void_counts=True, void_subject="1:" + hex_id)[0], "stay")
        self.assertEqual(J.transition(claim, T + 1, void_counts=True, void_subject="nope:" + hex_id)[0], "stay")
        self.assertEqual(J.transition(claim, T + 1, void_counts=True, void_subject="claim:" + hex_id)[0], "close")
        self.assertEqual(J.transition(seal, T + 1, carry_counts=True)[0], "stay")
        self.assertEqual(J.transition(claim, T + 1, carry_counts=True)[0], "close")
        adopt = J.open_issue(19, T, J.parts_19(3, oid))
        self.assertEqual(J.transition(adopt, T + 1, carry_counts=True)[0], "stay")
        self.assertEqual(J.transition(seal, T + 1, retract_counts=True)[0], "close")
        self.assertTrue(J.void_matches("grant:" + hex_id, 2, oid))
        self.assertFalse(J.void_matches("2:" + hex_id, 2, oid))

    def test_kind_20_rejudge(self):
        issue = J.open_issue(20, T, J.parts_20(H(0x61), H(0x71)))
        self.assertEqual(J.transition(issue, T + 1, rejudge="reject")[0], "stay")
        self.assertEqual(J.transition(issue, T + 1, rejudge="confirm")[0], "stay")
        self.assertEqual(J.transition(issue, T + 1, rejudge="confirm", confirm_valid=True)[0], "close")
        self.assertEqual(J.transition(issue, T + 1, rejudge="allow")[0], "close")

    def test_kind_21_and_version_hold(self):
        issue = J.open_issue(21, T, J.parts_21())
        self.assertEqual(issue.entry()[0], J.OPEN_TAG)
        action, closed = J.transition(issue, T + 1, chain_extended=True)
        self.assertEqual(action, "close")
        action, again = J.transition(closed, T + 2, cover_gone=True)
        self.assertEqual(action, "relapse")
        self.assertEqual(again.parts, (b"anchor",))
        version = H(0x81)
        held = J.open_issue(17, T, J.parts_17(H(0x11), H(0x21)))
        self.assertFalse(J.version_in_force(version, [(held, version)]))
        _action, done = J.transition(held, T + 3, confirm_valid=True)
        self.assertTrue(J.version_in_force(version, [(done, version)]))
        _action, back = J.transition(done, T + 4, cover_gone=True)
        self.assertFalse(J.version_in_force(version, [(back, version)]))

    def test_origin_after_first_is_invalid(self):
        with self.assertRaises(J.J1Error) as ctx:
            J.open_issue(21, T, J.parts_21(), origin_ms=T + 1)
        self.assertEqual(ctx.exception.kind, "invalid")


class TestUsage(unittest.TestCase):
    def test_decrease_is_invalid(self):
        old = J.Usage(5, 0, 0, 1, 0)
        new = J.Usage(4, 0, 0, 1, 0)
        with self.assertRaises(J.J1Error) as ctx:
            J.replace_usage(old, new)
        self.assertEqual(ctx.exception.kind, "invalid")
        _raw, doc = load_vectors()
        self.assertEqual(doc["usage"]["fall"], "invalid")

    def test_merge_saturates_and_level_does_not_fall(self):
        _raw, doc = load_vectors()
        blob = bytes.fromhex(doc["usage"]["merge"])
        usage = J.decode_usage(blob)
        self.assertEqual(usage.insert, 3)
        self.assertEqual(usage.modify, 1)
        self.assertEqual(usage.level, 0)
        self.assertEqual(usage.encode(), blob)
        self.assertEqual(blob[:2], b"\x06\x01")
        self.assertEqual(len(blob), 35)
        self.assertEqual(doc["usage"]["saturated_insert"], J.U64_MAX)
        saturated = J.merge_usage(J.Usage(J.U64_MAX, 0, 0, 1, 0), 1, 0, 0, 0, 0)
        self.assertEqual(saturated.insert, J.U64_MAX)
        higher = J.merge_usage(J.Usage(1, 0, 0, 3, 0), 0, 0, 0, 1, 0)
        self.assertEqual(higher.level, 3)
        self.assertEqual(J.grant_key(H(0x31)), b"\x04" + H(0x31))


if __name__ == "__main__":
    unittest.main()
