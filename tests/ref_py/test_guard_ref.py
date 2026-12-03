"""test_guard_ref.py -- guard_ref.py 的 unittest（標準函式庫）。

執行：python -X utf8 -m unittest test_guard_ref -v
對照防護閘門規格。
"""

from __future__ import annotations

import json
import os
import unittest

import guard_ref as g
from cretula_ref import (
    Bool,
    Bytes,
    Field,
    Int,
    List,
    Map,
    NULL,
    Num,
    Record,
    Ref,
    Str,
    content_hash,
    record_hash,
    sha256,
)

HERE = os.path.dirname(os.path.abspath(__file__))
N0 = bytes(range(16))
N1 = g.N1
N2 = g.N2


def rec(table, rid, fields, nonce=N0):
    return Record(table, rid, [Field(n, nonce, v) for n, v in fields])


def state(*recs):
    return {(r.table, r.id): r for r in recs}


def body(text):
    return Map([("text", Str(text))])


def analyze_detect(base, ops, *, session_hex=None, analyze_kw=None, detect_kw=None):
    rep = g.analyze(base, ops, session_hex, **(analyze_kw or {}))
    after = g.apply_ops(base, ops)
    dk = {"scope_declared": True, "scope": lambda r: True}
    dk.update(detect_kw or {})
    ts = g.detect(rep, base, after, **dk)
    return rep, ts


def dets(ts):
    return {t.detector for t in ts}


def sev_of(ts, detector):
    ranks = [g.severity_rank(t.severity) for t in ts if t.detector == detector]
    if not ranks:
        return None
    top = max(ranks)
    return g.SEVERITIES[top]


def reasons_of(ts):
    return {t.reason for t in ts}


# ---------------------------------------------------------------------------
# 理由代碼
# ---------------------------------------------------------------------------
class TestReasonCodes(unittest.TestCase):
    def test_valid_simple(self):
        self.assertTrue(g.is_reason_code("a"))
        self.assertTrue(g.is_reason_code("undeclared"))

    def test_valid_hyphenated(self):
        self.assertTrue(g.is_reason_code("duplicate-entry"))
        self.assertTrue(g.is_reason_code("a-b-c"))

    def test_valid_max_32_bytes(self):
        self.assertTrue(g.is_reason_code("z" * 32))

    def test_invalid_empty(self):
        self.assertFalse(g.is_reason_code(""))

    def test_invalid_33_bytes(self):
        self.assertFalse(g.is_reason_code("z" * 33))

    def test_invalid_uppercase(self):
        self.assertFalse(g.is_reason_code("A"))
        self.assertFalse(g.is_reason_code("aB"))

    def test_invalid_digits(self):
        self.assertFalse(g.is_reason_code("a1"))
        self.assertFalse(g.is_reason_code("1"))

    def test_invalid_underscore(self):
        self.assertFalse(g.is_reason_code("a_b"))

    def test_invalid_hyphen_edges_and_double(self):
        self.assertFalse(g.is_reason_code("a-"))
        self.assertFalse(g.is_reason_code("-a"))
        self.assertFalse(g.is_reason_code("a--b"))
        self.assertFalse(g.is_reason_code("-"))

    def test_invalid_whitespace_and_non_ascii(self):
        self.assertFalse(g.is_reason_code("a b"))
        self.assertFalse(g.is_reason_code("a\nb"))
        self.assertFalse(g.is_reason_code("é"))

    def test_invalid_non_string(self):
        self.assertFalse(g.is_reason_code(None))
        self.assertFalse(g.is_reason_code(5))

    def test_check_raises(self):
        with self.assertRaises(g.GuardError):
            g.check_reason_code("Bad-Code")
        self.assertEqual(g.check_reason_code("ok-code"), "ok-code")


# ---------------------------------------------------------------------------
# 1. 操作疊層（11A.2）
# ---------------------------------------------------------------------------
class TestOverlay(unittest.TestCase):
    def test_insert_adds_new(self):
        after = g.apply_ops({}, [g.Insert(rec("t", "a", [("x", Int(1))]))])
        self.assertIn(("t", "a"), after)

    def test_insert_existing_raises(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Insert(rec("t", "a", [("x", Int(2))]))])

    def test_patch_set_top_level_changes_hash(self):
        r = rec("t", "a", [("x", Int(1))])
        after = g.apply_ops(state(r), [g.Patch("t", "a", set=[("x", Int(2))])])
        self.assertNotEqual(record_hash(r), record_hash(after[("t", "a")]))
        self.assertEqual(after[("t", "a")].fields[0].value, Int(2))

    def test_patch_same_value_is_noop(self):
        r = rec("t", "a", [("x", Int(1))])
        after = g.apply_ops(state(r), [g.Patch("t", "a", set=[("x", Int(1))])])
        self.assertEqual(record_hash(r), record_hash(after[("t", "a")]))

    def test_patch_nested_map_set(self):
        r = rec("t", "a", [("body", body("hello"))])
        after = g.apply_ops(state(r), [g.Patch("t", "a", set=[("body.text", Str("world"))])])
        self.assertEqual(after[("t", "a")].fields[0].value, body("world"))

    def test_patch_unset_top_level(self):
        r = rec("t", "a", [("x", Int(1)), ("y", Int(2))])
        after = g.apply_ops(state(r), [g.Patch("t", "a", unset=["x"])])
        self.assertEqual([f.name for f in after[("t", "a")].fields], ["y"])

    def test_patch_unset_nested(self):
        r = rec("t", "a", [("body", Map([("text", Str("s")), ("lang", Str("en"))]))])
        after = g.apply_ops(state(r), [g.Patch("t", "a", unset=["body.lang"])])
        self.assertEqual(after[("t", "a")].fields[0].value, Map([("text", Str("s"))]))

    def test_patch_missing_record_raises(self):
        with self.assertRaises(g.GuardError):
            g.apply_ops({}, [g.Patch("t", "a", set=[("x", Int(1))])])

    def test_patch_unset_missing_path_raises(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Patch("t", "a", unset=["nope"])])

    def test_patch_missing_intermediate_raises(self):
        base = state(rec("t", "a", [("body", body("s"))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Patch("t", "a", set=[("body.deep.key", Int(1))])])

    def test_patch_through_list_raises(self):
        base = state(rec("t", "a", [("xs", List([Int(1)]))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Patch("t", "a", set=[("xs.0", Int(2))])])

    def test_replace_whole_record(self):
        base = state(rec("t", "a", [("x", Int(1)), ("y", Int(2))]))
        new = rec("t", "a", [("x", Int(9))], nonce=N1)
        after = g.apply_ops(base, [g.Replace("t", "a", new, "rebuild")])
        self.assertEqual(after[("t", "a")], new)

    def test_replace_missing_raises(self):
        with self.assertRaises(g.GuardError):
            g.apply_ops({}, [g.Replace("t", "a", rec("t", "a", []), "why")])

    def test_replace_empty_why_raises(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Replace("t", "a", rec("t", "a", []), "")])

    def test_delete_removes(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        after = g.apply_ops(base, [g.Delete("t", "a", "stale-entry")])
        self.assertEqual(after, {})

    def test_delete_invalid_reason_raises(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Delete("t", "a", "Because I said so")])

    def test_delete_missing_raises(self):
        with self.assertRaises(g.GuardError):
            g.apply_ops({}, [g.Delete("t", "a", "stale-entry")])

    def test_absence_is_not_deletion(self):
        base = state(rec("t", "a", [("x", Int(1))]), rec("t", "b", [("x", Int(2))]))
        after = g.apply_ops(base, [g.Patch("t", "a", set=[("x", Int(3))])])
        self.assertIn(("t", "b"), after)
        self.assertEqual(record_hash(after[("t", "b")]), record_hash(base[("t", "b")]))

    def test_base_not_mutated(self):
        base = state(rec("t", "a", [("x", Int(1))]), rec("t", "c", [("x", Int(3))]))
        snap = g.state_to_json(base)
        g.apply_ops(base, [
            g.Patch("t", "a", set=[("x", Int(2))]),
            g.Delete("t", "c", "stale-entry"),
            g.Insert(rec("t", "b", [("x", Int(5))], nonce=N1)),
        ])
        self.assertEqual(g.state_to_json(base), snap)

    def test_delete_then_insert_same_id_is_change(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        ops = [g.Delete("t", "a", "stale-entry"),
               g.Insert(rec("t", "a", [("x", Int(2))], nonce=N1))]
        rep = g.analyze(base, ops)
        self.assertEqual(rep.counts(), {"inserted": 0, "removed": 0, "changed": 1})

    def test_insert_then_delete_same_id_nets_nothing(self):
        ops = [g.Insert(rec("t", "a", [("x", Int(1))])),
               g.Delete("t", "a", "stale-entry")]
        rep = g.analyze({}, ops)
        self.assertEqual(rep.counts(), {"inserted": 0, "removed": 0, "changed": 0})

    def test_patch_after_delete_raises(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        with self.assertRaises(g.GuardError):
            g.apply_ops(base, [g.Delete("t", "a", "stale-entry"),
                               g.Patch("t", "a", set=[("x", Int(2))])])


# ---------------------------------------------------------------------------
# 2. 影響計數（11A.4）
# ---------------------------------------------------------------------------
class TestImpact(unittest.TestCase):
    def test_inserted_counted(self):
        rep = g.analyze({}, [g.Insert(rec("t", "a", [("x", Int(1))]))])
        self.assertEqual(rep.inserted, [("t", "a")])
        self.assertEqual(rep.counts()["inserted"], 1)

    def test_removed_counted(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        rep = g.analyze(base, [g.Delete("t", "a", "stale-entry")])
        self.assertEqual(rep.removed, [("t", "a")])

    def test_changed_counted(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        rep = g.analyze(base, [g.Patch("t", "a", set=[("x", Int(2))])])
        self.assertEqual(rep.changed, [("t", "a")])

    def test_unchanged_not_counted(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        rep = g.analyze(base, [g.Patch("t", "a", set=[("x", Int(1))])])
        self.assertEqual(rep.counts(), {"inserted": 0, "removed": 0, "changed": 0})

    def test_each_record_in_exactly_one_bucket(self):
        base = state(rec("t", "a", [("x", Int(1))]), rec("t", "gone", [("x", Int(9))]))
        ops = [g.Patch("t", "a", set=[("x", Int(2))]),
               g.Delete("t", "gone", "stale-entry"),
               g.Insert(rec("t", "new", [("x", Int(5))], nonce=N1))]
        rep = g.analyze(base, ops)
        all_keys = rep.inserted + rep.removed + rep.changed
        self.assertEqual(len(all_keys), len(set(all_keys)))
        self.assertEqual(rep.counts(), {"inserted": 1, "removed": 1, "changed": 1})

    def test_own_session_header_insert_excluded(self):
        hex_id = sha256(b"s").hex()
        ops = [g.Insert(rec(g.SESSIONS_TABLE, hex_id, [("actor", Str("a"))], nonce=N1)),
               g.Insert(rec("t", "a", [("x", Int(1))], nonce=N2))]
        rep = g.analyze({}, ops, hex_id)
        self.assertEqual(rep.inserted, [("t", "a")])

    def test_own_session_header_modify_excluded(self):
        hex_id = sha256(b"s").hex()
        base = state(rec(g.SESSIONS_TABLE, hex_id, [("actor", Str("a"))]))
        rep = g.analyze(base, [g.Patch(g.SESSIONS_TABLE, hex_id, set=[("actor", Str("b"))])], hex_id)
        self.assertEqual(rep.counts(), {"inserted": 0, "removed": 0, "changed": 0})

    def test_other_session_records_counted(self):
        hex_id = sha256(b"s").hex()
        other = "ff" * 32
        rep = g.analyze({}, [g.Insert(rec(g.SESSIONS_TABLE, other, [("actor", Str("a"))]))], hex_id)
        self.assertEqual(rep.inserted, [(g.SESSIONS_TABLE, other)])

    def test_group_counts_with_custom_group_of(self):
        def region(r):
            for f in r.fields:
                if f.name == "region":
                    return r.table + "/" + f.value.text
            return r.table
        base = state(rec("t", "a", [("region", Str("gb")), ("x", Int(1))]))
        ops = [g.Patch("t", "a", set=[("x", Int(2))]),
               g.Insert(rec("t", "b", [("region", Str("jp")), ("x", Int(3))], nonce=N1))]
        rep = g.analyze(base, ops, group_of=region)
        self.assertEqual(rep.groups["t/gb"]["changed"], 1)
        self.assertEqual(rep.groups["t/jp"]["inserted"], 1)

    def test_group_before_after_sizes(self):
        base = state(rec("t", "a", [("x", Int(1))]), rec("t", "b", [("x", Int(2))]))
        ops = [g.Delete("t", "a", "stale-entry"),
               g.Insert(rec("t", "c", [("x", Int(3))], nonce=N1))]
        rep = g.analyze(base, ops)
        self.assertEqual(rep.groups["t"]["before"], 2)
        self.assertEqual(rep.groups["t"]["after"], 2)

    def test_meta_only_change_no_trust_loss(self):
        base = state(rec("t", "a", [("x", Int(1)), ("meta", Str("m1"))]))
        rep = g.analyze(base, [g.Patch("t", "a", set=[("meta", Str("m2"))])],
                        level_before={("t", "a"): 4}, level_after={("t", "a"): 0})
        self.assertEqual(rep.changed, [("t", "a")])
        self.assertEqual(rep.loss_weight, 0)
        self.assertEqual(rep.records_dropped, [])

    def test_trust_loss_weight_and_dropped(self):
        base = state(rec("t", "a", [("x", Int(1))]), rec("t", "b", [("x", Int(2))]))
        ops = [g.Patch("t", "a", set=[("x", Int(3))]), g.Patch("t", "b", set=[("x", Int(4))])]
        rep = g.analyze(base, ops,
                        level_before={("t", "a"): 3, ("t", "b"): 4},
                        level_after={("t", "a"): 1, ("t", "b"): 0})
        self.assertEqual(rep.loss_weight, 2 + 4)
        self.assertEqual(rep.records_dropped, [(3, 1, 1), (4, 0, 1)])

    def test_audits_invalidated_on_content_change(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        rep = g.analyze(base, [g.Patch("t", "a", set=[("x", Int(2))])],
                        audits={("t", "a"): 3})
        self.assertEqual(rep.audits_invalidated, 3)

    def test_invalid_session_hex_raises(self):
        with self.assertRaises(g.GuardError):
            g.analyze({}, [], "not-hex")

    def test_score_weights(self):
        base = state(rec("t", "d", [("x", Int(1))]), rec("t", "c", [("x", Int(2))]))
        ops = [g.Delete("t", "d", "stale-entry"),
               g.Patch("t", "c", set=[("x", Int(3))]),
               g.Insert(rec("t", "i", [("x", Int(4))], nonce=N1))]
        rep = g.analyze(base, ops,
                        level_before={("t", "d"): 4, ("t", "c"): 3},
                        level_after={("t", "i"): 2})
        # D4 刪 16×3=48、D3 改 8×1=8、D2 增 4×0.2=0.8 → 56.8
        self.assertEqual(rep.score_tenths, 568)
        self.assertAlmostEqual(rep.score, 56.8)


# ---------------------------------------------------------------------------
# change_digest（11A.3）
# ---------------------------------------------------------------------------
class TestChangeDigest(unittest.TestCase):
    def setUp(self):
        self.h1, self.h2, self.h3 = sha256(b"h1"), sha256(b"h2"), sha256(b"h3")

    def test_deterministic(self):
        e = [("t", "a", self.h1, self.h2)]
        self.assertEqual(g.change_digest(e), g.change_digest(e))

    def test_order_independent(self):
        e1 = [("t", "b", None, self.h2), ("t", "a", self.h1, self.h3)]
        self.assertEqual(g.change_digest(e1), g.change_digest(list(reversed(e1))))

    def test_before_hash_change_changes_digest(self):
        d1 = g.change_digest([("t", "a", self.h1, self.h2)])
        d2 = g.change_digest([("t", "a", self.h3, self.h2)])
        self.assertNotEqual(d1, d2)

    def test_none_vs_present_differ(self):
        d1 = g.change_digest([("t", "a", None, self.h2)])
        d2 = g.change_digest([("t", "a", self.h1, self.h2)])
        self.assertNotEqual(d1, d2)

    def test_header_excluded_from_digest(self):
        hex_id = sha256(b"s").hex()
        ops = [g.Insert(rec(g.SESSIONS_TABLE, hex_id, [("actor", Str("a"))], nonce=N1)),
               g.Insert(rec("t", "a", [("x", Int(1))], nonce=N2))]
        rep = g.analyze({}, ops, hex_id)
        direct = g.change_digest([("t", "a", None, record_hash(rep.after[("t", "a")]))])
        self.assertEqual(rep.change_digest, direct)


# ---------------------------------------------------------------------------
# 3. 偵測器（11A.5）
# ---------------------------------------------------------------------------
class TestDetectors(unittest.TestCase):
    def test_a1_severity_boundaries(self):
        self.assertIsNone(g.a1_severity(4000))    # 400 不觸發（> 才觸發）
        self.assertEqual(g.a1_severity(4001), "low")
        self.assertEqual(g.a1_severity(20000), "low")
        self.assertEqual(g.a1_severity(20001), "high")
        self.assertEqual(g.a1_severity(40000), "high")
        self.assertEqual(g.a1_severity(40001), "reject")

    def test_a1_group_churn(self):
        base = state(*[rec("t", "r%02d" % i, [("x", Int(i))]) for i in range(20)])
        _, ts = analyze_detect(base, [g.Delete("t", "r00", "stale-entry")])
        self.assertIn("group-churn", reasons_of(ts))

    def test_a1_group_churn_needs_20(self):
        base = state(*[rec("t", "r%02d" % i, [("x", Int(i))]) for i in range(19)])
        _, ts = analyze_detect(base, [g.Delete("t", "r00", "stale-entry")])
        self.assertNotIn("group-churn", reasons_of(ts))

    def test_a2_sudden_drop(self):
        base = state(*[rec("t", "r%02d" % i, [("x", Int(i))]) for i in range(10)])
        ops = [g.Delete("t", "r%02d" % i, "stale-entry") for i in range(4)]
        _, ts = analyze_detect(base, ops)
        self.assertEqual(sev_of(ts, "A2"), "low")  # after 6 < 10×0.7

    def test_a2_drop_boundary_not_triggered(self):
        base = state(*[rec("t", "r%02d" % i, [("x", Int(i))]) for i in range(10)])
        ops = [g.Delete("t", "r%02d" % i, "stale-entry") for i in range(3)]
        _, ts = analyze_detect(base, ops)
        self.assertNotIn("sudden-drop", reasons_of(ts))  # after 7 == 10×0.7

    def test_a2_zeroed_is_high(self):
        base = state(*[rec("t", "r%02d" % i, [("x", Int(i))]) for i in range(10)])
        ops = [g.Delete("t", "r%02d" % i, "stale-entry") for i in range(10)]
        _, ts = analyze_detect(base, ops)
        self.assertEqual(sev_of(ts, "A2"), "high")
        self.assertIn("group-zeroed", reasons_of(ts))

    def test_a2_coverage_loss(self):
        base = state(*[rec("a", "r%d" % i, [("x", Int(i))]) for i in range(6)],
                     *[rec("b", "r%d" % i, [("x", Int(i))]) for i in range(5)])
        _, ts = analyze_detect(base, [g.Delete("b", "r0", "stale-entry")],
                               detect_kw={"policy": g.Policy(coverage_min=5)})
        self.assertIn("coverage-loss", reasons_of(ts))

    def test_a3_cleared_five_records(self):
        base = state(*[rec("t", "r%d" % i, [("body", body("hello"))]) for i in range(5)])
        ops = [g.Patch("t", "r%d" % i, set=[("body.text", Str(""))]) for i in range(5)]
        _, ts = analyze_detect(base, ops)
        self.assertEqual(sev_of(ts, "A3"), "low")

    def test_a3_shrink_counts(self):
        base = state(*[rec("t", "r%d" % i, [("body", body("hello world"))]) for i in range(5)])
        ops = [g.Patch("t", "r%d" % i, set=[("body.text", Str("ab"))]) for i in range(5)]
        _, ts = analyze_detect(base, ops)
        self.assertIn("fields-cleared", reasons_of(ts))  # 2×5 < 11 → 縮水

    def test_a3_protected_field_reject(self):
        base = state(rec("t", "a", [("body", body("hello"))]))
        ops = [g.Patch("t", "a", set=[("body.text", Str(""))])]
        _, ts = analyze_detect(base, ops,
                               detect_kw={"policy": g.Policy(protected_fields=("body.text",))})
        self.assertEqual(sev_of(ts, "A3"), "reject")

    def test_a4_replacement_char_reject(self):
        _, ts = analyze_detect({}, [g.Insert(rec("t", "a", [("body", body("\ufffd"))]))])
        self.assertEqual(sev_of(ts, "A4"), "reject")

    def test_a4_mojibake_signature_reject(self):
        _, ts = analyze_detect({}, [g.Insert(rec("t", "a", [("body", body("Ã©"))]))])
        self.assertIn("mojibake", reasons_of(ts))

    def test_a4_residue_low(self):
        for text in ("a\r b", "\ufeffx", "literal \\n here", "esc \\u0041"):
            _, ts = analyze_detect({}, [g.Insert(rec("t", "a", [("body", body(text))]))])
            self.assertEqual(sev_of(ts, "A4"), "low", text)

    def test_a5_duplication_within_proposal(self):
        ops = [g.Insert(rec("t", "r%d" % i, [("x", Int(1))], nonce=N1)) for i in range(6)]
        _, ts = analyze_detect({}, ops)
        self.assertIn("duplication", reasons_of(ts))

    def test_a5_duplication_against_base(self):
        base = state(rec("t", "orig", [("x", Int(1))]))
        _, ts = analyze_detect(base, [g.Insert(rec("t", "new", [("x", Int(1))], nonce=N1))])
        self.assertIn("duplication", reasons_of(ts))

    def test_a5_template_prefix(self):
        ops = [g.Insert(rec("t", "r%d" % i,
                            [("body", body("ABCDEFGHIJKLMNOP" + str(i)))], nonce=N1))
               for i in range(5)]
        _, ts = analyze_detect({}, ops)
        self.assertIn("template-prefix", reasons_of(ts))

    def test_a6_new_combination(self):
        base = state(rec("t", "a", [("x", Int(1))]))
        _, ts = analyze_detect(base, [g.Insert(rec("u", "b", [("x", Int(2))], nonce=N1))])
        self.assertIn("new-combination", reasons_of(ts))

    def test_a7_trust_loss_high(self):
        base = state(*[rec("t", "r%d" % i, [("x", Int(i))]) for i in range(13)])
        ops = [g.Patch("t", "r%d" % i, set=[("x", Int(i + 1))]) for i in range(13)]
        lb = {("t", "r%d" % i): 4 for i in range(13)}
        la = {("t", "r%d" % i): 0 for i in range(13)}
        _, ts = analyze_detect(base, ops, analyze_kw={"level_before": lb, "level_after": la})
        self.assertEqual(sev_of(ts, "A7"), "high")  # loss 52 > 50

    def test_a7_loss_50_not_triggered(self):
        self.assertIsNone(sev_of([], "A7"))
        base = state(*[rec("t", "r%d" % i, [("x", Int(i))]) for i in range(12)])
        ops = [g.Patch("t", "r%d" % i, set=[("x", Int(i + 1))]) for i in range(12)]
        lb = {("t", "r%d" % i): 4 for i in range(12)}
        la = {("t", "r%d" % i): 0 for i in range(12)}
        rep, ts = analyze_detect(base, ops, analyze_kw={"level_before": lb, "level_after": la})
        self.assertEqual(rep.loss_weight, 48)
        self.assertNotIn("trust-loss", reasons_of(ts))

    def test_a7_tidy_reviews(self):
        reviews = [{"reason_hash": "r", "passed": True}] * 100
        _, ts = analyze_detect({}, [], detect_kw={"reviews": reviews})
        self.assertIn("tidy-reviews", reasons_of(ts))

    def test_a8_truncation_spike(self):
        ops = [g.Insert(rec("t", "r%d" % i,
                            [("body", body(chr(97 + i) + "a" * 254))], nonce=N1))
               for i in range(10)]
        _, ts = analyze_detect({}, ops)
        self.assertIn("truncation-spike", reasons_of(ts))

    def test_a9_canary_critical(self):
        _, ts = analyze_detect({}, [g.Insert(rec("_canary", "c1", [("x", Int(1))]))])
        self.assertEqual(sev_of(ts, "A9"), "critical")

    def test_a10_actors_always_critical(self):
        base = state(rec("_actors", "k1", [("role", Str("maintainer"))]))
        _, ts = analyze_detect(base, [g.Patch("_actors", "k1", set=[("role", Str("owner"))])])
        self.assertEqual(sev_of(ts, "A10"), "critical")
        self.assertIn("actors-changed", reasons_of(ts))

    def test_a10_loosening_critical_tightening_high(self):
        base = state(rec("_guard", "g", [("min_count", Int(30))]))
        ops = [g.Patch("_guard", "g", set=[("min_count", Int(0))])]
        _, ts = analyze_detect(base, ops,
                               detect_kw={"rule_classes": {("_guard", "g"): "loosening"}})
        self.assertEqual(sev_of(ts, "A10"), "critical")
        _, ts = analyze_detect(base, ops,
                               detect_kw={"rule_classes": {("_guard", "g"): "tightening"}})
        self.assertEqual(sev_of(ts, "A10"), "high")

    def test_a10_missing_classification_raises(self):
        base = state(rec("_guard", "g", [("min_count", Int(30))]))
        with self.assertRaises(g.GuardError):
            analyze_detect(base, [g.Patch("_guard", "g", set=[("min_count", Int(0))])])

    def test_a10_revert_delete_needs_classification(self):
        base = state(rec("_reverts", "r1", [("session", Str("s"))]))
        _, ts = analyze_detect(base, [g.Delete("_reverts", "r1", "mistake")],
                               detect_kw={"rule_classes": {("_reverts", "r1"): "loosening"}})
        self.assertIn("rule-loosened", reasons_of(ts))

    def test_a10_revert_insert_not_flagged(self):
        _, ts = analyze_detect({}, [g.Insert(rec("_reverts", "r1", [("session", Str("s"))]))])
        self.assertNotIn("A10", dets(ts))

    def test_a11_model_residue_reject(self):
        for text in ("```python\nx=1\n```", "Here is the updated record",
                     "[TODO] fix later", "value is {name}"):
            _, ts = analyze_detect({}, [g.Insert(rec("t", "a", [("body", body(text))]))])
            self.assertEqual(sev_of(ts, "A11"), "reject", text)

    def test_a11_lexicon(self):
        _, ts = analyze_detect({}, [g.Insert(rec("t", "a", [("body", body("I cannot do that"))]))],
                               detect_kw={"policy": g.Policy(lexicon=("I cannot",))})
        self.assertIn("model-residue", reasons_of(ts))

    def test_a12_scope_violation_no_grant_low(self):
        base = state(rec("t", "a", [("region", Str("gb"))]))
        scope = lambda r: any(f.name == "region" and f.value == Str("gb") for f in r.fields)
        _, ts = analyze_detect(base, [g.Insert(rec("t", "b", [("region", Str("jp"))], nonce=N1))],
                               detect_kw={"scope": scope, "scope_declared": True})
        self.assertEqual(sev_of(ts, "A12"), "low")

    def test_a12_scope_violation_with_grant_reject(self):
        scope = lambda r: any(f.name == "region" and f.value == Str("gb") for f in r.fields)
        _, ts = analyze_detect({}, [g.Insert(rec("t", "b", [("region", Str("jp"))]))],
                               detect_kw={"scope": scope, "has_grant": True})
        self.assertEqual(sev_of(ts, "A12"), "reject")

    def test_a12_neither_grant_nor_scope_low(self):
        rep = g.analyze({}, [])
        ts = g.detect(rep, {}, {})
        self.assertIn("scope-undeclared", reasons_of(ts))
        self.assertEqual(sev_of(ts, "A12"), "low")

    def test_a13_unattributed_low(self):
        rep = g.analyze({}, [])
        ts = g.detect(rep, {}, {}, unattributed=1, scope_declared=True, scope=lambda r: True)
        self.assertEqual(sev_of(ts, "A13"), "low")

    def test_a14_rate_high(self):
        rep = g.analyze({}, [g.Insert(rec("t", "a", [("x", Int(1))]))])  # score 2 tenths
        ts = g.detect(rep, {}, rep.after, scope_declared=True, scope=lambda r: True,
                      rate_history=[(9000, 20000)], now_ms=10000)
        self.assertEqual(sev_of(ts, "A14"), "high")

    def test_a14_rate_boundary(self):
        rep = g.analyze({}, [g.Insert(rec("t", "a", [("x", Int(1))]))])
        ts = g.detect(rep, {}, rep.after, scope_declared=True, scope=lambda r: True,
                      rate_history=[(9000, 19998)], now_ms=10000)
        self.assertNotIn("rate", reasons_of(ts))  # 恰好 2000 不觸發

    def test_a15_cumulative_drift_scenario_17(self):
        # 組 100 條，第一個 PR 刪 2（prior=2），第二個 PR 再刪 2 → 累積 4% > 3% → low
        base = state(*[rec("t", "r%03d" % i, [("x", Int(i))]) for i in range(98)])
        ops = [g.Delete("t", "r000", "stale-entry"), g.Delete("t", "r001", "stale-entry")]
        _, ts = analyze_detect(base, ops, detect_kw={"drift": {"t": (100, 2)}})
        self.assertEqual(sev_of(ts, "A15"), "low")

    def test_a15_drift_high_over_10pct(self):
        base = state(*[rec("t", "r%03d" % i, [("x", Int(i))]) for i in range(90)])
        ops = [g.Delete("t", "r%03d" % i, "stale-entry") for i in range(2)]
        _, ts = analyze_detect(base, ops, detect_kw={"drift": {"t": (100, 9)}})
        self.assertEqual(sev_of(ts, "A15"), "high")  # 11%

    def test_a15_drift_3pct_not_triggered(self):
        base = state(*[rec("t", "r%03d" % i, [("x", Int(i))]) for i in range(98)])
        ops = [g.Delete("t", "r000", "stale-entry"), g.Delete("t", "r001", "stale-entry")]
        _, ts = analyze_detect(base, ops, detect_kw={"drift": {"t": (100, 1)}})
        self.assertNotIn("cumulative-drift", reasons_of(ts))  # 恰好 3%

    def test_a15_small_group_exempt(self):
        base = state(*[rec("t", "r%d" % i, [("x", Int(i))]) for i in range(15)])
        ops = [g.Delete("t", "r%d" % i, "stale-entry") for i in range(5)]
        _, ts = analyze_detect(base, ops, detect_kw={"drift": {"t": (19, 0)}})
        self.assertNotIn("A15", dets(ts))


# ---------------------------------------------------------------------------
# 判定（11A.5 / 11A.8A / 11A.14）
# ---------------------------------------------------------------------------
class TestJudge(unittest.TestCase):
    def test_allow_when_no_triggers(self):
        self.assertEqual(g.judge([]), g.Verdict("allow", None, ()))

    def test_highest_severity_wins(self):
        v = g.judge([g.Trigger("A1", "blast-radius", "low"),
                     g.Trigger("A7", "trust-loss", "high")])
        self.assertEqual(v.kind, "needs-confirmation")
        self.assertEqual(v.severity, "high")
        self.assertEqual(v.reasons, ("blast-radius", "trust-loss"))

    def test_reject_cannot_be_confirmed(self):
        v = g.judge([g.Trigger("A4", "mojibake", "reject"),
                     g.Trigger("A1", "blast-radius", "low")])
        self.assertEqual(v.kind, "reject")

    def test_revert_downgrades_reject_to_high(self):
        v = g.judge([g.Trigger("A1", "blast-radius", "reject")],
                    revert_class=True, revert_semantics_ok=True)
        self.assertEqual(v.kind, "needs-confirmation")
        self.assertEqual(v.severity, "high")

    def test_revert_downgrades_critical_to_high(self):
        v = g.judge([g.Trigger("A10", "rule-loosened", "critical")],
                    revert_class=True, revert_semantics_ok=True)
        self.assertEqual(v.severity, "high")

    def test_revert_canary_stays_critical(self):
        v = g.judge([g.Trigger("A9", "canary", "critical"),
                     g.Trigger("A1", "blast-radius", "reject")],
                    revert_class=True, revert_semantics_ok=True)
        self.assertEqual(v.severity, "critical")

    def test_revert_semantics_fail_uses_normal_rules(self):
        v = g.judge([g.Trigger("A1", "blast-radius", "reject")],
                    revert_class=True, revert_semantics_ok=False)
        self.assertEqual(v.kind, "reject")

    def test_grant_within_suppresses_covered(self):
        v = g.judge([g.Trigger("A1", "blast-radius", "high"),
                     g.Trigger("A5", "duplication", "low")], grant_status="within")
        self.assertEqual(v.kind, "allow")

    def test_grant_within_keeps_quality_detectors(self):
        v = g.judge([g.Trigger("A4", "mojibake", "reject"),
                     g.Trigger("A1", "blast-radius", "high")], grant_status="within")
        self.assertEqual(v.kind, "reject")

    def test_grant_exceeded_rejects(self):
        v = g.judge([], grant_status="exceeded")
        self.assertEqual(v.kind, "reject")
        self.assertIn("grant-exceeded", v.reasons)

    def test_grant_expired_rejects(self):
        v = g.judge([], grant_status="expired")
        self.assertEqual(v.kind, "reject")
        self.assertIn("grant-expired", v.reasons)


# ---------------------------------------------------------------------------
# 4. 確認證詞（11A.3 / 11A.6）
# ---------------------------------------------------------------------------
class TestConfirmation(unittest.TestCase):
    def setUp(self):
        self.digest = sha256(b"digest")
        self.numbers = {
            "groups": {"t": {"inserted": 1, "removed": 1, "changed": 1}},
            "loss_weight": 2, "records_dropped": 1, "audits_invalidated": 2,
            "export_delta_bytes": 100,
        }
        self.bounds = {
            "groups": {"t": {"inserted": 1, "removed": 1, "changed": 1}},
            "loss_weight": 2, "records_dropped": 1, "audits_invalidated": 2,
            "export_delta_bytes": 100,
        }
        self.claim = {
            "change_digest": self.digest.hex(),
            "reasons_acked": ["blast-radius"],
            "max_severity": "low",
            "impact_bounds_seen": self.bounds,
            "report_hash_seen": sha256(b"report").hex(),
        }
        self.triggers = [g.Trigger("A1", "blast-radius", "low")]

    def failures(self, claim=None, triggers=None, numbers=None, **kw):
        return g.confirmation_failures(
            claim if claim is not None else self.claim,
            change_digest=self.digest,
            triggers=self.triggers if triggers is None else triggers,
            numbers=self.numbers if numbers is None else numbers, **kw)

    def test_valid(self):
        self.assertEqual(self.failures(), [])
        self.assertTrue(g.confirmation_valid(self.claim, change_digest=self.digest,
                                             triggers=self.triggers, numbers=self.numbers))

    def test_digest_mismatch(self):
        claim = dict(self.claim, change_digest=sha256(b"other").hex())
        self.assertIn("change-digest-mismatch", self.failures(claim=claim))

    def test_reason_missing(self):
        claim = dict(self.claim, reasons_acked=[])
        self.assertIn("reason-not-acked:blast-radius", self.failures(claim=claim))

    def test_extra_acked_reasons_ok(self):
        claim = dict(self.claim, reasons_acked=["blast-radius", "canary"])
        self.assertEqual(self.failures(claim=claim), [])

    def test_severity_equal_ok(self):
        self.assertEqual(self.failures(), [])  # low == low

    def test_severity_exceeded(self):
        ts = [g.Trigger("A7", "trust-loss", "high")]
        self.assertIn("severity-exceeds-max", self.failures(triggers=ts))

    def test_reject_not_confirmable(self):
        ts = [g.Trigger("A4", "mojibake", "reject")]
        claim = dict(self.claim, max_severity="critical", reasons_acked=["mojibake"])
        self.assertIn("reject-not-confirmable", self.failures(claim=claim, triggers=ts))

    def test_bounds_equal_ok(self):
        self.assertEqual(self.failures(), [])

    def test_bounds_exceeded(self):
        numbers = json.loads(json.dumps(self.numbers))
        numbers["loss_weight"] = 3
        self.assertIn("bounds:loss_weight", self.failures(numbers=numbers))

    def test_unlisted_group_cap_zero(self):
        numbers = json.loads(json.dumps(self.numbers))
        numbers["groups"]["other"] = {"inserted": 1, "removed": 0, "changed": 0}
        fails = self.failures(numbers=numbers)
        self.assertIn("bounds:groups.other.inserted", fails)

    def test_unlisted_scalar_cap_zero(self):
        bounds = {"groups": self.bounds["groups"]}  # 純量都沒列 → 上限 0
        claim = dict(self.claim, impact_bounds_seen=bounds)
        fails = self.failures(claim=claim)
        self.assertIn("bounds:loss_weight", fails)
        self.assertIn("bounds:export_delta_bytes", fails)

    def test_unrelated_merge_still_valid(self):
        # main 前進但改動、理由、數字都沒變 → 同一份輸入仍有效（不綁基準）
        self.assertEqual(self.failures(), [])
        self.assertEqual(self.failures(), [])

    def test_before_hash_changed_invalidates(self):
        # 別人改了同一條紀錄 → 重算的 digest 不同
        other_digest = sha256(b"changed-before-hash")
        fails = g.confirmation_failures(self.claim, change_digest=other_digest,
                                        triggers=self.triggers, numbers=self.numbers)
        self.assertIn("change-digest-mismatch", fails)

    def test_expiry_strict_less_than(self):
        claim = dict(self.claim, expires_ms=1000)
        self.assertEqual(self.failures(claim=claim, t_ms=999), [])
        self.assertIn("expired", self.failures(claim=claim, t_ms=1000))
        self.assertIn("expired", self.failures(claim=claim, t_ms=1001))

    def test_report_hash_seen_not_a_landing_condition(self):
        # 落地四條件不含 report_hash_seen
        claim = dict(self.claim, report_hash_seen=sha256(b"different").hex())
        self.assertEqual(self.failures(claim=claim), [])


# ---------------------------------------------------------------------------
# 授權憑證
# ---------------------------------------------------------------------------
class TestGrant(unittest.TestCase):
    def make_grant(self, **kw):
        args = dict(actor="ai", scope="region=gb", tables=["t"],
                    limits={"insert": 50, "modify": 200, "delete": 5},
                    max_level_touched=2, max_loss_weight=50, expires_ms=1000,
                    instruction_ref="b-1", instruction_hash=sha256(b"i"),
                    issued_by="owner")
        args.update(kw)
        return g.Grant(**args)

    def test_within(self):
        status, detail = g.grant_check(self.make_grant(),
                                       usage={"insert": 40, "modify": 184, "delete": 3},
                                       t_ms=999, level_touched=2, loss_weight=50)
        self.assertEqual(status, "within")

    def test_limit_exceeded(self):
        status, detail = g.grant_check(self.make_grant(),
                                       usage={"insert": 51, "modify": 0, "delete": 0},
                                       t_ms=0, level_touched=0, loss_weight=0)
        self.assertEqual(status, "exceeded")
        self.assertIn("limits.insert", detail)

    def test_expiry_strict(self):
        gr = self.make_grant()
        usage = {"insert": 0, "modify": 0, "delete": 0}
        self.assertEqual(g.grant_check(gr, usage=usage, t_ms=999, level_touched=0,
                                       loss_weight=0)[0], "within")
        self.assertEqual(g.grant_check(gr, usage=usage, t_ms=1000, level_touched=0,
                                       loss_weight=0)[0], "expired")

    def test_out_of_scope(self):
        status, _ = g.grant_check(self.make_grant(),
                                  usage={"insert": 0, "modify": 0, "delete": 0},
                                  t_ms=0, level_touched=0, loss_weight=0, scope_ok=False)
        self.assertEqual(status, "out-of-scope")

    def test_level_and_loss_exceeded(self):
        status, detail = g.grant_check(self.make_grant(),
                                       usage={"insert": 0, "modify": 0, "delete": 0},
                                       t_ms=0, level_touched=3, loss_weight=51)
        self.assertEqual(status, "exceeded")
        self.assertIn("max_level_touched", detail)
        self.assertIn("max_loss_weight", detail)

    def test_expires_ms_must_be_positive(self):
        with self.assertRaises(g.GuardError):
            self.make_grant(expires_ms=0)


# ---------------------------------------------------------------------------
# 黃金向量與序列化
# ---------------------------------------------------------------------------
class TestVectors(unittest.TestCase):
    def test_vectors_file_matches_build(self):
        with open(os.path.join(HERE, "guard_vectors.json"), encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(on_disk, g.build_vectors())

    def test_vectors_deterministic(self):
        self.assertEqual(g.vectors_json_text(), g.vectors_json_text())

    def test_state_json_roundtrip(self):
        base = state(rec("t", "a", [("x", Int(1)), ("body", body("hello"))]),
                     rec("t", "b", [("xs", List([Int(1), Str("s")]))], nonce=N1))
        back = g.state_from_json(g.state_to_json(base))
        self.assertEqual(g.state_to_json(back), g.state_to_json(base))
        for k in base:
            self.assertEqual(record_hash(back[k]), record_hash(base[k]))

    def test_ops_json_roundtrip(self):
        ops = [g.Insert(rec("t", "a", [("x", Int(1))])),
               g.Patch("t", "a", set=[("x", Int(2))], unset=["y"]),
               g.Replace("t", "a", rec("t", "a", [("x", Int(3))], nonce=N1), "why"),
               g.Delete("t", "a", "stale-entry")]
        back = [g.op_from_json(g.op_to_json(o)) for o in ops]
        self.assertEqual([g.op_to_json(o) for o in back], [g.op_to_json(o) for o in ops])

    def test_value_json_roundtrip_all_types(self):
        vals = [NULL, Bool(True), Bool(False), Int(-5), Num("1.0"), Str("s"),
                Bytes(b"\x00\xff"), Ref("r"), List([Int(1)]), Map([("k", Str("v"))])]
        for v in vals:
            self.assertEqual(g.value_to_json(g.value_from_json(g.value_to_json(v))),
                             g.value_to_json(v))


if __name__ == "__main__":
    unittest.main()