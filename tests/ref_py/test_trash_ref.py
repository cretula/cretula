"""test_trash_ref.py -- trash_ref.py 的 unittest（>= 40 項，含邊界與錯誤）。

對照回收站與抹除驗證要求與錯誤表。只使用標準函式庫。
執行：python -m unittest test_trash_ref -v
"""

from __future__ import annotations

import json
import os
import unittest

import cretula_ref as vr
import trash_ref as tr

HERE = os.path.dirname(os.path.abspath(__file__))


def make_store(guard=None, **kw):
    kw.setdefault("nonce_source", tr.DeterministicNonce(b"test-seed"))
    t = [1_000_000]

    def clock():
        return t[0]

    kw.setdefault("clock", clock)
    s = tr.Store(guard=guard, **kw)
    s._test_clock = t
    return s


def small_guard(**kw):
    base = dict(max_file_bytes=100_000, warn_file_bytes=50_000,
                reserve_ratio=0.1, emergency_bytes=1000)
    base.update(kw)
    return tr.Guard(**base)


def phone_fields(phone="0900-000-000", name="Ann"):
    return [("name", vr.Str(name)), ("phone", vr.Str(phone))]


class Base(unittest.TestCase):
    def setUp(self):
        self.s = make_store()
        self.alice = self.s.open_session("alice")
        self.bob = self.s.open_session("bob")

    def put_c1(self, phone="0900-000-000", name="Ann", by=None):
        return self.s.put("contacts", "c1", phone_fields(phone, name),
                          by or self.alice)

    def delete_c1(self, by=None, reason=None):
        return self.s.delete("contacts", "c1", by or self.alice, reason=reason)

    def undelete_c1(self, by=None, version=None):
        r = self.s.preview_undelete("contacts", "c1", version)
        c = self.s.undelete_apply("contacts", "c1", version, by=by or self.bob,
                                  expected_base=r.baseline_seq,
                                  report_hash=r.report_hash)
        return r, c


# ---------------------------------------------------------------------------
# 原因代碼
# ---------------------------------------------------------------------------
class TestReasonCodes(Base):
    def test_valid_codes(self):
        for code in ("privacy", "wrong-entry", "a", "a-b-c", "x" * 32):
            self.assertTrue(tr.valid_reason_code(code), code)

    def test_invalid_codes(self):
        bad = ["", "Privacy", "privacy-", "-privacy", "pri--vacy", "phone-123",
               "123", "x" * 33, "a b", "a-", None, "隱私"]
        for code in bad:
            self.assertFalse(tr.valid_reason_code(code), repr(code))

    def test_delete_rejects_bad_reason(self):
        self.put_c1()
        with self.assertRaises(tr.Invalid):
            self.s.delete("contacts", "c1", self.alice, reason="phone-123")
        # 拒絕後什麼都沒寫
        self.assertIn("c1", self.s.state["contacts"])
        self.assertEqual(len(self.s.tombstones), 0)


# ---------------------------------------------------------------------------
# 值／大小限制
# ---------------------------------------------------------------------------
class TestLimits(Base):
    def test_id_too_long(self):
        with self.assertRaises(vr.LimitError):
            self.s.put("contacts", "x" * 513, phone_fields(), self.alice)

    def test_id_boundary_512_ok(self):
        self.s.put("contacts", "x" * 512, phone_fields(), self.alice)
        self.assertIn("x" * 512, self.s.state["contacts"])

    def test_string_too_long(self):
        with self.assertRaises(vr.LimitError):
            self.s.put("contacts", "c1",
                       [("s", vr.Str("x" * (4 * 1024 * 1024 + 1)))], self.alice)

    def test_depth_too_deep(self):
        v = vr.NULL
        for _ in range(65):
            v = vr.List([v])
        with self.assertRaises(vr.LimitError):
            self.s.put("contacts", "c1", [("deep", v)], self.alice)

    def test_record_too_big(self):
        with self.assertRaises(vr.LimitError):
            self.s.put("contacts", "c1",
                       [("b", vr.Bytes(b"x" * (16 * 1024 * 1024 + 1)))], self.alice)

    def test_masked_size_rejected_at_admission(self):
        # 3 萬個 Null 欄位：遮蔽版（名稱＋32B）超過 1 MiB -> 准入時拒收。
        fields = [("f%d" % i, vr.NULL) for i in range(30_000)]
        with self.assertRaises(vr.LimitError):
            self.s.put("contacts", "c1", fields, self.alice)

    def test_table_name_rules(self):
        for name in ("", "x" * 129, "a\x00b"):
            with self.assertRaises(tr.Invalid):
                self.s.put(name, "c1", phone_fields(), self.alice)

    def test_field_name_nul_rejected(self):
        with self.assertRaises(tr.Invalid):
            self.s.put("contacts", "c1", [("a\x00b", vr.NULL)], self.alice)


# ---------------------------------------------------------------------------
# 刪除標記與墓碑
# ---------------------------------------------------------------------------
class TestDeletion(Base):
    def test_delete_marks_and_removes(self):
        self.put_c1()
        h = self.s.state["contacts"]["c1"]
        c = self.delete_c1()
        self.assertNotIn("contacts", self.s.state)
        self.assertEqual(c["op"], "delete")
        ts = self.s.tombstones[tr.tombstone_key("contacts", "c1")]
        self.assertEqual(ts.version_hash, h)
        self.assertEqual(ts.seq, c["seq"])
        self.assertEqual(ts.session, self.alice)

    def test_delete_keeps_version_object(self):
        self.put_c1()
        h = self.s.state["contacts"]["c1"]
        data = self.s.pool[h]["data"]
        self.delete_c1()
        self.assertEqual(self.s.pool[h]["data"], data)  # 本體不動
        self.assertEqual(self.s.pool[h]["repr"], "full")

    def test_delete_not_found(self):
        with self.assertRaises(tr.NotFound):
            self.s.delete("contacts", "nope", self.alice)

    def test_tombstone_value_is_80_bytes(self):
        self.put_c1()
        self.delete_c1()
        ts = next(iter(self.s.tombstones.values()))
        v = ts.encode_value()
        self.assertEqual(len(v), 80)
        self.assertEqual(int.from_bytes(v[0:8], "big"), ts.seq)
        self.assertEqual(int.from_bytes(v[8:16], "big"), ts.time_ms)
        self.assertEqual(v[16:48], ts.version_hash)
        self.assertEqual(v[48:80], ts.session)

    def test_tombstone_key_separator(self):
        self.assertEqual(tr.tombstone_key("t", "i"), b"t\x00i")

    def test_reinsert_removes_tombstone_same_transaction(self):
        self.put_c1()
        self.delete_c1()
        self.assertEqual(len(self.s.tombstones), 1)
        self.put_c1(phone="0900-000-001")
        self.assertEqual(len(self.s.tombstones), 0)

    def test_tombstone_is_derived_rebuildable(self):
        self.put_c1()
        self.s.put("contacts", "c2", phone_fields(name="Bob"), self.alice)
        self.delete_c1()
        self.s.delete("contacts", "c2", self.bob)
        before = dict(self.s.tombstones)
        self.s.tombstones = {}          # 模擬 .vidx 遺失
        rebuilt = self.s.rebuild_derived()
        self.assertEqual(rebuilt, before)

    def test_reason_lives_in_session_header_not_tombstone(self):
        self.put_c1()
        self.delete_c1(reason="wrong-entry")
        ts = next(iter(self.s.tombstones.values()))
        self.assertNotIn(b"wrong-entry", ts.encode_value())
        self.assertEqual(self.s.sessions[self.alice].deletes[("contacts", "c1")],
                         "wrong-entry")

    def test_delete_after_reinsert_new_nonces(self):
        self.put_c1()
        old = self.s.read("contacts", "c1")
        self.delete_c1()
        self.put_c1()                    # 刪除後重建：全部新 nonce
        new = self.s.read("contacts", "c1")
        self.assertNotEqual(old.hash(), new.hash())
        for fo, fn in zip(old.fields, new.fields):
            self.assertNotEqual(fo.nonce, fn.nonce)

    def test_nonce_reuse_on_same_ce(self):
        self.put_c1()
        v1 = self.s.read("contacts", "c1")
        self.put_c1()                    # 同值 -> 同 nonce -> 同雜湊
        v2 = self.s.read("contacts", "c1")
        self.assertEqual(v1.hash(), v2.hash())
        self.put_c1(name="Anne")         # 只改 name：phone nonce 沿用
        v3 = self.s.read("contacts", "c1")
        p1 = {f.name: f.nonce for f in v1.fields}
        p3 = {f.name: f.nonce for f in v3.fields}
        self.assertEqual(p1["phone"], p3["phone"])
        self.assertNotEqual(p1["name"], p3["name"])

    def test_origin_immutable_and_meta(self):
        self.put_c1()
        self.s.put("contacts", "c1", phone_fields(name="Ann2"), self.bob)
        rec = self.s.read("contacts", "c1")
        origin = [f.value.text for f in rec.fields if f.name == "_origin"][0]
        self.assertEqual(origin, vr.short_display(self.alice))
        ch = rec.content_hash(tr.is_content_field)
        self.assertNotIn("_origin", [f.name for f in rec.fields
                                     if tr.is_content_field(f.name)])
        self.assertEqual(len(ch), 32)


# ---------------------------------------------------------------------------
# 回收站
# ---------------------------------------------------------------------------
class TestTrash(Base):
    def test_trash_lists_rows(self):
        self.put_c1()
        self.delete_c1(reason="wrong-entry")
        rows = self.s.trash()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].table, "contacts")
        self.assertEqual(rows[0].id, "c1")
        self.assertIsNone(rows[0].reason)   # 預設 NoReasons

    def test_trash_with_session_reasons(self):
        self.put_c1()
        self.delete_c1(reason="wrong-entry")
        rows = self.s.trash_with(self.s.session_reasons)
        self.assertEqual(rows[0].reason, "wrong-entry")

    def test_trash_filter(self):
        self.put_c1()
        self.s.put("notes", "n1", [("t", vr.Str("x"))], self.alice)
        self.delete_c1()
        self.s.delete("notes", "n1", self.bob)
        self.assertEqual(len(self.s.trash()), 2)
        self.assertEqual(len(self.s.trash({"table": "contacts"})), 1)
        self.assertEqual(len(self.s.trash({"session": self.bob})), 1)
        self.assertEqual(len(self.s.trash({"since_ms": 10 ** 12})), 0)

    def test_trash_empty_after_undelete(self):
        self.put_c1()
        self.delete_c1()
        self.undelete_c1()
        self.assertEqual(self.s.trash(), [])

    def test_trash_many_rows_sorted(self):
        for i in range(300):
            self.s.put("contacts", "id%03d" % i, phone_fields(), self.alice)
        for i in range(300):
            self.s.delete("contacts", "id%03d" % i, self.alice)
        rows = self.s.trash()
        self.assertEqual(len(rows), 300)
        self.assertEqual([r.seq for r in rows], sorted(r.seq for r in rows))


# ---------------------------------------------------------------------------
# undelete
# ---------------------------------------------------------------------------
class TestUndelete(Base):
    def test_preview_default_last_version(self):
        self.put_c1()
        self.put_c1(phone="0900-000-002")
        last = self.s.state["contacts"]["c1"]
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        self.assertEqual(r.version_hash, last)
        self.assertEqual(r.baseline_seq, r.deleted_seq - 1)

    def test_preview_specific_historical_version(self):
        self.put_c1()
        v1 = self.s.state["contacts"]["c1"]
        self.put_c1(phone="0900-000-002")
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1", v1)
        self.assertEqual(r.version_hash, v1)

    def test_preview_version_not_found(self):
        self.put_c1()
        self.delete_c1()
        with self.assertRaises(tr.NotFound):
            self.s.preview_undelete("contacts", "c1", b"\x11" * 32)

    def test_preview_record_present_invalid(self):
        self.put_c1()
        with self.assertRaises(tr.Invalid):
            self.s.preview_undelete("contacts", "c1")

    def test_preview_never_existed_not_found(self):
        with self.assertRaises(tr.NotFound):
            self.s.preview_undelete("contacts", "ghost")

    def test_apply_byte_identical(self):
        self.put_c1()
        before = self.s.read("contacts", "c1")
        data = before.encode()
        self.delete_c1()
        self.undelete_c1()
        after = self.s.read("contacts", "c1")
        self.assertEqual(after.encode(), data)          # 逐位元組相同
        self.assertEqual(after.hash(), before.hash())
        self.assertEqual([f.nonce for f in after.fields],
                         [f.nonce for f in before.fields])
        self.assertEqual(after.content_hash(tr.is_content_field),
                         before.content_hash(tr.is_content_field))

    def test_apply_removes_tombstone_and_selfchecks(self):
        self.put_c1()
        self.delete_c1()
        r, c = self.undelete_c1()
        self.assertEqual(len(self.s.tombstones), 0)
        self.assertEqual(self.s.state["contacts"]["c1"], r.version_hash)
        self.assertEqual(c["op"], "undelete_apply")
        self.assertEqual(c["session"], self.bob)

    def test_apply_predicted_db_root_matches(self):
        self.put_c1()
        self.delete_c1()
        r, c = self.undelete_c1()
        self.assertEqual(r.predicted_db_root, c["db_root"])

    def test_apply_attribution_to_by_and_revert(self):
        self.put_c1()
        self.delete_c1()
        self.undelete_c1(by=self.bob)
        self.assertEqual(self.s.attrib[("contacts", "c1")][1], self.bob)
        self.s.revert_session(self.bob)     # 撤銷 by -> 紀錄再消失
        self.assertNotIn("c1", self.s.state.get("contacts", {}))
        self.assertEqual(len(self.s.tombstones), 1)

    def test_revert_original_writer_does_not_remove_restore(self):
        self.put_c1()
        self.delete_c1()
        self.undelete_c1(by=self.bob)
        self.s.revert_session(self.alice)   # 原寫入者被撤銷，不影響 bob 的找回
        self.assertIn("c1", self.s.state["contacts"])

    def test_apply_stale_wrong_base(self):
        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        with self.assertRaises(tr.Stale):
            self.s.undelete_apply("contacts", "c1", by=self.bob,
                                  expected_base=r.baseline_seq + 1,
                                  report_hash=r.report_hash)

    def test_apply_tighten_turns_stale_into_invalid(self):
        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        with self.assertRaises(tr.Invalid):
            self.s.undelete_apply("contacts", "c1", by=self.bob,
                                  expected_base=r.baseline_seq + 1,
                                  report_hash=r.report_hash, tighten=True)

    def test_apply_stale_after_redelete(self):
        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        self.undelete_c1(by=self.bob)
        self.s.delete("contacts", "c1", self.alice)   # 报告内容已变
        with self.assertRaises(tr.Stale):
            self.s.undelete_apply("contacts", "c1", by=self.bob,
                                  expected_base=r.baseline_seq,
                                  report_hash=r.report_hash)

    def test_guard_rejection_writes_nothing(self):
        class Deny:
            def judge(self, view, report, confirmations):
                return False

        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        seq = self.s.head["seq"]
        with self.assertRaises(tr.GuardRejected):
            self.s.undelete_apply("contacts", "c1", by=self.bob,
                                  expected_base=r.baseline_seq,
                                  report_hash=r.report_hash, guard=Deny())
        self.assertEqual(self.s.head["seq"], seq)
        self.assertEqual(len(self.s.tombstones), 1)
        self.assertEqual(self.s.reserve_used, 0)

    def test_session_header_required(self):
        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        with self.assertRaises(tr.SessionNotFound):
            self.s.undelete_apply("contacts", "c1", by=b"\x99" * 32,
                                  expected_base=r.baseline_seq,
                                  report_hash=r.report_hash)

    def test_remedy_charges_reserve(self):
        self.put_c1()
        self.delete_c1()
        r, c = self.undelete_c1()
        self.assertEqual(self.s.reserve_used, r.space_budget)
        self.assertGreater(r.space_budget, r.change_size - 1)

    def test_report_hash_binds_content_not_base_or_budget(self):
        self.put_c1()
        self.delete_c1()
        r = self.s.preview_undelete("contacts", "c1")
        r2 = tr.ImpactReport(r.table, r.id, r.version_hash, r.deleted_seq,
                             r.deleted_time_ms, r.deleted_session,
                             r.baseline_seq + 5, r.predicted_db_root,
                             r.change_size + 999, r.space_budget + 999, tr.ZERO32)
        self.assertEqual(r2.compute_report_hash(), r.report_hash)

    def test_preview_full_reserve_insufficient(self):
        s = make_store(small_guard(reserve_ratio=0.001, emergency_bytes=0))
        sid = s.open_session("a")
        s.put("contacts", "c1", phone_fields(), sid)
        s.delete("contacts", "c1", sid)
        with self.assertRaises(tr.Full) as cm:
            s.preview_undelete("contacts", "c1")
        self.assertEqual(cm.exception.cause.kind, "ReserveInsufficient")
        self.assertGreater(cm.exception.cause.need, cm.exception.cause.have)

    def test_preview_full_reserve_exhausted(self):
        s = make_store(small_guard(reserve_ratio=0.001, emergency_bytes=100))
        sid = s.open_session("a")
        s.put("contacts", "c1", phone_fields(), sid)
        s.delete("contacts", "c1", sid)
        with self.assertRaises(tr.Full) as cm:
            s.preview_undelete("contacts", "c1")
        self.assertEqual(cm.exception.cause.kind, "ReserveExhausted")

    def test_consecutive_remedies_until_exhausted(self):
        s = make_store(small_guard(reserve_ratio=0.01, emergency_bytes=1000))
        sid = s.open_session("a")
        s.put("contacts", "c1", phone_fields(), sid)
        s.delete("contacts", "c1", sid)
        kinds = []
        for _ in range(50):
            try:
                r = s.preview_undelete("contacts", "c1")
                s.undelete_apply("contacts", "c1", by=sid,
                                 expected_base=r.baseline_seq,
                                 report_hash=r.report_hash)
                s.delete("contacts", "c1", sid)
            except tr.Full as e:
                kinds.append(e.cause.kind)
                break
        self.assertTrue(kinds and kinds[0] in ("ReserveInsufficient", "ReserveExhausted"))


# ---------------------------------------------------------------------------
# _guard、時間、Full
# ---------------------------------------------------------------------------
class TestGuardAndFull(Base):
    def test_keep_since_shorter_than_min_age_rejected(self):
        msg = "the pruning floor is min_age; a shorter keep_since has no effect"
        with self.assertRaises(tr.Invalid) as cm:
            tr.Guard(retention=tr.Retention(keep_since_ms=1000)).validate()
        self.assertEqual(str(cm.exception), msg)
        with self.assertRaises(tr.Invalid) as cm2:
            self.s.update_guard({"retention": {"keep_since_ms": 1000}},
                                owner_confirmed=True)
        self.assertEqual(str(cm2.exception), msg)

    def test_keep_since_ge_min_age_ok(self):
        g = tr.Guard(retention=tr.Retention(keep_since_ms=30 * tr.DAY_MS))
        g.validate()

    def test_open_options_stricter_only(self):
        with self.assertRaises(tr.Invalid):
            make_store(open_options={"min_age_days": 10})
        with self.assertRaises(tr.Invalid):
            make_store(open_options={"reserve_ratio": 0.05})
        with self.assertRaises(tr.Invalid):
            make_store(open_options={"max_file_bytes": 8 * tr.GIB})
        s = make_store(open_options={"min_age_days": 60, "min_bytes": 512 * tr.MIB})
        self.assertEqual(s.guard.min_age_days, 60)

    def test_open_with_min_age_zero_impossible(self):
        with self.assertRaises(tr.Invalid):
            make_store(open_options={"min_age_days": 0})

    def test_guard_change_classes(self):
        old = tr.Guard()
        new = tr.Guard(min_age_days=10, min_bytes=128 * tr.MIB,
                       reserve_ratio=0.05, max_file_bytes=8 * tr.GIB)
        cl = tr.classify_guard_change(old, new)
        self.assertEqual(cl["min_age_days"], "critical")
        self.assertEqual(cl["min_bytes"], "critical")
        self.assertEqual(cl["reserve_ratio"], "critical")
        self.assertEqual(cl["max_file_bytes"], "low")
        cl2 = tr.classify_guard_change(old, tr.Guard(min_age_days=60))
        self.assertEqual(cl2["min_age_days"], "high")

    def test_update_guard_requires_owner_for_critical(self):
        with self.assertRaises(tr.NotAuthorized):
            self.s.update_guard({"min_age_days": 10})
        cl = self.s.update_guard({"min_age_days": 10}, owner_confirmed=True)
        self.assertEqual(cl["min_age_days"], "critical")
        self.assertEqual(self.s.guard.min_age_days, 10)

    def test_update_guard_low_no_confirm(self):
        cl = self.s.update_guard({"max_file_bytes": 8 * tr.GIB})
        self.assertEqual(cl, {"max_file_bytes": "low"})
        self.assertEqual(self.s.guard.max_file_bytes, 8 * tr.GIB)
        cl = self.s.update_guard({"warn_file_bytes": 3 * tr.GIB})
        self.assertEqual(cl, {"warn_file_bytes": "low"})

    def test_update_guard_lower_max_requires_owner(self):
        changes = {"max_file_bytes": 3 * tr.GIB, "warn_file_bytes": tr.GIB}
        with self.assertRaises(tr.NotAuthorized):
            self.s.update_guard(changes)
        self.assertEqual(self.s.guard.max_file_bytes, tr.DEFAULT_MAX_FILE_BYTES)
        cl = self.s.update_guard(changes, owner_confirmed=True)
        self.assertEqual(cl, {"max_file_bytes": "high", "warn_file_bytes": "low"})

    def test_guard_critical_limits_changes_with_lower_max(self):
        old = tr.Guard()
        for field, value in (("reserve_ratio", 0.05),
                             ("emergency_bytes", old.emergency_bytes // 2),
                             ("emergency_bytes", old.emergency_bytes * 2)):
            with self.subTest(field=field, value=value):
                changes = {"max_file_bytes": 3 * tr.GIB, field: value}
                cl = tr.classify_guard_change(old, tr.Guard(**changes))
                self.assertEqual(cl, {"max_file_bytes": "high", field: "critical"})

    def test_commit_time_monotonic(self):
        self.put_c1()
        t1 = self.s.head["time_ms"]
        c = self.s.put("contacts", "c2", phone_fields(), self.alice, now_ms=1)
        self.assertEqual(c["time_ms"], t1 + 1)      # 倒退不縮短
        c2 = self.s.put("contacts", "c3", phone_fields(), self.alice,
                        now_ms=t1 + 10_000)
        self.assertEqual(c2["time_ms"], t1 + 10_000)  # 前跳照系統時間

    def test_normal_write_full_growth(self):
        s = make_store(tr.Guard(max_file_bytes=3000, warn_file_bytes=2000,
                                reserve_ratio=0.1, emergency_bytes=100))
        sid = s.open_session("a")
        full = None
        for i in range(50):
            try:
                s.put("contacts", "id%d" % i, phone_fields(), sid)
            except tr.Full as e:
                full = e
                break
        self.assertIsNotNone(full)
        self.assertEqual(full.cause.kind, "Growth")
        self.assertEqual(full.limit, 3000)
        self.assertLessEqual(s.file_bytes, 3000)

    def test_full_never_shrinks_window_or_deletes(self):
        s = make_store(tr.Guard(max_file_bytes=3000, warn_file_bytes=2000,
                                reserve_ratio=0.1, emergency_bytes=100))
        sid = s.open_session("a")
        s.put("contacts", "c1", phone_fields(), sid)
        s.delete("contacts", "c1", sid)
        guard_before = (s.guard.min_age_days, s.guard.min_bytes)
        tomb_before = dict(s.tombstones)
        for i in range(50):
            try:
                s.put("contacts", "x%d" % i, phone_fields(), sid)
            except tr.Full:
                break
        self.assertEqual((s.guard.min_age_days, s.guard.min_bytes), guard_before)
        self.assertEqual(s.tombstones, tomb_before)

    def test_emergency_slice_suspend_freeze_only(self):
        s = make_store(tr.Guard(emergency_bytes=128 * 1024))
        sid = s.open_session("a")
        s.suspend(sid)
        s.freeze(sid)
        self.assertEqual(s.emergency_used, 2 * tr.SUSPEND_FREEZE_WORST)
        with self.assertRaises(tr.Full) as cm:
            s.suspend(sid)
        self.assertEqual(cm.exception.cause.kind, "ReserveExhausted")
        # 一般補救（undelete）不能動用急停額度：可用量為 0 但急停還有剩。
        s2 = make_store(small_guard(reserve_ratio=0.001, emergency_bytes=100))
        sid2 = s2.open_session("a")
        s2.put("contacts", "c1", phone_fields(), sid2)
        s2.delete("contacts", "c1", sid2)
        self.assertEqual(s2.guard.remedy_available(0), 0)
        with self.assertRaises(tr.Full) as cm2:
            s2.preview_undelete("contacts", "c1")
        self.assertEqual(cm2.exception.cause.kind, "ReserveExhausted")

    def test_emergency_holds_256_suspends(self):
        s = make_store()   # 預設 16 MiB
        sid = s.open_session("a")
        for _ in range(256):
            s.suspend(sid)
        with self.assertRaises(tr.Full):
            s.suspend(sid)

    def test_write_class_by_entry_only(self):
        self.assertEqual(tr.write_class("undelete_apply"), tr.REMEDY)
        self.assertEqual(tr.write_class("purge"), tr.REMEDY)
        self.assertEqual(tr.write_class("compact"), tr.REMEDY)
        self.assertEqual(tr.write_class("put"), tr.NORMAL)
        self.assertEqual(tr.write_class("propose_emit"), tr.NORMAL)

    def test_compact_drops_unreferenced(self):
        self.put_c1()
        orphan = self.s.inject_orphan_object(b"x" * 10_000)
        self.assertGreater(self.s.composition()["unreferenced_bytes"], 0)
        gen = self.s.generation
        c = self.s.compact()
        self.assertNotIn(orphan, self.s.pool)
        self.assertEqual(self.s.generation, gen + 1)
        self.assertGreater(c["freed_bytes"], 0)
        self.assertIn("c1", self.s.state["contacts"])  # 可達的不動


# ---------------------------------------------------------------------------
# 最舊先回收：佇列、視窗、配頁、頁面帳
# ---------------------------------------------------------------------------
class TestRecycler(unittest.TestCase):
    def setUp(self):
        self.g = tr.Guard(min_age_days=30, min_bytes=8192)
        self.r = tr.Recycler(self.g)

    def _fill(self, n):
        self.r.reachable.update(range(n))
        self.r.high_water = n

    def test_allocation_order_carry_replaced_pruned_grow(self):
        g = tr.Guard(min_age_days=0, min_bytes=0)
        r = tr.Recycler(g)
        r.reachable.update(range(201))
        r.high_water = 201
        r.pruning_enabled = True
        r.free_replaced(0, 2, txn=1)
        r.free_pruned(50, 2, txn=1, now_ms=0)
        r.carry = [100]
        r.reachable.discard(100)
        r.commit(1)
        got = r.allocate(6, txn=2, now_ms=1000)
        self.assertEqual(got, [100, 0, 1, 50, 51, 201])
        self.assertEqual(r.high_water, 202)

    def test_replaced_fifo_equals_free_order(self):
        self._fill(40)
        for start in (10, 20, 30):
            self.r.free_replaced(start, 1, txn=1)
        self.r.commit(1)
        self.assertEqual(self.r.allocate(3, txn=2, now_ms=0), [10, 20, 30])

    def test_freed_this_txn_not_reused(self):
        self._fill(10)
        self.r.free_replaced(0, 2, txn=2)
        self.r.commit(1)              # last committed = 1 < freed_txn 2
        got = self.r.allocate(2, txn=2, now_ms=0)
        self.assertEqual(got, [10, 11])   # 直接往高水位長
        self.assertEqual(len(self.r.replaced), 1)

    def test_readers_block_reuse(self):
        self._fill(10)
        self.r.free_replaced(0, 2, txn=1)
        self.r.commit(1)
        self.r.reader_count = 1
        got = self.r.allocate(2, txn=2, now_ms=500)
        self.assertEqual(got, [10, 11])
        self.assertEqual(self.r.first_lock_fail_ms, 500)
        self.r.reader_count = 0
        got2 = self.r.allocate(2, txn=3, now_ms=600)
        self.assertEqual(got2, [0, 1])

    def test_window_days_half_protects(self):
        self._fill(10)
        self.r.pruning_enabled = True
        self.r.free_pruned(0, 1, txn=1, now_ms=1_000_000)
        self.r.commit(1)
        now = 1_000_000 + 10 * tr.DAY_MS
        self.assertFalse(self.r.reusable_pruned(self.r.pruned[0], now))
        self.assertTrue(self.r.window_protects(self.r.pruned[0], now))
        self.assertEqual(self.r.active_half(now), "days")

    def test_window_bytes_half_protects(self):
        self._fill(10)
        self.r.pruning_enabled = True
        self.r.free_pruned(0, 1, txn=1, now_ms=1_000_000)
        self.r.commit(1)
        now = 1_000_000 + 40 * tr.DAY_MS     # 天數已過
        self.assertFalse(self.r.reusable_pruned(self.r.pruned[0], now))
        self.assertEqual(self.r.active_half(now), "bytes")

    def test_window_or_both_exceeded_reusable(self):
        self._fill(10)
        self.r.pruning_enabled = True
        self.r.free_pruned(0, 1, txn=1, now_ms=1_000_000)
        self.r.free_pruned(1, 1, txn=1, now_ms=1_000_000)
        self.r.free_pruned(2, 1, txn=1, now_ms=1_000_000)
        self.r.commit(1)
        head = self.r.pruned[0]
        self.assertEqual(self.r.bytes_pruned_after(head), 2 * tr.PAGE_BYTES)
        now = 1_000_000 + 40 * tr.DAY_MS
        self.assertTrue(self.r.reusable_pruned(head, now))   # 兩半都超過
        self.assertIsNone(self.r.active_half(now))
        # 只過位元組、天數未到 -> 仍保護（OR）
        self.assertFalse(self.r.reusable_pruned(head, 1_000_000 + 10 * tr.DAY_MS))

    def test_fifo_head_blocked_skips_whole_queue(self):
        g = tr.Guard(min_age_days=30, min_bytes=0)
        r = tr.Recycler(g)
        r.pruning_enabled = True
        r.reachable.update(range(10))
        r.high_water = 10
        # 故意違反 freed_ms 遞增來測「頭擋住就全跳過」的判定逻辑。
        now = 1_000_000 + 40 * tr.DAY_MS
        r.pruned.append(tr.QueueEntry(1, 0, 1, 1, freed_ms=1_000_000 + 35 * tr.DAY_MS))
        r.pruned.append(tr.QueueEntry(2, 1, 1, 1, freed_ms=0))
        r.reachable -= {0, 1}
        r.last_committed_txn = 1
        got = r.allocate(1, txn=2, now_ms=now)
        self.assertEqual(got, [10])     # 頭（新）被保護 -> 後面的也不取
        self.assertEqual(len(r.pruned), 2)

    def test_duplicate_free_fails_same_transaction(self):
        self._fill(10)
        self.r.free_replaced(0, 2, txn=1)
        with self.assertRaises(tr.DuplicateFree):
            self.r.free_replaced(0, 2, txn=1)   # 已在佇列 -> 當次失敗
        with self.assertRaises(tr.DuplicateFree):
            self.r.free_replaced(99, 1, txn=1)  # 不可達（越界）
        self.r.carry = [7]
        self.r.reachable.discard(7)
        with self.assertRaises(tr.DuplicateFree):
            self.r.free_replaced(7, 1, txn=1)   # 已在 carry
        self.r.free_replaced(5, 1, txn=1)       # 可達且未登記 -> 成功
        self.assertEqual(len(self.r.replaced), 2)

    def test_page_accounting_balances_and_detects(self):
        self._fill(10)
        self.r.free_replaced(0, 2, txn=1)
        self.r.verify_accounting()
        self.r.reachable.add(0)          # 重疊：同時在可達與佇列
        with self.assertRaises(tr.AccountingError):
            self.r.verify_accounting()
        self.r.reachable.discard(0)
        self.r.reachable.discard(5)      # 遺漏
        with self.assertRaises(tr.AccountingError):
            self.r.verify_accounting()

    def test_carry_overflow_to_carry_page(self):
        self._fill(60)
        pages = self.r.allocate(50, txn=1, now_ms=0)
        self.r.stash_leftover(pages[:40])
        self.assertIsNotNone(self.r.carry_page)
        self.assertEqual(len(self.r.carry_page_list), 39)
        self.r.verify_accounting()
        got = self.r.allocate(40, txn=2, now_ms=0)
        self.assertEqual(len(got), 40)
        self.assertIsNone(self.r.carry_page)
        self.assertEqual(self.r.carry_page_list, [])
        self.r.verify_accounting()

    def test_leftover_32_goes_to_carry(self):
        self._fill(60)
        pages = self.r.allocate(40, txn=1, now_ms=0)
        self.r.stash_leftover(pages[:32])
        self.assertEqual(len(self.r.carry), 32)
        self.assertIsNone(self.r.carry_page)

    def test_page_take_bound_converges(self):
        for n_data, f_data in ((0, 0), (10, 2), (1000, 50), (5000, 300)):
            k = tr.page_take_bound(n_data, f_data)
            self.assertGreaterEqual(k, n_data + 2 * (tr.TREE_HEIGHT + 1) + 1)
            # 不動點：把 k 代回公式仍得到同一個 k。
            q = k - n_data - 1
            q2 = (tr.math.ceil(k / tr.LEAF_MIN)
                  + tr.math.ceil((f_data + q) / tr.LEAF_CAP)
                  + 2) * (tr.TREE_HEIGHT + 1)
            self.assertEqual(k, n_data + q2 + 1)

    def test_pruned_queue_empty_before_X(self):
        self._fill(10)
        with self.assertRaises(tr.StageError):
            self.r.free_pruned(0, 1, txn=1, now_ms=0)

    def test_recover_pruned_verifies_hash_first(self):
        self._fill(10)
        self.r.pruning_enabled = True
        rec = vr.Record("contacts", "c1",
                        [vr.Field("phone", tr.DeterministicNonce(b"n")(),
                                  vr.Str("0912"))])
        h = rec.hash()
        self.r.free_pruned(0, 1, txn=1, now_ms=0, version_hashes=[h])
        self.r.commit(1)
        self.assertIs(self.r.recover_pruned(rec, h), rec)
        with self.assertRaises(tr.NotRecoverable):
            self.r.recover_pruned(rec, b"\x00" * 32)
        # 重用後找不回
        self.r.guard.min_age_days = 0
        self.r.guard.min_bytes = 0
        self.r.allocate(1, txn=2, now_ms=10 ** 9)
        with self.assertRaises(tr.NotRecoverable):
            self.r.recover_pruned(rec, h)


class TestRecycleStatus(Base):
    def test_status_before_X_not_in_effect(self):
        st = self.s.recycle_status()
        self.assertFalse(st["window"]["in_effect"])
        self.assertEqual(st["window"]["note"],
                         "not in effect: nothing is pruned, nothing is overwritten")
        self.assertIsNone(st["window"]["active_half"])
        self.assertEqual(st["file_bytes"], self.s.file_bytes)
        self.assertIn("current_data_bytes", st["composition"])

    def test_status_warn_and_reserve(self):
        self.put_c1()
        st = self.s.recycle_status()
        self.assertFalse(st["warn"])
        self.assertEqual(st["reserve_total"], int(4 * tr.GIB * 0.1))
        self.assertEqual(st["emergency_remaining"], 16 * tr.MIB)
        self.assertEqual(st["remedy_available"],
                         st["reserve_total"] - st["emergency_bytes"])

    def test_prune_before_X_stage_error(self):
        with self.assertRaises(tr.StageError):
            self.s.prune()

    def test_status_active_half_with_pruned(self):
        self.s.enable_pruning()
        p = self.s.paged
        p.reachable.update(range(4))
        p.high_water = 4
        p.free_pruned(0, 1, txn=1, now_ms=1_000_000)
        p.commit(1)
        st = self.s.recycle_status(now_ms=1_000_000 + 10 * tr.DAY_MS)
        self.assertTrue(st["window"]["in_effect"])
        self.assertEqual(st["window"]["active_half"], "days")


# ---------------------------------------------------------------------------
# 立即抹除
# ---------------------------------------------------------------------------
class TestPurge(Base):
    def _setup_copy(self):
        self.put_c1()
        self.s.put("contacts", "c3", phone_fields(name="Copy"), self.bob)

    def test_mask_object_same_hash_no_values(self):
        self.put_c1()
        rec = self.s.read("contacts", "c1")
        masked = rec.mask()
        self.assertEqual(masked.hash(), rec.hash())
        data = masked.encode()
        self.assertEqual(data[0], 0x81)
        parsed = vr.parse_masked_object(data)
        self.assertEqual(parsed.hash(), rec.hash())
        for f in rec.fields:
            self.assertNotIn(f.nonce, data)
        self.assertNotIn(b"0900-000-000", data)

    def test_purge_requires_owner_key(self):
        self.put_c1()
        with self.assertRaises(tr.NotAuthorized):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"wrong")
        self.assertEqual(self.s.pool[self.s.state["contacts"]["c1"]]["repr"], "full")
        self.assertEqual(self.s.rewrite_state.tag, "None")

    def test_purge_owner_key_alone_does_not_pass_the_gate(self):
        # owner 的抹除授權和第一階段刪除的一般閘門分開；閘門不放行就什麼都不寫。
        self.put_c1()

        class Refuse:
            def __init__(self):
                self.seen = None

            def judge(self, view, report, confirmations):
                self.seen = list(confirmations)
                return bool(confirmations)

        g = Refuse()
        head = self.s.head["seq"]
        with self.assertRaises(tr.GuardRejected):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key", guard=g)
        self.assertEqual(g.seen, [])
        self.assertEqual(self.s.head["seq"], head)
        self.assertEqual(self.s.pool[self.s.state["contacts"]["c1"]]["repr"], "full")
        self.assertEqual(self.s.rewrite_state.tag, "None")
        self.assertFalse(any(c["kind"] == "purge" for c in self.s.claims))
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key",
                           guard=g, confirmations=["owner-confirm"])
        self.assertEqual(out.tag, "Done")
        self.assertEqual(g.seen, ["owner-confirm"])
        self.assertNotIn("c1", self.s.state.get("contacts", {}))

    def test_purge_reason_closed_list(self):
        self.put_c1()
        with self.assertRaises(tr.Invalid):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "oops", b"owner-key")

    def test_purge_busy_when_file_open(self):
        self.put_c1()
        self.s.add_external_open()
        with self.assertRaises(tr.Busy):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        self.assertEqual(self.s.rewrite_state.tag, "None")
        self.assertEqual(self.s.pool[self.s.state["contacts"]["c1"]]["repr"], "full")

    def test_purge_done_state_machine_and_claim(self):
        self._setup_copy()
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1")])
        keep = [c for c in p.copies if c["id"] == "c3"]
        gen = self.s.generation
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy",
                           b"owner-key", allow_keep=keep, by=self.bob)
        self.assertEqual(out.tag, "Done")
        self.assertEqual(self.s.rewrite_state.tag, "None")
        self.assertEqual(self.s.generation, gen + 1)
        self.assertTrue(any(c["kind"] == "purge" for c in self.s.claims))
        self.assertNotIn("c1", self.s.state.get("contacts", {}))
        self.assertEqual(len(self.s.tombstones), 1)

    def test_purge_read_purged_not_corrupt(self):
        self.put_c1()
        h = self.s.state["contacts"]["c1"]
        self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        with self.assertRaises(tr.Purged):
            self.s.read("contacts", "c1", version=h)
        self.s.tamper_object(h, b"\x81garbage")
        with self.assertRaises(tr.Purged):   # 遮蔽版優先回 Purged，不是 Corrupt
            self.s.read("contacts", "c1", version=h)

    def test_purge_irreversible(self):
        self.put_c1()
        versions = self.s._record_versions("contacts", "c1")
        self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        for h in versions:
            self.assertEqual(self.s.pool[h]["repr"], "masked")
        with self.assertRaises(tr.Purged):
            self.s.preview_undelete("contacts", "c1")

    def test_purge_copies_detected_in_preview(self):
        self._setup_copy()
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1")])
        self.assertTrue(any(c["id"] == "c3" and c["field"] == "phone"
                            for c in p.copies))
        self.assertTrue(p.other_open is False)

    def test_purge_unresolved_copy_rejected(self):
        self._setup_copy()
        with self.assertRaises(tr.Invalid):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        self.assertEqual(self.s.rewrite_state.tag, "None")

    def test_purge_allow_keep_binding_and_kept_bytes(self):
        self._setup_copy()
        c3h = self.s.state["contacts"]["c3"]
        before = self.s.pool[c3h]["data"]
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1")])
        keep = [c for c in p.copies if c["id"] == "c3"]
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy",
                           b"owner-key", allow_keep=keep)
        self.assertEqual(out.tag, "Done")
        self.assertEqual(self.s.pool[c3h]["data"], before)   # 逐位元組相同
        self.assertEqual(self.s.read("contacts", "c3").commit_of("phone"),
                         vr.vcommit(self.s.read("contacts", "c3").fields[1].nonce,
                                    vr.Str("0900-000-000")))

    def test_purge_nonce_reuse_auto_targeted(self):
        self.put_c1()
        v1 = self.s.state["contacts"]["c1"]
        self.put_c1(name="Anne")          # phone nonce 沿用 -> v2 同 nonce
        v2 = self.s.state["contacts"]["c1"]
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1", versions=[v1])])
        self.assertTrue(any(h == v2 for _, _, h in p.nonce_reuse))
        out = self.s.purge([tr.PurgeTarget("contacts", "c1", versions=[v1])],
                           "privacy", b"owner-key")
        self.assertEqual(out.tag, "Done")
        self.assertEqual(self.s.pool[v2]["repr"], "masked")

    def test_purge_nonce_reuse_allow_keep(self):
        self.put_c1()
        v1 = self.s.state["contacts"]["c1"]
        self.put_c1(name="Anne")
        v2 = self.s.state["contacts"]["c1"]
        loc = tr._loc("contacts", "c1", v2, "phone")
        t = tr.PurgeTarget("contacts", "c1", versions=[v1], fields=["phone"])
        p = self.s.purge_preview([t], allow_keep=[loc])
        self.assertEqual(p.nonce_reuse, [])
        out = self.s.purge([t], "privacy", b"owner-key", allow_keep=[loc])
        self.assertEqual(out.tag, "Done")
        self.assertEqual(self.s.pool[v2]["repr"], "full")   # 明許保留

    def test_purge_unerasable_table_id_warning(self):
        self.put_c1()
        self.s.put("contacts", "0900-000-000", phone_fields(name="Key"), self.alice)
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1")])
        self.assertIn("0900-000-000", p.unerasable_keys)

    def test_purge_session_header_copy(self):
        self.put_c1()
        self.s.open_session("0900-000-000")
        p = self.s.purge_preview([tr.PurgeTarget("contacts", "c1")])
        self.assertTrue(any(c["table"] == "_sessions" and c["field"] == "actor"
                            for c in p.copies))

    def test_rewrite_failure_masked_pending_and_resume(self):
        self.put_c1()
        self.s.fail_rewrite = "rename_blocked"
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        self.assertEqual(out.tag, "MaskedPendingRewrite")
        self.assertEqual(self.s.rewrite_state.tag, "Rewriting")
        # 一般寫入照常可做
        self.s.put("contacts", "c9", phone_fields(name="Normal"), self.alice)
        self.s.fail_rewrite = None
        out2 = self.s.resume_purge()
        self.assertEqual(out2.tag, "Done")
        self.assertEqual(self.s.rewrite_state.tag, "None")
        self.assertIn("c9", self.s.state["contacts"])

    def test_rewrite_disk_full_partial_and_resume(self):
        self.put_c1()
        self.s.fail_rewrite = "disk_full"
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        self.assertEqual(out.tag, "MaskedPendingRewrite")
        self.assertEqual(self.s.rewrite_state.tag, "Rewriting")
        self.assertIsNotNone(self.s.pending_file)
        self.s.fail_rewrite = None
        out2 = self.s.resume_purge()       # 先刪不完整新檔再重來
        self.assertEqual(out2.tag, "Done")
        self.assertIsNone(self.s.pending_file)

    def test_crash_after_p1_resumes_from_masked(self):
        self.put_c1()
        self.s.fail_rewrite = "after_p1"
        out = self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        self.assertEqual(out.tag, "MaskedPendingRewrite")
        self.assertEqual(self.s.rewrite_state.tag, "Masked")
        h = self.s._record_versions("contacts", "c1")[0]
        with self.assertRaises(tr.Purged):   # 已邏輯遮蔽
            self.s.read("contacts", "c1", version=h)
        self.s.fail_rewrite = None
        out2 = self.s.resume_purge()
        self.assertEqual(out2.tag, "Done")
        self.assertEqual(self.s.rewrite_state.tag, "None")

    def test_resume_without_purge_invalid(self):
        with self.assertRaises(tr.Invalid):
            self.s.resume_purge()

    def test_purge_while_in_progress_busy(self):
        self.put_c1()
        self.s.fail_rewrite = "after_p1"
        self.s.purge([tr.PurgeTarget("contacts", "c1")], "privacy", b"owner-key")
        with self.assertRaises(tr.Busy):
            self.s.purge([tr.PurgeTarget("contacts", "c1")], "legal", b"owner-key")

    def test_acceptance_scan_hit_outside_list_fails(self):
        self.put_c1()
        rec = self.s.read("contacts", "c1")
        ces = {vr.ce_encode(f.value) for f in rec.fields if f.name == "phone"}
        h = self.s.state["contacts"]["c1"]
        with self.assertRaises(tr.AcceptanceError):
            self.s._acceptance_scan({}, ces, set())
        loc = tr._loc_key(tr._loc("contacts", "c1", h, "phone"))
        self.s._acceptance_scan({}, ces, {loc})   # 在清單上 -> 通過

    def test_acceptance_normalized_form(self):
        # NFC 等價的字串視為同一目標值（[Q20] 替代定義）。
        decomposed = "e\u0301"      # e + 组合急性重音
        composed = "\u00e9"
        ce1 = vr.ce_encode(vr.Str(decomposed))
        ce2 = vr.ce_encode(vr.Str(composed))
        self.assertEqual(tr.normalize_ce(ce1), tr.normalize_ce(ce2))
        self.s.put("contacts", "c1", [("s", vr.Str(decomposed))], self.alice)
        h = self.s.state["contacts"]["c1"]
        with self.assertRaises(tr.AcceptanceError):
            self.s._acceptance_scan({}, {ce2}, set())

    def test_purge_fields_subset(self):
        self.put_c1()
        self.s.put("contacts", "c3", phone_fields(name="Copy"), self.bob)
        t = tr.PurgeTarget("contacts", "c1", fields=["phone"])
        p = self.s.purge_preview([t])
        self.assertTrue(any(c["id"] == "c3" for c in p.copies))
        keep = [c for c in p.copies if c["id"] == "c3"]
        out = self.s.purge([t], "secret", b"owner-key", allow_keep=keep)
        self.assertEqual(out.tag, "Done")

    def test_purge_versions_subset_keeps_other(self):
        self.put_c1()
        v1 = self.s.state["contacts"]["c1"]
        self.put_c1(phone="0900-000-002", name="Anne")   # 兩欄都改 -> 不同 nonce
        v2 = self.s.state["contacts"]["c1"]
        out = self.s.purge([tr.PurgeTarget("contacts", "c1", versions=[v1],
                                         fields=["phone", "name"])],
                           "legal", b"owner-key")
        self.assertEqual(out.tag, "Done")
        self.assertEqual(self.s.pool[v1]["repr"], "masked")
        self.assertEqual(self.s.pool[v2]["repr"], "full")
        self.assertEqual(self.s.state["contacts"]["c1"], v2)  # 目前版本不在目標 -> 留


# ---------------------------------------------------------------------------
# 讀取與 Corrupt
# ---------------------------------------------------------------------------
class TestRead(Base):
    def test_read_current_and_version(self):
        self.put_c1()
        h = self.s.state["contacts"]["c1"]
        self.assertEqual(self.s.read("contacts", "c1").hash(), h)
        self.assertEqual(self.s.read("contacts", "c1", version=h).hash(), h)

    def test_read_missing_not_found(self):
        with self.assertRaises(tr.NotFound):
            self.s.read("contacts", "ghost")

    def test_corrupt_hash_mismatch(self):
        self.put_c1()
        h = self.s.state["contacts"]["c1"]
        other = vr.Record("contacts", "c1",
                          [vr.Field("name", tr.DeterministicNonce(b"z")(),
                                    vr.Str("Different"))])
        self.s.tamper_object(h, other.encode())
        with self.assertRaises(tr.Corrupt):
            self.s.read("contacts", "c1")


# ---------------------------------------------------------------------------
# 向量（trash_vectors.json）
# ---------------------------------------------------------------------------
class TestVectors(unittest.TestCase):
    def test_vectors_deterministic(self):
        self.assertEqual(tr.build_vectors(), tr.build_vectors())

    def test_vectors_file_matches(self):
        path = os.path.join(HERE, "trash_vectors.json")
        if not os.path.exists(path):
            self.skipTest("trash_vectors.json 尚未產生（python trash_ref.py）")
        with open(path, encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(on_disk, tr.build_vectors())

    def test_vectors_have_errors_and_hashes(self):
        v = tr.build_vectors()
        ops = [s["op"] for s in v["steps"]]
        self.assertIn("purge", ops)
        self.assertIn("undelete_apply", ops)
        errs = [s for s in v["steps"] if "expect_error" in s]
        self.assertTrue(any(e["expect_error"]["type"] == "Purged" for e in errs))
        self.assertTrue(any(e["expect_error"]["type"] == "Invalid" for e in errs))
        for s in v["steps"]:
            self.assertTrue(s["store"]["commit_hash"].startswith("v1:"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
