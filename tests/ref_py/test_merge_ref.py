#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""merge_ref 的小測試（不需要外部套件）。

執行：
    python -m unittest -v test_merge_ref
"""

import unittest

import merge_ref as mr
import cretula_ref as vr
import vtx_ref as vtx


# --- 小工具 ---------------------------------------------------------------

def N(ch: str) -> str:
    """一個 32 位小寫十六進位的 nonce，方便肉眼分辨。"""
    return ch * 32


def S(text):
    return ("str", text)


def I(n):
    return ("int", n)


def L(*items):
    return ("list", list(items))


def M(*entries):
    return ("map", list(entries))


def E(key, *entries):
    return ("mapel", key, list(entries))


def field(name, nonce, value):
    return vtx.Field(name, nonce, value)


def record(rid, *fields):
    return vtx.Record(rid, list(fields))


def doc(*records, table="stall", scope="gb-ie"):
    return vtx.Document(table, scope, list(records))


def merge(b, o, t):
    return mr.merge_file(vtx.write(b), vtx.write(o), vtx.write(t))


def codes(reasons):
    return [r.code for r in reasons]


def record_by_id(data: bytes, rid: str):
    parsed = vtx.parse(data)
    for entry in parsed.entries:
        if entry.id == rid:
            return entry
    raise AssertionError("找不到紀錄 %r" % rid)


def field_of(data: bytes, rid: str, name: str):
    for f in record_by_id(data, rid).fields:
        if f.name == name:
            return f
    return None


BASE = doc(record("r1", field("x", N("b"), S("x0")),
                  field("y", N("b"), I(0)),
                  field("z", N("b"), S("z0"))))


def variant(**values):
    """把 BASE 的 r1 複製一份，換掉指定欄位的值（nonce 一起換）。"""
    fields = []
    for f in BASE.records[0].fields:
        if f.name in values:
            value, nonce = values[f.name]
            fields.append(field(f.name, nonce, value))
        else:
            fields.append(field(f.name, f.nonce, f.value))
    return doc(record("r1", *fields))


# --- 測試 -----------------------------------------------------------------

class FieldMergeTest(unittest.TestCase):

    def test_single_side_change_is_clean(self):
        ours = variant(y=(I(1), N("a")))
        status, data = merge(BASE, ours, BASE)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "y").value, I(1))
        self.assertEqual(field_of(data, "r1", "y").nonce, N("a"))

    def test_disjoint_fields_are_clean(self):
        ours = variant(y=(I(1), N("a")))
        theirs = variant(z=(S("z1"), N("c")))
        status, data = merge(BASE, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "y").value, I(1))
        self.assertEqual(field_of(data, "r1", "z").value, S("z1"))

    def test_same_field_both_changed_conflicts(self):
        ours = variant(y=(I(1), N("a")))
        theirs = variant(y=(I(2), N("c")))
        status, reasons = merge(BASE, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["BothChanged"])
        self.assertEqual(reasons[0].path, "y")

    def test_delete_field_vs_edit_conflicts(self):
        ours = doc(record("r1", field("x", N("b"), S("x0")),
                          field("z", N("b"), S("z0"))))
        theirs = variant(y=(I(2), N("c")))
        status, reasons = merge(BASE, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["DeleteModify"])

    def test_nonce_only_change_takes_changed_side(self):
        theirs = variant(y=(I(0), N("c")))
        status, data = merge(BASE, BASE, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "y").nonce, N("c"))

    def test_both_nonce_changes_pick_smaller(self):
        ours = variant(y=(I(0), N("c")))
        theirs = variant(y=(I(0), N("a")))
        status, data = merge(BASE, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "y").nonce, N("a"))

    def test_same_nonce_different_values_is_nonce_reused(self):
        ours = variant(y=(I(1), N("b")))
        theirs = variant(y=(I(2), N("b")))
        status, reasons = merge(BASE, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["NonceReused"])

    def test_same_value_different_nonce_picks_smaller(self):
        ours = variant(y=(I(1), N("c")))
        theirs = variant(y=(I(1), N("a")))
        status, data = merge(BASE, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "y").value, I(1))
        self.assertEqual(field_of(data, "r1", "y").nonce, N("a"))


class SequenceTest(unittest.TestCase):

    def list_doc(self, *items):
        return doc(record("r1", field("cc", N("b"), L(*items))))

    def test_list_edits_different_elements_are_clean(self):
        base = self.list_doc(S("ie"), S("gb"), S("us"))
        ours = doc(record("r1", field("cc", N("a"), L(S("fr"), S("gb"), S("us")))))
        theirs = doc(record("r1", field("cc", N("c"), L(S("ie"), S("de"), S("us")))))
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "cc").value,
                         L(S("fr"), S("de"), S("us")))
        # 合成值 → nonce-merge
        expect = vr.merge_nonce(bytes.fromhex(N("a")), bytes.fromhex(N("c"))).hex()
        self.assertEqual(field_of(data, "r1", "cc").nonce, expect)

    def test_both_append_different_is_same_position(self):
        base = self.list_doc(S("ie"), S("gb"), S("us"))
        ours = doc(record("r1", field("cc", N("a"), L(S("ie"), S("gb"), S("us"), S("fr")))))
        theirs = doc(record("r1", field("cc", N("c"), L(S("ie"), S("gb"), S("us"), S("nl")))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["SamePosition"])

    def test_edit_last_vs_append_is_clean(self):
        base = self.list_doc(S("ie"), S("gb"), S("us"))
        ours = doc(record("r1", field("cc", N("a"), L(S("ie"), S("gb"), S("uk")))))
        theirs = doc(record("r1", field("cc", N("c"), L(S("ie"), S("gb"), S("us"), S("fr")))))
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "cc").value,
                         L(S("ie"), S("gb"), S("uk"), S("fr")))

    def test_duplicate_scalar_delete_both_sides_is_conservative(self):
        base = self.list_doc(S("ie"), S("ie"), S("us"))
        ours = doc(record("r1", field("cc", N("a"), L(S("ie"), S("us")))))
        theirs = doc(record("r1", field("cc", N("c"), L(S("ie"), S("us")))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["DuplicateScalar"])

    def test_nested_list_is_conservative(self):
        base = doc(record("r1", field("mix", N("b"), L(S("ie"), L(S("a"), S("a"))))))
        ours = doc(record("r1", field("mix", N("a"), L(S("ie"), L(S("a"))))))
        theirs = doc(record("r1", field("mix", N("c"), L(S("ie"), L(S("a"), S("a"), S("b"))))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["NestedList"])

    def test_reorder_opposite_is_order_conflict(self):
        base = doc(record("r1", field("items", N("b"), L(
            E("111111111111-1"), E("222222222222-2"), E("333333333333-3")))))
        ours = doc(record("r1", field("items", N("a"), L(
            E("333333333333-3"), E("222222222222-2"), E("111111111111-1")))))
        theirs = doc(record("r1", field("items", N("c"), L(
            E("111111111111-1"), E("333333333333-3"), E("222222222222-2")))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["Order"])

    def test_field_insert_keeps_position(self):
        base = doc(record("r1", field("x", N("b"), S("x0")),
                          field("y", N("b"), S("y0")),
                          field("z", N("b"), S("z0"))))
        ours = doc(record("r1", field("x", N("b"), S("x0")),
                          field("y", N("a"), S("y1")),
                          field("z", N("b"), S("z0"))))
        theirs = doc(record("r1", field("x", N("b"), S("x0")),
                            field("y", N("b"), S("y0")),
                            field("w", N("c"), S("w0")),
                            field("z", N("b"), S("z0"))))
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        names = [f.name for f in record_by_id(data, "r1").fields]
        self.assertEqual(names, ["x", "y", "w", "z"])

    def test_same_insert_gap_conflicts(self):
        base = doc(record("r1", field("items", N("b"), L(
            E("111111111111-1"), E("222222222222-2")))))
        ours = doc(record("r1", field("items", N("a"), L(
            E("111111111111-1"), E("888888888888-8"), E("222222222222-2")))))
        theirs = doc(record("r1", field("items", N("c"), L(
            E("111111111111-1"), E("999999999999-9"), E("222222222222-2")))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["SamePosition"])


class TextTest(unittest.TestCase):

    def text_doc(self, nonce, text):
        return doc(record("r1", field("body.text", nonce, S(text))))

    def test_multiline_edits_on_different_lines_are_clean(self):
        base = self.text_doc(N("b"), "one\ntwo\nthree")
        ours = self.text_doc(N("a"), "ONE\ntwo\nthree")
        theirs = self.text_doc(N("c"), "one\ntwo\nTHREE")
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "body.text").value,
                         S("ONE\ntwo\nTHREE"))

    def test_multiline_edits_on_same_line_conflict(self):
        base = self.text_doc(N("b"), "one\ntwo\nthree")
        ours = self.text_doc(N("a"), "one\nLEFT\nthree")
        theirs = self.text_doc(N("c"), "one\nRIGHT\nthree")
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["TextBothChanged"])

    def test_multiline_trailing_blank_is_preserved(self):
        base = self.text_doc(N("b"), "one\ntwo\n")
        ours = self.text_doc(N("a"), "ONE\ntwo\n")
        theirs = self.text_doc(N("c"), "one\nTWO\n")
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(field_of(data, "r1", "body.text").value, S("ONE\nTWO\n"))


class RecordTest(unittest.TestCase):

    def test_both_add_different_records_is_clean(self):
        base = doc()
        ours = doc(record("r2", field("x", N("a"), S("a"))))
        theirs = doc(record("r3", field("x", N("c"), S("b"))))
        status, data = merge(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual([e.id for e in vtx.parse(data).entries], ["r2", "r3"])

    def test_delete_record_vs_edit_conflicts(self):
        base = doc(record("r1", field("x", N("b"), S("x0"))))
        ours = doc()
        theirs = doc(record("r1", field("x", N("a"), S("x1"))))
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["DeleteModify"])

    def test_header_mismatch_conflicts(self):
        base = doc(record("r1", field("x", N("b"), S("x0"))))
        ours = doc(record("r1", field("x", N("a"), S("x1"))))
        theirs = doc(record("r1", field("x", N("a"), S("x1"))), table="other")
        status, reasons = merge(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["Header"])

    def test_swap_is_symmetric(self):
        cases = []
        cases.append((BASE, variant(y=(I(1), N("a"))), variant(z=(S("z1"), N("c")))))
        cases.append((BASE, variant(y=(I(1), N("a"))), variant(y=(I(2), N("c")))))
        cases.append((BASE, variant(y=(I(1), N("b"))), variant(y=(I(2), N("b")))))
        cases.append((BASE,
                      doc(record("r1", field("x", N("b"), S("x0")),
                                 field("z", N("b"), S("z0")))),
                      variant(y=(I(2), N("c")))))
        for b, o, t in cases:
            first = merge(b, o, t)
            second = merge(b, t, o)
            self.assertEqual(first[0], second[0])
            if first[0] == "clean":
                self.assertEqual(first[1], second[1])
            else:
                self.assertEqual([str(r) for r in first[1]],
                                 [str(r) for r in second[1]])


class TreeTest(unittest.TestCase):

    def test_same_record_in_different_files_is_placement(self):
        base = {"db/000.vtx": vtx.write(doc(record("r1", field("y", N("b"), I(0)))))}
        ours = {"db/000.vtx": base["db/000.vtx"],
                "db/aaa.vtx": vtx.write(doc(record("r9", field("y", N("a"), I(1)))))}
        theirs = {"db/000.vtx": base["db/000.vtx"],
                  "db/bbb.vtx": vtx.write(doc(record("r9", field("y", N("c"), I(2)))))}
        status, reasons = mr.merge_tree(base, ours, theirs)
        self.assertEqual(status, "conflict")
        self.assertEqual(codes(reasons), ["Placement"])

    def test_split_records_merge_clean(self):
        base = {"db/000.vtx": vtx.write(doc(record("r1", field("y", N("b"), I(0)))))}
        ours = {"db/000.vtx": base["db/000.vtx"],
                "db/aaa.vtx": vtx.write(doc(record("r2", field("y", N("a"), I(1)))))}
        theirs = {"db/000.vtx": base["db/000.vtx"],
                  "db/bbb.vtx": vtx.write(doc(record("r3", field("y", N("c"), I(2)))))}
        status, files = mr.merge_tree(base, ours, theirs)
        self.assertEqual(status, "clean")
        self.assertEqual(sorted(files), ["db/000.vtx", "db/aaa.vtx", "db/bbb.vtx"])


class V11Test(unittest.TestCase):

    def test_all_cases_are_symmetric(self):
        import run_v11
        for case in sorted(p for p in run_v11.V11.iterdir() if p.is_dir()):
            status, _column, same, _detail, _payload = run_v11.run_case(case)
            self.assertTrue(same, "%s 左右對調結果不同" % case.name)
            self.assertIn(status, ("clean", "conflict"))


if __name__ == "__main__":
    unittest.main()
