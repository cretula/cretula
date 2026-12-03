#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vtx_ref 的單元測試。

1. 合併測試案例底下每個 `.vtx` 檔：parse 後 write 必須逐位元組相同。
2. 每個規格規則至少一個違規輸入：必須被拒，而且要檢查行號。
3. 結構與寫出器的正向測試（遮蔽區塊、引號名稱、巢狀清單、轉義）。

執行：python -m unittest -v test_vtx_ref
"""

import pathlib
import unittest

import names
import vtx_ref
from vtx_ref import VtxError, parse, write

HERE = pathlib.Path(__file__).resolve().parent
V11 = HERE.parent.parent / "testdata" / "v11"

N1 = "b0000000000000000000000000000001"
N2 = "b0000000000000000000000000000002"
N3 = "b0000000000000000000000000000003"


def _hex(ch, n=64):
    return (ch * n)[:n]


HEADER = names.VTX_HEADER_STEM + " table=stall scope=gb-ie"

# 每個違規測試都改這個小檔案；行號寫在下面的常數裡。
BASE = "\n".join([
    HEADER,                                          # 1
    "",                                              # 2
    "record stall.snag:gb-ie:s001",                  # 3
    "@ x",                                           # 4
    "~ " + N1,                                       # 5
    '= "x0"',                                        # 6
    "/ x",                                           # 7
    "@ cc[+]",                                       # 8
    "~ " + N2,                                       # 9
    '= "ie"',                                        # 10
    "/ cc[+]",                                       # 11
    "@ cc[+]",                                       # 12
    '= "gb"',                                        # 13
    "/ cc[+]",                                       # 14
    "end",                                           # 15
]) + "\n"

MAP_BASE = "\n".join([
    HEADER,                                          # 1
    "",                                              # 2
    "record stall.snag:gb-ie:s001",                  # 3
    "@ items[k=111111111111-1]",                     # 4
    "~ " + N1,                                       # 5
    "= {}",                                           # 6
    "/ items[k=111111111111-1]",                     # 7
    "@ items[k=111111111111-1].title",               # 8
    '= "t"',                                         # 9
    "/ items[k=111111111111-1].title",               # 10
    "@ items[k=222222222222-2]",                     # 11
    "= {}",                                           # 12
    "/ items[k=222222222222-2]",                     # 13
    "end",                                           # 14
]) + "\n"

MASKED_BASE = "\n".join([
    HEADER,                                                              # 1
    "",                                                                  # 2
    "masked stall.snag:gb-ie:s002 v1:" + _hex("3"),                      # 3
    "leaf _origin " + _hex("7"),                                         # 4
    'leaf ."body.text" ' + _hex("e"),                                    # 5
    "end",                                                               # 6
]) + "\n"

MULTI_BASE = "\n".join([
    HEADER,                                          # 1
    "",                                              # 2
    "record stall.snag:gb-ie:s001",                  # 3
    "@ body",                                        # 4
    "~ " + N1,                                       # 5
    "=|",                                            # 6
    "| first",                                       # 7
    "| second",                                      # 8
    "/ body",                                        # 9
    "end",                                           # 10
]) + "\n"


class TestV11Roundtrip(unittest.TestCase):
    """每個合併測試案例的 .vtx 都必須 parse → write 逐位元組相同。"""

    @classmethod
    def setUpClass(cls):
        cls.files = sorted(V11.rglob("*.vtx"))

    def test_corpus_present(self):
        self.assertEqual(len(self.files), 115)
        cases = {p.relative_to(V11).parts[0] for p in self.files}
        self.assertEqual(len(cases), 37)

    def test_every_file_roundtrips(self):
        for path in self.files:
            with self.subTest(path=str(path.relative_to(V11))):
                data = path.read_bytes()
                doc = parse(data)
                self.assertEqual(write(doc), data)

    def test_all_are_utf8_without_bom(self):
        for path in self.files:
            data = path.read_bytes()
            self.assertFalse(data.startswith(b"\xef\xbb\xbf"), path)
            self.assertNotIn(b"\r", data, path)

    def test_record_ids_sorted_and_unique(self):
        for path in self.files:
            doc = parse(path.read_bytes())
            ids = [e.id.encode("utf-8") for e in doc.entries]
            self.assertEqual(ids, sorted(ids), path)
            self.assertEqual(len(ids), len(set(ids)), path)

    def test_double_dump_is_identical(self):
        for path in self.files:
            data = path.read_bytes()
            self.assertEqual(write(parse(write(parse(data)))), data)


class TestStructure(unittest.TestCase):
    def test_base_document(self):
        doc = parse(BASE)
        self.assertEqual(doc.table, "stall")
        self.assertEqual(doc.scope, "gb-ie")
        self.assertEqual(len(doc.records), 1)
        self.assertEqual(doc.masked, [])
        rec = doc.records[0]
        self.assertEqual(rec.id, "stall.snag:gb-ie:s001")
        self.assertEqual([f.name for f in rec.fields], ["x", "cc"])
        self.assertEqual(rec.fields[0].nonce, N1)
        self.assertEqual(rec.fields[1].nonce, N2)
        self.assertEqual(rec.fields[0].value, ("str", "x0"))
        # 同一個頂層欄位只有第一個區塊帶 nonce，第二個元素的 nonce 是 None
        self.assertEqual(rec.fields[1].value,
                         ("list", [("str", "ie"), ("str", "gb")]))

    def test_map_element_keys(self):
        doc = parse(MAP_BASE)
        field = doc.records[0].fields[0]
        self.assertEqual(field.name, "items")
        self.assertEqual(field.value, ("list", [
            ("mapel", "111111111111-1", [("title", ("str", "t"))]),
            ("mapel", "222222222222-2", []),
        ]))

    def test_nested_and_mixed_list(self):
        data = (V11 / "42_nested_unaligned" / "base" / "db.vtx").read_bytes()
        doc = parse(data)
        field = doc.records[0].fields[0]
        self.assertEqual(field.name, "mix")
        # 42 的 `= []` 是巢狀清單的「元素起點」，後面的 mix[+][+] 屬於它；
        # 空清單就是只有起點（10.1「屬於最近一個起點」）。
        self.assertEqual(field.value, ("list", [
            ("str", "ie"),
            ("list", [("str", "a"), ("str", "a")]),
            ("mapel", "444444444444-1", [("name", ("str", "n"))]),
        ]))

    def test_multiline_value(self):
        doc = parse(MULTI_BASE)
        self.assertEqual(doc.records[0].fields[0].value, ("str", "first\nsecond"))

    def test_trailing_newline_multiline(self):
        data = (V11 / "55_ml_trailing_blank" / "base" / "db.vtx").read_bytes()
        doc = parse(data)
        body = doc.records[0].fields[1]
        self.assertEqual(body.name, "body")
        self.assertEqual(body.value,
                         ("map", [("text", ("str", "line one\nline two\n"))]))

    def test_masked_block(self):
        doc = parse(MASKED_BASE)
        self.assertEqual(doc.records, [])
        masked = doc.masked[0]
        self.assertEqual(masked.id, "stall.snag:gb-ie:s002")
        self.assertEqual(masked.hash, "v1:" + _hex("3"))
        self.assertEqual(masked.leaves, [("_origin", _hex("7")),
                                         ("body.text", _hex("e"))])

    def test_all_value_forms_roundtrip(self):
        """所有純量形式、引號名稱、巢狀結構、轉義都要能往返。"""
        quoted = '@ ."quota \\"q\\" \\\\ end"'
        lines = [
            HEADER,
            "",
            "record stall.snag:gb-ie:s001",
            "@ _origin",
            "~ " + N1,
            '= "9c1e2b7a04d1"',
            "/ _origin",
            "@ weight",
            "~ " + N1,
            "= 3",
            "/ weight",
            "@ neg",
            "~ " + N1,
            "= -12",
            "/ neg",
            "@ ratio",
            "~ " + N1,
            "= #1.50",
            "/ ratio",
            "@ yes",
            "~ " + N1,
            "= true",
            "/ yes",
            "@ no",
            "~ " + N1,
            "= false",
            "/ no",
            "@ nil",
            "~ " + N1,
            "= null",
            "/ nil",
            "@ ref",
            "~ " + N1,
            "= &9c1e2b7a04d1",
            "/ ref",
            "@ blob",
            "~ " + N1,
            "= b64:SGVsbG8=",
            "/ blob",
            "@ empty",
            "~ " + N1,
            "= []",
            "/ empty",
            "@ emptymap",
            "~ " + N1,
            "= {}",
            "/ emptymap",
            quoted,
            "~ " + N1,
            '= "tab\\there"',
            '/ ."quota \\"q\\" \\\\ end"',
            "@ deep.a.b[+]",
            "~ " + N1,
            "= 1",
            "/ deep.a.b[+]",
            "@ deep.a.b[+]",
            "= 2",
            "/ deep.a.b[+]",
            "@ deep.c[k=aaaaaaaaaaaa-1]",
            "= {}",
            "/ deep.c[k=aaaaaaaaaaaa-1]",
            "@ deep.c[k=aaaaaaaaaaaa-1].z[+]",
            '= "v"',
            "/ deep.c[k=aaaaaaaaaaaa-1].z[+]",
            "@ ctl",
            "~ " + N1,
            "=|",
            "| back\\\\slash",
            '| cr\\r tab\\u{0009} quote " \\u{2028}',
            "|",
            "/ ctl",
            "end",
        ]
        text = "\n".join(lines) + "\n"
        doc = parse(text.encode("utf-8"))
        self.assertEqual(write(doc), text.encode("utf-8"))

        rec = doc.records[0]
        names = [f.name for f in rec.fields]
        self.assertIn('quota "q" \\ end', names)
        vals = {f.name: f.value for f in rec.fields}
        self.assertEqual(vals["weight"], ("int", 3))
        self.assertEqual(vals["neg"], ("int", -12))
        self.assertEqual(vals["ratio"], ("num", "1.50"))
        self.assertEqual(vals["yes"], ("bool", True))
        self.assertEqual(vals["no"], ("bool", False))
        self.assertEqual(vals["nil"], ("null",))
        self.assertEqual(vals["ref"], ("ref", "9c1e2b7a04d1"))
        self.assertEqual(vals["blob"], ("b64", "SGVsbG8="))
        self.assertEqual(vals["empty"], ("elist",))
        self.assertEqual(vals["emptymap"], ("emap",))
        self.assertEqual(vals['quota "q" \\ end'], ("str", "tab\there"))
        self.assertEqual(vals["ctl"], ("str", 'back\\slash\ncr\r tab\t quote " \u2028\n'))
        self.assertEqual(vals["deep"], ("map", [
            ("a", ("map", [("b", ("list", [("int", 1), ("int", 2)]))])),
            ("c", ("list", [("mapel", "aaaaaaaaaaaa-1",
                             [("z", ("list", [("str", "v")]))])])),
        ]))

    def test_empty_record_and_empty_file(self):
        text = HEADER + "\n\nrecord stall.snag:gb-ie:s001\nend\n"
        doc = parse(text)
        self.assertEqual(doc.records[0].fields, [])
        self.assertEqual(write(doc), text.encode("utf-8"))

        only_header = HEADER + "\n"
        self.assertEqual(parse(only_header).entries, [])
        self.assertEqual(write(parse(only_header)), only_header.encode("utf-8"))

    def test_single_line_cr_escape(self):
        text = BASE.replace('= "x0"', '= "a\\u{000D}b"')
        doc = parse(text)
        self.assertEqual(doc.records[0].fields[0].value, ("str", "a\rb"))
        self.assertEqual(write(doc), text.encode("utf-8"))

    def test_map_field_nonce_on_first_subfield(self):
        text = "\n".join([
            HEADER, "",
            "record r:1",
            "@ m.a",
            "~ " + N1,
            "= 1",
            "/ m.a",
            "@ m.b.c",
            '= "z"',
            "/ m.b.c",
            "end",
        ]) + "\n"
        doc = parse(text)
        field = doc.records[0].fields[0]
        self.assertEqual(field.name, "m")
        self.assertEqual(field.nonce, N1)
        self.assertEqual(field.value, ("map", [
            ("a", ("int", 1)),
            ("b", ("map", [("c", ("str", "z"))])),
        ]))
        self.assertEqual(write(doc), text.encode("utf-8"))

    def test_quoted_top_level_name_with_dot(self):
        text = "\n".join([
            HEADER, "",
            "record r:1",
            '@ ."body.text"',
            "~ " + N1,
            '= "q"',
            '/ ."body.text"',
            "end",
        ]) + "\n"
        doc = parse(text)
        self.assertEqual(doc.records[0].fields[0].name, "body.text")
        self.assertEqual(write(doc), text.encode("utf-8"))

    def test_config_table_header(self):
        text = names.VTX_HEADER_STEM + " table=_policy scope=_\n"
        doc = parse(text)
        self.assertEqual((doc.table, doc.scope), ("_policy", "_"))
        self.assertEqual(write(doc), text.encode("utf-8"))

    def test_element_key_u64_max(self):
        text = MAP_BASE.replace("[k=111111111111-1]",
                                "[k=111111111111-18446744073709551615]")
        doc = parse(text)
        self.assertEqual(doc.records[0].fields[0].value[1][0][1],
                         "111111111111-18446744073709551615")
        self.assertEqual(write(doc), text.encode("utf-8"))

    def test_write_sorts_records(self):
        doc = vtx_ref.Document("t", "_", [
            vtx_ref.Record("b", [], 0),
            vtx_ref.Record("a", [], 0),
        ])
        self.assertEqual(write(doc),
                         (HEADER.replace("stall", "t").replace("gb-ie", "_") +
                          "\n\nrecord a\nend\n\nrecord b\nend\n").encode("utf-8"))


class TestRejects(unittest.TestCase):
    """每個測試對應規格的一條規則，並檢查行號。"""

    def reject(self, data, expected_line):
        if isinstance(data, str):
            data = data.encode("utf-8")
        with self.assertRaises(VtxError) as ctx:
            parse(data)
        err = ctx.exception
        self.assertEqual(err.line, expected_line,
                         "行號不對，實際錯誤：%s" % err)
        self.assertIn("line %d:" % expected_line, str(err))

    # --- 10.1 「UTF-8 無 BOM，換行 \n，檔尾一個換行」 ---
    def test_utf8_bom(self):
        self.reject(b"\xef\xbb\xbf" + BASE.encode("utf-8"), 1)

    def test_crlf(self):
        self.reject(BASE.replace("\n", "\r\n"), 1)

    def test_lone_cr(self):
        self.reject(BASE.replace('= "x0"', '= "x0"\r'), 6)

    def test_no_final_newline(self):
        self.reject(BASE[:-1], 15)

    def test_extra_trailing_blank_line(self):
        self.reject(BASE + "\n", 17)

    def test_blank_line_inside_record(self):
        self.reject(BASE.replace('= "ie"', '= "ie"\n'), 11)

    def test_blank_line_before_record_missing(self):
        self.reject(BASE.replace(HEADER + "\n\n", HEADER + "\n"), 2)

    def test_not_utf8(self):
        self.reject(
            names.VTX_HEADER_STEM.encode("ascii")
            + b" table=stall scope=gb-ie\n\nrecord \xff\nend\n",
            3,
        )

    def test_empty_file(self):
        self.reject(b"", 1)

    # --- 10.1 「不得有 TAB」「R4 不准行尾空白」 ---
    def test_tab(self):
        self.reject(BASE.replace('= "x0"', '= \t"x0"'), 6)

    def test_trailing_space(self):
        self.reject(BASE.replace('= "x0"', '= "x0" '), 6)

    def test_trailing_space_on_multiline_marker(self):
        # 空行必須是單一個 '|'，'| ' 會撞到行尾空白規則
        self.reject(MULTI_BASE.replace("| first", "| "), 7)

    def test_raw_control_char(self):
        self.reject(BASE.replace('= "x0"', '= "x\x01"'), 6)

    # --- 10.1 檔頭文法 ---
    def test_header_version(self):
        self.reject(BASE.replace(names.VTX_HEADER_STEM, names.NAME + "-text 2"), 1)

    def test_header_missing_scope(self):
        self.reject(BASE.replace(" scope=gb-ie", ""), 1)

    def test_header_trailing_junk(self):
        self.reject(BASE.replace(HEADER, HEADER + " v2"), 1)

    # --- 10.1 純量：未知跳脫、未知形式 ---
    def test_unknown_escape_single_line(self):
        self.reject(BASE.replace('= "x0"', '= "x\\q0"'), 6)

    def test_lf_escape_in_single_line(self):
        self.reject(BASE.replace('= "x0"', '= "a\\nb"'), 6)

    def test_unnecessary_u_escape(self):
        self.reject(BASE.replace('= "x0"', '= "a\\u{0041}b"'), 6)

    def test_lowercase_u_escape_is_not_canonical(self):
        # 語法讀得懂，但寫回會變成大寫十六進位；嚴格模式以「非規範形式」拒絕。
        self.reject(BASE.replace('= "x0"', '= "a\\u{000d}b"'), 6)

    def test_unknown_escape_multiline(self):
        self.reject(MULTI_BASE.replace("| first", "| fir\\nst"), 7)

    def test_int_leading_zero(self):
        self.reject(BASE.replace('= "x0"', "= 01"), 6)

    def test_unknown_scalar(self):
        self.reject(BASE.replace('= "x0"', "= TRUE"), 6)

    def test_empty_scalar(self):
        self.reject(BASE.replace('= "x0"', "= "), 6)

    def test_num_without_hash(self):
        self.reject(BASE.replace('= "x0"', "= 1.5"), 6)

    def test_bad_base64(self):
        self.reject(BASE.replace('= "x0"', "= b64:AAA"), 6)

    # --- 10.1 欄位三行 ---
    def test_missing_value_line(self):
        self.reject(BASE.replace('= "x0"\n', ""), 6)

    def test_mismatched_end_path(self):
        self.reject(BASE.replace("/ x\n", "/ y\n"), 7)

    def test_missing_end_of_record(self):
        self.reject(BASE.replace("\nend\n", "\n"), 15)

    def test_no_at_sign(self):
        self.reject(BASE.replace("@ x", "x"), 4)

    # --- 10.1 nonce 行（R4） ---
    def test_missing_nonce(self):
        self.reject(BASE.replace("~ " + N2 + "\n", ""), 8)

    def test_nonce_on_second_block(self):
        self.reject(BASE.replace('@ cc[+]\n= "gb"', '@ cc[+]\n~ ' + N3 + '\n= "gb"'), 13)

    def test_two_nonces_for_one_field(self):
        self.reject(BASE.replace('= "x0"', "~ " + N3 + '\n= "x0"'), 6)

    def test_nonce_too_short(self):
        self.reject(BASE.replace("~ " + N1, "~ " + N1[:-1]), 5)

    def test_nonce_uppercase(self):
        self.reject(BASE.replace("~ " + N1, "~ " + N1.upper()), 5)

    def test_duplicate_top_field(self):
        extra = '@ x\n~ ' + N3 + '\n= "z"\n/ x\n'
        self.reject(BASE.replace("/ cc[+]\nend", "/ cc[+]\n" + extra + "end"), 15)

    def test_missing_nonce_in_map_element_field(self):
        data = "\n".join([
            HEADER, "",
            "record stall.snag:gb-ie:s001",
            "@ items[k=111111111111-1].title",
            "~ " + N1,
            '= "t"',
            "/ items[k=111111111111-1].title",
            "end",
        ]) + "\n"
        self.reject(data, 4)

    # --- 10.1 元素鍵（[k=…]） ---
    def test_short_element_key(self):
        self.reject(MAP_BASE.replace("[k=111111111111-1]", "[k=11111111111-1]", 1), 4)

    def test_element_key_leading_zero(self):
        self.reject(MAP_BASE.replace("[k=111111111111-1]", "[k=111111111111-01]", 1), 4)

    def test_element_key_uppercase(self):
        self.reject(MAP_BASE.replace("[k=111111111111-1]", "[k=AAAAAAAAAAAA-1]", 1), 4)

    def test_element_key_without_separator(self):
        self.reject(MAP_BASE.replace("[k=111111111111-1]", "[k=1111111111111]", 1), 4)

    def test_element_key_over_u64(self):
        self.reject(MAP_BASE.replace("[k=111111111111-1]",
                                     "[k=111111111111-18446744073709551616]"), 4)

    def test_duplicate_element_key(self):
        self.reject(MAP_BASE.replace("[k=222222222222-2]", "[k=111111111111-1]"), 11)

    def test_map_element_start_value(self):
        self.reject(MAP_BASE.replace("= {}\n/ items[k=111111111111-1]\n",
                                     "= 3\n/ items[k=111111111111-1]\n", 1), 4)

    def test_duplicate_map_key(self):
        data = "\n".join([
            HEADER, "",
            "record stall.snag:gb-ie:s001",
            "@ m.a",
            "~ " + N1,
            "= 1",
            "/ m.a",
            "@ m.a",
            "= 2",
            "/ m.a",
            "end",
        ]) + "\n"
        self.reject(data, 8)

    # --- 10.1 確定性：紀錄依 id 位元組序、同檔不得重複 id ---
    def test_records_out_of_order(self):
        # 在 s001 後面接一條 id 較小的紀錄：順序錯，不是重複。
        self.reject(BASE + "\nrecord stall.snag:gb-ie:s000\nend\n", 17)

    def test_duplicate_record_id(self):
        rec = "\n".join(BASE.split("\n")[2:15]) + "\n"
        self.reject(BASE + "\n" + rec, 17)

    def test_record_id_with_space(self):
        self.reject(BASE.replace("record stall.snag:gb-ie:s001",
                                 "record stall snag"), 3)

    # --- 10.1 遮蔽版 ---
    def test_masked_hash_short(self):
        self.reject(MASKED_BASE.replace(_hex("3"), _hex("3", 63)), 3)

    def test_masked_leaf_path_has_segment(self):
        self.reject(MASKED_BASE.replace('leaf ."body.text"',
                                        'leaf ."body.text".x'), 5)

    def test_masked_duplicate_leaf(self):
        self.reject(MASKED_BASE.replace('leaf ."body.text"', "leaf _origin"), 5)

    def test_masked_missing_end(self):
        self.reject(MASKED_BASE.replace("\nend\n", "\n"), 6)

    def test_leaf_outside_masked(self):
        self.reject(BASE.replace('= "x0"', "leaf x " + _hex("0")), 6)


class TestCanonicalWriter(unittest.TestCase):
    def test_write_rejects_bad_nonce(self):
        doc = parse(BASE)
        doc.records[0].fields[0].nonce = "XYZ"
        with self.assertRaises(ValueError):
            write(doc)

    def test_write_rejects_duplicate_record(self):
        doc = parse(BASE)
        doc.entries.append(vtx_ref.Record("stall.snag:gb-ie:s001", [], 0))
        with self.assertRaises(ValueError):
            write(doc)

    def test_parse_accepts_str_and_bytes(self):
        self.assertEqual(write(parse(BASE)), write(parse(BASE.encode("utf-8"))))


if __name__ == "__main__":
    unittest.main(verbosity=2)
