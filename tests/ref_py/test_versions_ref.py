"""test_versions_ref.py -- versions_ref.py 的 unittest。

對照版本歷史與基礎編碼規格（經 cretula_ref）。
只用標準函式庫；全部記憶體內跑。
"""

import hashlib
import json
import os
import unittest

import names
import prolly_ref as pr
import cretula_ref as vr
import versions_ref as vx
from cretula_ref import sha256
from versions_ref import (
    Attribution, Commit, GitSource, Retention, RetentionDecision, Snapshot,
    Store, archive_name, attrib_hash, check_ref_name, commit_hash,
    data_root_object, db_root_of_object, decide_retention, diff_fields,
    diff_tables, element_commitment, inv_u64, open_snapshot, parse_attribution,
    parse_commit, parse_data_root_object, path_element, path_existence,
    path_field, path_id, si_key, state_hash, hist_key, fw_key,
)


def n(i):
    """固定 nonce（測試向量用；實際系統是 OS 亂數）。"""
    return bytes([i]) * 16


def F(name, nonce_i, value):
    return vr.Field(name, n(nonce_i), value)


def rec(table, rid, fields):
    return vr.Record(table, rid, fields)


SA = sha256(b"test:session-a")
SB = sha256(b"test:session-b")
SX = sha256(b"test:session-x")
SY = sha256(b"test:session-y")


def basic_store():
    """一個提交都還沒有的空庫。"""
    s = Store()
    s.now_ms = 1000
    return s


def p1_store():
    """一條 3 提交的鏈：p1 = A → B → C。"""
    s = basic_store()
    s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
    c1 = s.commit(SA, time_ms=100)
    s.put(rec("players", "p1", [F("name", 2, vr.Str("B"))]))
    c2 = s.commit(SA, time_ms=200)
    s.put(rec("players", "p1", [F("name", 3, vr.Str("C"))]))
    c3 = s.commit(SB, time_ms=300)
    return s, (c1, c2, c3)


# ---------------------------------------------------------------------------
# 6.2 提交物件位元組與規則
# ---------------------------------------------------------------------------
class TestCommitEncoding(unittest.TestCase):

    def setUp(self):
        self.db = sha256(b"db-root")
        self.sess = sha256(b"sess")

    def mk(self, **kw):
        base = dict(parents=[], db_root=self.db, level_roots=(),
                    time_ms=1, session=self.sess)
        base.update(kw)
        c = Commit(**base)
        c.encode()  # 規則在編碼時驗（編碼與解碼同一組規則）
        return c

    def test_roundtrip_minimal(self):
        c = self.mk()
        b = c.encode()
        self.assertEqual(b[0], 0x01)
        c2 = parse_commit(b)
        self.assertEqual(c2.encode(), b)
        self.assertEqual(commit_hash(b), c.hash())

    def test_roundtrip_full(self):
        gid = sha256(b"g")[:20]
        c = self.mk(
            parents=[sha256(b"p1"), sha256(b"p2")],
            level_roots=[(0, sha256(b"l0")), (3, sha256(b"l3"))],
            time_ms=987654321,
            attribution=sha256(b"a"), proposal=sha256(b"pr"),
            impact=sha256(b"im"),
            git=GitSource(gid, [gid, sha256(b"g2")[:20], gid]))
        b = c.encode()
        c2 = parse_commit(b)
        self.assertEqual(c2.encode(), b)
        self.assertEqual(c2.git.id, gid)
        self.assertEqual(len(c2.git.parents), 3)

    def test_parents_rules(self):
        p = sha256(b"p")
        self.assertRaises(vx.InvalidCommit, self.mk, parents=[vx.ZERO32])
        self.assertRaises(vx.InvalidCommit, self.mk, parents=[p, p])
        ok = self.mk(parents=[p])
        self.assertEqual(len(parse_commit(ok.encode()).parents), 1)
        many = [sha256(b"p%d" % i) for i in range(64)]
        self.assertEqual(len(parse_commit(self.mk(parents=many).encode()).parents), 64)
        self.assertRaises(vx.InvalidCommit, self.mk,
                          parents=[sha256(b"p%d" % i) for i in range(65)])

    def test_db_root_zero_rejected(self):
        self.assertRaises(vx.InvalidCommit, self.mk, db_root=vx.ZERO32)

    def test_level_roots_rules(self):
        r = sha256(b"r")
        self.assertRaises(vx.InvalidCommit, self.mk, level_roots=[(1, r), (0, r)])
        self.assertRaises(vx.InvalidCommit, self.mk, level_roots=[(1, r), (1, r)])
        self.assertRaises(vx.InvalidCommit, self.mk, level_roots=[(1, vx.ZERO32)])
        self.assertRaises(vx.InvalidCommit, self.mk, level_roots=[(256, r)])
        c = self.mk(level_roots=[(0, r), (5, sha256(b"r5"))])
        self.assertEqual(parse_commit(c.encode()).level_roots,
                         [(0, r), (5, sha256(b"r5"))])

    def test_time_rules(self):
        self.assertRaises(vx.InvalidCommit, self.mk, time_ms=0)
        self.assertRaises(vx.InvalidCommit, self.mk, time_ms=-1)
        self.assertRaises(vx.InvalidCommit, self.mk, time_ms=vx.I64_MAX + 1)
        c = self.mk(time_ms=1)
        self.assertEqual(parse_commit(c.encode()).time_ms, 1)
        # 最短 LEB128：手改時間成非最短編碼要被拒收。
        # 1 的最短寫法是 0x01；非最短是 0x81 0x00。0x81 0x01 是 129 的最短寫法。
        b = bytearray(c.encode())
        idx = 1 + 1 + 0 + 32 + 1 + 0  # 版本|len p=0|db_root|len l=0 之後
        b2 = b[:idx] + bytearray([0x81, 0x00]) + b[idx + 1:]
        self.assertRaises(vx.InvalidCommit, parse_commit, bytes(b2))

    def test_session_and_options_zero(self):
        self.assertRaises(vx.InvalidCommit, self.mk, session=vx.ZERO32)
        self.assertRaises(vx.InvalidCommit, self.mk, attribution=vx.ZERO32)
        self.assertRaises(vx.InvalidCommit, self.mk, proposal=vx.ZERO32)
        self.assertRaises(vx.InvalidCommit, self.mk, impact=vx.ZERO32)
        # 不帶（0x00）可以
        c = self.mk()
        self.assertIsNone(parse_commit(c.encode()).attribution)

    def test_git_rules(self):
        gid = sha256(b"gid")
        self.assertRaises(vx.InvalidCommit, self.mk,
                          git=GitSource(gid[:21], []))
        self.assertRaises(vx.InvalidCommit, self.mk,
                          git=GitSource(b"\x00" * 32, []))
        self.assertRaises(vx.InvalidCommit, self.mk,
                          git=GitSource(gid, [gid[:20]]))  # 父長度不符
        # 同長、可重複、原序
        c = self.mk(git=GitSource(gid, [gid, gid]))
        self.assertEqual(parse_commit(c.encode()).git.parents, [gid, gid])
        big = GitSource(gid, [sha256(b"g%d" % i) for i in range(4097)])
        self.assertRaises(vx.InvalidCommit, self.mk, git=big)

    def test_trailing_bytes_rejected(self):
        b = self.mk().encode()
        self.assertRaises(vx.InvalidCommit, parse_commit, b + b"\x00")

    def test_order_is_content(self):
        p1, p2 = sha256(b"p1"), sha256(b"p2")
        c1 = self.mk(parents=[p1, p2])
        c2 = self.mk(parents=[p2, p1])
        self.assertNotEqual(c1.hash(), c2.hash())

    def test_size_limit(self):
        levels = [(i, sha256(b"lv%d" % i)) for i in range(33000)]
        self.assertRaises(vx.InvalidCommit, self.mk, level_roots=levels)

    def test_commit_hash_domain(self):
        c = self.mk(time_ms=7)
        expect = hashlib.sha256(names.DOM_COMMIT + c.encode()).digest()
        self.assertEqual(c.hash(), expect)


# ---------------------------------------------------------------------------
# 6.2 歸屬物件
# ---------------------------------------------------------------------------
class TestAttribution(unittest.TestCase):

    def test_roundtrip_and_order(self):
        a = Attribution([("b", "2", "", SA), ("b", "2", "x", SB),
                         ("c", "1", "", SX)])
        b = parse_attribution(a.encode())
        self.assertEqual(b.encode(), a.encode())
        self.assertEqual(attrib_hash(a.encode()), a.hash())

    def test_order_enforced(self):
        self.assertRaises(vx.InvalidCommit, Attribution,
                          [("b", "2", "", SA), ("a", "9", "", SB)])
        self.assertRaises(vx.InvalidCommit, Attribution, [])
        self.assertRaises(vx.InvalidCommit, Attribution,
                          [("b", "2", "", SA), ("b", "2", "", SB)])

    def test_field_rules(self):
        self.assertRaises(vx.InvalidCommit, Attribution,
                          [("t", "1", "x" * 256, SA)])   # 欄位名 > 255 B
        self.assertRaises(vx.VersionsError, Attribution, [("", "1", "", SA)])
        self.assertRaises(vx.VersionsError, Attribution, [("t", "i\x00d", "", SA)])
        self.assertRaises(vx.InvalidCommit, Attribution, [("t", "1", "", vx.ZERO32)])

    def test_session_of_layering(self):
        a = Attribution([("t", "1", "", SA), ("t", "1", "f", SB)])
        self.assertEqual(a.session_of(SX, "t", "1", "f"), SB)   # 欄位項蓋過紀錄項
        self.assertEqual(a.session_of(SX, "t", "1", "g"), SA)   # 紀錄項蓋過預設
        self.assertEqual(a.session_of(SX, "t", "2", ""), SX)     # 沒有例外 → 預設
        self.assertEqual(a.session_of(SX, "t", "1", ""), SA)

    def test_check_against_commit(self):
        a = Attribution([("t", "1", "", SA)])
        self.assertRaises(vx.InvalidCommit, a.check_against_commit_session, SA)
        a.check_against_commit_session(SB)
        # 沒有紀錄項：欄位項繼承提交 session。等於 SA → 拒絕；改成 SX → 過。
        b = Attribution([("t", "1", "f", SA)])
        self.assertRaises(vx.InvalidCommit, b.check_against_commit_session, SA)
        b.check_against_commit_session(SX)
        # 有紀錄項 SB：欄位項等於繼承到的 SB → 不論提交 session 都拒絕。
        c = Attribution([("t", "1", "", SB), ("t", "1", "f", SB)])
        self.assertRaises(vx.InvalidCommit, c.check_against_commit_session, SA)
        self.assertRaises(vx.InvalidCommit, c.check_against_commit_session, SX)
        # 紀錄項、欄位項、提交 session 三者都不同 → 過。
        d = Attribution([("t", "1", "", SB), ("t", "1", "f", SX)])
        d.check_against_commit_session(SA)


# ---------------------------------------------------------------------------
# 6.2 資料根物件與狀態承諾
# ---------------------------------------------------------------------------
class TestDataRoot(unittest.TestCase):

    def test_object_hash_is_db_root(self):
        root = pr.table_root([(b"a", sha256(b"x")), (b"b", sha256(b"y"))])
        tables = [("z", root), ("a", root)]
        obj = data_root_object(tables)
        self.assertEqual(db_root_of_object(obj),
                         vx.sha256(vr.DOM_DB + obj))
        # 跟 prolly_ref 的 db_root 同一個網域、同一個答案
        self.assertEqual(db_root_of_object(obj), pr.db_root(tables))

    def test_empty_tables_omitted_and_sorted(self):
        e = pr.empty_root()
        root = pr.table_root([(b"k", sha256(b"v"))])
        obj = parse_data_root_object(data_root_object([("a", root), ("b", e)]))
        self.assertEqual(obj, [("a", root)])  # 空表不列；依表名位元組序
        self.assertRaises(vx.CorruptError, parse_data_root_object,
                          data_root_object([("a", root)]) + b"\x00")

    def test_duplicate_names_rejected(self):
        root = pr.empty_root()  # 會被濾掉，改用非空根
        root = pr.table_root([(b"k", sha256(b"v"))])
        with self.assertRaises(vx.VersionsError):
            data_root_object([("a", root), ("a", root)])

    def test_state_hash_formula(self):
        db = sha256(b"db")
        lvs = [(0, sha256(b"l0")), (2, sha256(b"l2"))]
        h = state_hash(db, lvs)
        manual = hashlib.sha256(
            names.DOM_STATE + db + bytes([2]) + bytes([0])
            + sha256(b"l0") + bytes([2]) + sha256(b"l2")).digest()
        self.assertEqual(h, manual)
        # 級別順序換了，狀態承諾就不同（哪個根是哪個級別被綁住）
        self.assertNotEqual(h, state_hash(db, [(2, sha256(b"l2")),
                                              (0, sha256(b"l0"))]))
        self.assertEqual(state_hash(db, []),
                         hashlib.sha256(names.DOM_STATE + db
                                        + bytes([0])).digest())


# ---------------------------------------------------------------------------
# 6.3 路徑與鍵編碼
# ---------------------------------------------------------------------------
class TestPathsAndKeys(unittest.TestCase):

    def test_path_bytes_and_ids(self):
        self.assertEqual(path_existence(), b"\x00")
        self.assertEqual(path_field("score"), b"\x01score")
        pe = path_element("tags", "e-1")
        self.assertEqual(pe, b"\x02" + bytes([4]) + b"tags" + b"e-1")
        # 三種路徑的 id 互不相同
        ids = {path_id(path_existence()), path_id(path_field("x")),
               path_id(path_element("t", "k"))}
        self.assertEqual(len(ids), 3)
        for i in ids:
            self.assertEqual(len(i), 16)

    def test_inv_u64(self):
        self.assertEqual(inv_u64(0), b"\xff" * 8)
        self.assertEqual(inv_u64(1), b"\xff" * 7 + b"\xfe")
        self.assertEqual(inv_u64(vx.U64_MAX), b"\x00" * 8)
        self.assertTrue(inv_u64(3) < inv_u64(2))  # 反序：掃描先碰到新的

    def test_element_commitment(self):
        el = vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(1))])
        h = element_commitment(n(5), el)
        manual = hashlib.sha256(names.DOM_ELEMENT + n(5)
                                + vr.ce_encode(el)).digest()
        self.assertEqual(h, manual)
        # nonce 防猜值：換 nonce 承諾就不同
        self.assertNotEqual(h, element_commitment(n(6), el))

    def test_key_layouts(self):
        k = hist_key("t", "i", 7)
        self.assertTrue(k.startswith(b"t\x00i\x00"))
        self.assertEqual(k[-8:], inv_u64(7))
        k2 = fw_key("t", "i", path_field("f"), 7)
        self.assertEqual(k2[:4], b"t\x00i\x00")
        self.assertEqual(k2[-8:], inv_u64(7))
        k3 = si_key(SA, 7, "t", "i")
        self.assertEqual(k3[:32], SA)
        self.assertEqual(k3[32:40], inv_u64(7))


# ---------------------------------------------------------------------------
# 6.2 提交流程與版本雜湊鏈
# ---------------------------------------------------------------------------
class TestStoreChain(unittest.TestCase):

    def test_genesis_and_chain(self):
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        c1 = s.commit(SA, time_ms=100)
        self.assertEqual(s.commit_obj(c1).parents, [])
        self.assertEqual(s.head, c1)
        self.assertEqual(s.chain, [c1])
        # SeqCommit 第一筆就是鏈尾
        first = next(iter(s.idx["seq_commit"].scan_from(b"\x00" * 8)))
        self.assertEqual(first[1][0], c1)
        self.assertEqual(first[1][1], 100)

    def test_seq_and_time_advance(self):
        s, (c1, c2, c3) = p1_store()
        self.assertEqual(s.chain, [c1, c2, c3])
        self.assertEqual([s.commit_obj(c).time_ms for c in s.chain],
                         [100, 200, 300])
        v3, sess3 = s.version_at("players", "p1", 3)
        self.assertEqual(sess3, SB)
        v1, _ = s.version_at("players", "p1", 1)
        self.assertNotEqual(v1, v3)

    def test_time_must_be_after_parents(self):
        s, (c1, c2, c3) = p1_store()
        self.assertRaises(vx.InvalidCommit, s.commit, SA, time_ms=300)
        # 本機合併時間：max(現在, 每個父 + 1)
        s.now_ms = 0
        s.put(rec("players", "p1", [F("name", 4, vr.Str("D"))]))
        c4 = s.commit(SA)
        self.assertEqual(s.commit_obj(c4).time_ms, 301)

    def test_primary_parent_must_be_head(self):
        s, (c1, c2, c3) = p1_store()
        s.put(rec("players", "p2", [F("name", 9, vr.Str("X"))]))
        self.assertRaises(vx.InvalidCommit, s.commit, SA, parents=[c1])
        self.assertRaises(vx.InvalidCommit, s.commit, SA, parents=[])
        # 失敗不留痕：head、鏈、索引都不動
        self.assertEqual(s.head, c3)
        self.assertEqual(len(s.chain), 3)

    def test_merge_extra_parent(self):
        s, (c1, c2, c3) = p1_store()
        s.put(rec("players", "p2", [F("name", 9, vr.Str("X"))]))
        c4 = s.commit(SA, parents=[c3, c1], time_ms=400)
        c = s.commit_obj(c4)
        self.assertEqual(c.parents, [c3, c1])  # 主父＝head，其他父照順序
        # 合併提交帶進來的改動歸它：History 有 p2@seq4
        v, sess = s.version_at("players", "p2", 4)
        self.assertIsNotNone(v)
        self.assertEqual(sess, SA)

    def test_session_must_be_in_sessions_table(self):
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        self.assertRaises(vx.InvalidCommit, s.commit, SA, time_ms=100,
                           ensure_sessions=False)
        self.assertIsNone(s.head)
        c1 = s.commit(SA, time_ms=100)
        snap = open_snapshot(s, commit=c1)
        self.assertIn(SA.hex(), snap.ids("_sessions"))

    def test_nonce_carry_and_content_hash(self):
        # 3.2：CE 相同就沿用 nonce → 只改 meta 欄位時 content_hash 不變
        s = basic_store()
        s.content_fields["players"] = {"name"}
        r1 = rec("players", "p1", [F("name", 1, vr.Str("A")),
                                   F("note", 2, vr.Str("x"))])
        s.put(r1)
        c1 = s.commit(SA, time_ms=100)
        r2 = rec("players", "p1", [F("name", 1, vr.Str("A")),
                                   F("note", 3, vr.Str("y"))])
        s.put(r2)
        c2 = s.commit(SA, time_ms=200)
        g1 = open_snapshot(s, commit=c1).get("players", "p1")
        g2 = open_snapshot(s, commit=c2).get("players", "p1")
        # name 沿用 nonce、值也一樣 → content_hash 不變；整筆雜湊有變
        self.assertEqual(g1.content_hash(lambda nm: nm == "name"),
                         g2.content_hash(lambda nm: nm == "name"))
        self.assertNotEqual(g1.hash(), g2.hash())

    def test_content_addressed_old_versions(self):
        s, (c1, c2, c3) = p1_store()
        v1, _ = s.version_at("players", "p1", 1)
        r = s.get_record(v1)
        self.assertEqual(r.fields[0].value, vr.Str("A"))
        # 亂改物件庫裡的位元組 → 讀取時 Corrupt
        s.objects[v1] = ("record", s.objects[v1][1] + b"\x00")
        self.assertRaises(vx.CorruptError, s.get_record, v1)

    def test_empty_commit_allowed(self):
        s, (c1, c2, c3) = p1_store()
        c4 = s.commit(SA, time_ms=400)  # 沒有改動也成一個提交
        self.assertEqual(s.tables_of(c4), s.tables_of(c3))
        self.assertEqual(s.version_at("players", "p1", 4)[0],
                         s.version_at("players", "p1", 3)[0])


# ---------------------------------------------------------------------------
# 6.3 歷史索引：寫入的定義
# ---------------------------------------------------------------------------
class TestHistoryIndex(unittest.TestCase):

    def test_history_and_delete(self):
        s, (c1, c2, c3) = p1_store()
        s.delete("players", "p1")
        c4 = s.commit(SB, time_ms=400)
        h = s.history("players", "p1")
        # 新到舊：seq4 是刪除（版本=None）
        self.assertEqual(h[0][0], 4)
        self.assertIsNone(h[0][1])
        self.assertEqual([x[0] for x in h], [4, 3, 2, 1])
        # as-of 在各時間點
        self.assertIsNone(s.as_of("players", "p1", 400))
        self.assertEqual(s.as_of("players", "p1", 250),
                         s.version_at("players", "p1", 2)[0])
        self.assertIsNone(s.as_of("players", "p1", 99))  # 創世之前

    def test_version_at_seq_zero_corrupt(self):
        s, (c1, c2, c3) = p1_store()
        self.assertRaises(vx.CorruptError, s.version_at, "players", "p1", 0)

    def test_field_write_with_before_after(self):
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("name", 2, vr.Str("B"))]))
        c2 = s.commit(SA, time_ms=200)
        fw = s.path_writes("players", "p1")
        # seq1：存在性寫入；seq2：欄位寫入（值承諾不同）
        fw2 = [w for w in fw if w[0] == 2]
        self.assertEqual(len(fw2), 1)
        self.assertEqual(fw2[0][5], path_field("name"))
        before, after = fw2[0][3], fw2[0][4]
        self.assertEqual(before, vr.vcommit(n(1), vr.Str("A")))
        self.assertEqual(after, vr.vcommit(n(2), vr.Str("B")))

    def test_nonce_only_change_is_a_write(self):
        # 5A：同值換 nonce 也算寫入（合併選取／重建同 id）
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("name", 5, vr.Str("A"))]),
              carry_nonces=False)
        c2 = s.commit(SA, time_ms=200)
        fw = s.path_writes("players", "p1")
        field_writes = [w for w in fw if w[0] == 2]
        self.assertEqual(len(field_writes), 1)
        self.assertNotEqual(field_writes[0][3], field_writes[0][4])
        # 版本雜湊有變（nonce 進承諾）
        self.assertNotEqual(s.version_at("players", "p1", 1)[0],
                            s.version_at("players", "p1", 2)[0])

    def test_pure_reorder_history_yes_fieldwrites_no(self):
        # 只改欄位順序：History 一筆、FieldWrites 沒有（6.3／6.5）
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A")),
                                    F("score", 2, vr.Int(1))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("score", 2, vr.Int(1)),
                                    F("name", 1, vr.Str("A"))]))
        c2 = s.commit(SA, time_ms=200)
        h = s.history("players", "p1")
        self.assertEqual(len(h), 2)
        fw = [w for w in s.path_writes("players", "p1") if w[0] == 2]
        self.assertEqual(fw, [])
        # SessionIdx 還是列在紀錄層的工作階段下
        self.assertIn((2, "players", "p1"), [(x[0], x[1], x[2])
                                            for x in s.session_changes(SA)])
        # 欄位級差異：沒有欄位變動、order_changed = true
        changes, order_changed = s.diff_fields(c1, c2, "players", "p1")
        self.assertEqual(changes, [])
        self.assertTrue(order_changed)

    def test_list_element_writes(self):
        # 清單變了：一筆欄位寫入＋每個變動元素一筆（6.3）
        s = basic_store()
        tags1 = vr.List([vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(1))])])
        tags2 = vr.List([vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(5))])])
        s.put(rec("players", "p2", [F("name", 1, vr.Str("B")),
                                    F("tags", 2, tags1)]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p2", [F("name", 1, vr.Str("B")),
                                    F("tags", 3, tags2)]))
        c2 = s.commit(SA, time_ms=200)
        fw = [w for w in s.path_writes("players", "p2") if w[0] == 2]
        paths = {w[5] for w in fw}
        self.assertIn(path_field("tags"), paths)
        self.assertIn(path_element("tags", "e-1"), paths)
        self.assertEqual(len(fw), 2)  # 一筆欄位＋一筆元素
        el = [w for w in fw if w[5] == path_element("tags", "e-1")][0]
        r2 = open_snapshot(s, commit=c2).get("players", "p2")
        self.assertEqual(el[4],
                         element_commitment(n(3), r2.fields[1].value.items[0]))
        # path_commitment 重算得到同一個承諾
        v2 = s.version_at("players", "p2", 2)[0]
        self.assertEqual(s.path_commitment(v2, "tags", "e-1"), el[4])

    def test_element_reorder_field_write_only(self):
        # 清單元素換順序（同 _k 同值）：只有欄位寫入，沒有元素寫入
        s = basic_store()
        e1 = vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(1))])
        e2 = vr.Map([("_k", vr.Str("e-2")), ("v", vr.Int(2))])
        s.put(rec("players", "p2", [F("tags", 1, vr.List([e1, e2]))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p2", [F("tags", 1, vr.List([e2, e1]))]))
        c2 = s.commit(SA, time_ms=200)
        fw = [w for w in s.path_writes("players", "p2") if w[0] == 2]
        self.assertEqual([w[5] for w in fw], [path_field("tags")])

    def test_masked_side_field_level_only(self):
        # 任一邊是遮蔽版 → 只記欄位層（元素值已不在）
        s = basic_store()
        e1 = vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(1))])
        e2 = vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(5))])
        s.put(rec("players", "p2", [F("tags", 1, vr.List([e1]))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p2", [F("tags", 2, vr.List([e2]))]))
        c2 = s.commit(SA, time_ms=200)
        v1 = s.version_at("players", "p2", 1)[0]
        masked = s.get_record(v1).mask()
        self.assertEqual(masked.hash(), v1)  # 同雜湊、表示不同
        s.objects[v1] = ("record", masked.encode())
        s.rebuild_index()
        fw = [w for w in s.path_writes("players", "p2") if w[0] == 2]
        self.assertEqual([w[5] for w in fw], [path_field("tags")])
        # 欄位層還是比得出值承諾（遮蔽版有 vcommit）
        self.assertIsNotNone(fw[0][4])

    def test_attribution_in_index(self):
        # 歸屬：History 記紀錄層 session；FieldWrites／SessionIdx 照路徑歸屬
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A")),
                                    F("score", 2, vr.Int(1))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A")),
                                    F("score", 3, vr.Int(9))]))
        attr = Attribution([("players", "p1", "score", SX)])
        c2 = s.commit(SA, time_ms=200, attribution=attr)
        # History：紀錄層＝提交 session
        h = s.history("players", "p1")
        self.assertEqual(h[0][2], SA)
        # FieldWrites：score 那筆歸 SX
        fw = [w for w in s.path_writes("players", "p1") if w[0] == 2]
        score_w = [w for w in fw if w[5] == path_field("score")][0]
        self.assertEqual(score_w[2], SX)
        # SessionIdx：列在 SX 下，不列在 SA 下
        self.assertIn((2, "players", "p1"),
                      [(x[0], x[1], x[2]) for x in s.session_changes(SX)])
        self.assertNotIn((2, "players", "p1"),
                         [(x[0], x[1], x[2]) for x in s.session_changes(SA)])

    def test_attribution_unchanged_record_rejected(self):
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        c1 = s.commit(SA, time_ms=100)
        # p1 在 c2 沒有變，卻列在歸屬物件裡 → 發佈拒絕
        self.assertRaises(vx.InvalidCommit, s.commit, SA, time_ms=200,
                          attribution=Attribution([("players", "p1", "", SX)]))
        # 真的改了就過
        s.put(rec("players", "p1", [F("name", 2, vr.Str("B"))]))
        c2 = s.commit(SA, time_ms=200,
                      attribution=Attribution([("players", "p1", "", SX)]))

    def test_last_write_not_by(self):
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("name", 2, vr.Str("B"))]))
        s.commit(SB, time_ms=200)
        s.put(rec("players", "p1", [F("name", 3, vr.Str("C"))]))
        s.commit(SA, time_ms=300)
        # 最後一次非 SA 寫入＝seq2（SB）
        got = s.last_write_not_by("players", "p1", SA)
        self.assertEqual(got[0], 2)
        # 最後一次非 SB 寫入＝seq3（SA）
        got = s.last_write_not_by("players", "p1", SB)
        self.assertEqual(got[0], 3)
        # seq3 是 SA，所以序號 2 之後沒有非 SA 的寫入。
        self.assertIsNone(s.first_write_after_not_by("players", "p1", SA, 2))
        # 序號 1 之後第一次非 SA 寫入＝seq2（SB）
        got = s.first_write_after_not_by("players", "p1", SA, 1)
        self.assertEqual(got[0], 2)
        # 序號 2 之後第一次非 SB 寫入＝seq3（SA）
        got = s.first_write_after_not_by("players", "p1", SB, 2)
        self.assertEqual(got[0], 3)
        self.assertIsNone(s.first_write_after_not_by("players", "p1", SA, 3))

    def test_sync_equals_rebuild(self):
        # sync（增量）與 HistoryBuilder（重建）逐鍵相同
        s = basic_store()
        s.put(rec("players", "p1", [F("name", 1, vr.Str("A"))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("players", "p1", [F("name", 2, vr.Str("B"))]))
        c2 = s.commit(SA, time_ms=200)
        before = s.index_items()
        s.rebuild_index()
        self.assertEqual(before, s.index_items())

    def test_switch_head_renumber_and_rebuild_equal(self):
        s, (c1, c2, c3) = p1_store()
        # 從 c1 分岔另開一線
        s.switch_head(c1)
        s.put(rec("players", "p1", [F("name", 4, vr.Str("X"))]))
        c2b = s.commit(SA, time_ms=250)
        self.assertEqual(s.chain, [c1, c2b])
        items_b = s.index_items()
        s.rebuild_index()
        self.assertEqual(items_b, s.index_items())
        # 切回主線：增量 sync == 重建
        s.switch_head(c3)
        self.assertEqual(s.chain, [c1, c2, c3])
        items_c = s.index_items()
        s.rebuild_index()
        self.assertEqual(items_c, s.index_items())
        # 序號重編；時間旅行只看 head 的鏈
        self.assertEqual(s.version_at("players", "p1", 2)[0],
                         open_snapshot(s, commit=c2).version_of("players", "p1"))
        snap = open_snapshot(s, time=250)
        self.assertEqual(snap.ch, c2)  # c2b（250ms）不在 head 鏈上，選不到
        # 舊線的物件都還在：直接開 c2b 還是開得起來（第一版全留）
        snap_b = open_snapshot(s, commit=c2b)
        self.assertEqual(snap_b.get("players", "p1").fields[0].value,
                         vr.Str("X"))
        # 撤銷／as-of 只看 head 鏈：c2b 不在 History 裡
        self.assertEqual([x[0] for x in s.history("players", "p1")],
                         [3, 2, 1])


# ---------------------------------------------------------------------------
# 6.4 時間旅行（Snapshot）
# ---------------------------------------------------------------------------
class TestSnapshots(unittest.TestCase):

    def test_open_modes(self):
        s, (c1, c2, c3) = p1_store()
        s.set_ref("tag/v2", c2)
        s.set_ref("local-archive/20260101T000000.000Z", c1)
        self.assertEqual(open_snapshot(s, now=True).ch, c3)
        self.assertEqual(open_snapshot(s, commit=c1).ch, c1)
        self.assertEqual(open_snapshot(s, time=200).ch, c2)
        self.assertEqual(open_snapshot(s, time=199).ch, c1)
        self.assertEqual(open_snapshot(s, time=9999).ch, c3)
        self.assertEqual(open_snapshot(s, ref="tag/v2").ch, c2)
        self.assertRaises(vx.VersionsError, open_snapshot, s)
        self.assertRaises(vx.VersionsError, open_snapshot, s,
                          commit=c1, time=200)

    def test_empty_store_snapshot(self):
        s = basic_store()
        snap = open_snapshot(s, now=True)
        self.assertIsNone(snap.ch)
        self.assertEqual(snap.time_ms, 0)  # 空庫 head 的時間
        self.assertIsNone(snap.db_root())
        self.assertEqual(snap.table_roots(), {})
        self.assertEqual(open_snapshot(s, time=0).ch, None)

    def test_snapshot_reads_committed_root(self):
        # 舊快照只是換一個根；讀的是該提交的樹，不是工作區
        s, (c1, c2, c3) = p1_store()
        s.put(rec("players", "p1", [F("name", 4, vr.Str("D"))]))  # 還沒提交
        snap2 = open_snapshot(s, commit=c2)
        self.assertEqual(snap2.get("players", "p1").fields[0].value,
                         vr.Str("B"))
        # as_of 與快照樹讀取一致（兩條路互相印證）
        for t, expect_ch in ((100, c1), (150, c1), (200, c2), (300, c3)):
            v_as_of = s.as_of("players", "p1", t)
            v_snap = open_snapshot(s, time=t).version_of("players", "p1")
            self.assertEqual(v_as_of, v_snap)

    def test_state_hash_matches_commit(self):
        s, (c1, c2, c3) = p1_store()
        snap = open_snapshot(s, now=True)
        self.assertEqual(snap.state_hash(), s.commit_obj(c3).state_hash())
        # 狀態承諾不含父提交、時間：兩個提交同一個根 → 同一個 state_hash
        c4 = s.commit(SA, time_ms=400)  # 空提交：根不變
        self.assertEqual(open_snapshot(s, commit=c4).state_hash(),
                         snap.state_hash())


# ---------------------------------------------------------------------------
# 6.5 差異
# ---------------------------------------------------------------------------
class TestDiff(unittest.TestCase):

    def test_diff_tables_and_records(self):
        s = basic_store()
        s.put(rec("a", "1", [F("x", 1, vr.Int(1))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("a", "1", [F("x", 2, vr.Int(2))]))
        s.put(rec("a", "2", [F("x", 3, vr.Int(3))]))
        s.put(rec("b", "1", [F("y", 4, vr.Int(4))]))
        c2 = s.commit(SA, time_ms=200)
        d = s.diff(c1, c2)
        self.assertEqual(d["tables"]["same"], ["_sessions"])
        self.assertEqual(d["tables"]["changed"], ["a"])
        self.assertEqual(d["tables"]["added"], ["b"])
        self.assertEqual(d["records"]["a"]["changed"], ["1"])
        self.assertEqual(d["records"]["a"]["added"], ["2"])
        # 表清空＝不存在：從 c2 刪掉 a 的全部 → removed
        s.delete("a", "1")
        s.delete("a", "2")
        c3 = s.commit(SA, time_ms=300)
        d2 = s.diff(c2, c3)
        self.assertEqual(d2["tables"]["removed"], ["a"])
        self.assertEqual(d2["records"]["a"]["removed"], ["1", "2"])
        # 同根整棵跳過：c1 vs c1
        self.assertEqual(s.diff(c1, c1)["records"], {})

    def test_diff_fields_rules(self):
        s = basic_store()
        s.put(rec("t", "1", [F("a", 1, vr.Int(1)), F("b", 2, vr.Int(2))]))
        c1 = s.commit(SA, time_ms=100)
        s.put(rec("t", "1", [F("a", 1, vr.Int(1)), F("b", 2, vr.Int(9)),
                             F("c", 3, vr.Int(3))]))
        c2 = s.commit(SA, time_ms=200)
        changes, order_changed = s.diff_fields(c1, c2, "t", "1")
        names = sorted(x[0] for x in changes)
        self.assertEqual(names, ["b", "c"])  # a 沒變
        self.assertTrue(any(x[0] == "c" and x[1] is None for x in changes))
        self.assertFalse(order_changed)

    def test_diff_tables_pure_function(self):
        r1 = pr.table_root([(b"k", sha256(b"1"))])
        d = diff_tables({}, {"a": r1})
        self.assertEqual(d["added"], ["a"])
        d2 = diff_tables({"a": r1}, {"a": r1})
        self.assertEqual(d2["same"], ["a"])


# ---------------------------------------------------------------------------
# 6.2 發佈檢查
# ---------------------------------------------------------------------------
class TestVerify(unittest.TestCase):

    def test_verify_ok_incremental_and_full(self):
        s, (c1, c2, c3) = p1_store()
        s.verify_commit(c3, full=False)
        s.verify_commit(c3, full=True)
        s.verify_commit(c1, full=True)

    def test_tampered_node_corrupt(self):
        s, (c1, c2, c3) = p1_store()
        root = s.tables_of(c3)["players"]
        s.objects[root] = ("node", b"\x09garbage")
        self.assertRaises(vx.CorruptError, s.verify_commit, c3, full=True)

    def test_missing_record_object_corrupt(self):
        s, (c1, c2, c3) = p1_store()
        vref = open_snapshot(s, commit=c3).version_of("players", "p1")
        del s.objects[vref]
        self.assertRaises(vx.CorruptError, s.verify_commit, c3, full=True)

    def test_unstored_parent_invalid(self):
        s, (c1, c2, c3) = p1_store()
        s.put(rec("players", "p9", [F("x", 1, vr.Int(1))]))
        ghost = sha256(b"ghost")
        self.assertRaises(vx.InvalidCommit, s.commit, SA,
                          parents=[c3, ghost], time_ms=400)

    def test_impact_needs_report(self):
        s = basic_store()
        s.put(rec("t", "1", [F("x", 1, vr.Int(1))]))
        rep = sha256(b"report")
        self.assertRaises(vx.InvalidCommit, s.commit, SA, time_ms=100,
                          impact=rep, ensure_sessions=False)
        c1 = s.commit(SA, time_ms=100, impact=rep)
        self.assertIn(rep.hex(),
                      open_snapshot(s, commit=c1).ids("_reports"))

    def test_attribution_session_must_resolve(self):
        s = basic_store()
        s.put(rec("t", "1", [F("x", 1, vr.Int(1))]))
        c1 = s.commit(SA, time_ms=100)
        # 歸屬指到沒登記的工作階段 → 發佈拒絕（ensure_sessions=False 途徑）
        s.put(rec("t", "1", [F("x", 2, vr.Int(2))]))
        self.assertRaises(vx.InvalidCommit, s.commit, SA, time_ms=200,
                          attribution=Attribution([("t", "1", "x", SY)]),
                          ensure_sessions=False)


# ---------------------------------------------------------------------------
# 6.2 命名參照
# ---------------------------------------------------------------------------
class TestRefs(unittest.TestCase):

    def test_name_validation(self):
        for ok in ("main", "proposal/x", "proposal/a/b", "tag/v1.0_2026",
                    "local-archive/20260101T000000.000Z", "tag/x-2"):
            self.assertTrue(check_ref_name(ok))
        for bad in ("", "tags/x", "main/x", "proposal/", "tag/",
                    "tag/.hidden", "tag/a..b", "tag/a b", "tag/" + "a" * 300,
                    "tag/" + "a" * 251 + "x", None):
            if bad is None:
                continue
            self.assertRaises(vx.RefError, check_ref_name, bad)

    def test_archive_name(self):
        self.assertEqual(archive_name(1735689600123),
                         "local-archive/20250101T000000.123Z")
        taken = {archive_name(1735689600123)}
        self.assertEqual(archive_name(1735689600123, taken),
                         "local-archive/20250101T000000.123Z-2")
        taken.add(archive_name(1735689600123, taken))
        self.assertEqual(archive_name(1735689600123, taken),
                         "local-archive/20250101T000000.123Z-3")
        # 產出來的名字必須是合法參照名
        self.assertEqual(check_ref_name(archive_name(0)), "local-archive")

    def test_set_get_ref(self):
        s, (c1, c2, c3) = p1_store()
        self.assertEqual(s.set_ref("tag/v2", c2), "tag")
        self.assertEqual(s.get_ref("tag/v2"), c2)
        self.assertRaises(vx.RefError, s.get_ref, "tag/nope")
        self.assertRaises(vx.RefError, s.set_ref, "bad/name", c1)
        self.assertRaises(vx.CorruptError, s.set_ref, "tag/ghost",
                          sha256(b"ghost"))


# ---------------------------------------------------------------------------
# 6.8 保留與回收的判定
# ---------------------------------------------------------------------------
class TestRetention(unittest.TestCase):

    def test_default_keeps_all(self):
        s, (c1, c2, c3) = p1_store()
        dec = decide_retention(s)
        self.assertEqual(dec.kept, {c1, c2, c3})
        self.assertEqual(dec.prunable, set())
        for ch in (c1, c2, c3):
            self.assertIn("keep_all", dec.reasons[ch])

    def test_keep_last(self):
        s, (c1, c2, c3) = p1_store()
        s.put(rec("players", "p1", [F("name", 4, vr.Str("D"))]))
        c4 = s.commit(SA, time_ms=400)
        dec = decide_retention(s, Retention(keep_last=2, keep_tags=False,
                                            keep_sealed=False))
        self.assertEqual(dec.kept, {c3, c4})
        self.assertEqual(dec.prunable, {c1, c2})

    def test_keep_tags_and_sealed(self):
        s, (c1, c2, c3) = p1_store()
        s.set_ref("tag/keep-c1", c1)
        s.seal(c2)
        dec = decide_retention(s, Retention(keep_last=1, keep_tags=True,
                                            keep_sealed=True))
        self.assertEqual(dec.kept, {c1, c2, c3})
        self.assertIn("tag", dec.reasons[c1])
        self.assertIn("sealed", dec.reasons[c2])
        # 關掉就只剩 keep_last
        dec2 = decide_retention(s, Retention(keep_last=1, keep_tags=False,
                                             keep_sealed=False))
        self.assertEqual(dec2.kept, {c3})

    def test_local_archive_always_kept(self):
        # 6.7：local-archive/* 算保留參照（不受 keep_tags 開關影響）
        s, (c1, c2, c3) = p1_store()
        s.set_ref("local-archive/20260101T000000.000Z", c1)
        dec = decide_retention(s, Retention(keep_last=1, keep_tags=False,
                                            keep_sealed=False))
        self.assertEqual(dec.kept, {c1, c3})
        self.assertIn("local_archive", dec.reasons[c1])

    def test_keep_since_and_min_age(self):
        s, (c1, c2, c3) = p1_store()
        # keep_since=250：時間 ≥ 250 的保留（c2=200 不保留）
        dec = decide_retention(s, Retention(keep_since=250))
        self.assertIn("keep_since", dec.reasons[c3])
        self.assertNotIn("keep_since", dec.reasons[c2])
        # min_age 護欄：比 min_age 新的一律不修剪
        dec2 = decide_retention(s, Retention(keep_last=0), min_age_ms=250,
                                now_ms=350)
        # 350-250=100 → 時間 > 100 的都護住：c2、c3
        self.assertEqual(dec2.kept, {c2, c3})
        dec3 = decide_retention(s, Retention(keep_last=0), min_age_ms=250,
                                now_ms=400)
        # 400-250=150 → c1(100) 可修剪，c2(200)、c3(300) 護住
        self.assertEqual(dec3.kept, {c2, c3})
        self.assertEqual(dec3.prunable, {c1})

    def test_after_switch_old_chain_prunable(self):
        s, (c1, c2, c3) = p1_store()
        s.switch_head(c1)
        s.put(rec("players", "p1", [F("name", 4, vr.Str("X"))]))
        c2b = s.commit(SA, time_ms=250)
        s.switch_head(c3)
        dec = decide_retention(s, Retention(keep_last=1, keep_tags=False,
                                           keep_sealed=False))
        self.assertEqual(dec.prunable, {c1, c2, c2b})
        # 但物件都還在（第一版不真的刪）：c2b 仍然開得成快照
        self.assertEqual(open_snapshot(s, commit=c2b).time_ms, 250)


# ---------------------------------------------------------------------------
# 向量檔
# ---------------------------------------------------------------------------
class TestVectors(unittest.TestCase):

    def test_vectors_file_matches(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "versions_vectors.json")
        if not os.path.exists(path):
            self.skipTest("versions_vectors.json 還沒產生（跑 python versions_ref.py）")
        with open(path, "rb") as f:
            on_disk = f.read()
        self.assertEqual(on_disk[:3] != b"\xef\xbb\xbf", True)  # 無 BOM
        self.assertEqual(on_disk, vx.vectors_json_text().encode("utf-8"))
        doc = json.loads(on_disk.decode("utf-8"))
        # 抽幾個向量重算
        import hashlib as _h
        c1 = doc["commits"]["c1"]
        self.assertEqual(_h.sha256(names.DOM_COMMIT
                                  + bytes.fromhex(c1["object_bytes"])
                                  ).hexdigest(), c1["commit_hash"])
        dr = doc["data_root_object"]
        self.assertEqual(_h.sha256(names.DOM_DB
                                   + bytes.fromhex(dr["bytes"])
                                   ).hexdigest(), dr["db_root"])
        a = doc["attribution_object"]
        self.assertEqual(_h.sha256(names.DOM_ATTRIB
                                   + bytes.fromhex(a["bytes"])
                                   ).hexdigest(), a["attrib_hash"])


if __name__ == "__main__":
    unittest.main()
