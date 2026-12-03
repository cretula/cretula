"""test_prolly_ref.py -- 重算 e2a_golden.rs 的 prolly／db_root 黃金值。

執行：python -m unittest -v test_prolly_ref.py
只用標準函式庫。
"""

from __future__ import annotations

import hashlib
import unittest

import names
import prolly_ref as pr
import cretula_ref as vr

# ---------------------------------------------------------------------------
# e2a_golden.rs 的輸入造法，逐字翻成 Python
# ---------------------------------------------------------------------------
def tree_entries(n: int):
    """`(0..n).map(|i| (format!("k{i:05}"), sha256(i.to_le_bytes())))`"""
    return [
        (("k%05d" % i).encode(), vr.sha256(i.to_bytes(4, "little")))
        for i in range(n)
    ]


def forced_run():
    """1,500 keys of level 0 from a fixed prefix; one run with forced cuts."""
    out = []
    i = 0
    while len(out) < 1500:
        k = ("low%08d" % i).encode()
        i += 1
        if pr.level(k) == 0:
            out.append((k, vr.sha256(i.to_bytes(4, "little"))))
    return out


def hex_sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# 黃金值（e2a_golden.rs 第 133~152 行）
# ---------------------------------------------------------------------------
G_LEVEL = "0"
G_EMPTY_ROOT = "8a30a23ee4b8887b81f48fda2188bd0087907b343d78d2fb4e56f1a8e51ef7fc"
G_LEAF_BYTES_SHA = "b7bc2e72abf45823266657fc14e4a1da0af7f5292ec13a8192005629b9336a07"
G_3_ROOT = "12d9bc1bee123387ab3b1bf514c1bc5255d519393db939d1fa4241d9b53ab407"
G_5000_ROOT = "9144447c63f660ba0221570677da6a5cff61ec1fb810e49c30d920ddfc83b4ee"
G_5000_COUNT = 170
G_RUN_ROOT = "08c60ef3c45cd2f4adf48b25ca34e35ee75bb77d92072f02f84ed2d75af8f772"
G_RUN_COUNT = 4
G_DB_ROOT = "fb7a5065805abfc5ec04de994d45681df23c55b96f9a4a276eca05d2137a4eb1"


class GoldenLevel(unittest.TestCase):
    def test_level_golden(self):
        got = str(pr.level(b"stall.snag:gb-ie:s001"))
        self.assertEqual(got, G_LEVEL)

    def test_level_preimage_spelled_out(self):
        # 獨立於 prolly_ref：手寫前像，數前導零位元
        n = 0
        found = False
        for b in hashlib.sha256(names.DOM_LEVEL + b"stall.snag:gb-ie:s001").digest():
            if b == 0:
                n += 8
                continue
            found = True
            for shift in range(7, -1, -1):
                if b & (1 << shift):
                    break
                n += 1
            break
        self.assertTrue(found)
        self.assertEqual(str(n // 5), G_LEVEL)
        self.assertEqual(pr.level(b"stall.snag:gb-ie:s001"), n // 5)


class GoldenTree(unittest.TestCase):
    def test_empty_root(self):
        self.assertEqual(pr.empty_root().hex(), G_EMPTY_ROOT)

    def test_empty_root_spelled_out(self):
        # 空樹 = 沒有項目的葉節點，位元組 00；雜湊 = SHA256(dom || 00)
        self.assertEqual(hex_sha(names.DOM_NODE + b"\x00"), G_EMPTY_ROOT)
        self.assertEqual(pr.build([]).root.hex(), G_EMPTY_ROOT)
        self.assertEqual(pr.build([]).nodes[0].bytes, b"\x00")

    def test_3_entry_leaf_bytes(self):
        t = pr.build(tree_entries(3))
        self.assertEqual(len(t.nodes), 1)
        self.assertEqual(t.nodes[0].height, 0)
        self.assertEqual(hex_sha(t.nodes[0].bytes), G_LEAF_BYTES_SHA)

    def test_3_entry_root(self):
        self.assertEqual(pr.build(tree_entries(3)).root.hex(), G_3_ROOT)

    def test_5000_entry_root(self):
        self.assertEqual(pr.build(tree_entries(5000)).root.hex(), G_5000_ROOT)

    def test_5000_entry_node_count(self):
        self.assertEqual(len(pr.build(tree_entries(5000)).nodes), G_5000_COUNT)

    def test_forced_run_root(self):
        self.assertEqual(pr.build(forced_run()).root.hex(), G_RUN_ROOT)

    def test_forced_run_node_count(self):
        self.assertEqual(len(pr.build(forced_run()).nodes), G_RUN_COUNT)

    def test_db_root_golden(self):
        big = pr.build(tree_entries(5000))
        other = pr.build(tree_entries(40))
        got = pr.db_root(
            [("b", other.root), ("a", big.root), ("empty", pr.empty_root())]
        )
        self.assertEqual(got.hex(), G_DB_ROOT)


# ---------------------------------------------------------------------------
# 規則本身的性質（規格固定不變）
# ---------------------------------------------------------------------------
class NodeEncoding(unittest.TestCase):
    def test_3_entry_bytes_exact(self):
        """3 項節點位元組：00 | 00 06 k00000 H | 05 01 1 H | 05 01 2 H。"""
        es = tree_entries(3)
        got = pr.build(es).nodes[0].bytes
        want = bytearray(b"\x00")
        prev = b""
        for k, h in es:
            p = pr._common_prefix_len(prev, k)
            suffix = k[p:]
            want += vr.leb128(p) + vr.leb128(len(suffix)) + suffix + h
            prev = k
        self.assertEqual(got, bytes(want))
        self.assertEqual(got[:9], b"\x00\x00\x06k00000")
        self.assertEqual(got[41:44], b"\x05\x01\x31")  # 5,1,"1"

    def test_roundtrip(self):
        for n in (0, 1, 3, 40, 5000):
            t = pr.build(tree_entries(n))
            for node in t.nodes:
                height, items = pr.decode_node(node.bytes)
                self.assertEqual(height, node.height)
                self.assertEqual(items[-1][0] if items else b"", node.last_key)
                self.assertEqual(pr.node_hash(pr.encode_node(height, items)), node.hash)

    def test_common_prefix_is_longest(self):
        # 非最長共同前綴必須拒收：前一鍵 abcde1，第二鍵 abcde2 的共同前綴是 5。
        # 故意寫成 4 + 後綴 "e2"，鍵還是 abcde2、順序也合法，只有前綴不是最長。
        h1, h2 = b"\x01" * 32, b"\x02" * 32
        good = pr.encode_node(0, [(b"abcde1", h1), (b"abcde2", h2)])
        bad = bytearray(good)
        # 定位第二項：1 + (1+1+6+32) = 41
        self.assertEqual(bad[41], 5)
        bad[41] = 4
        bad[42] = 2
        bad[43:45] = b"e2"
        with self.assertRaises(pr.ProllyError):
            pr.decode_node(bytes(bad))
        # 對照：沒動的編碼解得回來
        self.assertEqual(pr.decode_node(good)[1][1][0], b"abcde2")

    def test_inner_node_not_empty(self):
        with self.assertRaises(pr.ProllyError):
            pr.encode_node(1, [])

    def test_height_limit(self):
        with self.assertRaises(pr.ProllyError):
            pr.encode_node(65, [])

    def test_key_length_limit(self):
        with self.assertRaises(pr.ProllyError):
            pr.level(b"")
        with self.assertRaises(pr.ProllyError):
            pr.level(b"x" * 1025)


class SplitRules(unittest.TestCase):
    def test_forced_cut_at_512(self):
        t = pr.build(forced_run())
        leaves = t.levels()[0]
        self.assertEqual([n.count for n in leaves], [512, 512, 476])
        self.assertEqual(len(t.levels()), 2)  # 葉層 + 根
        self.assertEqual(t.levels()[1][0].count, 3)

    def test_no_single_child_root(self):
        # 只要某一層只剩一個節點，它就是根（高度不再增加）
        for n in range(1, 200):
            t = pr.build(tree_entries(n))
            top = max(t.levels())
            self.assertEqual(len(t.levels()[top]), 1)
            self.assertEqual(t.root, t.levels()[top][0].hash)
            if top > 0:
                self.assertGreater(len(t.levels()[top - 1]), 1)

    def test_leaf_cut_when_level_ge_1(self):
        es = tree_entries(200)
        leaves = pr.build(es).levels()[0]
        # 每個葉節點的最後一鍵（除了全樹最後一鍵）必須 level ≥ 1 或滿 512
        for node in leaves[:-1]:
            self.assertEqual(pr.level(node.last_key) >= 1, True)
            self.assertLess(node.count, 512)

    def test_shape_depends_only_on_sorted_keys(self):
        es = tree_entries(300)
        a = pr.build(es)
        b = pr.build(sorted(reversed(es), key=lambda x: x[0]))
        self.assertEqual(a.root, b.root)
        # 只換雜湊不改形狀
        c = pr.build([(k, b"\x11" * 32) for k, _ in es])
        self.assertEqual([(n.height, n.count) for n in a.nodes],
                         [(n.height, n.count) for n in c.nodes])

    def test_strictly_increasing_required(self):
        es = tree_entries(3)
        with self.assertRaises(pr.ProllyError):
            pr.build([es[0], es[0]])

    def test_fanout_average_near_32(self):
        # level(id) 的平均扇出：P(level >= 1) ≈ 1/32
        n = 20000
        cuts = sum(1 for i in range(n) if pr.level(("x%06d" % i).encode()) >= 1)
        self.assertAlmostEqual(cuts / n, 1 / 32, delta=0.006)


class DbRoot(unittest.TestCase):
    def test_empty_table_filtered(self):
        big = pr.build(tree_entries(5000))
        other = pr.build(tree_entries(40))
        with_empty = pr.db_root(
            [("b", other.root), ("a", big.root), ("empty", pr.empty_root())]
        )
        without = pr.db_root([("b", other.root), ("a", big.root)])
        self.assertEqual(with_empty, without)

    def test_sorted_by_table_name_bytes(self):
        r1 = b"\x01" * 32
        r2 = b"\x02" * 32
        self.assertEqual(
            pr.db_root([("b", r2), ("a", r1)]),
            pr.db_root([("a", r1), ("b", r2)]),
        )

    def test_single_table_spelled_out(self):
        r = pr.build(tree_entries(40)).root
        want = hashlib.sha256(
            names.DOM_DB + vr.leb128(1) + b"a" + r
        ).hexdigest()
        self.assertEqual(pr.db_root([("a", r)]).hex(), want)


if __name__ == "__main__":
    unittest.main(verbosity=2)
