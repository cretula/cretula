# -*- coding: utf-8 -*-
"""commit_ref 對上 e2b 黃金向量與合成標頭。

輸入為固定測試向量，期望值是 tests/e2b_commit.rs 的八條黃金值，
以及對應的 unattributed id 與前三個 nonce。
NOTES 那一列的省略號是 test_systables_ref.UnattributedTest.make：
touched (note,b) (card,z) (note,a) (note,b)，deleted (note,c) (card,d)，
started_ms 42。樹葉是該黃金案例的鍵 k0000… 與 SHA256(tag || index)。

長名字兩組的長度、原文 SHA-256、網域雜湊與開頭位元組，是 commit_ref 與
引擎函式各算一次、逐位元組相同之後寫下的。16384 位元組的名字兩邊都拒。
"""

import unittest

import prolly_ref
import commit_ref as cr
from cretula_ref import sha256


def h(seed):
    return bytes([seed]) * 32


def tree(n, tag):
    entries = []
    for i in range(n):
        entries.append((("k%04d" % i).encode("ascii"), sha256(bytes([tag, i]))))
    return prolly_ref.build(entries).root


def vectors():
    minimal = cr.encode_commit([], h(3), [], 1, h(6))
    sample = cr.encode_commit(
        [h(1), h(2)],
        h(3),
        [(0, h(4)), (4, h(5))],
        1_795_000_000_123,
        h(6),
        attribution=h(8),
        proposal=h(7),
        git=(bytes([0xAB]) * 20, [bytes([0x11]) * 20, bytes([0x22]) * 20]),
    )
    attrib = cr.encode_attribution([
        ("alpha", "a1", "text", h(10)),
        ("alpha", "a1", "", h(9)),
    ])
    tables = [("b", tree(3, 2)), ("a", tree(40, 1)), ("empty", prolly_ref.empty_root())]
    db = cr.db_object_bytes(tables)
    nothing = cr.db_object_bytes([])
    touched = [("note", "b"), ("card", "z"), ("note", "a"), ("note", "b")]
    deleted = [("note", "c"), ("card", "d")]
    sid = cr.unattributed_id(touched, deleted, 42)
    # 空表不列，表名位元組序：a 然後 b。每段是 LEB128(1) || 名 || 根。
    names_ok = db[:2] == b"\x01a" and db[34:36] == b"\x01b" and len(db) == 68
    return {
        "minimal commit hash": cr.commit_hash(minimal).hex(),
        "sample commit bytes sha256": sha256(sample).hex(),
        "sample commit bytes len": str(len(sample)),
        "sample commit hash": cr.commit_hash(sample).hex(),
        "sample state hash": cr.state_hash(h(3), [(0, h(4)), (4, h(5))]).hex(),
        "sample attribution hash": cr.attrib_hash(attrib).hex(),
        "db root of a, b, empty": cr.db_root_hash(tables).hex(),
        "db root of nothing": cr.db_root_hash([]).hex(),
        "unattributed id": sid.hex(),
        "unattributed nonce 0": cr.derived_nonce(sid, 0).hex(),
        "unattributed nonce 1": cr.derived_nonce(sid, 1).hex(),
        "unattributed nonce 2": cr.derived_nonce(sid, 2).hex(),
        "db object drops empty and sorts names": names_ok,
        "db object of nothing is empty": nothing == b"",
    }


# tests/e2b_commit.rs golden_vectors 與對應的合成標頭參考值。
EXPECTED = {
    "minimal commit hash": "0fe61c6fa9de255ba4450c6fc4094848183763b467c0b46caf08013e38f97bd2",
    "sample commit bytes sha256": "a78f0cc7495819917341fbe6c40d6e88eef9d24897af9fc96091f1b0d40bd2a1",
    "sample commit bytes len": "333",
    "sample commit hash": "0d500d73c549e4180ff023683728f415cbe8d0f47cd398eb76dfd40cd4d7a397",
    "sample state hash": "6ea4a35c667bf731ff9d4ac6af44bd49227ba1c6ef53bd1573d1e9107912ccfb",
    "sample attribution hash": "a059a82946ecce1cfa6cd7cabbabc9230824ee9e183f9970bb981c0b4a7c863e",
    "db root of a, b, empty": "f995c0c291ea16f6e930871bbc053eefa57a8824a488485814b1f0377ec39a61",
    "db root of nothing": "f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7",
    "unattributed id": "5280825748034fccb9a4ec33eaae5e78549fedf83aa656abe30640be568eca54",
    "unattributed nonce 0": "36cca87aa01d2082af356eb846114bac",
    "unattributed nonce 1": "3e94b6c778647fcea0df8cb8235603d5",
    "unattributed nonce 2": "57893b86e76323ce0118d63ecf7b1a7c",
}


class CommitGoldenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.got = vectors()

    def test_shape(self):
        self.assertTrue(self.got["db object drops empty and sorts names"])
        self.assertTrue(self.got["db object of nothing is empty"])

    def test_goldens(self):
        bad = []
        for name, want in EXPECTED.items():
            got = self.got[name]
            if got != want:
                bad.append("%s\n  got  %s\n  want %s" % (name, got, want))
        self.assertFalse(bad, "逐位元組不相同：\n" + "\n".join(bad))


def _pack(label, kind, blob):
    domain = {
        "attrib": b"cretula/v1/attrib\0",
        "db": b"cretula/v1/db\0",
        "commit": b"cretula/v1/commit\0",
    }[kind]
    return {
        label + " len": str(len(blob)),
        label + " raw": sha256(blob).hex(),
        label + " dom": sha256(domain + blob).hex(),
        label + " head": blob[:8].hex(),
    }


def long_name_blobs():
    """兩組合法長名字，加上提交物件裡的 2／3 位元組 LEB128。

    表名 128、id 512、欄位 255 都要 2 位元組 LEB128。提交物件沒有這三種
    名字；name128 的 time_ms=128 是 2 位元組，id512 的 128 個級別是
    2 位元組計數、time_ms=16384 是 3 位元組。
    """
    empty = cr.empty_tree_root()
    t128 = "T" * 128
    m128 = "m" * 128
    n128 = "n" * 128
    id512 = "d" * 512
    field255 = "c" * 255
    a1 = cr.encode_attribution([(t128, "I" * 128, "F" * 128, h(9))])
    d1 = cr.db_object_bytes([("zzz", empty), (t128, h(4)), ("a", h(3))])
    c1 = cr.encode_commit(
        [h(1), h(2)], cr.db_root_hash([("zzz", empty), (t128, h(4)), ("a", h(3))]),
        [(0, h(5)), (4, h(6))], 128, h(7),
        attribution=cr.attrib_hash(a1),
    )
    a2 = cr.encode_attribution([
        (m128, id512, field255, h(10)),
        (m128, id512, "", h(9)),
    ])
    d2 = cr.db_object_bytes([(n128, h(11)), (m128, h(8))])
    c2 = cr.encode_commit(
        [], cr.db_root_hash([(n128, h(11)), (m128, h(8))]),
        [(i, h((i + 1) & 255)) for i in range(128)],
        16384, h(7), attribution=cr.attrib_hash(a2),
    )
    return a1, d1, c1, a2, d2, c2


# 與引擎呼叫 Attribution::new、hashing::encode_db、Commit::encode 的輸出相同。
LONG_EXPECTED = {
    "name128 attrib len": "424",
    "name128 attrib raw": "a1bc4d5c4eddc30d60da02a9eebf9e2724d29f76edcade6aecba914f27a3841b",
    "name128 attrib dom": "5fac77ba1abcd4c0c6be1e5985b2b6f84f5fa6c521814707951153990ac90ba1",
    "name128 attrib head": "0101800154545454",
    "name128 db len": "196",
    "name128 db raw": "3cf2eb24224fe8b9996c652e35c614eebe47f2604bbf46eedf8389a0c6533f22",
    "name128 db dom": "61ad5c74d286ff2d842c02eb8053c64a8c302db385f2d22ed5b1651d1f399069",
    "name128 db head": "8001545454545454",
    "name128 commit len": "235",
    "name128 commit raw": "98b0a42a02efeffd2dcbb853d312a4a2d60f5427c74dc6a525b0ee17a8af90ca",
    "name128 commit dom": "e9fbefb671a32438a3e1403efd4096bc42bb0d9008c1ade7770cf36834ed5d98",
    "name128 commit head": "0102010101010101",
    "id512 attrib len": "1612",
    "id512 attrib raw": "df765fe2862b7955542da9854ccf810466b2798fe6c822530767810f9d02ddad",
    "id512 attrib dom": "fe975be2710a9829444b8514ac669ebcb27abc6e63e2d961395b0a9ca7bf468c",
    "id512 attrib head": "010280016d6d6d6d",
    "id512 db len": "324",
    "id512 db raw": "b96f03f01f4ecd992d81787e9926f1657f525e95223415dfcf5dea7ccb668e45",
    "id512 db dom": "a7d3c4299a817863d29fe7814233419e878b74ab3b6e68069af6d9db89d76437",
    "id512 db head": "80016d6d6d6d6d6d",
    "id512 commit len": "4331",
    "id512 commit raw": "e2e00ae4cbbb8fb618ba263fda913d7d1d09673e9da79109896301e4e0f4c2bf",
    "id512 commit dom": "394021084cfc132df10b2c5585776ebb0d3a2a3fde95fa24d5986ba5f20d4a3c",
    "id512 commit head": "0100a7d3c4299a81",
}


class LongNameLeb128Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blobs = long_name_blobs()

    def test_matches_engine(self):
        a1, d1, c1, a2, d2, c2 = self.blobs
        got = {}
        got.update(_pack("name128 attrib", "attrib", a1))
        got.update(_pack("name128 db", "db", d1))
        got.update(_pack("name128 commit", "commit", c1))
        got.update(_pack("id512 attrib", "attrib", a2))
        got.update(_pack("id512 db", "db", d2))
        got.update(_pack("id512 commit", "commit", c2))
        bad = []
        for name, want in LONG_EXPECTED.items():
            if got[name] != want:
                bad.append("%s\n  got  %s\n  want %s" % (name, got[name], want))
        self.assertFalse(bad, "長名字向量與引擎不一致：\n" + "\n".join(bad))

    def test_leb128_widths(self):
        a1, d1, c1, a2, _d2, c2 = self.blobs
        self.assertEqual(a1[:4], bytes.fromhex("01018001"))
        self.assertEqual(d1[:2], bytes.fromhex("8001"))
        self.assertEqual(a2[132:134], bytes.fromhex("8004"))
        self.assertEqual(a2[646:647], b"\x00")
        self.assertEqual(a2[1323:1325], bytes.fromhex("ff01"))
        self.assertEqual(c1[165:167], bytes.fromhex("8001"))
        self.assertEqual(c2[34:36], bytes.fromhex("8001"))
        self.assertEqual(c2[4260:4263], bytes.fromhex("808001"))

    def test_sixteen_kib_names_are_refused(self):
        big = "X" * 16384
        with self.assertRaises(cr.CommitRefError):
            cr.encode_attribution([(big, "a", "b", h(9))])
        with self.assertRaises(cr.CommitRefError):
            cr.encode_attribution([("a", big, "b", h(9))])
        with self.assertRaises(cr.CommitRefError):
            cr.encode_attribution([("a", "b", big, h(9))])
        with self.assertRaises(cr.CommitRefError):
            cr.db_object_bytes([(big, h(4))])


if __name__ == "__main__":
    unittest.main()
