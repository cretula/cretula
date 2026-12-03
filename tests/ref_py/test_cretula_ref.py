"""test_cretula_ref.py -- 用 e2a_golden.rs 的黃金值驗證 cretula_ref.py。

只跑 3.3／3.4 算得出來的值：vcommit、CE、紀錄物件位元組、record_hash、
遮蔽版、content_hash、nonce 合併、MerkleList／空根。
prolly（節點編碼、table_root、level）由 prolly_ref.py 單獨測試，此處略過。
"""

import hashlib
import unittest

import names
import cretula_ref as V


def nonce(seed: int) -> bytes:
    """對應 e2a_golden.rs 的 nonce(seed)：seed*16 + i（u8 環繞）。"""
    return bytes(((seed * 16 + i) & 0xFF) for i in range(16))


def sample() -> V.Record:
    """逐字照 e2a_golden.rs 的 sample()。"""
    values = [
        ("_origin", V.Str("9c1e2b7a04d1")),
        ("kind", V.Str("stall.snag")),
        ("cc", V.List([V.Str("ie")])),
        ("weight", V.Int(3)),
        ("ratio", V.Num("1.50")),
        ("body.text", V.Str("Hang on, the code went to my old phone.\nLet me find it.")),
        (
            "sources",
            V.List([
                V.Map([
                    ("_k", V.Str("9c1e2b7a04d1-1")),
                    ("url", V.Str("https://example.org/guide")),
                    ("supports", V.Str("yes")),
                ]),
                V.Str("loose"),
            ]),
        ),
        ("flags", V.Map([("b", V.Bool(True)), ("a", V.NULL)])),
        ("raw", V.Bytes(b"\x00\xff")),
        ("see", V.Ref("stall.snag:gb-ie:s002")),
    ]
    r = V.Record("stall", "stall.snag:gb-ie:s001")
    for i, (name, value) in enumerate(values):
        r.fields.append(V.Field(name, nonce(i), value))
    return r


def hexsha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class GoldenVectors(unittest.TestCase):
    def test_vcommit_hello(self):
        # 黃金值：("vcommit(nonce 0, str hello)", ...)
        self.assertEqual(
            V.vcommit(nonce(0), V.Str("hello")).hex(),
            "ac7ca13d9a67c2e3210dab5a7c06b4b281babed72418b27452d844044c644e6f",
        )

    def test_field_leaf_spelled_out(self):
        # 逐字照黃金測試的前置影像："cretula/v1/field\0\x04name" || commit
        commit = bytes.fromhex(
            "ac7ca13d9a67c2e3210dab5a7c06b4b281babed72418b27452d844044c644e6f"
        )
        want = hexsha(names.DOM_FIELD + b"\x04name" + commit)
        self.assertEqual(V.field_leaf("name", commit).hex(), want)

    def test_record_hash_spelled_out(self):
        commit = bytes.fromhex(
            "ac7ca13d9a67c2e3210dab5a7c06b4b281babed72418b27452d844044c644e6f"
        )
        leaf = V.field_leaf("name", commit)
        want = hexsha(names.DOM_RECORD + b"t\0i\0\x01" + leaf)
        self.assertEqual(V.record_hash_parts("t", "i", [leaf]).hex(), want)

    def test_empty_record_hash(self):
        want = hexsha(names.DOM_RECORD + b"t\0i\0\x00" + b"\x00" * 32)
        self.assertEqual(V.record_hash_parts("t", "i", []).hex(), want)
        self.assertEqual(V.Record("t", "i").hash().hex(), want)

    def test_ce_preserves_map_order(self):
        # 黃金值：("ce of {b, a} keeps order", ...)
        r = sample()
        ce = V.ce_encode(r.fields[7].value)
        self.assertEqual(ce.hex(), "0802016202016100")
        # 黃金值的 hex() = sha256(bytes).to_hex()，不是位元組本身的十六進位
        self.assertEqual(
            hexsha(ce),
            "cb89d3178940a2c01da675a8f2086004f6304d18234cc90e1af4eb1c3e00055d",
        )
        # 反序必須不同
        rev = V.ce_encode(V.Map([("a", V.NULL), ("b", V.Bool(True))]))
        self.assertNotEqual(rev, ce)

    def test_full_object_bytes(self):
        full = sample().encode()
        self.assertEqual(len(full), 468)  # ("record full bytes len", "468")
        self.assertEqual(
            hexsha(full),
            "cdc9c7ac58e663b40f780b668b4a2dc6613ceb005ff3c12f0699ceb9c2efb12a",
        )

    def test_record_hash(self):
        self.assertEqual(
            sample().hash().hex(),
            "395046c98bc056be2726fa254412b80e79c990c4956b185295314d1c8fbabfbb",
        )

    def test_masked_object_bytes(self):
        masked = sample().mask()
        data = masked.encode()
        self.assertEqual(len(data), 411)  # ("record masked bytes len", "411")
        self.assertEqual(
            hexsha(data),
            "8c94efc35616e69122a2f5a90f167284c38d346c97472fc7b99342b96424001d",
        )

    def test_masked_recomputes_record_hash(self):
        masked = sample().mask()
        self.assertEqual(masked.hash(), sample().hash())

    def test_masked_parse_roundtrip(self):
        masked = sample().mask()
        parsed = V.parse_masked_object(masked.encode())
        self.assertEqual(parsed.table, "stall")
        self.assertEqual(parsed.id, "stall.snag:gb-ie:s001")
        self.assertEqual(parsed.entries, masked.entries)
        self.assertEqual(parsed.hash(), sample().hash())
        self.assertEqual(parsed.encode(), masked.encode())

    def test_full_parse_roundtrip(self):
        r = sample()
        parsed = V.parse_record_object(r.encode())
        self.assertIsInstance(parsed, V.Record)
        self.assertEqual(parsed.table, r.table)
        self.assertEqual(parsed.id, r.id)
        self.assertEqual(parsed.fields, r.fields)
        self.assertEqual(parsed.hash(), r.hash())
        self.assertEqual(parsed.encode(), r.encode())

    def test_content_hash_without_origin(self):
        self.assertEqual(
            sample().content_hash(lambda n: n != "_origin").hex(),
            "e7161233b0f49069626565de249e1da445a977feb0d1897349ad74c1563d2408",
        )

    def test_merge_nonce(self):
        got = V.merge_nonce(nonce(1), nonce(2))
        self.assertEqual(len(got), 16)
        # 黃金值是 sha256(merge_nonce(...))，即對 16 位元組輸出再雜一次
        self.assertEqual(
            hashlib.sha256(got).hexdigest(),
            "c322cc77e7230ab064b0c53722cbf97f610d87fb430ede779c25e6cc23a131c4",
        )
        # 前置影像逐字：dom || min || max（min/max 是位元組序，非引數序）
        dom = names.DOM_NONCE_MERGE
        self.assertEqual(
            got, hashlib.sha256(dom + nonce(1) + nonce(2)).digest()[:16]
        )
        self.assertEqual(V.merge_nonce(nonce(2), nonce(1)), got)

    def test_merkle_list_shape(self):
        # RFC 6962：n=3 左子樹 2、右子樹 1；n=2 兩葉一內節點。
        leaf = [V.sha256(bytes([i]) * 32) for i in range(3)]
        n2 = V.sha256(V.DOM_MERKLE + leaf[0] + leaf[1])
        n3 = V.sha256(V.DOM_MERKLE + n2 + leaf[2])
        self.assertEqual(V.merkle_list(leaf), n3)
        self.assertEqual(V.merkle_list([]), b"\x00" * 32)
        self.assertEqual(V.merkle_list([leaf[0]]), leaf[0])

    def test_db_root_field_order_and_leb(self):
        # 無法重算黃金 db root（缺 40-entry prolly 根，6.1），但可驗證
        # 網域、排序與 LEB128 長度格式：手寫前置影像與實作比對。
        a, b = bytes([0xAA]) * 32, bytes([0xBB]) * 32
        pre = (
            names.DOM_DB
            + b"\x01a" + a
            + b"\x01b" + b          # 位元組序：a < b < empty
            + b"\x05empty" + b"\x00" * 32
        )
        self.assertEqual(
            V.db_root([("b", b), ("a", a), ("empty", b"\x00" * 32)]),
            hashlib.sha256(pre).digest(),
        )

    def test_display(self):
        h = bytes(range(32))
        self.assertTrue(V.display(h).startswith("v1:"))
        self.assertEqual(len(V.display(h)), 3 + 64)
        self.assertEqual(V.short_display(h), "v1:" + h.hex()[:12])


if __name__ == "__main__":
    unittest.main(verbosity=2)
