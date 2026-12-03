"""prolly_ref.py -- Independent Python 3 reference for Prolly trees, db_root, and node hashing.

Standard library only; CE, hashing, and LEB128 reuse cretula_ref.py.
Does not import or read any Rust outputs.
"""

from __future__ import annotations

import hashlib

import cretula_ref as vr
from names import DOM_LEVEL, DOM_NODE
from cretula_ref import leb128, sha256

# ---------------------------------------------------------------------------
# 6.1：level(id) = floor(前導零位元數(SHA256("cretula/v1/level\0" || id)) / 5)
#      "平均扇出 32"
# ---------------------------------------------------------------------------
LEVEL_FANOUT_BITS = 5              # 6.1：÷5 -> 平均扇出 32
MAX_HEIGHT = 64                    # 6.1：高度 ≤ 64
MAX_NODE_ITEMS = 512               # 6.1：連續 512 項沒有切點時強制切
MIN_KEY_BYTES = 1                  # 6.1：鍵 1～1024 位元組
MAX_KEY_BYTES = 1024

EMPTY_ROOT_BYTES = b"\x00"         # 6.1：空樹是一個沒有項目的葉節點（位元組 00）


class ProllyError(ValueError):
    """6.1 的形狀／編碼錯誤。"""


def leading_zero_bits(digest: bytes) -> int:
    """digest 的前導零位元數（第一個 1 位之前的 0 位數）。"""
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        # b != 0：數最高位的 0
        for shift in range(7, -1, -1):
            if b & (1 << shift):
                return n
            n += 1
        return n  # 到不了
    return n


def level(key: bytes) -> int:
    """level(id) = floor(前導零位元數(SHA256("cretula/v1/level\\0" || id)) / 5)（6.1）。"""
    if not isinstance(key, (bytes, bytearray)):
        raise ProllyError("level 的鍵必須是位元組")
    key = bytes(key)
    _check_key(key)
    return leading_zero_bits(sha256(DOM_LEVEL + key)) // LEVEL_FANOUT_BITS


# ---------------------------------------------------------------------------
# 6.1：節點位元組
#   高度 u8 | 項目…
#   項目 = LEB128 共同前綴長 | LEB128 後綴長 | 後綴 | 雜湊[32]
#   共同前綴必須取到跟前一鍵的最長共同前綴
# ---------------------------------------------------------------------------
def _check_key(key: bytes) -> None:
    if len(key) < MIN_KEY_BYTES or len(key) > MAX_KEY_BYTES:
        raise ProllyError("鍵長度必須 1~1024 位元組（實際 %d）" % len(key))


def _common_prefix_len(a: bytes, b: bytes) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def encode_node(height: int, items) -> bytes:
    """6.1 節點位元組。items = [(key, hash32), …]，鍵已依序、嚴格遞增。

    第一項的前一鍵視為空字串，故共同前綴長為 0（最長共同前綴的定義）。
    """
    if not 0 <= height <= MAX_HEIGHT:
        raise ProllyError("高度必須 ≤ 64")
    items = [(bytes(k), bytes(h)) for k, h in items]
    if height > 0 and not items:
        raise ProllyError("內節點不可為空（6.1）")
    out = bytearray()
    out.append(height)
    prev = b""
    for i, (key, h) in enumerate(items):
        _check_key(key)
        if len(h) != 32:
            raise ProllyError("節點項目的雜湊必須 32 位元組")
        if i > 0 and key <= items[i - 1][0]:
            raise ProllyError("鍵必須嚴格遞增")
        p = _common_prefix_len(prev, key)
        suffix = key[p:]
        out += leb128(p)
        out += leb128(len(suffix))
        out += suffix
        out += h
        prev = key
    if len(items) > MAX_NODE_ITEMS:
        raise ProllyError("節點超過 512 項")
    return bytes(out)


def decode_node(data: bytes):
    """解節點位元組，回 (高度, [(鍵, 雜湊), …])。與編碼用同一組限制。

    共同前綴必須等於「跟前一鍵的最長共同前綴」，所以每個節點只有一種合法寫法。
    """
    if not data:
        raise ProllyError("節點位元組為空")
    height = data[0]
    if height > MAX_HEIGHT:
        raise ProllyError("高度 > 64")
    pos = 1
    items = []
    prev = b""
    while pos < len(data):
        p, pos = vr.read_leb128(data, pos)
        slen, pos = vr.read_leb128(data, pos)
        if pos + slen > len(data):
            raise ProllyError("後綴被截斷")
        suffix = data[pos:pos + slen]
        pos += slen
        if pos + 32 > len(data):
            raise ProllyError("雜湊被截斷")
        h = data[pos:pos + 32]
        pos += 32
        key = prev[:p] + suffix
        _check_key(key)
        if p != _common_prefix_len(prev, key):
            raise ProllyError("共同前綴不是最長共同前綴")
        if items and key <= items[-1][0]:
            raise ProllyError("鍵必須嚴格遞增")
        items.append((key, h))
        prev = key
    if height > 0 and not items:
        raise ProllyError("內節點不可為空（6.1）")
    if len(items) > MAX_NODE_ITEMS:
        raise ProllyError("節點超過 512 項")
    return height, items


def node_hash(node_bytes: bytes) -> bytes:
    """node_hash(n) = SHA256("cretula/v1/node\\0" || 節點位元組)（3.3）。"""
    return sha256(DOM_NODE + node_bytes)


# ---------------------------------------------------------------------------
# 6.1：切分與建樹
#   高度 h 的節點在項目鍵 level ≥ h+1 處切，或已滿 512 項時切；
#   每次切完計數歸零；每層由左至右切，末尾收尾；
#   某一層只剩一個節點時它就是根（不留只有一個子節點的根）。
# ---------------------------------------------------------------------------
class Node:
    """建出來的一個節點：高度、位元組、雜湊、最後一個鍵。"""

    __slots__ = ("height", "bytes", "hash", "last_key", "first_key", "count")

    def __init__(self, height, data, last_key, first_key, count):
        self.height = height
        self.bytes = data
        self.hash = node_hash(data)
        self.last_key = last_key
        self.first_key = first_key
        self.count = count

    def __repr__(self):
        return "Node(h=%d, %d items, %s)" % (self.height, self.count, self.hash.hex()[:12])


class Tree:
    """建好的樹：根雜湊、所有節點（由低層到高層、每層由左至右）。"""

    __slots__ = ("root", "nodes")

    def __init__(self, root, nodes):
        self.root = root
        self.nodes = nodes

    def levels(self):
        """回 {高度: [Node, …]}。"""
        out = {}
        for n in self.nodes:
            out.setdefault(n.height, []).append(n)
        return out


def _split_entries(entries, height):
    """把這一層的 (鍵, 雜湊) 切成若干節點（6.1 的切點規則）。

    切點：項目鍵 level ≥ height+1，或已滿 512 項。切完計數歸零；
    末尾不足一組的收尾成最後一個節點。
    """
    groups = []
    cur = []
    for key, h in entries:
        cur.append((key, h))
        if len(cur) >= MAX_NODE_ITEMS or level(key) >= height + 1:
            groups.append(cur)
            cur = []
    if cur:
        groups.append(cur)
    return groups


def build(entries) -> Tree:
    """由有序 (鍵, 雜湊) 清單建 prolly 樹（6.1）。

    空清單 -> 一個沒有項目的葉節點（位元組 00）。
    """
    items = [(bytes(k), bytes(h)) for k, h in entries]
    for i, (k, h) in enumerate(items):
        _check_key(k)
        if len(h) != 32:
            raise ProllyError("葉雜湊必須 32 位元組")
        if i > 0 and k <= items[i - 1][0]:
            raise ProllyError("鍵必須嚴格遞增")
    nodes = []
    if not items:
        data = encode_node(0, [])
        nodes.append(Node(0, data, b"", b"", 0))
        return Tree(nodes[0].hash, nodes)

    cur = items
    height = 0
    while True:
        if height > MAX_HEIGHT:
            raise ProllyError("樹高 > 64")
        groups = _split_entries(cur, height)
        made = []
        for g in groups:
            data = encode_node(height, g)
            node = Node(height, data, g[-1][0], g[0][0], len(g))
            nodes.append(node)
            made.append(node)
        if len(made) == 1:
            return Tree(made[0].hash, nodes)
        cur = [(n.last_key, n.hash) for n in made]
        height += 1


def empty_root() -> bytes:
    """6.1／3.3：空樹是一個沒有項目的葉節點（位元組 00）的節點雜湊。"""
    return node_hash(EMPTY_ROOT_BYTES)


# ---------------------------------------------------------------------------
# 3.3：db_root
#   db_root = SHA256("cretula/v1/db\0" || 依表名位元組序的
#                     (LEB128(len(表名)) || 表名 || table_root)…)
#   「空表不列」：根等於空樹根的表示不列入（3.3 第 69 行）。
#   golden 就是這樣：傳入的 ("empty", empty_root()) 被濾掉。
# ---------------------------------------------------------------------------
_EMPTY_ROOT_CACHE = None


def db_root(tables) -> bytes:
    """由 (表名, table_root) 清單算 db_root；根為空樹根的表不列（3.3）。"""
    global _EMPTY_ROOT_CACHE
    if _EMPTY_ROOT_CACHE is None:
        _EMPTY_ROOT_CACHE = empty_root()
    kept = [(name, bytes(root)) for name, root in tables if bytes(root) != _EMPTY_ROOT_CACHE]
    return vr.db_root(kept)


def table_root(entries) -> bytes:
    """表 t 的 prolly 樹根（3.3）。"""
    return build(entries).root
