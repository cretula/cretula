"""cretula_ref.py -- Independent Python 3 reference for values, canonical encoding (CE), hashing, and records.

Standard library only. Recomputes encodings and digests independently of the
Rust engine for cross-verification.

Core invariants:
    * Does not import or read any Rust outputs.
    * Domain strings include their trailing NUL byte ("...\\0").
"""

from __future__ import annotations

import hashlib
import os

from names import (
    DOM_CONTENT,
    DOM_DB,
    DOM_FIELD,
    DOM_MERKLE,
    DOM_NODE,
    DOM_NONCE_MERGE,
    DOM_RECORD,
    DOM_VCOMMIT,
)

# ---------------------------------------------------------------------------
# 3.1 值型別
# ---------------------------------------------------------------------------
# CE 的型別位元組（3.3）
T_NULL = 0x00
T_FALSE = 0x01
T_TRUE = 0x02
T_INT = 0x03
T_NUM = 0x04
T_STR = 0x05
T_BYTES = 0x06
T_LIST = 0x07
T_MAP = 0x08
T_REF = 0x09

I64_MIN = -(2 ** 63)
I64_MAX = 2 ** 63 - 1

# 紀錄物件版本位元組（3.4）
OBJ_FULL = 0x01
OBJ_MASKED = 0x81

# 3.1 / 3.4 的限制（建庫選項可調，這裡用預設值）
LIMIT_ID_BYTES = 512
LIMIT_DEPTH = 64
LIMIT_RECORD_BYTES = 16 * 1024 * 1024
LIMIT_MASKED_BYTES = 1024 * 1024
LIMIT_STRING_BYTES = 4 * 1024 * 1024
LIMIT_TABLE_NAME_BYTES = 128


class CretulaError(ValueError):
    """編碼／解析／限制錯誤。"""


class LimitError(CretulaError):
    """超過 3.1 / 3.4 的大小限制。"""


# ---------------------------------------------------------------------------
# 值型別。用外層小類別區分 Int / Num / Str / Bytes / Ref，
# 避免 Python 的 bool-is-int 與 bytes-is-str 混淆。
# ---------------------------------------------------------------------------
class Value:
    __slots__ = ()

    def _key(self):
        raise NotImplementedError


class _Null(Value):
    __slots__ = ()

    def __repr__(self):
        return "Null"

    def __eq__(self, other):
        return isinstance(other, _Null)

    def __hash__(self):
        return hash("null")


NULL = _Null()


class Bool(Value):
    __slots__ = ("value",)

    def __init__(self, value: bool):
        self.value = bool(value)

    def __repr__(self):
        return "Bool(%r)" % (self.value,)

    def __eq__(self, other):
        return isinstance(other, Bool) and other.value == self.value

    def __hash__(self):
        return hash(("bool", self.value))


class Int(Value):
    __slots__ = ("value",)

    def __init__(self, value: int):
        value = int(value)
        if not (I64_MIN <= value <= I64_MAX):
            raise LimitError("Int 超出 i64 範圍")
        self.value = value

    def __repr__(self):
        return "Int(%d)" % self.value

    def __eq__(self, other):
        # Int 與 Bool 不同值（3.3：同碼才同值）
        return isinstance(other, Int) and other.value == self.value

    def __hash__(self):
        return hash(("int", self.value))


class Num(Value):
    """3.1：Num(String) 保留十進位原文（1.0、1e3、-0 …）。"""

    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = str(text)

    def __repr__(self):
        return "Num(%r)" % (self.text,)

    def __eq__(self, other):
        return isinstance(other, Num) and other.text == self.text

    def __hash__(self):
        return hash(("num", self.text))


class Str(Value):
    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text if isinstance(text, str) else str(text)

    def __repr__(self):
        return "Str(%r)" % (self.text,)

    def __eq__(self, other):
        return isinstance(other, Str) and other.text == self.text

    def __hash__(self):
        return hash(("str", self.text))


class Bytes(Value):
    __slots__ = ("data",)

    def __init__(self, data: bytes):
        self.data = bytes(data)

    def __repr__(self):
        return "Bytes(%r)" % (self.data,)

    def __eq__(self, other):
        return isinstance(other, Bytes) and other.data == self.data

    def __hash__(self):
        return hash(("bytes", self.data))


class List(Value):
    __slots__ = ("items",)

    def __init__(self, items):
        self.items = list(items)
        for it in self.items:
            _check_value(it)

    def __repr__(self):
        return "List(%r)" % (self.items,)

    def __eq__(self, other):
        return isinstance(other, List) and other.items == self.items

    def __hash__(self):
        return hash(("list", tuple(self.items)))


class Map(Value):
    """3.1：Map(Vec<(String, Value)>) 保留順序、鍵不重複（3.2/3.3）。

    順序是值的一部分：{b, a} 與 {a, b} 不同值、不同位元組。
    """

    __slots__ = ("entries",)

    def __init__(self, entries):
        entries = [(str(k), v) for k, v in entries]
        seen = set()
        for k, v in entries:
            _check_value(v)
            if k in seen:
                raise CretulaError("對照表鍵重複：%r" % (k,))
            seen.add(k)
        self.entries = entries

    def __repr__(self):
        return "Map(%r)" % (self.entries,)

    def __eq__(self, other):
        return isinstance(other, Map) and other.entries == self.entries

    def __hash__(self):
        return hash(("map", tuple(self.entries)))


class Ref(Value):
    __slots__ = ("id",)

    def __init__(self, rid: str):
        self.id = str(rid)

    def __repr__(self):
        return "Ref(%r)" % (self.id,)

    def __eq__(self, other):
        return isinstance(other, Ref) and other.id == self.id

    def __hash__(self):
        return hash(("ref", self.id))


def _check_value(v):
    if not isinstance(v, Value):
        raise CretulaError("不是 Value：%r" % (v,))


# ---------------------------------------------------------------------------
# LEB128（3.3：長度用最短 LEB128）
# ---------------------------------------------------------------------------
def leb128(n: int) -> bytes:
    if n < 0:
        raise CretulaError("LEB128 不接受負數")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_leb128(buf: bytes, pos: int = 0):
    """讀最短 LEB128；非最短編碼視為錯誤（規格要求「最短」）。"""
    start = pos
    shift = 0
    result = 0
    while True:
        if pos >= len(buf):
            raise CretulaError("LEB128 被截斷")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 70:
            raise CretulaError("LEB128 過長")
    if buf[start:pos] != leb128(result):
        raise CretulaError("LEB128 非最短編碼")
    return result, pos


def zigzag_encode(n: int) -> int:
    return n << 1 if n >= 0 else ((-n) << 1) - 1


def zigzag_decode(u: int) -> int:
    return (u >> 1) if not (u & 1) else -((u + 1) >> 1)


# ---------------------------------------------------------------------------
# CE（3.3）
# ---------------------------------------------------------------------------
def ce_encode(v: Value) -> bytes:
    """CE：每值一個型別位元組，長度用最短 LEB128；Map 依存的順序。"""
    out = bytearray()
    _ce(v, out, 0)
    return bytes(out)


def _ce(v, out: bytearray, depth: int) -> None:
    if depth > LIMIT_DEPTH:
        raise LimitError("巢狀深度超過 %d" % LIMIT_DEPTH)
    if isinstance(v, _Null):
        out.append(T_NULL)
    elif isinstance(v, Bool):
        out.append(T_TRUE if v.value else T_FALSE)
    elif isinstance(v, Int):
        out.append(T_INT)
        out += leb128(zigzag_encode(v.value))
    elif isinstance(v, Num):
        b = v.text.encode("utf-8")
        out.append(T_NUM)
        out += leb128(len(b))
        out += b
    elif isinstance(v, Str):
        b = v.text.encode("utf-8")
        if len(b) > LIMIT_STRING_BYTES:
            raise LimitError("字串超過 4 MiB")
        out.append(T_STR)
        out += leb128(len(b))
        out += b
    elif isinstance(v, Bytes):
        out.append(T_BYTES)
        out += leb128(len(v.data))
        out += v.data
    elif isinstance(v, List):
        out.append(T_LIST)
        out += leb128(len(v.items))
        for it in v.items:
            _ce(it, out, depth + 1)
    elif isinstance(v, Map):
        out.append(T_MAP)
        out += leb128(len(v.entries))
        for k, val in v.entries:
            kb = k.encode("utf-8")
            out += leb128(len(kb))
            out += kb
            _ce(val, out, depth + 1)
    elif isinstance(v, Ref):
        b = v.id.encode("utf-8")
        out.append(T_REF)
        out += leb128(len(b))
        out += b
    else:
        raise CretulaError("CE 不認識的值：%r" % (v,))


def ce_decode(buf: bytes, pos: int = 0):
    """解一個 CE 值，回 (Value, 新位置)。"""
    return _ce_decode(buf, 0, 0)


def _ce_decode(buf: bytes, pos: int, depth: int):
    if depth > LIMIT_DEPTH:
        raise LimitError("巢狀深度超過 %d" % LIMIT_DEPTH)
    if pos >= len(buf):
        raise CretulaError("CE 被截斷")
    tag = buf[pos]
    pos += 1
    if tag == T_NULL:
        return NULL, pos
    if tag == T_FALSE:
        return Bool(False), pos
    if tag == T_TRUE:
        return Bool(True), pos
    if tag == T_INT:
        u, pos = read_leb128(buf, pos)
        return Int(zigzag_decode(u)), pos
    if tag == T_NUM:
        n, pos = read_leb128(buf, pos)
        if pos + n > len(buf):
            raise CretulaError("Num 被截斷")
        return Num(buf[pos:pos + n].decode("utf-8")), pos + n
    if tag == T_STR:
        n, pos = read_leb128(buf, pos)
        if pos + n > len(buf):
            raise CretulaError("Str 被截斷")
        return Str(buf[pos:pos + n].decode("utf-8")), pos + n
    if tag == T_BYTES:
        n, pos = read_leb128(buf, pos)
        if pos + n > len(buf):
            raise CretulaError("Bytes 被截斷")
        return Bytes(buf[pos:pos + n]), pos + n
    if tag == T_LIST:
        n, pos = read_leb128(buf, pos)
        items = []
        for _ in range(n):
            it, pos = _ce_decode(buf, pos, depth + 1)
            items.append(it)
        return List(items), pos
    if tag == T_MAP:
        n, pos = read_leb128(buf, pos)
        entries = []
        seen = set()
        for _ in range(n):
            kl, pos = read_leb128(buf, pos)
            if pos + kl > len(buf):
                raise CretulaError("Map 鍵被截斷")
            k = buf[pos:pos + kl].decode("utf-8")
            pos += kl
            if k in seen:
                raise CretulaError("對照表鍵重複：%r" % (k,))
            seen.add(k)
            val, pos = _ce_decode(buf, pos, depth + 1)
            entries.append((k, val))
        return Map(entries), pos
    if tag == T_REF:
        n, pos = read_leb128(buf, pos)
        if pos + n > len(buf):
            raise CretulaError("Ref 被截斷")
        return Ref(buf[pos:pos + n].decode("utf-8")), pos + n
    raise CretulaError("未知 CE 型別位元組 0x%02x" % tag)


# ---------------------------------------------------------------------------
# 3.3 雜湊
# ---------------------------------------------------------------------------
def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# 3.3（含結尾 NUL）。字串在 names.py，由 PREFIX 導出。
# DOM_NODE 給 6.1 用，本檔不實作節點。DOM_NONCE_MERGE 是 3.3 / 3.2 第 5 條。

ZERO32 = b"\x00" * 32


def vcommit(nonce: bytes, v: Value) -> bytes:
    """vcommit(nonce, v) = SHA256("cretula/v1/vcommit\\0" || nonce[16] || CE(v))。"""
    if len(nonce) != 16:
        raise CretulaError("nonce 必須 16 位元組")
    return sha256(DOM_VCOMMIT + nonce + ce_encode(v))


def field_leaf(name: str, c: bytes) -> bytes:
    """field_leaf(n, c) = SHA256("cretula/v1/field\\0" || LEB128(len(n)) || n || c)。"""
    nb = name.encode("utf-8")
    if len(c) != 32:
        raise CretulaError("值承諾必須 32 位元組")
    return sha256(DOM_FIELD + leb128(len(nb)) + nb + c)


def merkle_list(leaves) -> bytes:
    """MerkleList：RFC 6962 切法；n>1 時左子樹是最大的小於 n 的 2 的冪。

    內節點 SHA256("cretula/v1/merkle\\0" || 左 || 右)；一葉就是那葉；
    空清單是 32 個零位元組。
    """
    leaves = list(leaves)
    for lf in leaves:
        if len(lf) != 32:
            raise CretulaError("Merkle 葉必須 32 位元組")

    def mth(lo: int, hi: int) -> bytes:
        n = hi - lo
        if n == 0:
            return ZERO32
        if n == 1:
            return leaves[lo]
        k = 1
        while (k << 1) < n:
            k <<= 1
        return sha256(DOM_MERKLE + mth(lo, lo + k) + mth(lo + k, hi))

    return mth(0, len(leaves))


def _name_bytes(name: str) -> bytes:
    if "\x00" in name:
        raise CretulaError("表名／id／欄位名不准含 NUL")
    return name.encode("utf-8")


def record_hash_parts(table: str, rid: str, leaves) -> bytes:
    """record_hash(r) = SHA256(dom || table || 0 || id || 0 || LEB128(N) || MerkleList)。"""
    tb = _name_bytes(table)
    ib = _name_bytes(rid)
    leaves = list(leaves)
    return sha256(DOM_RECORD + tb + b"\x00" + ib + b"\x00" + leb128(len(leaves)) + merkle_list(leaves))


def content_hash_parts(table: str, rid: str, leaves) -> bytes:
    tb = _name_bytes(table)
    ib = _name_bytes(rid)
    leaves = list(leaves)
    return sha256(DOM_CONTENT + tb + b"\x00" + ib + b"\x00" + leb128(len(leaves)) + merkle_list(leaves))


def db_root(tables) -> bytes:
    """db_root = SHA256("cretula/v1/db\\0" || 依表名位元組序的
    (LEB128(len(表名)) || 表名 || table_root)…)。

    規格說「空表不列」。本函式不判斷「空」（那需要 prolly 根，6.1），
    照傳入的 (表名, 根) 全部列入；呼叫端要自己濾掉空表。
    黃金向量的 db_root 就是把一張明確給出的空表根也列入，故如此設計。
    """
    items = []
    for name, root in tables:
        nb = _name_bytes(name)
        if len(nb) < 1 or len(nb) > LIMIT_TABLE_NAME_BYTES:
            raise CretulaError("表名長度必須 1~128 位元組")
        if len(root) != 32:
            raise CretulaError("表根必須 32 位元組")
        items.append((nb, root))
    items.sort(key=lambda x: x[0])
    # 表名不可重複
    for i in range(1, len(items)):
        if items[i][0] == items[i - 1][0]:
            raise CretulaError("db_root 表名重複")
    out = bytearray(DOM_DB)
    for nb, root in items:
        out += leb128(len(nb))
        out += nb
        out += root
    return sha256(bytes(out))


def merge_nonce(nonce_a: bytes, nonce_b: bytes) -> bytes:
    """3.3 / 3.2 第 5 條：SHA256(dom || min || max) 的前 16 位元組。"""
    if len(nonce_a) != 16 or len(nonce_b) != 16:
        raise CretulaError("nonce 必須 16 位元組")
    lo, hi = sorted([nonce_a, nonce_b])
    return sha256(DOM_NONCE_MERGE + lo + hi)[:16]


def display(h: bytes) -> str:
    """3.3 顯示：完整形式 `v1:` 加 64 個十六進位。"""
    return "v1:" + h.hex()


def short_display(h: bytes) -> str:
    """短形式前 12 個。"""
    return "v1:" + h.hex()[:12]


def new_nonce() -> bytes:
    """Return 16 cryptographically random bytes from the OS CSPRNG.

    Provided as a test helper for the reference implementation using
    os.urandom; production store writes occur on trusted Unix hosts or CI.
    """
    return os.urandom(16)


# ---------------------------------------------------------------------------
# 紀錄（3.2）
# ---------------------------------------------------------------------------
class Field:
    __slots__ = ("name", "nonce", "value")

    def __init__(self, name: str, nonce: bytes, value: Value):
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 16:
            raise CretulaError("欄位 nonce 必須 16 位元組")
        _check_value(value)
        self.name = str(name)
        self.nonce = bytes(nonce)
        self.value = value

    def __repr__(self):
        return "Field(%r, %s, %r)" % (self.name, self.nonce.hex(), self.value)

    def __eq__(self, other):
        return (
            isinstance(other, Field)
            and other.name == self.name
            and other.nonce == self.nonce
            and other.value == self.value
        )


class Record:
    __slots__ = ("table", "id", "fields")

    def __init__(self, table: str, rid: str, fields=None):
        self.table = str(table)
        self.id = str(rid)
        self.fields = list(fields or [])
        plain = [f.name for f in self.fields]
        if len(set(plain)) != len(plain):
            raise CretulaError("欄位名重複")

    # -- 3.3 ------------------------------------------------------------
    def leaves(self, is_content=None) -> list:
        leaves = []
        for f in self.fields:
            if is_content is not None and not is_content(f.name):
                continue
            leaves.append(field_leaf(f.name, vcommit(f.nonce, f.value)))
        return leaves

    def hash(self) -> bytes:
        return record_hash_parts(self.table, self.id, self.leaves())

    def content_hash(self, is_content=None) -> bytes:
        if is_content is None:
            is_content = lambda name: True
        return content_hash_parts(self.table, self.id, self.leaves(is_content))

    def commit_of(self, name: str) -> bytes:
        for f in self.fields:
            if f.name == name:
                return vcommit(f.nonce, f.value)
        raise KeyError(name)

    # -- 3.4 ------------------------------------------------------------
    def encode(self) -> bytes:
        return encode_record(self)

    def mask(self) -> "MaskedRecord":
        return MaskedRecord(
            self.table, self.id, [(f.name, vcommit(f.nonce, f.value)) for f in self.fields]
        )

    def __repr__(self):
        return "Record(%r, %r, %r)" % (self.table, self.id, self.fields)


def record_hash(record: Record) -> bytes:
    return record.hash()


def content_hash(record: Record, is_content=None) -> bytes:
    return record.content_hash(is_content)


class MaskedRecord:
    """3.4 遮蔽版：只有欄位名與值承諾。"""

    __slots__ = ("table", "id", "entries")

    def __init__(self, table: str, rid: str, entries):
        entries = [(str(n), bytes(c)) for n, c in entries]
        for _, c in entries:
            if len(c) != 32:
                raise CretulaError("值承諾必須 32 位元組")
        self.table = str(table)
        self.id = str(rid)
        self.entries = entries

    def leaves(self) -> list:
        return [field_leaf(n, c) for n, c in self.entries]

    def hash(self) -> bytes:
        """3.4：由「名稱＋值承諾」重算每個葉，再用欄位數算 record_hash。"""
        return record_hash_parts(self.table, self.id, self.leaves())

    def encode(self) -> bytes:
        return encode_masked(self)

    def __repr__(self):
        return "MaskedRecord(%r, %r, %r)" % (self.table, self.id, self.entries)


# ---------------------------------------------------------------------------
# 3.4 紀錄物件編碼
# ---------------------------------------------------------------------------
def _len_bytes(b: bytes) -> bytes:
    return leb128(len(b)) + b


def encode_record(record: Record) -> bytes:
    """完整版：0x01 | len 表名 | len id | len 欄位數 |
    欄位數 × (len 名稱 | nonce[16] | len CE) | 欄位數 × CE(值)。"""
    tb = _name_bytes(record.table)
    ib = _name_bytes(record.id)
    if len(ib) > LIMIT_ID_BYTES:
        raise LimitError("id 超過 512 位元組")
    ces = []
    out = bytearray()
    out.append(OBJ_FULL)
    out += _len_bytes(tb)
    out += _len_bytes(ib)
    out += leb128(len(record.fields))
    for f in record.fields:
        nb = _name_bytes(f.name)
        ce = ce_encode(f.value)
        ces.append(ce)
        out += _len_bytes(nb)
        out += f.nonce
        out += leb128(len(ce))
    for ce in ces:
        out += ce
    data = bytes(out)
    if len(data) > LIMIT_RECORD_BYTES:
        raise LimitError("紀錄編碼超過 16 MiB")
    # 3.4：原版存入時先算遮蔽版大小，超過 1 MiB 就拒收
    if masked_size(record) > LIMIT_MASKED_BYTES:
        raise LimitError("遮蔽版超過 1 MiB")
    return data


def masked_size(record: Record) -> int:
    tb = _name_bytes(record.table)
    ib = _name_bytes(record.id)
    n = 1 + len(leb128(len(tb))) + len(tb) + len(leb128(len(ib))) + len(ib)
    n += len(leb128(len(record.fields)))
    for f in record.fields:
        nb = _name_bytes(f.name)
        n += len(leb128(len(nb))) + len(nb) + 32
    return n


def encode_masked(masked: MaskedRecord) -> bytes:
    """遮蔽版：0x81 | len 表名 | len id | len 欄位數 |
    欄位數 × (len 名稱 | vcommit[32])。"""
    tb = _name_bytes(masked.table)
    ib = _name_bytes(masked.id)
    out = bytearray()
    out.append(OBJ_MASKED)
    out += _len_bytes(tb)
    out += _len_bytes(ib)
    out += leb128(len(masked.entries))
    for name, c in masked.entries:
        out += _len_bytes(_name_bytes(name))
        out += c
    data = bytes(out)
    if len(data) > LIMIT_MASKED_BYTES:
        raise LimitError("遮蔽版超過 1 MiB")
    return data


def parse_record_object(data: bytes):
    """解析 3.4 紀錄物件；完整版回 Record，遮蔽版回 MaskedRecord。

    完整版：目錄在前，值在後；值的長度只在目錄裡，故先掃目錄求位移。
    """
    if not data:
        raise CretulaError("空物件")
    tag = data[0]
    pos = 1
    tl, pos = read_leb128(data, pos)
    table = data[pos:pos + tl]
    pos += tl
    il, pos = read_leb128(data, pos)
    rid = data[pos:pos + il]
    pos += il
    n, pos = read_leb128(data, pos)
    if tag == OBJ_FULL:
        dir_entries = []
        for _ in range(n):
            nl, pos = read_leb128(data, pos)
            name = data[pos:pos + nl]
            pos += nl
            if pos + 16 > len(data):
                raise CretulaError("nonce 被截斷")
            nonce = data[pos:pos + 16]
            pos += 16
            cl, pos = read_leb128(data, pos)
            dir_entries.append((name, nonce, cl))
        fields = []
        for name, nonce, cl in dir_entries:
            if pos + cl > len(data):
                raise CretulaError("CE 被截斷")
            value, end = ce_decode(data[pos:pos + cl])
            if end != cl:
                raise CretulaError("CE 長度與目錄不符")
            pos += cl
            fields.append(Field(name.decode("utf-8"), nonce, value))
    elif tag == OBJ_MASKED:
        entries = []
        for _ in range(n):
            nl, pos = read_leb128(data, pos)
            name = data[pos:pos + nl]
            pos += nl
            if pos + 32 > len(data):
                raise CretulaError("值承諾被截斷")
            entries.append((name.decode("utf-8"), data[pos:pos + 32]))
            pos += 32
        if pos != len(data):
            raise CretulaError("遮蔽版尾端有多餘位元組")
        return MaskedRecord(
            table.decode("utf-8"), rid.decode("utf-8"), entries
        )
    else:
        raise CretulaError("未知紀錄物件版本 0x%02x" % tag)

    if pos != len(data):
        raise CretulaError("完整版尾端有多餘位元組")
    return Record(table.decode("utf-8"), rid.decode("utf-8"), fields)


def parse_masked_object(data: bytes) -> MaskedRecord:
    obj = parse_record_object(data)
    if not isinstance(obj, MaskedRecord):
        raise CretulaError("不是遮蔽版")
    return obj
