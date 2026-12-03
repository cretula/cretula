"""versions_ref.py -- Independent Python 3 reference for commits, history indices, time travel, diff, and retention.

Scope (in-memory only; reuses cretula_ref for CE/hashing and prolly_ref for Prolly trees):

  * Version hash chain: commit object encoding and validation, commit_hash,
    first-parent chain, sequence numbers, local merge timestamps
    (max(now, each parent + 1 ms)), named refs, switch_head / publish_switch.
  * Content addressing: objects reference each other solely by hash, with
    re-verification on read; data root objects (kind 8), attribution objects
    (kind 9), prolly nodes, full/masked records, state_hash.
  * History indices: SeqCommit, TimeSeq, History, SessionIdx, FieldWrites
    (keys store inv(seq) = u64::MAX - n big-endian); incremental sync and
    full HistoryBuilder produce identical keys.
  * Time travel: Snapshot by head, commit, timestamp, or tag; as_of,
    version_at, history, session_changes, path_writes, last_write_not_by,
    first_write_after_not_by, path_commitment.
  * Diff: table, record, and field levels (including order_changed).
  * Retention: Retention{keep_last, keep_tags, keep_sealed, keep_since} with
    min_age guardrail; reports prunable set without deleting objects.
  * Publish verification: verify_commit checks parent links, kind 8 roots,
    node heights/keys/splits, leaf->record links, canonical shapes,
    _sessions/_reports, and attribution change checks.

Does not read Rust outputs or access the network; standard library only.

Known differences from Rust (this module and versions_vectors.json serve as a
Python self-regression lock rather than Rust golden vectors):

  * Synthetic _sessions records carry a single `header` field with nonce
    SHA256(session-nonce || sid)[:16]; Rust (`src/session.rs`) derives per-field
    nonces as SHA256(session-nonce || id || field_index)[:16].
  * Synthetic _reports records use a `report-nonce` domain present only here.
"""

from __future__ import annotations

import bisect
import json
import string
from datetime import datetime, timezone

import prolly_ref as pr
import cretula_ref as vr
from names import (
    DOM_ATTRIB,
    DOM_COMMIT,
    DOM_ELEMENT,
    DOM_PATH,
    DOM_REPORT_NONCE,
    DOM_SESSION_NONCE,
    DOM_STATE,
)
from cretula_ref import leb128, read_leb128, sha256

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
U64_MAX = 2 ** 64 - 1
I64_MAX = vr.I64_MAX

# Domain strings live in names.py (DOM_COMMIT, DOM_STATE, DOM_ATTRIB, DOM_ELEMENT, DOM_PATH).

ZERO32 = b"\x00" * 32
KIND_DATA_ROOT = 8                     # 6.2：資料根物件（級別根同一種）
KIND_ATTRIBUTION = 9                  # 6.2：歸屬物件

COMMIT_OBJ_VERSION = 0x01             # 6.2 提交物件位元組開頭
ATTRIB_OBJ_VERSION = 0x01             # 6.2 歸屬物件位元組開頭

LIMIT_PARENTS = 64                     # 6.2：父提交最多 64 個
LIMIT_GIT_PARENTS = 4096              # 6.2：git 父最多 4,096 個
LIMIT_COMMIT_BYTES = 1024 * 1024      # 6.2：整個提交物件 ≤ 1 MiB
LIMIT_ATTRIB_BYTES = 16 * 1024 * 1024  # 6.2：歸屬物件 ≤ 16 MiB
LIMIT_REF_NAME_BYTES = 255            # 6.2：命名參照全名 ≤ 255 位元組
GIT_ID_LENGTHS = (20, 32)             # 6.2：git id 20（SHA-1）或 32（SHA-256）


class VersionsError(ValueError):
    """本模組的錯誤基類。"""


class InvalidCommit(VersionsError):
    """發佈拒絕（規格的 Invalid／verification failure）。"""


class CorruptError(VersionsError):
    """物件缺失、雜湊不符、序號下溢等 Corrupt。"""


class RefError(VersionsError):
    """命名參照的名稱或解析錯誤。"""


def _name_bytes(name: str, limit: int) -> bytes:
    """表名／id／欄位名：禁 NUL、UTF-8、長度上限。"""
    if "\x00" in name:
        raise VersionsError("名稱不准含 NUL：%r" % (name,))
    b = name.encode("utf-8")
    if not 1 <= len(b) <= limit:
        raise VersionsError("名稱長度必須 1~%d 位元組（實際 %d）" % (limit, len(b)))
    return b


def inv_u64(n: int) -> bytes:
    """History index keys store sequence numbers and timestamps as big-endian u64::MAX - n."""
    if not 0 <= n <= U64_MAX:
        raise VersionsError("超出 u64 界")
    return (U64_MAX - n).to_bytes(8, "big")


def _t(table: str) -> bytes:
    return _name_bytes(table, vr.LIMIT_TABLE_NAME_BYTES)


def _i(rid: str) -> bytes:
    if "\x00" in rid:
        raise VersionsError("id 不准含 NUL")
    b = rid.encode("utf-8")
    if not 1 <= len(b) <= vr.LIMIT_ID_BYTES:
        raise VersionsError("id 長度必須 1~%d 位元組" % vr.LIMIT_ID_BYTES)
    return b


# ---------------------------------------------------------------------------
# Path and element commitments
# ---------------------------------------------------------------------------
def path_existence() -> bytes:
    """路徑位元組：紀錄存在與否 = 0x00。"""
    return b"\x00"


def path_field(name: str) -> bytes:
    """路徑位元組：頂層欄位 = 0x01 ‖ 名。"""
    return b"\x01" + _name_bytes(name, 255)


def path_element(field: str, element_key: str) -> bytes:
    """路徑位元組：頂層清單欄位裡帶 _k 的元素 =
    0x02 ‖ len(名) ‖ 名 ‖ 元素鍵。"""
    fb = _name_bytes(field, 255)
    kb = element_key.encode("utf-8")
    return b"\x02" + leb128(len(fb)) + fb + kb


def path_id(path_bytes: bytes) -> bytes:
    """路徑 id = SHA256("cretula/v1/path\\0" ‖ 路徑位元組) 前 16 位元組。"""
    return sha256(DOM_PATH + bytes(path_bytes))[:16]


def element_commitment(field_nonce: bytes, element) -> bytes:
    """元素承諾 = SHA256("cretula/v1/element\\0" ‖ 該欄 nonce ‖ CE(元素))。"""
    if len(field_nonce) != 16:
        raise VersionsError("欄位 nonce 必須 16 位元組")
    return sha256(DOM_ELEMENT + field_nonce + vr.ce_encode(element))


def _element_key(value) -> str | None:
    """清單元素的 _k（值是 Str）；純量或沒有 _k → None（不索引為元素）。"""
    if isinstance(value, vr.Map):
        for k, v in value.entries:
            if k == "_k" and isinstance(v, vr.Str):
                return v.text
    return None


def _elements_by_k(list_value: vr.List) -> dict:
    """{元素鍵: 元素}；只收帶 _k 的對照表元素（3.2：清單可混放純量）。"""
    out = {}
    for item in list_value.items:
        k = _element_key(item)
        if k is not None:
            out[k] = item
    return out


def _field_of(obj, name: str):
    for f in obj.fields:
        if f.name == name:
            return f
    return None


def field_commitments(obj) -> dict:
    """{欄位名: vcommit}。遮蔽版只有（名稱＋值承諾），也給得出來。"""
    if isinstance(obj, vr.Record):
        return {f.name: vr.vcommit(f.nonce, f.value) for f in obj.fields}
    if isinstance(obj, vr.MaskedRecord):
        return {n: bytes(c) for n, c in obj.entries}
    raise VersionsError("不是紀錄物件：%r" % (obj,))


def _ordered_commitments(obj) -> list:
    if isinstance(obj, vr.Record):
        return [(f.name, vr.vcommit(f.nonce, f.value)) for f in obj.fields]
    return [(n, bytes(c)) for n, c in obj.entries]


# ---------------------------------------------------------------------------
# 6.2：資料根物件（kind 8）
# ---------------------------------------------------------------------------
def data_root_object(tables) -> bytes:
    """資料根物件位元組＝db_root 括號裡那串：依表名位元組序的
    (LEB128(len(表名)) ‖ 表名 ‖ table_root)；空表不列、不得重複。

    它的雜湊就是 db_root（3.3／6.2）；級別根用同一種物件。
    """
    empty = pr.empty_root()
    items = []
    for name, root in tables:
        nb = _name_bytes(str(name), vr.LIMIT_TABLE_NAME_BYTES)
        root = bytes(root)
        if len(root) != 32:
            raise VersionsError("表根必須 32 位元組")
        if root == empty:  # 空表不列（3.3：表清空＝從沒存在過）
            continue
        items.append((nb, root))
    items.sort(key=lambda x: x[0])
    for i in range(1, len(items)):
        if items[i][0] == items[i - 1][0]:
            raise VersionsError("資料根物件表名重複")
    return b"".join(leb128(len(nb)) + nb + root for nb, root in items)


def db_root_of_object(obj_bytes: bytes) -> bytes:
    """資料根物件的雜湊＝db_root（3.3 的網域字串）。"""
    return sha256(vr.DOM_DB + bytes(obj_bytes))


def parse_data_root_object(data: bytes) -> list:
    """解資料根物件，回 [(表名, 根), …]（依位元組序）。尾端多餘位元組拒收。"""
    data = bytes(data)
    pos = 0
    out = []
    while pos < len(data):
        nl, pos = read_leb128(data, pos)
        if pos + nl > len(data):
            raise CorruptError("資料根物件表名被截斷")
        nb = data[pos:pos + nl]
        pos += nl
        if not 1 <= nl <= vr.LIMIT_TABLE_NAME_BYTES or b"\x00" in nb:
            raise CorruptError("表名不符規則")
        if pos + 32 > len(data):
            raise CorruptError("表根被截斷")
        root = data[pos:pos + 32]
        pos += 32
        if root == ZERO32:
            raise CorruptError("表根不得為零")
        out.append((nb.decode("utf-8"), root))
    for i in range(1, len(out)):
        if out[i][0] == out[i - 1][0]:
            raise CorruptError("資料根物件表名重複")
    return out


# ---------------------------------------------------------------------------
# 6.2：提交物件
# ---------------------------------------------------------------------------
class GitSource:
    """git 來源：git 物件 id 與 git 父的原序（10.6）。"""

    __slots__ = ("id", "parents")

    def __init__(self, gid: bytes, parents):
        self.id = bytes(gid)
        self.parents = [bytes(p) for p in parents]

    def __repr__(self):
        return "GitSource(%s, %d parents)" % (self.id.hex()[:12], len(self.parents))


class Commit:
    """6.2 的 Commit。parents[0] 是主父，順序是內容。"""

    __slots__ = ("parents", "db_root", "level_roots", "time_ms", "session",
                 "attribution", "proposal", "impact", "git")

    def __init__(self, parents, db_root, level_roots=(), time_ms=1,
                 session=ZERO32, attribution=None, proposal=None, impact=None,
                 git=None):
        self.parents = [bytes(p) for p in parents]
        self.db_root = bytes(db_root)
        self.level_roots = [(int(lv), bytes(rt)) for lv, rt in level_roots]
        self.time_ms = int(time_ms)
        self.session = bytes(session)
        self.attribution = None if attribution is None else bytes(attribution)
        self.proposal = None if proposal is None else bytes(proposal)
        self.impact = None if impact is None else bytes(impact)
        self.git = git

    def encode(self) -> bytes:
        return encode_commit(self)

    def hash(self) -> bytes:
        return commit_hash(self.encode())

    def state_hash(self) -> bytes:
        return state_hash(self.db_root, self.level_roots)

    def __repr__(self):
        return "Commit(time=%d, %d parents, db=%s)" % (
            self.time_ms, len(self.parents), self.db_root.hex()[:12])


def encode_commit(c: Commit) -> bytes:
    """Commit object wire bytes (lengths and timestamps use minimal LEB128):

        0x01 | len p | p × parent[32] | db_root[32]
            | len l | l × (level u8 | root[32]) | time_ms | session[32]
            | attribution: 0x00 | 0x01 hash[32]
            | proposal:    0x00 | 0x01 hash[32]
            | impact:      0x00 | 0x01 hash[32]
            | git: 0x00 | 0x01 | id_len u8 | commit[id_len] | len g | g × parent[id_len]
    """
    parents = c.parents
    if len(parents) > LIMIT_PARENTS:
        raise InvalidCommit("父提交最多 %d 個" % LIMIT_PARENTS)
    seen = set()
    for p in parents:
        if len(p) != 32:
            raise InvalidCommit("父提交 id 必須 32 位元組")
        if p == ZERO32:
            raise InvalidCommit("父提交不得為零")
        if p in seen:
            raise InvalidCommit("父提交不得重複")
        seen.add(p)
    if len(c.db_root) != 32 or c.db_root == ZERO32:
        raise InvalidCommit("db_root 必須 32 位元組且不得為零")
    levels = c.level_roots
    prev_lv = -1
    for lv, rt in levels:
        if not 0 <= lv <= 255:
            raise InvalidCommit("級別必須 u8")
        if lv <= prev_lv:
            raise InvalidCommit("級別必須嚴格遞增")
        if len(rt) != 32 or rt == ZERO32:
            raise InvalidCommit("級別根不得為零")
        prev_lv = lv
    if not 1 <= c.time_ms <= I64_MAX:
        raise InvalidCommit("time_ms 必須在 1..=i64::MAX（0 是空庫 head 的時間）")
    if len(c.session) != 32 or c.session == ZERO32:
        raise InvalidCommit("session 不得為零")
    for opt in (c.attribution, c.proposal, c.impact):
        if opt is not None and (len(opt) != 32 or opt == ZERO32):
            raise InvalidCommit("attribution／proposal／impact 有就不得為零")
    git = c.git
    if git is not None:
        if len(git.id) not in GIT_ID_LENGTHS:
            raise InvalidCommit("git id 必須 20 或 32 位元組")
        if git.id == b"\x00" * len(git.id):
            raise InvalidCommit("git id 不得全零")
        if len(git.parents) > LIMIT_GIT_PARENTS:
            raise InvalidCommit("git 父最多 %d 個" % LIMIT_GIT_PARENTS)
        for gp in git.parents:
            if len(gp) != len(git.id):
                raise InvalidCommit("git 父跟 id 同長")

    out = bytearray()
    out.append(COMMIT_OBJ_VERSION)
    out += leb128(len(parents))
    for p in parents:
        out += p
    out += c.db_root
    out += leb128(len(levels))
    for lv, rt in levels:
        out.append(lv)
        out += rt
    out += leb128(c.time_ms)
    out += c.session
    for opt in (c.attribution, c.proposal, c.impact):
        if opt is None:
            out.append(0x00)
        else:
            out.append(0x01)
            out += opt
    if git is None:
        out.append(0x00)
    else:
        out.append(0x01)
        out.append(len(git.id))
        out += git.id
        out += leb128(len(git.parents))
        for gp in git.parents:
            out += gp
    data = bytes(out)
    if len(data) > LIMIT_COMMIT_BYTES:
        raise InvalidCommit("提交物件超過 1 MiB")
    return data


def _read_hash32(data: bytes, pos: int) -> tuple:
    if pos + 32 > len(data):
        raise InvalidCommit("雜湊被截斷")
    return data[pos:pos + 32], pos + 32


def parse_commit(data: bytes) -> Commit:
    """解提交物件。非最短 LEB128 等編碼錯誤也是 Invalid（同一組規則）。"""
    try:
        return _parse_commit(data)
    except vr.CretulaError as e:
        raise InvalidCommit("提交物件編碼不合法：%s" % (e,))


def _parse_commit(data: bytes) -> Commit:
    """解提交物件。編碼與解碼用同一組規則，所以每個提交只有一種合法寫法。"""
    data = bytes(data)
    if not data:
        raise InvalidCommit("空提交物件")
    if data[0] != COMMIT_OBJ_VERSION:
        raise InvalidCommit("未知提交物件版本 0x%02x" % data[0])
    pos = 1
    p, pos = read_leb128(data, pos)
    if p > LIMIT_PARENTS:
        raise InvalidCommit("父提交最多 %d 個" % LIMIT_PARENTS)
    parents = []
    for _ in range(p):
        h, pos = _read_hash32(data, pos)
        parents.append(h)
    db_root, pos = _read_hash32(data, pos)
    l, pos = read_leb128(data, pos)
    level_roots = []
    for _ in range(l):
        if pos >= len(data):
            raise InvalidCommit("級別被截斷")
        lv = data[pos]
        pos += 1
        rt, pos = _read_hash32(data, pos)
        level_roots.append((lv, rt))
    time_ms, pos = read_leb128(data, pos)
    session, pos = _read_hash32(data, pos)
    opts = []
    for _ in range(3):  # attribution、proposal、impact
        if pos >= len(data):
            raise InvalidCommit("選項被截斷")
        sel = data[pos]
        pos += 1
        if sel == 0x00:
            opts.append(None)
        elif sel == 0x01:
            h, pos = _read_hash32(data, pos)
            opts.append(h)
        else:
            raise InvalidCommit("選項種類位元組必須 0x00 或 0x01")
    git = None
    if pos >= len(data):
        raise InvalidCommit("git 選項被截斷")
    sel = data[pos]
    pos += 1
    if sel == 0x01:
        if pos >= len(data):
            raise InvalidCommit("git id_len 被截斷")
        id_len = data[pos]
        pos += 1
        if id_len not in GIT_ID_LENGTHS:
            raise InvalidCommit("git id 必須 20 或 32 位元組")
        if pos + id_len > len(data):
            raise InvalidCommit("git id 被截斷")
        gid = data[pos:pos + id_len]
        pos += id_len
        g, pos = read_leb128(data, pos)
        if g > LIMIT_GIT_PARENTS:
            raise InvalidCommit("git 父最多 %d 個" % LIMIT_GIT_PARENTS)
        gparents = []
        for _ in range(g):
            if pos + id_len > len(data):
                raise InvalidCommit("git 父被截斷")
            gparents.append(data[pos:pos + id_len])
            pos += id_len
        git = GitSource(gid, gparents)
    elif sel != 0x00:
        raise InvalidCommit("git 選項種類位元組必須 0x00 或 0x01")
    if pos != len(data):
        raise InvalidCommit("提交物件尾端有多餘位元組")
    if len(data) > LIMIT_COMMIT_BYTES:
        raise InvalidCommit("提交物件超過 1 MiB")
    c = Commit(parents, db_root, level_roots, time_ms, session,
               opts[0], opts[1], opts[2], git)
    # 用同一組規則再寫一次：最短 LEB128、零值、順序都必須跟輸入逐位元組相同。
    if encode_commit(c) != data:
        raise InvalidCommit("提交物件不是唯一合法寫法")
    return c


def commit_hash(obj_bytes: bytes) -> bytes:
    """commit_hash = SHA256("cretula/v1/commit\\0" ‖ 提交物件位元組)（3.3）。"""
    return sha256(DOM_COMMIT + bytes(obj_bytes))


# ---------------------------------------------------------------------------
# 6.2：歸屬物件（kind 9）
# ---------------------------------------------------------------------------
class Attribution:
    """歸屬物件：只列跟預設不同的（欄位項蓋過紀錄項，紀錄項蓋過提交 session）。

    entries = [(表名, id, 欄位名, 工作階段)]；欄位名空字串＝紀錄層。
    """

    __slots__ = ("entries",)

    def __init__(self, entries):
        entries = [(str(t), str(i), str(f), bytes(s)) for t, i, f, s in entries]
        if not entries:
            raise InvalidCommit("歸屬物件至少一項（沒有例外就不帶歸屬物件）")
        keys = []
        for t, i, f, s in entries:
            _t(t)
            _i(i)
            fb = f.encode("utf-8")
            if len(fb) > 255 or b"\x00" in fb:
                raise InvalidCommit("欄位名 ≤ 255 位元組、不含 NUL")
            if len(s) != 32 or s == ZERO32:
                raise InvalidCommit("工作階段不得為零")
            keys.append((t.encode("utf-8"), i.encode("utf-8"), fb))
        for a, b in zip(keys, keys[1:]):
            if a >= b:
                raise InvalidCommit("歸屬項必須依 (表名, id, 欄位) 位元組序嚴格遞增")
        self.entries = entries

    def session_of(self, default: bytes, table: str, rid: str, field: str = "") -> bytes:
        """查詢介面（6.2）：欄位項蓋過紀錄項，紀錄項蓋過提交的 session。"""
        for t, i, f, s in self.entries:
            if t == table and i == rid and f == field:
                return s
        if field != "":
            for t, i, f, s in self.entries:
                if t == table and i == rid and f == "":
                    return s
        return bytes(default)

    def sessions(self) -> set:
        return {s for _t, _i, _f, s in self.entries}

    def check_against_commit_session(self, commit_session: bytes) -> None:
        """紀錄項不得等於提交的 session；欄位項不得等於它繼承到的工作階段。"""
        commit_session = bytes(commit_session)
        for t, i, f, s in self.entries:
            if f == "":
                if s == commit_session:
                    raise InvalidCommit("紀錄項等於提交的 session")
            else:
                if s == self.session_of(commit_session, t, i, ""):
                    raise InvalidCommit("欄位項等於它繼承到的工作階段")

    def encode(self) -> bytes:
        out = bytearray()
        out.append(ATTRIB_OBJ_VERSION)
        out += leb128(len(self.entries))
        for t, i, f, s in self.entries:
            tb = _t(t)
            ib = _i(i)
            fb = f.encode("utf-8")
            out += leb128(len(tb)) + tb
            out += leb128(len(ib)) + ib
            out += leb128(len(fb)) + fb
            out += s
        data = bytes(out)
        if len(data) > LIMIT_ATTRIB_BYTES:
            raise InvalidCommit("歸屬物件超過 16 MiB")
        return data

    def hash(self) -> bytes:
        return attrib_hash(self.encode())

    def __repr__(self):
        return "Attribution(%d entries)" % len(self.entries)


def parse_attribution(data: bytes) -> Attribution:
    """解歸屬物件；尾端多餘位元組拒收，順序與限制用同一組規則。"""
    data = bytes(data)
    if not data or data[0] != ATTRIB_OBJ_VERSION:
        raise InvalidCommit("未知歸屬物件版本")
    pos = 1
    n, pos = read_leb128(data, pos)
    entries = []
    for _ in range(n):
        tl, pos = read_leb128(data, pos)
        if pos + tl > len(data):
            raise InvalidCommit("表名被截斷")
        tb = data[pos:pos + tl]
        pos += tl
        il, pos = read_leb128(data, pos)
        if pos + il > len(data):
            raise InvalidCommit("id 被截斷")
        ib = data[pos:pos + il]
        pos += il
        fl, pos = read_leb128(data, pos)
        if pos + fl > len(data):
            raise InvalidCommit("欄位名被截斷")
        fb = data[pos:pos + fl]
        pos += fl
        s, pos = _read_hash32(data, pos)
        entries.append((tb.decode("utf-8"), ib.decode("utf-8"),
                        fb.decode("utf-8"), s))
    if pos != len(data):
        raise InvalidCommit("歸屬物件尾端有多餮位元組")
    return Attribution(entries)


def attrib_hash(obj_bytes: bytes) -> bytes:
    return sha256(DOM_ATTRIB + bytes(obj_bytes))


# ---------------------------------------------------------------------------
# 6.2：狀態承諾
# ---------------------------------------------------------------------------
def state_hash(db_root: bytes, level_roots=()) -> bytes:
    """state_hash = SHA256("cretula/v1/state\\0" ‖ db_root ‖ LEB128(l) ‖
    l × (level u8 ‖ root))。Snapshot 封印簽它；不含父提交、時間與 git 來源。"""
    db_root = bytes(db_root)
    if len(db_root) != 32:
        raise VersionsError("db_root 必須 32 位元組")
    out = bytearray(DOM_STATE)
    out += db_root
    out += leb128(len(level_roots))
    for lv, rt in level_roots:
        out.append(int(lv))
        out += bytes(rt)
    return sha256(bytes(out))


# ---------------------------------------------------------------------------
# 6.2：命名參照（4.9）
# ---------------------------------------------------------------------------
_REF_KINDS = ("main", "proposal", "local-archive", "tag")
_REF_CHARS = frozenset((string.ascii_letters + string.digits + "._-").encode("utf-8"))


def check_ref_name(name: str) -> str:
    """驗命名參照名稱，回種類（main／proposal／local-archive／tag）。

    <名> 以 / 分段、每段非空、字元 [A-Za-z0-9._-]、不以 . 開頭、不含 ..，
    全名 ≤ 255 位元組。
    """
    nb = name.encode("utf-8")
    if not 1 <= len(nb) <= LIMIT_REF_NAME_BYTES:
        raise RefError("全名必須 1~%d 位元組" % LIMIT_REF_NAME_BYTES)
    if b"\x00" in nb:
        raise RefError("名稱不含 NUL")
    segs = nb.split(b"/")
    kind = segs[0].decode("utf-8", "replace")
    if kind not in _REF_KINDS:
        raise RefError("未知參照種類：%r" % (kind,))
    if kind == "main" and len(segs) != 1:
        raise RefError("main 不帶名")
    if kind != "main" and len(segs) < 2:
        raise RefError("%s/ 後面要有名字" % (kind,))
    for seg in segs:
        if not seg:
            raise RefError("段不得為空")
        if not all(b in _REF_CHARS for b in seg):
            raise RefError("字元必須 [A-Za-z0-9._-]")
        if seg.startswith(b"."):
            raise RefError("段不得以 . 開頭")
        if b".." in seg:
            raise RefError("段不含 ..")
    return kind


def archive_name(now_ms: int, taken=()) -> str:
    """commit::archive_name：依 UTC 時間產生
    local-archive/YYYYMMDDTHHMMSS.mmmZ；同一毫秒撞名加 -2、-3…。"""
    if now_ms < 0:
        raise RefError("時間不得為負")
    secs, ms = divmod(int(now_ms), 1000)
    dt = datetime.fromtimestamp(secs, timezone.utc)
    base = "local-archive/%04d%02d%02dT%02d%02d%02d.%03dZ" % (
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, ms)
    taken = set(taken)
    if base not in taken:
        return base
    k = 2
    while "%s-%d" % (base, k) in taken:
        k += 1
    return "%s-%d" % (base, k)


# ---------------------------------------------------------------------------
# 記憶體鍵值表：只有遞增掃描（6.3）
# ---------------------------------------------------------------------------
class KVTable:
    """鍵 bytes → 值（tuple）。put/get/delete/scan；掃描一律遞增。"""

    __slots__ = ("map", "keys")

    def __init__(self):
        self.map = {}
        self.keys = []

    def put(self, key: bytes, value) -> None:
        key = bytes(key)
        if key not in self.map:
            bisect.insort(self.keys, key)
        self.map[key] = value

    def delete(self, key: bytes) -> None:
        key = bytes(key)
        if key in self.map:
            del self.map[key]
            del self.keys[bisect.bisect_left(self.keys, key)]

    def get(self, key: bytes):
        return self.map.get(bytes(key))

    def scan_from(self, lower: bytes):
        """鍵 ≥ lower，遞增。"""
        i = bisect.bisect_left(self.keys, bytes(lower))
        n = len(self.keys)
        while i < n:
            k = self.keys[i]
            yield k, self.map[k]
            i += 1

    def scan_prefix(self, prefix: bytes, lower: bytes | None = None):
        """前綴內、鍵 ≥ lower（預設＝前綴開頭），遞增。

        排序後前綴的鍵連成一段，一旦離開前綴就不再回來。
        """
        prefix = bytes(prefix)
        i = bisect.bisect_left(self.keys, bytes(lower if lower is not None else prefix))
        n = len(self.keys)
        while i < n:
            k = self.keys[i]
            if not k.startswith(prefix):
                break
            yield k, self.map[k]
            i += 1

    def clear(self) -> None:
        self.map.clear()
        self.keys.clear()

    def items(self) -> list:
        return [(k, self.map[k]) for k in self.keys]

    def __len__(self):
        return len(self.map)


# ---------------------------------------------------------------------------
# Derived history index table keys
# ---------------------------------------------------------------------------
def hist_key(table: str, rid: str, seq: int) -> bytes:
    """History：表 ‖ 0 ‖ id ‖ 0 ‖ inv(seq)。"""
    return _t(table) + b"\x00" + _i(rid) + b"\x00" + inv_u64(seq)


def hist_prefix(table: str, rid: str) -> bytes:
    return _t(table) + b"\x00" + _i(rid) + b"\x00"


def si_key(session: bytes, seq: int, table: str, rid: str) -> bytes:
    """SessionIdx：工作階段 ‖ inv(seq) ‖ 表 ‖ 0 ‖ id。"""
    return bytes(session) + inv_u64(seq) + _t(table) + b"\x00" + _i(rid)


def fw_key(table: str, rid: str, path: bytes, seq: int) -> bytes:
    """FieldWrites：表 ‖ 0 ‖ id ‖ 0 ‖ 路徑 id[16] ‖ inv(seq)。"""
    return _t(table) + b"\x00" + _i(rid) + b"\x00" + path_id(path) + inv_u64(seq)


def fw_prefix(table: str, rid: str) -> bytes:
    return _t(table) + b"\x00" + _i(rid) + b"\x00"


# ---------------------------------------------------------------------------
# 記憶體庫
# ---------------------------------------------------------------------------
class Store:
    """記憶體參考庫：工作區（目前內容）＋物件庫（內容定址）＋歷史索引。

    物件一律以雜湊為鍵（「物件之間只用雜湊互相引用」）；讀取時重驗雜湊
    （記憶體後端的行為，4.1）。提交照 6.2 的入口：先驗再存、主父＝head。
    """

    def __init__(self):
        self.objects = {}      # 雜湊 -> (種類標籤, 位元組)
        self.commits = {}      # commit_hash -> Commit（解碼快取）
        self.working = {}      # 表 -> {id: Record}（目前內容）
        self.head = None       # 目前提交（空庫＝None，head 時間 0）
        self.chain = []        # 第一父鏈：chain[i] 的序號 = i+1
        self.refs = {}         # 命名參照（本機，不進根）
        self.sealed = set()    # 封印過的提交（7.1 沒提供，只記集合）
        self.now_ms = 0        # 本機時鐘（測試可設）
        self.content_fields = {}  # 表 -> {欄位名}（trust: content）；沒列＝全部 content
        # Five derived history tables (stored in self.idx to avoid method name collisions)
        self.idx = {
            "seq_commit": KVTable(),    # inv(seq) -> (提交, 時間)
            "time_seq": KVTable(),      # inv(時間) -> 序號
            "history": KVTable(),       # 表\0id\0inv(seq) -> (版本|None, 工作階段)
            "session_idx": KVTable(),    # 工作階段‖inv(seq)‖表\0id -> (舊|None, 新|None)
            "field_writes": KVTable(),  # 表\0id\0路徑id‖inv(seq) -> (工作階段, 前|None, 後|None, 路徑)
        }

    # -- 物件庫（內容定址）----------------------------------------------
    def put_object(self, h: bytes, kind: str, data: bytes) -> None:
        """存物件。同雜湊可以換表示（遮蔽版與原版本同雜湊、表示不同）；
        讀取路徑一律重驗雜湊，所以亂塞會在讀的時候爆 Corrupt。"""
        self.objects[bytes(h)] = (kind, bytes(data))

    def get_object(self, h: bytes, kind: str | None = None) -> bytes:
        entry = self.objects.get(bytes(h))
        if entry is None:
            raise CorruptError("物件不在庫內：%s" % bytes(h).hex()[:12])
        if kind is not None and entry[0] != kind:
            raise CorruptError("物件種別不符：要 %s，拿到 %s" % (kind, entry[0]))
        return entry[1]

    def get_node(self, h: bytes) -> bytes:
        data = self.get_object(h, "node")
        if pr.node_hash(data) != bytes(h):
            raise CorruptError("節點雜湊不符")
        return data

    def get_record(self, vref: bytes):
        """版本參照 → 紀錄物件（完整 Record 或遮蔽 MaskedRecord）。"""
        vref = bytes(vref)
        data = self.get_object(vref, "record")
        try:
            obj = vr.parse_record_object(data)
        except vr.CretulaError as e:
            raise CorruptError("紀錄物件解不開：%s" % (e,))
        if obj.hash() != vref:
            raise CorruptError("紀錄雜湊不符")
        return obj

    def commit_obj(self, ch: bytes) -> Commit:
        ch = bytes(ch)
        c = self.commits.get(ch)
        if c is None:
            data = self.get_object(ch, "commit")
            if commit_hash(data) != ch:
                raise CorruptError("提交雜湊不符")
            c = parse_commit(data)
            self.commits[ch] = c
        return c

    # -- 工作區 ----------------------------------------------------------
    def put(self, record: vr.Record, carry_nonces: bool = True) -> None:
        """put 照 3.2：CE 相同就沿用前一版的 nonce（每欄一個 nonce）。"""
        if carry_nonces:
            old = self.working.get(record.table, {}).get(record.id)
            if old is not None:
                by_name = {f.name: f for f in old.fields}
                fields = []
                for f in record.fields:
                    of = by_name.get(f.name)
                    if of is not None and vr.ce_encode(of.value) == vr.ce_encode(f.value):
                        fields.append(vr.Field(f.name, of.nonce, f.value))
                    else:
                        fields.append(f)
                record = vr.Record(record.table, record.id, fields)
        self.working.setdefault(record.table, {})[record.id] = record

    def delete(self, table: str, rid: str) -> None:
        self.working.get(table, {}).pop(rid, None)

    def is_content(self, table: str, name: str) -> bool:
        cont = self.content_fields.get(table)
        return True if cont is None else name in cont

    def _ensure_session_record(self, sid: bytes) -> None:
        """_sessions 表要有這個工作階段的紀錄（id＝64 位小寫十六進位）。

        引擎層的工作階段標頭在 _sessions（11A.1 沒提供）；這裡放最簡單的
        一欄紀錄，nonce 由 sid 推導（向量要固定）。已在就不動。
        """
        sid = bytes(sid)
        if len(sid) != 32 or sid == ZERO32:
            raise InvalidCommit("session 不得為零")
        t = self.working.setdefault("_sessions", {})
        rid = sid.hex()
        if rid not in t:
            nonce = sha256(DOM_SESSION_NONCE + sid)[:16]
            t[rid] = vr.Record("_sessions", rid,
                               [vr.Field("header", nonce, vr.Str("session"))])

    def _ensure_report_record(self, h: bytes) -> None:
        """impact 要在同一個資料根的 _reports 表（id＝報告雜湊的十六進位）。"""
        h = bytes(h)
        if len(h) != 32 or h == ZERO32:
            raise InvalidCommit("impact 有就不得為零")
        t = self.working.setdefault("_reports", {})
        rid = h.hex()
        if rid not in t:
            nonce = sha256(DOM_REPORT_NONCE + h)[:16]
            t[rid] = vr.Record("_reports", rid,
                               [vr.Field("body", nonce, vr.Str("report"))])

    # -- 樹與根 ----------------------------------------------------------
    def _table_states(self) -> list:
        """目前工作區的 (表名, prolly 根) 清單；節點與紀錄物件入物件庫。"""
        out = []
        for name, recs in self.working.items():
            entries = sorted((rid.encode("utf-8"), r.hash())
                             for rid, r in recs.items())
            tree = pr.build(entries)
            for node in tree.nodes:
                self.put_object(node.hash, "node", node.bytes)
            for rid, r in recs.items():
                self.put_object(r.hash(), "record", r.encode())
            out.append((name, tree.root))
        return out

    def tables_of(self, ch: bytes | None) -> dict:
        """某提交的 {表名: 根}（空表不列）。ch=None → 空。"""
        if ch is None:
            return {}
        ch = bytes(ch)
        c = self.commit_obj(ch)
        data = self.get_object(c.db_root, "data-root")
        if db_root_of_object(data) != c.db_root:
            raise CorruptError("資料根物件雜湊不符")
        return dict(parse_data_root_object(data))

    def _flatten(self, root: bytes) -> dict:
        """整棵樹攤平成 {id位元組: 版本參照}（規範形狀假設已由發佈檢查把關）。"""
        data = self.get_node(root)
        height, items = pr.decode_node(data)
        if height == 0:
            return dict(items)
        out = {}
        for _k, child in items:
            out.update(self._flatten(child))
        return out

    def _table_ids(self, db_root_hash: bytes, table: str) -> set:
        tables = dict(parse_data_root_object(self.get_object(db_root_hash, "data-root")))
        root = tables.get(table)
        if root is None:
            return set()
        return {k.decode("utf-8") for k in self._flatten(root)}

    def _changed_record_keys(self, ta: dict, tb: dict) -> set:
        """兩個 {表名: 根} 之間紀錄級有變的 (表名, id) 集合。

        發佈檢查在提交物件入庫之前就要算（6.2：先驗再存），所以吃已經
        解開的表根，不靠提交雜湊回庫裡讀。
        """
        out = set()
        for table in set(ta) | set(tb):
            ra, rb = ta.get(table), tb.get(table)
            if ra == rb:
                continue
            ma = self._flatten(ra) if ra is not None else {}
            mb = self._flatten(rb) if rb is not None else {}
            for k in set(ma) | set(mb):
                if ma.get(k) != mb.get(k):
                    out.add((table, k.decode("utf-8")))
        return out

    # -- 提交（6.2 入口：write_commit＝先驗再存、主父＝head）------------
    def local_time(self, parents) -> int:
        """本機合併：時間 = max(現在, 每個父 + 1 ms)。"""
        t = max(int(self.now_ms), 1)
        for p in parents:
            t = max(t, self.commit_obj(p).time_ms + 1)
        return t

    def commit(self, session: bytes, *, time_ms: int | None = None,
               parents=None, attribution: Attribution | None = None,
               level_roots=(), proposal=None, impact=None, git=None,
               ensure_sessions: bool = True) -> bytes:
        """寫一個提交：建根 → 驗 → 存 → step（head 前進、索引增量）。

        主父必須是目前 head（6.2／4.7：CommitRules）。
        """
        session = bytes(session)
        if parents is None:
            parents = [self.head] if self.head is not None else []
        parents = [bytes(p) for p in parents]
        if self.head is None and parents:
            raise InvalidCommit("空庫的第一個提交沒有父")
        if self.head is not None and not parents:
            raise InvalidCommit("有 head 時主父必須是 head")
        if parents and parents[0] != self.head:
            raise InvalidCommit("主父必須是目前 head（換線用 switch_head）")
        if ensure_sessions:
            self._ensure_session_record(session)
            if attribution is not None:
                for s in attribution.sessions():
                    self._ensure_session_record(s)
            if impact is not None:
                self._ensure_report_record(bytes(impact))

        attrib_hash_v = None
        attrib_bytes = None
        if attribution is not None:
            attrib_bytes = attribution.encode()
            attrib_hash_v = attrib_hash(attrib_bytes)

        states = self._table_states()
        dr = data_root_object(states)
        db_root_v = db_root_of_object(dr)

        t = int(time_ms) if time_ms is not None else self.local_time(parents)
        if not 1 <= t <= I64_MAX:
            raise InvalidCommit("time_ms 必須在 1..=i64::MAX")
        for p in parents:
            try:
                ptime = self.commit_obj(p).time_ms
            except CorruptError as e:
                raise InvalidCommit("父提交未存：%s" % (e,))
            if ptime >= t:
                raise InvalidCommit("time_ms 必須晚於每一個父提交")

        c = Commit(parents, db_root_v, list(level_roots), t, session,
                   attrib_hash_v, proposal, impact, git)
        cb = c.encode()
        ch = commit_hash(cb)

        # 資料根與歸屬先入庫（驗要讀得到）。提交物件本身照 6.2 先驗再存；
        # 驗失敗留下的是孤立的根／歸屬，不是一個可當 head 的提交。
        self.put_object(db_root_v, "data-root", dr)
        if attrib_bytes is not None:
            self.put_object(attrib_hash_v, "attribution", attrib_bytes)
        self.verify_commit(ch, data=cb, full=False)

        self.put_object(ch, "commit", cb)
        self.commits[ch] = c
        self.head = ch
        self.chain.append(ch)
        self._add_commit_index(ch, len(self.chain))
        return ch

    # -- 發佈檢查（6.2 第 5 組）------------------------------------------
    def verify_commit(self, ch: bytes, data: bytes | None = None,
                      full: bool = False) -> None:
        """提交圖每一條邊核對型別；不行就 Invalid／Corrupt。

        incremental（預設）：跟主父相同的表當作已驗過；full：全驗。
        """
        ch = bytes(ch)
        if data is None:
            data = self.get_object(ch, "commit")
        else:
            data = bytes(data)
        if commit_hash(data) != ch:
            raise CorruptError("提交雜湊不符")
        c = parse_commit(data)
        for p in c.parents:
            try:
                pdata = self.get_object(p, "commit")
            except CorruptError as e:
                raise InvalidCommit("父提交未存：%s" % (e,))
            if commit_hash(pdata) != p:
                raise CorruptError("父提交雜湊不符")
            pc = parse_commit(pdata)
            if pc.time_ms >= c.time_ms:
                raise InvalidCommit("父提交必須較早")
        try:
            dr = self.get_object(c.db_root, "data-root")
        except CorruptError as e:
            raise InvalidCommit("資料根物件未存：%s" % (e,))
        if db_root_of_object(dr) != c.db_root:
            raise CorruptError("資料根物件雜湊不符")
        tables = parse_data_root_object(dr)
        parent_tables = self.tables_of(c.parents[0]) if c.parents else {}
        for name, root in tables:
            if not full and parent_tables.get(name) == root:
                continue  # 跟主父相同的表當作已驗過
            self._verify_tree(name, root)
        sess_ids = self._table_ids(c.db_root, "_sessions")
        if c.session.hex() not in sess_ids:
            raise InvalidCommit("session 不在 _sessions（發佈拒絕）")
        if c.attribution is not None:
            adata = self.get_object(c.attribution, "attribution")
            if attrib_hash(adata) != c.attribution:
                raise CorruptError("歸屬物件雜湊不符")
            a = parse_attribution(adata)
            a.check_against_commit_session(c.session)
            for s in a.sessions():
                if s.hex() not in sess_ids:
                    raise InvalidCommit("歸屬的工作階段不在 _sessions")
            if c.parents:
                changed = self._changed_record_keys(parent_tables, dict(tables))
                for t, i, f, _s in a.entries:
                    if (t, i) not in changed:
                        raise InvalidCommit("歸屬物件裡的紀錄在主父之間沒有變")
        if c.impact is not None:
            if c.impact.hex() not in self._table_ids(c.db_root, "_reports"):
                raise InvalidCommit("impact 不在 _reports（發佈拒絕）")

    def _verify_tree(self, table: str, root: bytes) -> None:
        """一棵樹：高度、最後鍵、分隔區間、葉→紀錄；切點以重建比對。"""
        leaves = []
        self._walk_node(table, root, None, None, leaves)
        if pr.build(sorted(leaves)).root != bytes(root):
            raise InvalidCommit("樹不是規範形狀（切點不對）")

    def _walk_node(self, table: str, node_h: bytes, lo, hi, leaves) -> bytes | None:
        """走一個節點，回它的最後一鍵。lo／hi 是 (排除, 包含] 的分隔區間。"""
        data = self.get_node(node_h)
        height, items = pr.decode_node(data)
        if height == 0:
            for k, vref in items:
                if lo is not None and k <= lo:
                    raise InvalidCommit("鍵越過下界")
                if hi is not None and k > hi:
                    raise InvalidCommit("鍵越過上界")
                obj = self.get_record(vref)  # Corrupt if 缺件；雜湊在裡面驗
                if obj.table != table or obj.id.encode("utf-8") != k:
                    raise InvalidCommit("葉與紀錄不符（表或 id）")
                leaves.append((k, vref))
            return items[-1][0] if items else None
        last = lo
        for k, child in items:
            cdata = self.get_node(child)
            cheight, _citems = pr.decode_node(cdata)
            if cheight != height - 1:
                raise InvalidCommit("子節點高度必須剛好少一")
            child_last = self._walk_node(table, child, last, k, leaves)
            if child_last != k:
                raise InvalidCommit("子節點的最後一鍵不等於父項的鍵")
            last = k
        return items[-1][0]

    # -- History indices: incremental sync and full HistoryBuilder --------------
    def _index_entries_for(self, ch: bytes, seq: int) -> list:
        """這個提交的索引鍵值（History／SessionIdx／FieldWrites）。

        改動＝它的資料根減主父的資料根；歸屬照 Attribution.session_of。
        """
        if seq < 1:
            raise CorruptError("序號從 1 起；讀到 0 一律回 Corrupt")
        c = self.commit_obj(ch)
        parent = c.parents[0] if c.parents else None
        old_t = self.tables_of(parent)
        new_t = self.tables_of(ch)
        attrib = None
        if c.attribution is not None:
            attrib = parse_attribution(self.get_object(c.attribution, "attribution"))

        def sess_of(table, rid, field=""):
            if attrib is not None:
                return attrib.session_of(c.session, table, rid, field)
            return c.session

        entries = []
        for table in sorted(set(old_t) | set(new_t)):
            ra, rb = old_t.get(table), new_t.get(table)
            if ra == rb:
                continue
            old_map = self._flatten(ra) if ra is not None else {}
            new_map = self._flatten(rb) if rb is not None else {}
            for rid_b in sorted(set(old_map) | set(new_map)):
                a = old_map.get(rid_b)
                b = new_map.get(rid_b)
                if a == b:
                    continue
                rid = rid_b.decode("utf-8")
                rec_s = sess_of(table, rid)
                # History：opt(版本) ‖ 紀錄的工作階段
                entries.append(("history", hist_key(table, rid, seq), (b, rec_s)))
                old_obj = self.get_record(a) if a is not None else None
                new_obj = self.get_record(b) if b is not None else None
                old_f = field_commitments(old_obj) if old_obj else {}
                new_f = field_commitments(new_obj) if new_obj else {}
                path_sessions = set()
                # 存在性寫入（前後承諾是整筆版本雜湊）
                if a is None or b is None:
                    path_sessions.add(rec_s)
                    entries.append(("field_writes",
                                    fw_key(table, rid, path_existence(), seq),
                                    (rec_s, a, b, path_existence())))
                # 欄位寫入（不存在也是一個值；同值沿用 nonce，所以等於值不同）
                if a is not None and b is not None:
                    for fname in sorted(set(old_f) | set(new_f)):
                        ca, cb = old_f.get(fname), new_f.get(fname)
                        if ca == cb:
                            continue
                        fs = sess_of(table, rid, fname)
                        p = path_field(fname)
                        path_sessions.add(fs)
                        entries.append(("field_writes", fw_key(table, rid, p, seq),
                                        (fs, ca, cb, p)))
                        # 元素寫入：兩邊都是原版、都是清單時才比 CE
                        if isinstance(old_obj, vr.Record) and isinstance(new_obj, vr.Record):
                            of = _field_of(old_obj, fname)
                            nf = _field_of(new_obj, fname)
                            if (of is not None and nf is not None
                                    and isinstance(of.value, vr.List)
                                    and isinstance(nf.value, vr.List)):
                                om = _elements_by_k(of.value)
                                nm = _elements_by_k(nf.value)
                                for ek in sorted(set(om) | set(nm)):
                                    ea, eb = om.get(ek), nm.get(ek)
                                    if (ea is not None and eb is not None
                                            and vr.ce_encode(ea) == vr.ce_encode(eb)):
                                        continue
                                    before = element_commitment(of.nonce, ea) if ea is not None else None
                                    after = element_commitment(nf.nonce, eb) if eb is not None else None
                                    pe = path_element(fname, ek)
                                    entries.append(("field_writes",
                                                    fw_key(table, rid, pe, seq),
                                                    (fs, before, after, pe)))
                # SessionIdx：寫了它任一路徑的每個工作階段；
                # 沒有路徑變動（純重排）時列在紀錄層的工作階段下。
                for s in (path_sessions or {rec_s}):
                    entries.append(("session_idx", si_key(s, seq, table, rid),
                                     (a, b)))
        return entries

    def _add_commit_index(self, ch: bytes, seq: int) -> None:
        """把這個提交（序號 seq）加進五張表（含 SeqCommit／TimeSeq）。"""
        if seq < 1:
            raise CorruptError("序號從 1 起")
        c = self.commit_obj(ch)
        if c.time_ms < 1:
            raise CorruptError("時間 < 1 的鍵拒絕")
        for kind, k, v in self._index_entries_for(ch, seq):
            self.idx[kind].put(k, v)
        self.idx["seq_commit"].put(inv_u64(seq), (bytes(ch), c.time_ms))
        self.idx["time_seq"].put(inv_u64(c.time_ms), seq)

    def _drop_commit_index(self, ch: bytes, seq: int) -> None:
        """拿掉這個提交（序號 seq）的索引鍵（sync 的減項）。"""
        c = self.commit_obj(ch)
        for kind, k, _v in self._index_entries_for(ch, seq):
            self.idx[kind].delete(k)
        self.idx["seq_commit"].delete(inv_u64(seq))
        self.idx["time_seq"].delete(inv_u64(c.time_ms))

    def switch_head(self, new_head: bytes) -> None:
        """換線（publish_switch／switch_head）：從分岔點起換掉後段。

        舊鏈的提交還在物件庫裡（第一版全留），只是不再建索引。
        """
        new_head = bytes(new_head)
        self.commit_obj(new_head)  # 必須已存
        new_chain = []
        cur = new_head
        while cur is not None:
            new_chain.append(cur)
            parents = self.commit_obj(cur).parents
            cur = parents[0] if parents else None
        new_chain.reverse()
        fork = 0
        while (fork < len(self.chain) and fork < len(new_chain)
               and self.chain[fork] == new_chain[fork]):
            fork += 1
        for i in range(fork, len(self.chain)):
            self._drop_commit_index(self.chain[i], i + 1)
        del self.chain[fork:]
        for i in range(fork, len(new_chain)):
            ch = new_chain[i]
            self.chain.append(ch)
            self._add_commit_index(ch, i + 1)
        self.head = new_head

    def rebuild_index(self) -> None:
        """HistoryBuilder：只用 head 與物件完整重建（跟 sync 逐鍵相同）。"""
        chain = []
        cur = self.head
        while cur is not None:
            chain.append(bytes(cur))
            parents = self.commit_obj(cur).parents
            cur = parents[0] if parents else None
        chain.reverse()
        for t in self.idx.values():
            t.clear()
        self.chain = []
        for i, ch in enumerate(chain):
            self.chain.append(ch)
            self._add_commit_index(ch, i + 1)

    def index_items(self):
        """五張表的全部（鍵值、排序）；測試用來比對 sync 與重建。"""
        return {name: self.idx[name].items() for name in self.idx}

    # -- Queries ---------------------------------------------------------------
    def version_at(self, table: str, rid: str, seq: int):
        """單條 as-of：找 ≤ seq 的最後一筆，回 (版本|None, 工作階段|None)。"""
        if seq < 1:
            raise CorruptError("序號從 1 起；讀到 0 一律回 Corrupt")
        prefix = hist_prefix(table, rid)
        for _k, v in self.idx["history"].scan_prefix(prefix, prefix + inv_u64(seq)):
            return v
        return (None, None)

    def as_of(self, table: str, rid: str, time_ms: int):
        """時間旅行：第一父鏈上 time ≤ t 的最後一個提交裡的版本。"""
        if time_ms is None or time_ms < 1:
            return None  # t ≤ 0 是空庫 head 的時間
        for _k, seq in self.idx["time_seq"].scan_from(inv_u64(time_ms)):
            return self.version_at(table, rid, seq)[0]
        return None

    def commit_at_time(self, time_ms: int) -> bytes | None:
        """第一父鏈上 time ≤ t 的最後一個提交（6.4）。"""
        if time_ms is None or time_ms < 1:
            return None
        for _k, seq in self.idx["time_seq"].scan_from(inv_u64(time_ms)):
            for _k2, v in self.idx["seq_commit"].scan_from(inv_u64(seq)):
                return v[0]
        return None

    def history(self, table: str, rid: str) -> list:
        """history(id)：一次範圍掃描；鍵序＝新到舊。
        回 [(序號, 版本|None, 工作階段)]。"""
        out = []
        for k, (ver, sess) in self.idx["history"].scan_prefix(hist_prefix(table, rid)):
            seq = U64_MAX - int.from_bytes(k[-8:], "big")
            out.append((seq, ver, sess))
        return out

    def session_changes(self, session: bytes) -> list:
        """SessionIdx 範圍掃描：[(序號, 表, id, 舊|None, 新|None)]（新到舊）。"""
        out = []
        for k, (old, new) in self.idx["session_idx"].scan_prefix(bytes(session)):
            seq = U64_MAX - int.from_bytes(k[32:40], "big")
            rest = k[40:]
            t, _, i = rest.partition(b"\x00")
            out.append((seq, t.decode("utf-8"), i.decode("utf-8"), old, new))
        return out

    def path_writes(self, table: str, rid: str) -> list:
        """FieldWrites 範圍掃描：
        [(序號, 路徑id, 工作階段, 前|None, 後|None, 路徑位元組)]。"""
        out = []
        prefix = fw_prefix(table, rid)
        for k, v in self.idx["field_writes"].scan_prefix(prefix):
            pid = k[len(prefix):len(prefix) + 16]
            seq = U64_MAX - int.from_bytes(k[-8:], "big")
            out.append((seq, pid, v[0], v[1], v[2], v[3]))
        return out

    def last_write_not_by(self, table: str, rid: str, session: bytes):
        """撤銷要的「最後一次非 S 寫入」（任何路徑）。"""
        session = bytes(session)
        best = None
        for seq, pid, s, before, after, path in self.path_writes(table, rid):
            if s == session:
                continue
            if best is None or seq > best[0]:
                best = (seq, pid, s, before, after, path)
        return best

    def first_write_after_not_by(self, table: str, rid: str, session: bytes,
                                 after_seq: int):
        """11A.8（一）的收養點：某序號之後第一次非 S 寫入，任何路徑。"""
        session = bytes(session)
        best = None
        for seq, pid, s, before, after, path in self.path_writes(table, rid):
            if s == session or seq <= after_seq:
                continue
            if best is None or seq < best[0]:
                best = (seq, pid, s, before, after, path)
        return best

    def path_commitment(self, vref: bytes, field: str, element_key=None):
        """path_commitment：從 W 的版本重算承諾（欄位 vcommit／元素承諾）。

        遮蔽版沒有 nonce 與 CE，重算不了。
        """
        obj = self.get_record(vref)
        if isinstance(obj, vr.MaskedRecord):
            raise VersionsError("遮蔽版沒有 nonce／CE，無法重算承諾")
        f = _field_of(obj, field)
        if f is None:
            return None
        if element_key is None:
            return vr.vcommit(f.nonce, f.value)
        if not isinstance(f.value, vr.List):
            raise VersionsError("欄位不是清單，沒有元素路徑")
        for item in f.value.items:
            if _element_key(item) == element_key:
                return element_commitment(f.nonce, item)
        return None

    # -- 命名參照與封印 ---------------------------------------------------
    def set_ref(self, name: str, ch: bytes) -> None:
        kind = check_ref_name(name)
        ch = bytes(ch)
        self.commit_obj(ch)  # 必須已存
        self.refs[name] = ch
        return kind

    def get_ref(self, name: str) -> bytes:
        if name not in self.refs:
            raise RefError("命名參照不存在：%s" % (name,))
        return self.refs[name]

    def seal(self, ch: bytes) -> None:
        """封印：記住這個提交封印過（7.1 沒提供；保留判定用 keep_sealed）。"""
        ch = bytes(ch)
        c = self.commit_obj(ch)
        self.sealed.add(ch)
        return c.state_hash()

    # -- 差異（6.5）-------------------------------------------------------
    def diff(self, ch_a: bytes, ch_b: bytes) -> dict:
        """表級＋紀錄級差異（同雜湊的子樹整棵跳過）。"""
        ta, tb = self.tables_of(ch_a), self.tables_of(ch_b)
        out = {"tables": diff_tables(ta, tb), "records": {}}
        for table in sorted(set(ta) | set(tb)):
            ra, rb = ta.get(table), tb.get(table)
            if ra == rb:
                continue
            ma = self._flatten(ra) if ra is not None else {}
            mb = self._flatten(rb) if rb is not None else {}
            added = sorted(k.decode("utf-8") for k in mb if k not in ma)
            removed = sorted(k.decode("utf-8") for k in ma if k not in mb)
            changed = sorted(k.decode("utf-8") for k in ma
                            if k in mb and ma[k] != mb[k])
            if added or removed or changed:
                out["records"][table] = {"added": added, "removed": removed,
                                         "changed": changed}
        return out

    def diff_fields(self, ch_a: bytes, ch_b: bytes, table: str, rid: str):
        """Field-level diff: returns ([(field, before|None, after|None)], order_changed).

        「改了」跟歷史索引的寫入同一條規則；任一邊遮蔽版只到欄位層。
        """
        ta, tb = self.tables_of(ch_a), self.tables_of(ch_b)
        ra, rb = ta.get(table), tb.get(table)
        ma = self._flatten(ra) if ra else {}
        mb = self._flatten(rb) if rb else {}
        ka = ma.get(rid.encode("utf-8"))
        kb = mb.get(rid.encode("utf-8"))
        if ka is None and kb is None:
            raise VersionsError("兩邊都沒有這條紀錄")
        if ka == kb:
            return ([], False)
        return diff_fields(self.get_record(ka) if ka else None,
                            self.get_record(kb) if kb else None)


# ---------------------------------------------------------------------------
# Pure diff functions
# ---------------------------------------------------------------------------
def diff_tables(tables_a: dict, tables_b: dict) -> dict:
    """表級：比兩個 {表名: 根}；空表等於不存在。"""
    out = {"added": [], "removed": [], "changed": [], "same": []}
    for name in set(tables_a) | set(tables_b):
        ra, rb = tables_a.get(name), tables_b.get(name)
        if ra is None:
            out["added"].append(name)
        elif rb is None:
            out["removed"].append(name)
        elif ra == rb:
            out["same"].append(name)
        else:
            out["changed"].append(name)
    for k in out:
        out[k].sort()
    return out


def diff_fields(obj_a, obj_b) -> tuple:
    """欄位級：頂層欄位比值承諾（不存在也是一個值）；共有欄位次序不同
    → order_changed（不是一種寫入）。回 (變更清單, order_changed)。"""
    la = _ordered_commitments(obj_a) if obj_a is not None else []
    lb = _ordered_commitments(obj_b) if obj_b is not None else []
    da = dict(la)
    db = dict(lb)
    changes = []
    for name in sorted(set(da) | set(db)):
        ca, cb = da.get(name), db.get(name)
        if ca != cb:
            changes.append((name, ca, cb))
    order_a = [n for n, _ in la if n in db]
    order_b = [n for n, _ in lb if n in da]
    return (changes, order_a != order_b)


# ---------------------------------------------------------------------------
# 6.4：Snapshot（時間旅行）
# ---------------------------------------------------------------------------
class Snapshot:
    """舊快照只是換一個根；舊物件都還在（第一版歷史全留）。"""

    def __init__(self, store: Store, ch: bytes | None):
        self.store = store
        self.ch = bytes(ch) if ch is not None else None
        self._commit = store.commit_obj(self.ch) if self.ch is not None else None
        self._maps = {}

    @property
    def commit(self) -> Commit | None:
        return self._commit

    @property
    def time_ms(self) -> int:
        return self._commit.time_ms if self._commit is not None else 0

    def db_root(self) -> bytes | None:
        return self._commit.db_root if self._commit is not None else None

    def state_hash(self) -> bytes | None:
        """狀態承諾（封印簽的就是它）。空庫沒有根。"""
        if self._commit is None:
            return None
        return state_hash(self._commit.db_root, self._commit.level_roots)

    def table_roots(self) -> dict:
        return self.store.tables_of(self.ch)

    def _map(self, table: str) -> dict:
        if table not in self._maps:
            root = self.table_roots().get(table)
            self._maps[table] = self.store._flatten(root) if root else {}
        return self._maps[table]

    def ids(self, table: str) -> list:
        return sorted(k.decode("utf-8") for k in self._map(table))

    def version_of(self, table: str, rid: str) -> bytes | None:
        return self._map(table).get(rid.encode("utf-8"))

    def get(self, table: str, rid: str):
        """版本參照 → 紀錄（完整或遮蔽）；沒有 → None。"""
        vref = self.version_of(table, rid)
        if vref is None:
            return None
        return self.store.get_record(vref)


def open_snapshot(store: Store, *, commit: bytes | None = None,
                  time: int | None = None, ref: str | None = None,
                  now: bool = False) -> Snapshot:
    """6.4：Snapshot 可從目前、某提交、某時間、某標籤開。

    某時間＝第一父鏈上 time ≤ t 的最後一個提交；t ≤ 0（含空庫 head 時間 0）
    → 空快照。某封印／某個 git 版本（7.1／10.8 沒提供）不在此實作。
    """
    modes = sum(1 for m in (commit, time, ref) if m is not None) + (1 if now else 0)
    if modes != 1:
        raise VersionsError("只能用一種開法（目前／某提交／某時間／某標籤）")
    if now:
        return Snapshot(store, store.head)
    if commit is not None:
        ch = bytes(commit)
        store.commit_obj(ch)  # Corrupt if 未存
        return Snapshot(store, ch)
    if ref is not None:
        return Snapshot(store, store.get_ref(ref))
    ch = store.commit_at_time(time)
    return Snapshot(store, ch)


# ---------------------------------------------------------------------------
# 6.8：保留與回收的判定
# ---------------------------------------------------------------------------
class Retention:
    """Retention { keep_last, keep_tags, keep_sealed, keep_since }（6.8）。

    keep_last=None 表示不限（第一版固定全留）；整數 N＝head 第一父鏈上
    最新的 N 個提交。local-archive/* 的參照照 6.7 一律算保留參照。
    """

    __slots__ = ("keep_last", "keep_tags", "keep_sealed", "keep_since")

    def __init__(self, keep_last=None, keep_tags=True, keep_sealed=True,
                 keep_since=None):
        self.keep_last = keep_last
        self.keep_tags = bool(keep_tags)
        self.keep_sealed = bool(keep_sealed)
        self.keep_since = keep_since


DEFAULT_RETENTION = Retention()  # 第一版：全留、不修剪


class RetentionDecision:
    """判定結果：kept（直接保留，含原因）、prunable（其餘）。

    第一版不真的刪東西；修剪在 X 階段上線（要預覽與擁有者確認）。
    """

    __slots__ = ("kept", "reasons", "prunable")

    def __init__(self, kept, reasons, prunable):
        self.kept = kept
        self.reasons = reasons
        self.prunable = prunable

    def is_kept(self, ch: bytes) -> bool:
        return bytes(ch) in self.kept

    def is_prunable(self, ch: bytes) -> bool:
        return bytes(ch) in self.prunable


def decide_retention(store: Store, policy: Retention | None = None, *,
                     min_age_ms: int | None = None,
                     now_ms: int | None = None) -> RetentionDecision:
    """保留判定（6.8）：哪些提交被政策留下、其餘可修剪。

    Rules:
      * keep_last=None → 全留；否則留 head 第一父鏈上最新 keep_last 個。
      * keep_tags：tag/<名> 參照到的提交保留。
      * local-archive/<名> 參照到的提交一律保留（6.7：算保留參照）。
      * keep_sealed：封印過的提交保留。
      * keep_since：time_ms ≥ keep_since 的保留。
      * min_age 護欄：比 min_age 新的提交一律不修剪。
    """
    policy = policy or DEFAULT_RETENTION
    now = store.now_ms if now_ms is None else int(now_ms)
    chain_seq = {bytes(ch): i + 1 for i, ch in enumerate(store.chain)}
    head_seq = len(store.chain)
    kept = {}
    for h, (kind, _data) in store.objects.items():
        if kind != "commit":
            continue
        c = store.commit_obj(h)
        reasons = set()
        if policy.keep_last is None:
            reasons.add("keep_all")
        elif h in chain_seq and head_seq - chain_seq[h] < policy.keep_last:
            reasons.add("keep_last")
        if policy.keep_tags and any(
                store.refs.get(r) == h for r in store.refs
                if r.startswith("tag/")):
            reasons.add("tag")
        if any(store.refs.get(r) == h for r in store.refs
               if r.startswith("local-archive/")):
            reasons.add("local_archive")
        if policy.keep_sealed and h in store.sealed:
            reasons.add("sealed")
        if policy.keep_since is not None and c.time_ms >= policy.keep_since:
            reasons.add("keep_since")
        if min_age_ms is not None and c.time_ms > now - int(min_age_ms):
            reasons.add("min_age")
        if reasons:
            kept[h] = reasons
    prunable = {h for h, (kind, _d) in store.objects.items()
                if kind == "commit" and h not in kept}
    return RetentionDecision(set(kept), kept, prunable)


# ---------------------------------------------------------------------------
# 向量場景與 versions_vectors.json
# ---------------------------------------------------------------------------
def _nonce(i: int) -> bytes:
    """向量的固定 nonce（實際系統用 OS 亂數，3.2 第 1 條）。"""
    return bytes([i]) * 16


def build_scenario():
    """固定輸入的向量場景：5 個提交（新增→改值→純重排→刪除＋新增→改元素）。

    回 (store, (c1..c5), 資訊 dict)。全部確定（nonce／時間／session 固定）。
    """
    SA = sha256(b"vec:session-a")
    SB = sha256(b"vec:session-b")
    SX = sha256(b"vec:session-x")
    n = _nonce
    s = Store()
    s.now_ms = 1000
    r1v1 = vr.Record("players", "p1", [
        vr.Field("name", n(1), vr.Str("Ada")), vr.Field("score", n(2), vr.Int(10))])
    r1v2 = vr.Record("players", "p1", [
        vr.Field("name", n(1), vr.Str("Ada")), vr.Field("score", n(3), vr.Int(20))])
    r1v3 = vr.Record("players", "p1", [
        vr.Field("score", n(3), vr.Int(20)), vr.Field("name", n(1), vr.Str("Ada"))])
    tags1 = vr.List([vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(1))]),
                     vr.Map([("_k", vr.Str("e-2")), ("v", vr.Int(2))])])
    tags2 = vr.List([vr.Map([("_k", vr.Str("e-1")), ("v", vr.Int(5))]),
                     vr.Map([("_k", vr.Str("e-2")), ("v", vr.Int(2))])])
    r2v1 = vr.Record("players", "p2", [
        vr.Field("name", n(4), vr.Str("Bob")), vr.Field("tags", n(5), tags1)])
    r2v2 = vr.Record("players", "p2", [
        vr.Field("name", n(4), vr.Str("Bob")), vr.Field("tags", n(6), tags2)])
    s.put(r1v1)
    c1 = s.commit(SA, time_ms=1000)
    s.put(r1v2)
    c2 = s.commit(SA, time_ms=2000)
    s.put(r1v3)
    c3 = s.commit(SB, time_ms=3000)
    s.put(r2v1)
    s.delete("players", "p1")
    c4 = s.commit(SB, time_ms=4000)
    s.put(r2v2)
    attr = Attribution([("players", "p2", "tags", SX)])
    c5 = s.commit(SA, time_ms=5000, attribution=attr)
    info = {"sessions": {"a": SA, "b": SB, "x": SX},
            "records": {"p1": [r1v1, r1v2, r1v3], "p2": [r2v1, r2v2]}}
    return s, (c1, c2, c3, c4, c5), info


def _hx(b) -> str | None:
    return None if b is None else bytes(b).hex()


def _opt(b) -> str | None:
    return None if b is None else _hx(b)


def vectors_json_text() -> str:
    """組出 versions_vectors.json 的全文（確定、UTF-8、無 BOM）。"""
    s, (c1, c2, c3, c4, c5), info = build_scenario()
    SA, SB, SX = (info["sessions"][k] for k in ("a", "b", "x"))
    doc = {"meta": {
        "module": "versions_ref",
        "spec": "version history wire format",
        "hash": "SHA-256，網域字串見參考實作",
        "note": ("nonce／時間／工作階段全部固定（實際系統的 nonce 是 OS 亂數）；"
                 "驗法：照 meta 裡的網域字串重算每一個雜湊。"),
    }}
    doc["u64_inverted"] = {str(k): inv_u64(k).hex()
                           for k in (1, 2, 63, 1000)}
    # 路徑 id 與元素承諾
    p_ex, p_f, p_e = path_existence(), path_field("score"), path_element("tags", "e-1")
    doc["path_id"] = {
        "existence": {"path_bytes": p_ex.hex(), "path_id": path_id(p_ex).hex()},
        "field_score": {"path_bytes": p_f.hex(), "path_id": path_id(p_f).hex()},
        "element_tags_e1": {"path_bytes": p_e.hex(), "path_id": path_id(p_e).hex()},
    }
    r2v1, r2v2 = info["records"]["p2"]
    ec1 = element_commitment(_nonce(5), r2v1.fields[1].value.items[0])
    ec2 = element_commitment(_nonce(6), r2v2.fields[1].value.items[0])
    doc["element_commitment"] = {"tags_e1_at_r2v1": ec1.hex(),
                                 "tags_e1_at_r2v2": ec2.hex()}
    # 資料根物件（c1 的）。tables_of 是 {表名: 根}；位元組用庫裡那份，
    # 不把字典本身拿去迭代（那會拆到表名字元）。
    t1 = s.tables_of(c1)
    dr1 = s.get_object(s.commit_obj(c1).db_root, "data-root")
    doc["data_root_object"] = {
        "tables": {k: _hx(v) for k, v in sorted(t1.items())},
        "bytes": dr1.hex(),
        "db_root": db_root_of_object(dr1).hex(),
        "cross_check": "等於 prolly_ref.db_root(同樣的表)",
    }
    # 提交
    commits = {}
    for i, ch in enumerate((c1, c2, c3, c4, c5), start=1):
        c = s.commit_obj(ch)
        item = {"seq": i, "time_ms": c.time_ms, "commit_hash": _hx(ch),
                "db_root": _hx(c.db_root),
                "state_hash": _hx(c.state_hash()),
                "parents": [_hx(p) for p in c.parents],
                "object_bytes": c.encode().hex()}
        commits["c%d" % i] = item
    commits["c5"]["attribution"] = _hx(s.commit_obj(c5).attribution)
    doc["commits"] = commits
    # 歸屬物件
    adata = s.get_object(s.commit_obj(c5).attribution, "attribution")
    doc["attribution_object"] = {"bytes": adata.hex(),
                                 "attrib_hash": attrib_hash(adata).hex()}
    # 狀態承諾（帶一個級別根的例子）
    lv = [(1, sha256(b"vec:level-root-1"))]
    doc["state_hash"] = {
        "c5_empty_levels": _hx(state_hash(s.commit_obj(c5).db_root, [])),
        "c5_with_level_1": _hx(state_hash(s.commit_obj(c5).db_root, lv)),
    }
    # 紀錄版本（History）
    def hist_dump(table, rid):
        return [{"seq": seq, "version": _opt(v), "session": _hx(sess)}
                for seq, v, sess in s.history(table, rid)]
    doc["history"] = {"players/p1": hist_dump("players", "p1"),
                      "players/p2": hist_dump("players", "p2")}
    # as-of
    doc["as_of"] = {
        "p1_at_1500": _opt(s.as_of("players", "p1", 1500)),
        "p1_at_4500": _opt(s.as_of("players", "p1", 4500)),
        "p1_at_10000": _opt(s.as_of("players", "p1", 10000)),
        "p2_at_seq4": _opt(s.version_at("players", "p2", 4)[0]),
        "p2_at_0": "Corrupt(seq<1)",
    }
    # FieldWrites（p2 的元素寫入）
    fw = []
    for seq, pid, sess, before, after, path in s.path_writes("players", "p2"):
        fw.append({"seq": seq, "path_id": pid.hex(), "session": _hx(sess),
                   "before": _opt(before), "after": _opt(after),
                   "path_bytes": path.hex()})
    doc["field_writes_players_p2"] = fw
    doc["queries"] = {
        "last_write_not_by_SB_p2": _pack(s.last_write_not_by("players", "p2", SB)),
        "last_write_not_by_SX_p2": _pack(s.last_write_not_by("players", "p2", SX)),
        "first_write_after_not_by_SB_p2_from_4":
            _pack(s.first_write_after_not_by("players", "p2", SB, 4)),
    }
    # 差異 c1 → c4
    d = s.diff(c1, c4)
    doc["diff_c1_c4"] = {"tables": d["tables"], "records": d["records"]}
    # 保留判定
    s.set_ref("tag/v3", c3)
    pol = Retention(keep_last=2, keep_tags=True, keep_sealed=True)
    dec = decide_retention(s, pol, min_age_ms=10000, now_ms=5000)
    doc["retention"] = {
        "policy": {"keep_last": 2, "keep_tags": True, "keep_sealed": True,
                   "keep_since": None, "min_age_ms": 10000, "now_ms": 5000},
        "kept": sorted(_hx(ch) for ch in dec.kept),
        "reasons": {_hx(ch): sorted(rs) for ch, rs in sorted(dec.reasons.items())},
        "prunable": sorted(_hx(ch) for ch in dec.prunable),
    }
    # 命名參照
    doc["archive_name"] = {
        "t_1735689600123": archive_name(1735689600123),
        "collision": archive_name(1735689600123, {archive_name(1735689600123)}),
    }
    return json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def _pack(entry):
    if entry is None:
        return None
    seq, pid, sess, before, after, path = entry
    return {"seq": seq, "path_id": pid.hex(), "session": _hx(sess),
            "before": _opt(before), "after": _opt(after),
            "path_bytes": path.hex()}


def write_vectors(path: str = "versions_vectors.json") -> str:
    """輸出 versions_vectors.json（UTF-8 無 BOM、LF）。"""
    text = vectors_json_text()
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path


if __name__ == "__main__":
    print(write_vectors())
