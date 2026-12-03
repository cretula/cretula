# -*- coding: utf-8 -*-
"""commit_ref.py -- Independent recomputation of commit, state, attribution, and synthetic session formats.

Covers commit objects, state commitments, attribution objects, db_root containers,
and synthetic unattributed session header ids and derived nonces.

CE, minimal LEB128, and SHA-256 reuse cretula_ref. The empty tree root uses an
empty leaf (byte 0x00) hashed as a node. This module does not read Rust outputs
and does not call versions_ref.

Lengths and timestamps use unsigned minimal LEB128 (`time_ms` is in 1..=i64::MAX
without zigzag; zigzag applies only to CE Int). Git `id_len` is encoded as u8.
"""

from __future__ import annotations

from cretula_ref import (
    NULL,
    Bytes,
    I64_MAX,
    Int,
    List as VList,
    Map,
    Str,
    ce_encode,
    leb128,
    sha256,
)
from names import (
    DOM_ATTRIB,
    DOM_COMMIT,
    DOM_DB,
    DOM_NODE,
    DOM_SESSION,
    DOM_SESSION_NONCE,
    DOM_STATE,
    DOM_UNATTRIBUTED,
)

ZERO32 = b"\x00" * 32
LIMIT_COMMIT_BYTES = 1024 * 1024
LIMIT_ATTRIB_BYTES = 16 * 1024 * 1024
LIMIT_PARENTS = 64
LIMIT_GIT_PARENTS = 4096
LIMIT_TABLE = 128
LIMIT_ID = 512
LIMIT_FIELD = 255
UNDECLARED = "undeclared"


class CommitRefError(ValueError):
    """規格拒絕的輸入（Invalid）。"""


def empty_tree_root() -> bytes:
    """6.1／3.3：空樹葉位元組是 00，根是它的節點雜湊。"""
    return sha256(DOM_NODE + b"\x00")


def commit_hash(obj: bytes) -> bytes:
    """commit_hash = SHA256("cretula/v1/commit\\0" || 提交物件位元組)。"""
    return sha256(DOM_COMMIT + obj)


def state_hash(db_root: bytes, level_roots) -> bytes:
    """state_hash = SHA256("cretula/v1/state\\0" || 狀態位元組)。"""
    return sha256(DOM_STATE + state_bytes(db_root, level_roots))


def attrib_hash(obj: bytes) -> bytes:
    """attrib_hash = SHA256("cretula/v1/attrib\\0" || 歸屬物件位元組)。"""
    return sha256(DOM_ATTRIB + obj)


def db_root_hash(tables) -> bytes:
    """db_root = SHA256("cretula/v1/db\\0" || 資料根物件位元組)。"""
    return sha256(DOM_DB + db_object_bytes(tables))


def encode_commit(parents, db_root, level_roots, time_ms, session,
                  attribution=None, proposal=None, impact=None, git=None) -> bytes:
    """6.2 提交物件。父與級別的順序是內容，不重排。"""
    out = bytearray()
    out.append(0x01)
    plist = _hash_list(parents, "父提交", LIMIT_PARENTS, unique=True)
    out += leb128(len(plist))
    for item in plist:
        out += item
    out += _hash(db_root, "db_root")
    levels = _levels(level_roots)
    out += leb128(len(levels))
    for level, root in levels:
        out.append(level)
        out += root
    out += leb128(_time(time_ms))
    out += _hash(session, "session")
    out += _opt_hash(attribution, "attribution")
    out += _opt_hash(proposal, "proposal")
    out += _opt_hash(impact, "impact")
    out += _git(git)
    if len(out) > LIMIT_COMMIT_BYTES:
        raise CommitRefError("提交物件超過 1 MiB")
    return bytes(out)


def state_bytes(db_root, level_roots) -> bytes:
    """狀態承諾的本體：db_root || LEB128(l) || l × (level u8 || root)。"""
    out = bytearray(_b32(db_root, "db_root"))
    levels = _levels(level_roots)
    out += leb128(len(levels))
    for level, root in levels:
        out.append(level)
        out += root
    return bytes(out)


def encode_attribution(entries) -> bytes:
    """6.2 歸屬物件。依 (表名, id, 欄位) 位元組序，至少一項。"""
    norm = []
    for table, rid, field, session in entries:
        tb = _utf8(table, 1, LIMIT_TABLE, "表名")
        ib = _utf8(rid, 1, LIMIT_ID, "id")
        fb = _utf8(field, 0, LIMIT_FIELD, "欄位")
        norm.append((tb, ib, fb, _hash(session, "歸屬的工作階段")))
    norm.sort(key=lambda item: (item[0], item[1], item[2]))
    if not norm:
        raise CommitRefError("歸屬物件至少一項")
    for i in range(1, len(norm)):
        if norm[i][:3] <= norm[i - 1][:3]:
            raise CommitRefError("歸屬鍵必須嚴格遞增")
    out = bytearray()
    out.append(0x01)
    out += leb128(len(norm))
    for tb, ib, fb, session in norm:
        out += leb128(len(tb)) + tb
        out += leb128(len(ib)) + ib
        out += leb128(len(fb)) + fb
        out += session
    if len(out) > LIMIT_ATTRIB_BYTES:
        raise CommitRefError("歸屬物件超過 16 MiB")
    return bytes(out)


def db_object_bytes(tables) -> bytes:
    """kind 8 的位元組：依表名位元組序，空樹不列。"""
    empty = empty_tree_root()
    items = []
    for name, root in tables:
        nb = _utf8(name, 1, LIMIT_TABLE, "表名")
        rb = _b32(root, "表根")
        if rb == empty:
            continue
        items.append((nb, rb))
    items.sort(key=lambda item: item[0])
    for i in range(1, len(items)):
        if items[i][0] == items[i - 1][0]:
            raise CommitRefError("資料根的表名重複")
    out = bytearray()
    for nb, rb in items:
        out += leb128(len(nb)) + nb + rb
    return bytes(out)


def unattributed_id(touched, deleted, started_ms) -> bytes:
    """11A.1／10.6：合成標頭的內容 id。

    id = SHA256("cretula/v1/session\\0" || CE(十二個 id 欄位的對照表))。
    touched、deletes 依位元組序去重。原因固定 undeclared。
    instruction_hash = SHA256("cretula/v1/unattributed\\0")。
    """
    tkeys = _pairs(touched)
    dkeys = _pairs(deleted)
    when = _time(started_ms)
    digest = sha256(DOM_UNATTRIBUTED)
    body = Map([
        ("actor", Str("unattributed")),
        ("parent", NULL),
        ("kind", Str("work")),
        ("grant", NULL),
        ("instruction_ref", Str("git-replay")),
        ("instruction_hash", Bytes(digest)),
        ("tool", Str("load_git")),
        ("proposal_hash", NULL),
        ("scope", NULL),
        ("touched", VList([VList([Str(t), Str(i)]) for t, i in tkeys])),
        ("deletes", VList([
            VList([Str(t), Str(i), Str(UNDECLARED)]) for t, i in dkeys
        ])),
        ("started_ms", Int(when)),
    ])
    return sha256(DOM_SESSION + ce_encode(body))


def derived_nonce(session_id: bytes, index: int) -> bytes:
    """第 i 欄（從 0）取 SHA256(session-nonce || id || i) 的前 16 位元組。"""
    if not isinstance(session_id, (bytes, bytearray)) or len(session_id) != 32:
        raise CommitRefError("標頭 id 必須 32 位元組")
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 255:
        raise CommitRefError("欄位序號必須是一個位元組")
    return sha256(DOM_SESSION_NONCE + bytes(session_id) + bytes([index]))[:16]


def _pairs(rows):
    seen = set()
    out = []
    for row in rows:
        if not isinstance(row, (tuple, list)) or len(row) != 2:
            raise CommitRefError("項目必須是 (表, id)")
        table = row[0]
        rid = row[1]
        tb = _utf8(table, 1, LIMIT_TABLE, "表名")
        ib = _utf8(rid, 1, LIMIT_ID, "id")
        key = (tb, ib)
        if key in seen:
            continue
        seen.add(key)
        out.append((table, rid))
    out.sort(key=lambda item: (item[0].encode("utf-8"), item[1].encode("utf-8")))
    return out


def _time(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CommitRefError("time_ms 必須是整數")
    if not 1 <= value <= I64_MAX:
        raise CommitRefError("time_ms 必須在 1..=i64::MAX")
    return value


def _b32(data, what) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        raise CommitRefError("%s 必須是 32 位元組" % what)
    return bytes(data)


def _hash(data, what) -> bytes:
    raw = _b32(data, what)
    if raw == ZERO32:
        raise CommitRefError("%s 不得為零" % what)
    return raw


def _hash_list(items, what, limit, unique):
    seq = list(items)
    if len(seq) > limit:
        raise CommitRefError("%s 超過 %d 個" % (what, limit))
    seen = set()
    out = []
    for item in seq:
        raw = _hash(item, what)
        if unique and raw in seen:
            raise CommitRefError("%s 不得重複" % what)
        seen.add(raw)
        out.append(raw)
    return out


def _levels(level_roots):
    prev = -1
    out = []
    for level, root in level_roots:
        if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 255:
            raise CommitRefError("級別必須是 0~255")
        if level <= prev:
            raise CommitRefError("級別必須嚴格遞增")
        prev = level
        out.append((level, _hash(root, "級別根")))
    return out


def _opt_hash(value, what) -> bytes:
    if value is None:
        return b"\x00"
    return b"\x01" + _hash(value, what)


def _git(git) -> bytes:
    if git is None:
        return b"\x00"
    commit_id, parents = git
    if not isinstance(commit_id, (bytes, bytearray)) or len(commit_id) not in (20, 32):
        raise CommitRefError("git id 必須是 20 或 32 位元組")
    commit_id = bytes(commit_id)
    if commit_id == b"\x00" * len(commit_id):
        raise CommitRefError("git id 不得全零")
    seq = list(parents)
    if len(seq) > LIMIT_GIT_PARENTS:
        raise CommitRefError("git 父超過 4096 個")
    checked = []
    for item in seq:
        if not isinstance(item, (bytes, bytearray)) or len(item) != len(commit_id):
            raise CommitRefError("git 父必須與 git id 同長")
        checked.append(bytes(item))
    out = bytearray()
    out.append(0x01)
    out.append(len(commit_id))
    out += commit_id
    out += leb128(len(checked))
    for item in checked:
        out += item
    return bytes(out)


def _utf8(text, lo, hi, what) -> bytes:
    if not isinstance(text, str) or "\x00" in text:
        raise CommitRefError("%s 必須是不含 NUL 的字串" % what)
    raw = text.encode("utf-8")
    if not lo <= len(raw) <= hi:
        raise CommitRefError("%s 長度必須 %d~%d 位元組" % (what, lo, hi))
    return raw
