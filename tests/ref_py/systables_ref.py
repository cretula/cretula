"""systables_ref.py -- Independent Python 3 reference for system tables and session headers.

Standard library only (reuses cretula_ref.py for CE and hashing). Independently
recomputes system-table content ids, synthetic unattributed session header
fields and derived nonces, and reason-code validation for cross-checking
against tests/e2f_systables.rs.

Does not import or read any Rust outputs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field as dc_field
from typing import Optional, Sequence, Tuple

import cretula_ref as vr
from names import (
    DOM_ADOPT,
    DOM_GRANT,
    DOM_REVERT,
    DOM_SESSION,
    DOM_SESSION_NONCE,
    DOM_SUSPEND,
    DOM_UNATTRIBUTED,
    SSHSIG_MAGIC,
)
from cretula_ref import Bytes, Int, List as VList, Map, NULL, Record, Str


# ---------------------------------------------------------------------------
# 網域（11A.1 系統表表格；逐字含結尾 NUL）。字串在 names.py。
# DOM_SESSION_NONCE：合成標頭的推導 nonce。
# DOM_UNATTRIBUTED：instruction_hash 固定值。
# ---------------------------------------------------------------------------

SESSIONS_TABLE = "_sessions"
REVERTS_TABLE = "_reverts"
SUSPENDS_TABLE = "_suspends"
GRANTS_TABLE = "_grants"
ADOPTS_TABLE = "_adopts"
REPORTS_TABLE = "_reports"

ZERO32 = b"\x00" * 32


class SystableError(vr.CretulaError):
    """對應 Rust 的 `Error::Invalid`：不合同一提交根裡的標頭／系統表規則。"""


def _bad(msg: str):
    raise SystableError(msg)


# ---------------------------------------------------------------------------
# 原因代碼（11A.1「原因是代碼，不是說明文字」）
# ---------------------------------------------------------------------------
MAX_REASON_CODE_LEN = 32
# 1~32 位元組、^[a-z]+(-[a-z]+)*$：只准 a-z 的字以單一 - 連接。
_REASON_RE = re.compile(r"^[a-z]+(?:-[a-z]+)*$", re.ASCII)


def reason_code(text, what: str = "reason") -> str:
    """檢查原因代碼；不合回 `SystableError`（Rust `Invalid`）。"""
    if not isinstance(text, str):
        _bad("%s 必須是字串" % what)
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        _bad("%s 不是合法 UTF-8" % what)
    if not (1 <= len(raw) <= MAX_REASON_CODE_LEN):
        _bad("%s 長度必須 1~%d 位元組" % (what, MAX_REASON_CODE_LEN))
    if _REASON_RE.fullmatch(text) is None:
        _bad("%s 不是原因代碼：%r" % (what, text))
    return text


UNDECLARED_REASON = "undeclared"


# ---------------------------------------------------------------------------
# 共用值檢查
# ---------------------------------------------------------------------------
def _table_name(text) -> str:
    if not isinstance(text, str):
        _bad("表名必須是字串")
    raw = text.encode("utf-8")
    if b"\x00" in raw:
        _bad("表名不准含 NUL")
    if not (1 <= len(raw) <= 128):
        _bad("表名長度必須 1~128 位元組")
    return text


def _record_id(text) -> str:
    if not isinstance(text, str):
        _bad("id 必須是字串")
    raw = text.encode("utf-8")
    if b"\x00" in raw:
        _bad("id 不准含 NUL")
    if not (1 <= len(raw) <= 512):
        _bad("id 長度必須 1~512 位元組")
    return text


def _field_name(text, allow_empty: bool) -> str:
    if not isinstance(text, str):
        _bad("欄位名必須是字串")
    raw = text.encode("utf-8")
    if b"\x00" in raw:
        _bad("欄位名不准含 NUL")
    if len(raw) > 255:
        _bad("欄位名超過 255 位元組")
    if not allow_empty and not raw:
        _bad("欄位名不得為空")
    if text == "_k":
        _bad("_k 不是可認領的欄位")
    return text


def _hash32(data, what: str) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        _bad("%s 必須是 bytes" % what)
    data = bytes(data)
    if len(data) != 32:
        _bad("%s 必須 32 位元組" % what)
    if data == ZERO32:
        _bad("%s 不得為零" % what)
    return data


def _opt_hash32(data, what: str) -> Optional[bytes]:
    if data is None:
        return None
    return _hash32(data, what)


def _hash_value(data: Optional[bytes], what: str) -> vr.Value:
    if data is None:
        return NULL
    return Bytes(_hash32(data, what))


def _int_in(value, lo: int, hi: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _bad("%s 必須是整數" % what)
    if not (lo <= value <= hi):
        _bad("%s 超出範圍 %d~%d" % (what, lo, hi))
    return value


def _str_value(text, what: str) -> vr.Str:
    if not isinstance(text, str):
        _bad("%s 必須是字串" % what)
    return Str(text)


def _strictly_increasing(keys) -> bool:
    return all(keys[i] < keys[i + 1] for i in range(len(keys) - 1))


def content_id(domain: bytes, pairs: Sequence[Tuple[str, vr.Value]]) -> bytes:
    """系統表內容 id：id = SHA256(網域 ‖ CE(依序的 id 欄位對照表))。"""
    return vr.sha256(domain + vr.ce_encode(Map(list(pairs))))


def _take_nonce(source) -> bytes:
    """nonce 來源：可呼叫（每次回 16 位元組）或可迭代。"""
    raw = source() if callable(source) else next(source)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 16:
        _bad("nonce 必須 16 位元組")
    return bytes(raw)


def _make_record(table: str, rid_hex: str, pairs, nonces) -> Record:
    fields = []
    for name, value in pairs:
        fields.append(vr.Field(name, _take_nonce(nonces), value))
    return Record(table, rid_hex, fields)


def _check_layout(record: Record, table: str, names: Sequence[str]):
    if record.table != table:
        _bad("表不符：%r（要 %r）" % (record.table, table))
    got = [f.name for f in record.fields]
    if got != list(names):
        _bad("欄位版面不符：%r" % (got,))


# ---------------------------------------------------------------------------
# _sessions：工作階段標頭（11A.1）
# ---------------------------------------------------------------------------
SESSION_KINDS = ("work", "migration", "revert", "maintenance")
UNATTRIBUTED_ACTOR = "unattributed"
UNATTRIBUTED_INSTRUCTION_REF = "git-replay"
UNATTRIBUTED_TOOL = "load_git"

SESSION_FIELD_NAMES = (
    "actor",
    "parent",
    "kind",
    "grant",
    "instruction_ref",
    "instruction_hash",
    "tool",
    "proposal_hash",
    "scope",
    "touched",
    "deletes",
    "started_ms",
)


@dataclass(frozen=True)
class Deletion:
    table: str
    id: str
    reason: str


@dataclass
class Session:
    actor: str
    parent: Optional[bytes]
    kind: str
    grant: Optional[bytes]
    instruction_ref: str
    instruction_hash: bytes
    tool: str
    proposal_hash: Optional[bytes]
    scope: Optional[str]
    touched: list
    deletes: list
    started_ms: int

    # -- 檢查 ---------------------------------------------------------------
    def _validate_common(self) -> None:
        if not isinstance(self.actor, str) or not self.actor:
            _bad("actor 不得為空")
        if self.kind not in SESSION_KINDS:
            _bad("kind 必須是 %r 之一" % (SESSION_KINDS,))
        _hash32(self.instruction_hash, "instruction_hash")
        _opt_hash32(self.parent, "parent")
        _opt_hash32(self.grant, "grant")
        _opt_hash32(self.proposal_hash, "proposal_hash")
        if not isinstance(self.instruction_ref, str):
            _bad("instruction_ref 必須是字串")
        if not isinstance(self.tool, str):
            _bad("tool 必須是字串")
        if self.scope is not None and not isinstance(self.scope, str):
            _bad("scope 必須是字串或 null")
        _int_in(self.started_ms, 1, vr.I64_MAX, "started_ms")

        keys = []
        if not isinstance(self.touched, (list, tuple)):
            _bad("touched 必須是清單")
        for pair in self.touched:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                _bad("touched 的項目必須是 [表, id]")
            t = _table_name(pair[0])
            i = _record_id(pair[1])
            keys.append((t.encode("utf-8"), i.encode("utf-8")))
        if len(set(keys)) != len(keys):
            _bad("touched 有重複")
        if not _strictly_increasing(keys):
            _bad("touched 必須依位元組序嚴格遞增")

        dkeys = []
        if not isinstance(self.deletes, (list, tuple)):
            _bad("deletes 必須是清單")
        for d in self.deletes:
            if not isinstance(d, Deletion):
                _bad("deletes 的項目必須是 Deletion")
            t = _table_name(d.table)
            i = _record_id(d.id)
            reason_code(d.reason, "deletes 的原因")
            dkeys.append((t.encode("utf-8"), i.encode("utf-8")))
        if len(set(dkeys)) != len(dkeys):
            _bad("deletes 有重複的 (表, id)")
        if not _strictly_increasing(dkeys):
            _bad("deletes 必須依 (表, id) 嚴格遞增")

    def validate(self) -> None:
        self._validate_common()
        if self.actor == UNATTRIBUTED_ACTOR and not self.is_unattributed():
            _bad("unattributed 是保留 actor；只有由自身欄位重建的合成標頭可用")

    def _pairs(self):
        return [
            ("actor", Str(self.actor)),
            ("parent", _hash_value(self.parent, "parent")),
            ("kind", Str(self.kind)),
            ("grant", _hash_value(self.grant, "grant")),
            ("instruction_ref", Str(self.instruction_ref)),
            ("instruction_hash", Bytes(_hash32(self.instruction_hash, "instruction_hash"))),
            ("tool", Str(self.tool)),
            ("proposal_hash", _hash_value(self.proposal_hash, "proposal_hash")),
            ("scope", NULL if self.scope is None else Str(self.scope)),
            (
                "touched",
                VList([VList([Str(t), Str(i)]) for t, i in self.touched]),
            ),
            (
                "deletes",
                VList([VList([Str(d.table), Str(d.id), Str(d.reason)]) for d in self.deletes]),
            ),
            ("started_ms", Int(self.started_ms)),
        ]

    def id(self) -> bytes:
        """id = SHA256("cretula/v1/session\\0" ‖ CE(十二個 id 欄位))。"""
        self.validate()
        return content_id(DOM_SESSION, self._pairs())

    def id_hex(self) -> str:
        return self.id().hex()

    def reason_for(self, table: str, rid: str) -> Optional[str]:
        for d in self.deletes:
            if d.table == table and d.id == rid:
                return d.reason
        return None

    # -- 合成 unattributed 標頭 --------------------------------------------
    @classmethod
    def unattributed(cls, touched, deleted, started_ms: int) -> "Session":
        """合成 `unattributed` 標頭（11A.1；10.6 第 5 點）。

        touched、deletes 依位元組序排並去重；原因固定 "undeclared"。
        """
        seen = set()
        tkeys = []
        for t, i in touched:
            t = _table_name(t)
            i = _record_id(i)
            key = (t, i)
            if key not in seen:
                seen.add(key)
                tkeys.append(key)
        tkeys.sort(key=lambda p: (p[0].encode("utf-8"), p[1].encode("utf-8")))

        dseen = set()
        dkeys = []
        for t, i in deleted:
            t = _table_name(t)
            i = _record_id(i)
            key = (t, i)
            if key not in dseen:
                dseen.add(key)
                dkeys.append(key)
        dkeys.sort(key=lambda p: (p[0].encode("utf-8"), p[1].encode("utf-8")))

        s = cls(
            actor=UNATTRIBUTED_ACTOR,
            parent=None,
            kind="work",
            grant=None,
            instruction_ref=UNATTRIBUTED_INSTRUCTION_REF,
            instruction_hash=vr.sha256(DOM_UNATTRIBUTED),
            tool=UNATTRIBUTED_TOOL,
            proposal_hash=None,
            scope=None,
            touched=tkeys,
            deletes=[Deletion(t, i, UNDECLARED_REASON) for t, i in dkeys],
            started_ms=started_ms,
        )
        s._validate_common()
        return s

    def is_unattributed(self) -> bool:
        """用自身 touched、deletes 鍵、started_ms 重建後逐欄相等才算。"""
        if self.actor != UNATTRIBUTED_ACTOR:
            return False
        try:
            rebuilt = Session.unattributed(
                self.touched, [(d.table, d.id) for d in self.deletes], self.started_ms
            )
        except SystableError:
            return False
        return self == rebuilt

    @staticmethod
    def derived_nonce(session_id: bytes, index: int) -> bytes:
        """第 i 個欄位取 SHA256("cretula/v1/session-nonce\\0" ‖ id ‖ i)[:16]。"""
        if len(session_id) != 32:
            _bad("標頭 id 必須 32 位元組")
        if not (0 <= index <= 255):
            _bad("欄位序號必須是一個位元組")
        return vr.sha256(DOM_SESSION_NONCE + session_id + bytes([index]))[:16]

    def unattributed_record(self) -> Record:
        """合成標頭唯一的紀錄寫法：每個欄位用由 id 推導的 nonce。"""
        if not self.is_unattributed():
            _bad("不是合成標頭")
        sid = self.id()
        fields = [
            vr.Field(name, self.derived_nonce(sid, i), value)
            for i, (name, value) in enumerate(self._pairs())
        ]
        return Record(SESSIONS_TABLE, sid.hex(), fields)

    # -- 紀錄 ---------------------------------------------------------------
    def to_record(self, nonces) -> Record:
        """一般標頭：nonce 由來源給（stage_header／open_session 走這條）。"""
        self.validate()
        if self.actor == UNATTRIBUTED_ACTOR:
            _bad("合成標頭只能用 unattributed_record（推導 nonce）")
        return _make_record(SESSIONS_TABLE, self.id().hex(), self._pairs(), nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Session":
        _check_layout(record, SESSIONS_TABLE, SESSION_FIELD_NAMES)
        f = record.fields
        if not isinstance(f[0].value, Str):
            _bad("actor 型別")
        actor = f[0].value.text
        parent = _decode_opt_hash(f[1].value, "parent")
        if not isinstance(f[2].value, Str):
            _bad("kind 型別")
        kind = f[2].value.text
        grant = _decode_opt_hash(f[3].value, "grant")
        if not isinstance(f[4].value, Str):
            _bad("instruction_ref 型別")
        instruction_ref = f[4].value.text
        instruction_hash = _decode_hash(f[5].value, "instruction_hash")
        if not isinstance(f[6].value, Str):
            _bad("tool 型別")
        tool = f[6].value.text
        proposal_hash = _decode_opt_hash(f[7].value, "proposal_hash")
        if not isinstance(f[8].value, (Str, vr._Null)):
            _bad("scope 型別")
        scope = None if isinstance(f[8].value, vr._Null) else f[8].value.text
        touched = _decode_touched(f[9].value)
        deletes = _decode_deletes(f[10].value)
        if not isinstance(f[11].value, Int):
            _bad("started_ms 型別")
        started_ms = f[11].value.value

        s = cls(
            actor=actor,
            parent=parent,
            kind=kind,
            grant=grant,
            instruction_ref=instruction_ref,
            instruction_hash=instruction_hash,
            tool=tool,
            proposal_hash=proposal_hash,
            scope=scope,
            touched=touched,
            deletes=deletes,
            started_ms=started_ms,
        )
        s.validate()
        sid = s.id()
        if record.id != sid.hex():
            _bad("紀錄 id 不等於內容 id")
        if actor == UNATTRIBUTED_ACTOR:
            for i, fld in enumerate(record.fields):
                if fld.nonce != cls.derived_nonce(sid, i):
                    _bad("合成標頭第 %d 個欄位的 nonce 不是推導值" % i)
        return s


def _decode_hash(value, what: str) -> bytes:
    if not isinstance(value, Bytes):
        _bad("%s 必須是 bytes" % what)
    return _hash32(value.data, what)


def _decode_opt_hash(value, what: str) -> Optional[bytes]:
    if isinstance(value, vr._Null):
        return None
    return _decode_hash(value, what)


def _decode_touched(value) -> list:
    if not isinstance(value, VList):
        _bad("touched 必須是清單")
    out = []
    for item in value.items:
        if not isinstance(item, VList) or len(item.items) != 2:
            _bad("touched 的項目必須是 [表, id]")
        a, b = item.items
        if not isinstance(a, Str) or not isinstance(b, Str):
            _bad("touched 的項目必須是兩個字串")
        out.append((a.text, b.text))
    return out


def _decode_deletes(value) -> list:
    if not isinstance(value, VList):
        _bad("deletes 必須是清單")
    out = []
    for item in value.items:
        if not isinstance(item, VList) or len(item.items) != 3:
            _bad("deletes 的項目必須是 [表, id, 原因]")
        a, b, c = item.items
        if not isinstance(a, Str) or not isinstance(b, Str) or not isinstance(c, Str):
            _bad("deletes 的項目必須是三個字串")
        out.append(Deletion(a.text, b.text, c.text))
    return out


# ---------------------------------------------------------------------------
# _reverts（11A.1）
# ---------------------------------------------------------------------------
REVERT_FIELD_NAMES = ("session", "by_session", "reason")


@dataclass
class Revert:
    session: bytes
    by_session: bytes
    reason: str

    def validate(self) -> None:
        _hash32(self.session, "session")
        _hash32(self.by_session, "by_session")
        reason_code(self.reason, "revert 的原因")

    def _pairs(self):
        return [
            ("session", Bytes(_hash32(self.session, "session"))),
            ("by_session", Bytes(_hash32(self.by_session, "by_session"))),
            ("reason", Str(reason_code(self.reason, "revert 的原因"))),
        ]

    def id(self) -> bytes:
        self.validate()
        return content_id(DOM_REVERT, self._pairs())

    def to_record(self, nonces) -> Record:
        self.validate()
        return _make_record(REVERTS_TABLE, self.id().hex(), self._pairs(), nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Revert":
        _check_layout(record, REVERTS_TABLE, REVERT_FIELD_NAMES)
        session = _decode_hash(record.fields[0].value, "session")
        by_session = _decode_hash(record.fields[1].value, "by_session")
        if not isinstance(record.fields[2].value, Str):
            _bad("reason 型別")
        rv = cls(session, by_session, record.fields[2].value.text)
        rv.validate()
        if record.id != rv.id().hex():
            _bad("紀錄 id 不等於內容 id")
        return rv


# ---------------------------------------------------------------------------
# _suspends（11A.1；suspend 與 lift 兩種版面）
# ---------------------------------------------------------------------------
SUSPEND_FIELD_NAMES = ("kind", "session", "by", "reason")
LIFT_FIELD_NAMES = ("kind", "suspend", "by")


@dataclass
class Suspension:
    kind: str                 # "suspend" 或 "lift"
    session: bytes            # lift 時是被解除那筆的 id
    by: str
    reason: Optional[str] = None

    def validate(self) -> None:
        if not isinstance(self.by, str) or not self.by:
            _bad("by 不得為空")
        _hash32(self.session, "session/suspend")
        if self.kind == "suspend":
            reason_code(self.reason, "suspend 的原因")
        elif self.kind == "lift":
            if self.reason is not None:
                _bad("lift 沒有原因欄")
        else:
            _bad("kind 必須是 suspend 或 lift")

    def _pairs(self):
        if self.kind == "suspend":
            return [
                ("kind", Str("suspend")),
                ("session", Bytes(_hash32(self.session, "session"))),
                ("by", Str(self.by)),
                ("reason", Str(reason_code(self.reason, "suspend 的原因"))),
            ]
        return [
            ("kind", Str("lift")),
            ("suspend", Bytes(_hash32(self.session, "suspend"))),
            ("by", Str(self.by)),
        ]

    def id(self) -> bytes:
        self.validate()
        return content_id(DOM_SUSPEND, self._pairs())

    def to_record(self, nonces) -> Record:
        self.validate()
        return _make_record(SUSPENDS_TABLE, self.id().hex(), self._pairs(), nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Suspension":
        if record.table != SUSPENDS_TABLE:
            _bad("表不符")
        if not record.fields or not isinstance(record.fields[0].value, Str):
            _bad("kind 型別")
        kind = record.fields[0].value.text
        if kind == "suspend":
            _check_layout(record, SUSPENDS_TABLE, SUSPEND_FIELD_NAMES)
            session = _decode_hash(record.fields[1].value, "session")
            if not isinstance(record.fields[2].value, Str):
                _bad("by 型別")
            by = record.fields[2].value.text
            if not isinstance(record.fields[3].value, Str):
                _bad("reason 型別")
            sus = cls("suspend", session, by, record.fields[3].value.text)
        elif kind == "lift":
            _check_layout(record, SUSPENDS_TABLE, LIFT_FIELD_NAMES)
            session = _decode_hash(record.fields[1].value, "suspend")
            if not isinstance(record.fields[2].value, Str):
                _bad("by 型別")
            sus = cls("lift", session, record.fields[2].value.text, None)
        else:
            _bad("未知的 kind")
        sus.validate()
        if record.id != sus.id().hex():
            _bad("紀錄 id 不等於內容 id")
        return sus


# ---------------------------------------------------------------------------
# _grants（11A.1）
# ---------------------------------------------------------------------------
GRANT_FIELD_NAMES = (
    "actor",
    "scope",
    "tables",
    "limits",
    "max_level_touched",
    "max_loss_weight",
    "expires_ms",
    "instruction_ref",
    "instruction_hash",
    "issued_by",
    "sigs",
)
GRANT_LIMIT_KEYS = ("insert", "modify", "delete")
MAX_LEVEL_TOUCHED = 255          # Rust 測試：Int(256) 回 Invalid（u8）
MAX_LOSS_WEIGHT = 2 ** 32 - 1    # 推論：u32，規格未寫明
MAX_LIMIT = vr.I64_MAX           # 推論：非負整數，規格未寫明上界


def _ssh_string(buf: bytes, pos: int):
    if pos + 4 > len(buf):
        _bad("SSHSIG 被截斷")
    n = int.from_bytes(buf[pos:pos + 4], "big")
    pos += 4
    if pos + n > len(buf):
        _bad("SSHSIG 字串被截斷")
    return buf[pos:pos + n], pos + n


def parse_sshsig(blob) -> bytes:
    """Structural check of an SSHSIG blob (decode validates framing only; signature verification is performed by the guard layer)."""
    if not isinstance(blob, (bytes, bytearray)):
        _bad("sigs 的項目必須是 bytes")
    blob = bytes(blob)
    if not blob.startswith(SSHSIG_MAGIC):
        _bad("sigs 的項目不是 SSHSIG blob")
    pos = len(SSHSIG_MAGIC)
    if pos + 4 > len(blob):
        _bad("SSHSIG 被截斷")
    version = int.from_bytes(blob[pos:pos + 4], "big")
    pos += 4
    if version != 1:
        _bad("SSHSIG 版本不支援")
    _, pos = _ssh_string(blob, pos)   # public key
    _, pos = _ssh_string(blob, pos)   # namespace
    _, pos = _ssh_string(blob, pos)   # reserved
    hash_alg, pos = _ssh_string(blob, pos)   # hash algorithm（sha256／sha512）
    if hash_alg not in (b"sha256", b"sha512"):
        _bad("SSHSIG 雜湊演算法不支援")
    _, pos = _ssh_string(blob, pos)   # signature
    if pos != len(blob):
        _bad("SSHSIG 尾端有多餘位元組")
    return blob


@dataclass
class Grant:
    actor: str
    scope: str
    tables: list
    limits: dict                      # insert / modify / delete -> int
    max_level_touched: int
    max_loss_weight: int
    expires_ms: int
    instruction_ref: str
    instruction_hash: bytes
    issued_by: str
    sigs: list = dc_field(default_factory=list)   # 不進 id

    def validate(self) -> None:
        if not isinstance(self.actor, str) or not self.actor:
            _bad("actor 不得為空")
        if not isinstance(self.scope, str):
            _bad("scope 必須是字串")
        keys = []
        if not isinstance(self.tables, (list, tuple)):
            _bad("tables 必須是清單")
        for t in self.tables:
            t = _table_name(t)
            keys.append(t.encode("utf-8"))
        if len(set(keys)) != len(keys):
            _bad("tables 有重複")
        if not _strictly_increasing(keys):
            _bad("tables 必須嚴格遞增")
        if not isinstance(self.limits, dict) or list(self.limits.keys()) != list(GRANT_LIMIT_KEYS):
            _bad("limits 必須依序有 insert、modify、delete")
        for k in GRANT_LIMIT_KEYS:
            _int_in(self.limits[k], 0, MAX_LIMIT, "limits.%s" % k)
        _int_in(self.max_level_touched, 0, MAX_LEVEL_TOUCHED, "max_level_touched")
        _int_in(self.max_loss_weight, 0, MAX_LOSS_WEIGHT, "max_loss_weight")
        _int_in(self.expires_ms, 1, vr.I64_MAX, "expires_ms")
        if not isinstance(self.instruction_ref, str):
            _bad("instruction_ref 必須是字串")
        _hash32(self.instruction_hash, "instruction_hash")
        if not isinstance(self.issued_by, str) or not self.issued_by:
            _bad("issued_by 不得為空")
        if not isinstance(self.sigs, (list, tuple)):
            _bad("sigs 必須是清單")
        for blob in self.sigs:
            parse_sshsig(blob)

    def _pairs(self, with_sigs: bool = True):
        pairs = [
            ("actor", Str(self.actor)),
            ("scope", Str(self.scope)),
            ("tables", VList([Str(t) for t in self.tables])),
            ("limits", Map([(k, Int(self.limits[k])) for k in GRANT_LIMIT_KEYS])),
            ("max_level_touched", Int(self.max_level_touched)),
            ("max_loss_weight", Int(self.max_loss_weight)),
            ("expires_ms", Int(self.expires_ms)),
            ("instruction_ref", Str(self.instruction_ref)),
            ("instruction_hash", Bytes(_hash32(self.instruction_hash, "instruction_hash"))),
            ("issued_by", Str(self.issued_by)),
        ]
        if with_sigs:
            pairs.append(("sigs", VList([Bytes(parse_sshsig(b)) for b in self.sigs])))
        return pairs

    def id(self) -> bytes:
        self.validate()
        return content_id(DOM_GRANT, self._pairs(with_sigs=False))

    def to_record(self, nonces) -> Record:
        self.validate()
        return _make_record(GRANTS_TABLE, self.id().hex(), self._pairs(), nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Grant":
        _check_layout(record, GRANTS_TABLE, GRANT_FIELD_NAMES)
        f = record.fields
        if not isinstance(f[0].value, Str) or not isinstance(f[1].value, Str):
            _bad("actor/scope 型別")
        if not isinstance(f[2].value, VList) or not all(isinstance(x, Str) for x in f[2].value.items):
            _bad("tables 型別")
        if not isinstance(f[3].value, Map):
            _bad("limits 型別")
        entries = f[3].value.entries
        if [k for k, _ in entries] != list(GRANT_LIMIT_KEYS):
            _bad("limits 鍵")
        limits = {}
        for k, v in entries:
            if not isinstance(v, Int):
                _bad("limits 值型別")
            limits[k] = v.value
        for idx, what in ((4, "max_level_touched"), (5, "max_loss_weight"), (6, "expires_ms")):
            if not isinstance(f[idx].value, Int):
                _bad("%s 型別" % what)
        if not isinstance(f[7].value, Str) or not isinstance(f[9].value, Str):
            _bad("instruction_ref/issued_by 型別")
        if not isinstance(f[10].value, VList) or not all(
            isinstance(x, Bytes) for x in f[10].value.items
        ):
            _bad("sigs 型別")
        g = cls(
            actor=f[0].value.text,
            scope=f[1].value.text,
            tables=[x.text for x in f[2].value.items],
            limits=limits,
            max_level_touched=f[4].value.value,
            max_loss_weight=f[5].value.value,
            expires_ms=f[6].value.value,
            instruction_ref=f[7].value.text,
            instruction_hash=_decode_hash(f[8].value, "instruction_hash"),
            issued_by=f[9].value.text,
            sigs=[x.data for x in f[10].value.items],
        )
        g.validate()
        if record.id != g.id().hex():
            _bad("紀錄 id 不等於內容 id")
        return g


# ---------------------------------------------------------------------------
# _reports（11A.1：紀錄 id = 報告雜湊；一個 body 欄位）
# ---------------------------------------------------------------------------
REPORT_FIELD_NAMES = ("body",)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)


@dataclass
class Report:
    hash: bytes          # Report hash (computed from body by the guard layer; not checked here)
    body: bytes

    def validate(self) -> None:
        if not isinstance(self.hash, (bytes, bytearray)) or len(self.hash) != 32:
            _bad("報告雜湊必須 32 位元組")
        if bytes(self.hash) == ZERO32:
            _bad("報告雜湊不得為零")
        if not isinstance(self.body, (bytes, bytearray)):
            _bad("body 必須是 bytes")

    def id(self) -> bytes:
        self.validate()
        return bytes(self.hash)

    def to_record(self, nonces) -> Record:
        self.validate()
        pairs = [("body", Bytes(bytes(self.body)))]
        return _make_record(REPORTS_TABLE, self.id().hex(), pairs, nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Report":
        _check_layout(record, REPORTS_TABLE, REPORT_FIELD_NAMES)
        if _HEX64_RE.fullmatch(record.id) is None:
            _bad("報告紀錄 id 必須是 64 位小寫十六進位")
        rid = bytes.fromhex(record.id)
        if rid == ZERO32:
            _bad("報告紀錄 id 不得為零")
        if not isinstance(record.fields[0].value, Bytes):
            _bad("body 型別")
        rep = cls(rid, record.fields[0].value.data)
        rep.validate()
        return rep


# ---------------------------------------------------------------------------
# _adopts（11A.1 認領）
# ---------------------------------------------------------------------------
ADOPT_FIELD_NAMES = (
    "from",
    "kind",
    "table",
    "id",
    "field",
    "to",
    "by",
    "reason",
    "supersedes",
)


@dataclass
class Adopt:
    from_: bytes
    kind: str
    table: str
    record_id: str
    field: Optional[str]
    to: bytes
    by: bytes
    reason: Optional[str]
    supersedes: Optional[bytes] = None

    def validate(self) -> None:
        _hash32(self.from_, "from")
        _hash32(self.to, "to")
        _hash32(self.by, "by")
        _opt_hash32(self.supersedes, "supersedes")
        if self.kind not in ("write", "delete"):
            _bad("kind 必須是 write 或 delete")
        _table_name(self.table)
        _record_id(self.record_id)
        if self.kind == "delete":
            if self.field is not None:
                _bad("delete 的 field 必須是 null")
            reason_code(self.reason, "delete 的原因")
        else:
            if self.reason is not None:
                _bad("write 沒有原因")
            if self.field is not None:
                _field_name(self.field, allow_empty=False)

    def _pairs(self):
        return [
            ("from", Bytes(_hash32(self.from_, "from"))),
            ("kind", Str(self.kind)),
            ("table", Str(self.table)),
            ("id", Str(self.record_id)),
            ("field", NULL if self.field is None else Str(self.field)),
            ("to", Bytes(_hash32(self.to, "to"))),
            ("by", Bytes(_hash32(self.by, "by"))),
            ("reason", NULL if self.reason is None else Str(reason_code(self.reason, "delete 的原因"))),
            ("supersedes", _hash_value(self.supersedes, "supersedes")),
        ]

    def id(self) -> bytes:
        self.validate()
        return content_id(DOM_ADOPT, self._pairs())

    def to_record(self, nonces) -> Record:
        self.validate()
        return _make_record(ADOPTS_TABLE, self.id().hex(), self._pairs(), nonces)

    @classmethod
    def from_record(cls, record: Record) -> "Adopt":
        _check_layout(record, ADOPTS_TABLE, ADOPT_FIELD_NAMES)
        f = record.fields
        from_ = _decode_hash(f[0].value, "from")
        if not isinstance(f[1].value, Str):
            _bad("kind 型別")
        kind = f[1].value.text
        if not isinstance(f[2].value, Str) or not isinstance(f[3].value, Str):
            _bad("table/id 型別")
        if not isinstance(f[4].value, (Str, vr._Null)):
            _bad("field 型別")
        field = None if isinstance(f[4].value, vr._Null) else f[4].value.text
        to = _decode_hash(f[5].value, "to")
        by = _decode_hash(f[6].value, "by")
        if not isinstance(f[7].value, (Str, vr._Null)):
            _bad("reason 型別")
        reason = None if isinstance(f[7].value, vr._Null) else f[7].value.text
        supersedes = _decode_opt_hash(f[8].value, "supersedes")
        a = cls(from_, kind, f[2].value.text, f[3].value.text, field, to, by, reason, supersedes)
        a.validate()
        if record.id != a.id().hex():
            _bad("紀錄 id 不等於內容 id")
        return a


# ---------------------------------------------------------------------------
# 只增表與傾印 scope（11A.1；由同一節的表格與文字定出）
# ---------------------------------------------------------------------------
APPEND_ONLY_TABLES = (
    "_sessions",
    "_claims",
    "_batches",
    "_seals",
    "_grants",
    "_suspends",
    "_reports",
    "_adopts",
)

SCOPE_MONTH = "month"
SCOPE_ID_PREFIX = "id-prefix"
SCOPE_UNSET = "unset"


def is_append_only(table: str) -> bool:
    return table in APPEND_ONLY_TABLES


def scope_rule(table: str) -> Optional[str]:
    if table == "_sessions":
        return SCOPE_MONTH
    if table in ("_grants", "_reverts", "_suspends", "_reports", "_adopts"):
        return SCOPE_ID_PREFIX
    if table in ("_claims", "_batches", "_seals"):
        return SCOPE_UNSET
    return None


def id_scope(table: str, rid: str) -> str:
    """id 前 2 位十六進位（只看 id，遮蔽版也算得出）。"""
    if scope_rule(table) != SCOPE_ID_PREFIX:
        _bad("%s 不是 id-prefix scope 的表" % table)
    if not isinstance(rid, str) or _HEX64_RE.fullmatch(rid) is None:
        _bad("id 必須是 64 位小寫十六進位")
    return rid[:2]


def _civil_from_days(days: int):
    """Howard Hinnant 的 civil_from_days：不回退到 datetime（年可 > 9999）。"""
    z = days + 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + (3 if mp < 10 else -9)
    y += 1 if m <= 2 else 0
    return y, m, d


def month_scope(ms: int) -> str:
    """`_sessions` 的傾印 scope：started_ms 的 UTC yyyy-mm。"""
    if isinstance(ms, bool) or not isinstance(ms, int):
        _bad("毫秒必須是整數")
    days = ms // 86_400_000
    y, m, _ = _civil_from_days(days)
    return "%04d-%02d" % (y, m)
