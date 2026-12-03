"""trash_ref.py -- Independent Python 3 reference for deletion, recycle bin, undelete, and immediate purge.

Scope (in-memory only): deletion markers, recycle bin, oldest-first pruning,
undelete, and irreversible immediate purge (masking and full rewrite).

Modules covered:
    * Tombstones (derived table)
    * Recycle bin (trash / trash_with) and reason codes
    * _guard settings, guarantee window (OR), and retention_ge_window
    * WriteClass, FullCause, space limits, reserve space, and emergency allowance
    * Oldest-first pruning: two queues, page allocation order, window checks, and page accounting
    * RewriteState state machine and immediate purge (P1 + full rewrite)
    * Undelete preview and apply (ImpactReport, report_hash)
    * Values, CE, and hashing via cretula_ref

Invariants:
    * Standard library only; CE and hashing delegate to cretula_ref.
    * Domain strings include their trailing NUL byte.
    * The in-memory backend never overwrites prior versions on normal delete.
    * The paged backend model simulates page queues and accounting in memory without real I/O.

Running `python trash_ref.py` writes `trash_vectors.json` in this directory
using deterministic nonces and timestamps.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass, field

import cretula_ref as vr
from names import DOM_COMMIT, DOM_OBJECT, DOM_REPORT_UNDELETE, DOM_STATE

# ---------------------------------------------------------------------------
# Hash domains (defined in names.py):
# DOM_COMMIT (commit_hash), DOM_STATE (state_hash),
# DOM_REPORT_UNDELETE (undelete preview report), DOM_OBJECT (other objects).
# ---------------------------------------------------------------------------

# Reference encoding for purge_id / plan_hash: object domain + kind byte.
KIND_SESSION = 0x10
KIND_PURGE_PLAN = 0x11
KIND_PURGE_ID = 0x12

ZERO32 = b"\x00" * 32

# ---------------------------------------------------------------------------
# Limits and default configuration
# ---------------------------------------------------------------------------
MIB = 1024 * 1024
GIB = 1024 * MIB

DEFAULT_MIN_AGE_DAYS = 30
DEFAULT_MIN_BYTES = 256 * MIB
DEFAULT_MAX_FILE_BYTES = 4 * GIB
DEFAULT_WARN_FILE_BYTES = 2 * GIB
DEFAULT_RESERVE_RATIO = 0.10
DEFAULT_EMERGENCY_BYTES = 16 * MIB

SUSPEND_FREEZE_WORST = 64 * 1024   # Worst-case 64 KiB per suspend/freeze
DAY_MS = 24 * 60 * 60 * 1000

# Paged backend simulation constants: 4 KiB pages, 200..250 leaf slots, height 3.
PAGE_BYTES = 4096
LEAF_MIN = 200
LEAF_CAP = 250
TREE_HEIGHT = 3

# Upper-bound byte estimates for derived rows and Prolly paths, used for
# deterministic worst-case budget and ChangeSize calculations.
COMMIT_TIME_UPPER = 9              # 9-byte upper bound for encoded timestamp
COMMIT_UPPER = 8 + COMMIT_TIME_UPPER + 32 + 32 + 32 + 1
PATH_NODE_UPPER = 128              # Upper bound per new Prolly path node
SEQCOMMIT_ROW = 40
TIMESEQ_ROW = 40
HISTORY_ROW = 80
SESSIONIDX_ROW = 40
FIELDWRITES_ROW = 64               # One entry per written path
TOMBSTONE_ROW = 80                 # 8 + 8 + 32 + 32 bytes
LOCAL_STATE_BYTES = 64             # Fixed LocalState overhead

# Closed list of immediate-purge reason codes used by this reference.
PURGE_REASONS = ("privacy", "legal", "secret")

# Reason code grammar: 1..32 UTF-8 bytes, lowercase ASCII words separated by single '-'.
_REASON_RE = re.compile(r"^[a-z]+(?:-[a-z]+)*$")


def valid_reason_code(code: str) -> bool:
    """Validate reason-code grammar (not free-form prose)."""
    if not isinstance(code, str):
        return False
    b = code.encode("utf-8")
    if not (1 <= len(b) <= 32):
        return False
    return _REASON_RE.match(code) is not None


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class TrashError(Exception):
    """Base error for this module."""


class NotFound(TrashError):
    pass


class Invalid(TrashError):
    pass


class Purged(TrashError):
    """Reading a masked version returns Purged rather than Corrupt."""


class Stale(TrashError):
    """expected_base or report_hash mismatch."""


class Corrupt(TrashError):
    """Object hash mismatch or structural corruption."""


class Busy(TrashError):
    """Failed to acquire the exclusive open lock."""


class NotAuthorized(TrashError):
    """Missing required owner confirmation."""


class SessionNotFound(TrashError):
    """Missing _sessions header for the actor session."""


class StageError(TrashError):
    """Pruning is not enabled for this storage backend stage."""


class NotRecoverable(TrashError):
    """recover_pruned hash mismatch or already reused."""


class DuplicateFree(TrashError):
    """Duplicate page free must fail immediately."""


class AccountingError(TrashError):
    """Page accounting mismatch: abort without committing."""


class AcceptanceError(TrashError):
    """Post-purge scan found a match outside the explicit keep list."""


class GuardRejected(TrashError):
    """RemedyGuard rejected the operation."""


class LimitError(vr.LimitError):
    """Exceeded size limit."""


class FullCause:
    kind = "FullCause"

    def to_json(self):
        return {"kind": self.kind}


@dataclass
class Growth(FullCause):
    history_bytes: int
    unreferenced_bytes: int
    kind = "Growth"

    def to_json(self):
        return {"kind": self.kind, "history_bytes": self.history_bytes,
                "unreferenced_bytes": self.unreferenced_bytes}


@dataclass
class ReserveInsufficient(FullCause):
    need: int
    have: int
    kind = "ReserveInsufficient"

    def to_json(self):
        return {"kind": self.kind, "need": self.need, "have": self.have}


@dataclass
class ReserveExhausted(FullCause):
    kind = "ReserveExhausted"


@dataclass
class Readers(FullCause):
    since_ms: int
    kind = "Readers"

    def to_json(self):
        return {"kind": self.kind, "since_ms": self.since_ms}


@dataclass
class Window(FullCause):
    protected_bytes: int
    oldest_protected_ms: int
    kind = "Window"

    def to_json(self):
        return {"kind": self.kind, "protected_bytes": self.protected_bytes,
                "oldest_protected_ms": self.oldest_protected_ms}


class Full(TrashError):
    """Error::Full { cause, file_bytes, limit }."""

    def __init__(self, cause: FullCause, file_bytes: int = 0, limit: int = 0):
        self.cause = cause
        self.file_bytes = file_bytes
        self.limit = limit
        super().__init__("Full{%s}" % cause.kind)


# ---------------------------------------------------------------------------
# WriteClass (determined solely by API entry point)
# ---------------------------------------------------------------------------
NORMAL = "Normal"
REMEDY = "Remedy"

REMEDY_ENTRIES = frozenset({
    "undelete_apply", "revert_session", "restore_at",
    "suspend", "freeze", "purge", "compact",
})


def write_class(entry: str) -> str:
    return REMEDY if entry in REMEDY_ENTRIES else NORMAL


# ---------------------------------------------------------------------------
# RewriteState (exactly three states)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RewriteNone:
    tag = "None"


@dataclass(frozen=True)
class RewriteMasked:
    purge_id: bytes
    plan_hash: bytes
    tag = "Masked"


@dataclass(frozen=True)
class RewriteRewriting:
    purge_id: bytes
    pending_file: bytes
    source: bytes
    tag = "Rewriting"


REWRITE_NONE = RewriteNone()


# ---------------------------------------------------------------------------
# _guard settings
# ---------------------------------------------------------------------------
@dataclass
class Retention:
    # 預設全部保留（None = 全留）；keep_since_ms 有值時不可短於視窗。
    keep_last: object = None
    keep_tags: object = None
    keep_sealed: object = None
    keep_since_ms: object = None


@dataclass
class Guard:
    min_age_days: int = DEFAULT_MIN_AGE_DAYS
    min_bytes: int = DEFAULT_MIN_BYTES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    warn_file_bytes: int = DEFAULT_WARN_FILE_BYTES
    reserve_ratio: float = DEFAULT_RESERVE_RATIO
    emergency_bytes: int = DEFAULT_EMERGENCY_BYTES
    retention: Retention = field(default_factory=Retention)

    @property
    def min_age_ms(self) -> int:
        return self.min_age_days * DAY_MS

    @property
    def reserve_total(self) -> int:
        return int(self.max_file_bytes * self.reserve_ratio)

    def validate(self):
        if self.min_age_days < 0 or self.min_bytes < 0:
            raise Invalid("視窗不得為負")
        if not (0 < self.reserve_ratio <= 1):
            raise Invalid("reserve_ratio 必須在 (0, 1]")
        if self.emergency_bytes > self.reserve_total:
            raise Invalid("emergency_bytes 不得超過保留空間")
        if self.warn_file_bytes > self.max_file_bytes:
            raise Invalid("warn_file_bytes 不得超過 max_file_bytes")
        ks = self.retention.keep_since_ms
        if ks is not None and ks < self.min_age_ms:
            # Reject rather than warn when keep_since is shorter than min_age.
            raise Invalid("the pruning floor is min_age; a shorter keep_since has no effect")

    def remedy_available(self, reserve_used: int) -> int:
        """Available remedy budget = reserve_total - reserve_used - emergency_bytes (emergency allowance is reserved for suspend/freeze)."""
        return self.reserve_total - reserve_used - self.emergency_bytes


def classify_guard_change(old: Guard, new: Guard) -> dict:
    """Per-field A10 severity classification; overall limits severity takes the highest of critical/high/low."""
    classes = {}
    if new.min_age_days != old.min_age_days:
        classes["min_age_days"] = "critical" if new.min_age_days < old.min_age_days else "high"
    if new.min_bytes != old.min_bytes:
        classes["min_bytes"] = "critical" if new.min_bytes < old.min_bytes else "high"
    if new.reserve_ratio != old.reserve_ratio:
        classes["reserve_ratio"] = "critical" if new.reserve_ratio < old.reserve_ratio else "high"
    if new.emergency_bytes != old.emergency_bytes:
        classes["emergency_bytes"] = "critical"
    ok, nk = old.retention.keep_since_ms, new.retention.keep_since_ms
    if ok != nk:
        # 留得更少（keep_since 變短／從無到有）= 放寬
        looser = (ok is None and nk is not None) or (
            ok is not None and nk is not None and nk < ok)
        classes["retention.keep_since"] = "critical" if looser else "high"
    if new.max_file_bytes != old.max_file_bytes:
        classes["max_file_bytes"] = "high" if new.max_file_bytes < old.max_file_bytes else "low"
    if new.warn_file_bytes != old.warn_file_bytes:
        classes["warn_file_bytes"] = "low"
    return classes


def check_open_options(guard: Guard, options: dict) -> Guard:
    """Open options may only tighten limits (longer window, larger reserve, lower cap), never relax them."""
    g = Guard(**{**guard.__dict__, "retention": Retention(**guard.retention.__dict__)})
    stricter_min = {"min_age_days", "min_bytes", "reserve_ratio", "emergency_bytes"}
    stricter_max = {"max_file_bytes", "warn_file_bytes"}  # 磁碟上限只能調低
    for k, v in options.items():
        if k == "retention":
            raise Invalid("open options 不接受 retention（第一版全留）")
        if k not in stricter_min | stricter_max:
            raise Invalid("未知的開庫選項：%s" % k)
        cur = getattr(g, k)
        if k in stricter_min and v < cur:
            raise Invalid("開庫選項不得放寬 _guard：%s" % k)
        if k in stricter_max and v > cur:
            raise Invalid("開庫選項不得放寬 _guard：%s" % k)
        setattr(g, k, v)
    g.validate()
    return g


# ---------------------------------------------------------------------------
# Nonce source
# ---------------------------------------------------------------------------
class DeterministicNonce:
    """測試／向量用的決定性 nonce 注入。

    正式路徑必須使用 OS 密碼學亂數（vr.new_nonce），不得退回時間／計數器；
    本類別僅供測試與 trash_vectors.json 重現。
    """

    def __init__(self, seed: bytes = b"trash-ref"):
        self.seed = bytes(seed)
        self.counter = 0

    def __call__(self) -> bytes:
        self.counter += 1
        return vr.sha256(self.seed + self.counter.to_bytes(8, "big"))[:16]


# ---------------------------------------------------------------------------
# Hashing helpers (single-leaf stand-in for table_root)
# ---------------------------------------------------------------------------
def table_root_stand_in(records: dict):
    """Single-leaf stand-in for a table root.

    Node bytes = height u8(0) || sorted (LEB128(len(id)) || id || version_hash).
    Empty tables return None and are omitted from db_root.
    """
    if not records:
        return None
    out = bytearray(b"\x00")  # height 0
    for rid in sorted(records, key=lambda s: s.encode("utf-8")):
        ib = rid.encode("utf-8")
        out += vr.leb128(len(ib)) + ib + records[rid]
    return vr.sha256(vr.DOM_NODE + bytes(out))


def db_root_of(state: dict):
    """Return (db_root hash, root object payload bytes) for kind-8 data root."""
    items = []
    for name in sorted(state, key=lambda s: s.encode("utf-8")):
        root = table_root_stand_in(state[name])
        if root is None:
            continue  # 空表不列
        nb = name.encode("utf-8")
        items.append(vr.leb128(len(nb)) + nb + root)
    payload = b"".join(items)
    return vr.sha256(vr.DOM_DB + payload), payload


def state_hash_of(db_root: bytes, levels=()) -> bytes:
    out = bytearray(db_root + vr.leb128(len(levels)))
    for lvl, root in levels:
        out.append(lvl)
        out += root
    return vr.sha256(DOM_STATE + bytes(out))


def encode_commit(seq: int, time_ms: int, parent: bytes, session: bytes,
                  db_root: bytes, levels=()) -> bytes:
    """Deterministic commit encoding for this reference model.

    seq LEB128 || time LEB128 || parent[32] || session[32] || db_root[32]
    || LEB128(level_count) || levels*(u8||root).
    """
    out = bytearray(vr.leb128(seq) + vr.leb128(time_ms))
    out += parent + session + db_root
    out += vr.leb128(len(levels))
    for lvl, root in levels:
        out.append(lvl)
        out += root
    return bytes(out)


def commit_hash_of(commit_bytes: bytes) -> bytes:
    return vr.sha256(DOM_COMMIT + commit_bytes)


def canon_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def normalize_ce(ce: bytes):
    """Str 值以 Unicode NFC 正規化後重編 CE；其他型別不變。"""
    try:
        v, end = vr.ce_decode(ce)
    except vr.CretulaError:
        return ce
    if end != len(ce):
        return ce
    if isinstance(v, vr.Str):
        return vr.ce_encode(vr.Str(unicodedata.normalize("NFC", v.text)))
    return ce


def is_content_field(name: str) -> bool:
    """Classify trust: content vs meta (_origin and _k are meta; all others are content)."""
    return name not in ("_origin", "_k")


# ---------------------------------------------------------------------------
# Tombstones
# ---------------------------------------------------------------------------
def tombstone_key(table: str, rid: str) -> bytes:
    # NUL-separated (table, id) key.
    return table.encode("utf-8") + b"\x00" + rid.encode("utf-8")


@dataclass(frozen=True)
class Tombstone:
    table: str
    id: str
    seq: int
    time_ms: int
    version_hash: bytes
    session: bytes

    def encode_value(self) -> bytes:
        """[Q2] 80 位元組：seq u64BE || time u64BE || hash[32] || session[32]。"""
        return (self.seq.to_bytes(8, "big") + self.time_ms.to_bytes(8, "big")
                + self.version_hash + self.session)


@dataclass
class TrashRow:
    table: str
    id: str
    seq: int
    time_ms: int
    version_hash: bytes
    session: bytes
    reason: object = None

    def to_json(self):
        return {
            "table": self.table, "id": self.id, "seq": self.seq,
            "time_ms": self.time_ms,
            "version_hash": vr.display(self.version_hash),
            "session": self.session.hex(), "reason": self.reason,
        }


def no_reasons(row: TrashRow):
    """預設 NoReasons：每列回 None。"""
    return None


# ---------------------------------------------------------------------------
# 最舊先回收：頁面後端的記憶體模擬
# ---------------------------------------------------------------------------
@dataclass
class QueueEntry:
    free_seq: int
    start_page: int
    run_len: int
    freed_txn: int
    freed_ms: int = 0          # 修剪佇列才有
    version_hashes: tuple = ()  # recover_pruned 用（修剪模擬）

    def pages(self):
        return range(self.start_page, self.start_page + self.run_len)


def page_take_bound(n_data: int, f_data: int,
                    l_min: int = LEAF_MIN, l_cap: int = LEAF_CAP,
                    h: int = TREE_HEIGHT) -> int:
    """取頁上界 k，獨立函式，反覆代入收斂。"""
    if n_data < 0 or f_data < 0:
        raise Invalid("n_data / f_data 不得為負")
    k = n_data + 2 * (h + 1) + 1
    q = 0
    for _ in range(100):
        m = k
        f = f_data + q
        q = (math.ceil(m / l_min) + math.ceil(f / l_cap) + 2) * (h + 1)
        k_new = n_data + q + 1
        if k_new == k:
            return k
        k = k_new
    raise Invalid("取頁上界不收斂")


class Recycler:
    """兩條 FIFO 佇列＋carry＋高水位；配頁順序 ①②③④。

    以頁號（整數）模擬，不做真實 I/O。reachable 是「可達頁」集合，
    由呼叫端（寫者）維護；free_* 把頁從 reachable 搬進佇列。
    """

    def __init__(self, guard: Guard, page_bytes: int = PAGE_BYTES):
        self.guard = guard
        self.page_bytes = page_bytes
        self.replaced: list[QueueEntry] = []
        self.pruned: list[QueueEntry] = []
        self.carry: list[int] = []
        self.carry_page: int | None = None
        self.carry_page_list: list[int] = []
        self.carry_page_txn: int = 0
        self.high_water = 0
        self.reachable: set[int] = set()
        self.last_committed_txn = 0
        self.reader_count = 0
        self.first_lock_fail_ms: int | None = None
        self.pruning_enabled = False   # 預設停用修剪，修剪佇列沒有條目
        self._next_free_seq = 1
        self.pruned_versions: dict[bytes, dict] = {}

    # -- 釋放 ---------------------------------------------------------------
    def _check_pages_freeable(self, pages):
        for p in pages:
            if p not in self.reachable:
                raise DuplicateFree("頁 %d 不在可達集合（重複釋放或越界）" % p)
            if p in self.carry or p in self.carry_page_list or p == self.carry_page:
                raise DuplicateFree("頁 %d 已在 carry" % p)
            for q in (self.replaced, self.pruned):
                for e in q:
                    if e.start_page <= p < e.start_page + e.run_len:
                        raise DuplicateFree("頁 %d 已在佇列" % p)

    def free_replaced(self, start_page: int, run_len: int, txn: int):
        """(a) 寫入時複製被取代的頁 -> 取代佇列（不受視窗保護）。"""
        pages = list(range(start_page, start_page + run_len))
        self._check_pages_freeable(pages)
        for p in pages:
            self.reachable.discard(p)
        self.replaced.append(QueueEntry(self._next_free_seq, start_page, run_len, txn))
        self._next_free_seq += 1

    def free_pruned(self, start_page: int, run_len: int, txn: int, now_ms: int,
                    version_hashes=()):
        """(b) 保留政策修剪掉的頁 -> 修剪佇列（啟用修剪後才有條目）。"""
        if not self.pruning_enabled:
            raise StageError("修剪尚未啟用：修剪佇列沒有條目")
        pages = list(range(start_page, start_page + run_len))
        self._check_pages_freeable(pages)
        for p in pages:
            self.reachable.discard(p)
        e = QueueEntry(self._next_free_seq, start_page, run_len, txn, now_ms,
                       tuple(version_hashes))
        self.pruned.append(e)
        self._next_free_seq += 1
        for h in version_hashes:
            self.pruned_versions[h] = {"freed_ms": now_ms, "reused": False}

    # -- 視窗判定（時間與位元組 OR 條件） -----------------------------------
    def bytes_pruned_after(self, entry: QueueEntry) -> int:
        idx = self.pruned.index(entry)
        return sum(e.run_len for e in self.pruned[idx + 1:]) * self.page_bytes

    def window_protects(self, entry: QueueEntry, now_ms: int) -> bool:
        """OR：天數內或位元組內，任一成立就保護。"""
        days_half = (now_ms - entry.freed_ms) < self.guard.min_age_ms
        bytes_half = self.bytes_pruned_after(entry) < self.guard.min_bytes
        return days_half or bytes_half

    def reusable_replaced(self, entry: QueueEntry) -> bool:
        return entry.freed_txn <= self.last_committed_txn and self.reader_count == 0

    def reusable_pruned(self, entry: QueueEntry, now_ms: int) -> bool:
        if not self.reusable_replaced(entry):
            return False
        return (entry.freed_ms <= now_ms - self.guard.min_age_ms
                and self.bytes_pruned_after(entry) >= self.guard.min_bytes)

    def active_half(self, now_ms: int):
        """此刻起作用的是天數還是位元組。無條目回 None。"""
        if not self.pruned:
            return None
        head = self.pruned[0]
        if (now_ms - head.freed_ms) < self.guard.min_age_ms:
            return "days"
        if self.bytes_pruned_after(head) < self.guard.min_bytes:
            return "bytes"
        return None

    # -- 配頁（①carry ②取代頭 ③修剪頭 ④高水位） -----------------------------
    def _take_from_queue(self, queue, need, now_ms, pruned: bool):
        pages = []
        while need > 0 and queue:
            head = queue[0]
            ok = (self.reusable_pruned(head, now_ms) if pruned
                  else self.reusable_replaced(head))
            if not ok:
                # FIFO：頭不可重用，後面一定也不可重用 -> 整個佇列跳過。
                if self.reader_count > 0 and self.first_lock_fail_ms is None:
                    self.first_lock_fail_ms = now_ms
                break
            take = min(need, head.run_len)
            pages.extend(range(head.start_page, head.start_page + take))
            need -= take
            if take == head.run_len:
                queue.pop(0)
                if pruned:
                    for h in head.version_hashes:
                        if h in self.pruned_versions:
                            self.pruned_versions[h]["reused"] = True
            else:
                head.start_page += take
                head.run_len -= take
        return pages

    def allocate(self, n: int, txn: int, now_ms: int) -> list[int]:
        if n < 0:
            raise Invalid("配頁數不得為負")
        pages: list[int] = []
        # ① carry（含 carry 頁）
        while n > len(pages) and self.carry:
            pages.append(self.carry.pop(0))
        while n > len(pages) and self.carry_page_list:
            pages.append(self.carry_page_list.pop(0))
        if not self.carry_page_list and self.carry_page is not None:
            pages.append(self.carry_page)
            self.carry_page = None
        # ② 取代佇列頭
        if len(pages) < n:
            pages += self._take_from_queue(self.replaced, n - len(pages), now_ms, False)
        # ③ 修剪佇列頭
        if len(pages) < n:
            pages += self._take_from_queue(self.pruned, n - len(pages), now_ms, True)
        # ④ 高水位往上長
        while len(pages) < n:
            pages.append(self.high_water)
            self.high_water += 1
        self.reachable.update(pages)
        self.verify_accounting()
        return pages

    def stash_leftover(self, pages: list[int]):
        """用剩不回佇列；<=32 進 carry，更多用 carry 頁。"""
        if not pages:
            return
        for p in pages:
            self.reachable.discard(p)
        if len(pages) <= 32:
            self.carry.extend(pages)
        else:
            self.carry_page = pages[0]
            self.carry_page_list = list(pages[1:])
            self.carry_page_txn = self.last_committed_txn
        self.verify_accounting()

    def commit(self, txn: int):
        self.verify_accounting()
        self.last_committed_txn = txn
        self.first_lock_fail_ms = None

    # -- 頁面帳（全頁覆蓋守恆） ---------------------------------------------
    def verify_accounting(self):
        """可達＋取代＋修剪＋carry＋carry頁＋高水位以上，恰好覆蓋每頁一次。

        carry 頁獨立計一類。
        """
        seen: dict[int, str] = {}

        def mark(pages, cls):
            for p in pages:
                if p in seen:
                    raise AccountingError("頁 %d 同時屬於 %s 與 %s" % (p, seen[p], cls))
                if p >= self.high_water:
                    raise AccountingError("頁 %d 在高水位以上卻被登記" % p)
                seen[p] = cls

        mark(self.reachable, "reachable")
        for e in self.replaced:
            mark(e.pages(), "replaced")
        for e in self.pruned:
            mark(e.pages(), "pruned")
        mark(self.carry, "carry")
        if self.carry_page is not None:
            mark([self.carry_page], "carry_page")
        mark(self.carry_page_list, "carry_page_list")
        missing = set(range(self.high_water)) - set(seen)
        if missing:
            raise AccountingError("遺漏頁：%s" % sorted(missing)[:8])

    def status(self, now_ms: int) -> dict:
        protected = [e for e in self.pruned if self.window_protects(e, now_ms)]
        return {
            "replaced_entries": len(self.replaced),
            "pruned_entries": len(self.pruned),
            "carry_pages": len(self.carry) + (1 if self.carry_page is not None else 0)
                           + len(self.carry_page_list),
            "high_water": self.high_water,
            "readers_blocking": self.reader_count > 0,
            "window_in_effect": self.pruning_enabled and bool(self.pruned),
            "active_half": self.active_half(now_ms),
            "protected_bytes": sum(e.run_len for e in protected) * self.page_bytes,
            "oldest_protected_ms": protected[0].freed_ms if protected else None,
        }

    # -- recover_pruned（修剪頁還原） -----------------------------------------
    def recover_pruned(self, record: vr.Record, expected_hash: bytes) -> vr.Record:
        """永遠先驗 record_hash；對不上回 NotRecoverable，絕不回錯的資料。"""
        actual = record.hash()
        if actual != expected_hash:
            raise NotRecoverable("record_hash 對不上")
        info = self.pruned_versions.get(expected_hash)
        if info is None or info["reused"]:
            raise NotRecoverable("版本已被重用或不在修剪registry")
        return record


# ---------------------------------------------------------------------------
# undelete 預覽報告
# ---------------------------------------------------------------------------
@dataclass
class ImpactReport:
    table: str
    id: str
    version_hash: bytes
    deleted_seq: int
    deleted_time_ms: int
    deleted_session: bytes
    baseline_seq: int          # 比較基準＝刪除前一個提交
    predicted_db_root: bytes
    change_size: int
    space_budget: int
    report_hash: bytes

    def content_bytes(self) -> bytes:
        """report_hash 綁報告內容，不綁基準與後端預算。"""
        return (self.table.encode("utf-8") + b"\x00" + self.id.encode("utf-8") + b"\x00"
                + self.version_hash
                + self.deleted_seq.to_bytes(8, "big")
                + self.deleted_time_ms.to_bytes(8, "big")
                + self.deleted_session)

    def compute_report_hash(self) -> bytes:
        return vr.sha256(DOM_REPORT_UNDELETE + self.content_bytes())

    def to_json(self):
        return {
            "table": self.table, "id": self.id,
            "version_hash": vr.display(self.version_hash),
            "deleted_seq": self.deleted_seq,
            "deleted_time_ms": self.deleted_time_ms,
            "deleted_session": self.deleted_session.hex(),
            "baseline_seq": self.baseline_seq,
            "predicted_db_root": vr.display(self.predicted_db_root),
            "change_size": self.change_size,
            "space_budget": self.space_budget,
            "report_hash": vr.display(self.report_hash),
        }


class AllowRemedy:
    """預設掛點：放行、不收確認。"""

    def judge(self, view, report: ImpactReport, confirmations) -> bool:
        return True


# ---------------------------------------------------------------------------
# 抹除
# ---------------------------------------------------------------------------
@dataclass
class PurgeTarget:
    table: str
    id: str
    versions: object = "All"   # "All" | tuple/list of version hash bytes
    fields: object = "All"     # "All" | tuple/list of top-level field names


@dataclass
class PurgePreview:
    mask_versions: list        # (table, id, version_hash)
    copies: list               # 非目標位置含目標值：location dict
    nonce_reuse: list          # 同 nonce 的留下版本（自動列為目標）
    unerasable_keys: list      # 目標值等於表名／id（引擎抹不掉）
    allow_keep: list           # 明許保留清單（location dict）
    space_budget: int
    other_open: bool
    plan_hash: bytes
    warnings: list

    def to_json(self):
        return {
            "mask_versions": [[t, i, vr.display(h)] for t, i, h in self.mask_versions],
            "copies": self.copies,
            "nonce_reuse": [[t, i, vr.display(h)] for t, i, h in self.nonce_reuse],
            "unerasable_keys": self.unerasable_keys,
            "allow_keep": self.allow_keep,
            "space_budget": self.space_budget,
            "other_open": self.other_open,
            "plan_hash": vr.display(self.plan_hash),
            "warnings": self.warnings,
        }


@dataclass
class PurgeOutcome:
    tag: str                   # "Done" | "MaskedPendingRewrite"
    reason: str = ""
    generation: int = 0


def _loc(table, rid, version_hash, field_name):
    return {"table": table, "id": rid,
            "version_hash": vr.display(version_hash) if version_hash else None,
            "field": field_name}


def _loc_key(loc):
    return (loc["table"], loc["id"], loc["version_hash"], loc["field"])


# ---------------------------------------------------------------------------
# 會話標頭（以記憶體註冊表模擬 _sessions）
# ---------------------------------------------------------------------------
@dataclass
class SessionHeader:
    sid: bytes
    actor: str
    deletes: dict = field(default_factory=dict)   # (table,id) -> reason code
    touched: set = field(default_factory=set)


# ---------------------------------------------------------------------------
# Store：記憶體後端（第一版什麼都不覆寫）
# ---------------------------------------------------------------------------
class Store:
    def __init__(self, guard: Guard | None = None, open_options: dict | None = None,
                 nonce_source=None, clock=None, owner_key: bytes = b"owner-key"):
        g = guard or Guard()
        g.validate()
        if open_options:
            g = check_open_options(g, open_options)
        self.guard = g
        # 正式路徑用 OS 亂數；測試／向量注入決定性來源。
        self.nonce_source = nonce_source or vr.new_nonce
        self._clock = clock or (lambda: 1_700_000_000_000)
        self.owner_key = bytes(owner_key)

        self.pool: dict[bytes, dict] = {}      # hash -> {data, repr, kind}
        self.state: dict[str, dict[str, bytes]] = {}
        self.commits: list[dict] = []
        self.snapshots: list[dict] = []        # 每個提交的狀態樹（可達性用）
        self.history: dict[tuple, list] = {}   # (table,id) -> [(seq, hash|None, session)]
        self.attrib: dict[tuple, tuple] = {}   # (table,id) -> (seq, session) 存在性歸屬
        self.tombstones: dict[bytes, Tombstone] = {}
        self.sessions: dict[bytes, SessionHeader] = {}
        self.claims: list[dict] = []           # _claims（purge 證詞）
        self.suspends: list[dict] = []         # _suspends（suspend/freeze 標記）
        self.rewrite_state = REWRITE_NONE
        self.generation = 1
        self.reserve_used = 0
        self.emergency_used = 0
        self.readers: dict[int, int] = {}      # token -> since_ms
        self.external_opens = 0
        self.pruning_enabled = False
        self.fail_rewrite: str | None = None   # 測試注入："disk_full"|"rename_blocked"
        self.pending_file: bytes | None = None
        self._session_counter = 0
        self._purge_counter = 0
        self._reader_counter = 0
        self.paged = Recycler(self.guard)

        # 根提交（seq 0）
        self._append_commit("genesis", ZERO32, now_ms=self._clock())

    # -- 時間（單調不倒退） -------------------------------------------------
    def clock(self) -> int:
        return int(self._clock())

    def _commit_time(self, now_ms) -> int:
        system = int(now_ms) if now_ms is not None else self.clock()
        last = self.commits[-1]["time_ms"] if self.commits else -1
        return max(system, last + 1)

    # -- 物件與檔案帳 ---------------------------------------------------------
    def _add_object(self, data: bytes, h: bytes, repr_: str, kind: str):
        self.pool[h] = {"data": data, "repr": repr_, "kind": kind}

    @property
    def file_bytes(self) -> int:
        return (sum(len(o["data"]) for o in self.pool.values())
                + TOMBSTONE_ROW * len(self.tombstones) + LOCAL_STATE_BYTES)

    def _reachable_hashes(self) -> set:
        reach = set()
        for snap in self.snapshots:
            for tbl in snap.values():
                reach.update(tbl.values())
        for c in self.commits:
            reach.add(c["commit_hash"])
            reach.add(c["db_root"])
        return reach

    def composition(self) -> dict:
        current = set()
        for tbl in self.state.values():
            current.update(tbl.values())
        reach = self._reachable_hashes()
        cur_b = hist_b = unref_b = 0
        for h, o in self.pool.items():
            n = len(o["data"])
            if h in current:
                cur_b += n
            elif h in reach:
                hist_b += n
            else:
                unref_b += n
        # 墓碑與 LocalState 算歷史開銷
        hist_b += TOMBSTONE_ROW * len(self.tombstones) + LOCAL_STATE_BYTES
        return {"current_data_bytes": cur_b, "history_bytes": hist_b,
                "unreferenced_bytes": unref_b}

    # -- 提交 -----------------------------------------------------------------
    def _db_root_now(self):
        return db_root_of(self.state)

    def _append_commit(self, op: str, session: bytes, now_ms=None) -> dict:
        t = self._commit_time(now_ms)
        seq = len(self.commits)
        dr, payload = self._db_root_now()
        parent = self.commits[-1]["commit_hash"] if self.commits else ZERO32
        cb = encode_commit(seq, t, parent, session, dr)
        ch = commit_hash_of(cb)
        self._add_object(cb, ch, "raw", "commit")
        self._add_object(payload, dr, "raw", "dbroot")
        snap = {tbl: dict(rows) for tbl, rows in self.state.items()}
        self.snapshots.append(snap)
        c = {"seq": seq, "time_ms": t, "parent": parent, "session": session,
             "db_root": dr, "state_hash": state_hash_of(dr),
             "commit_hash": ch, "op": op, "bytes": cb}
        self.commits.append(c)
        self._sync_tombstones()
        return c

    @property
    def head(self) -> dict:
        return self.commits[-1]

    # -- 墓碑：History 的純函數，同一交易增量維護 ----------------------------
    def _sync_tombstones(self):
        rows = {}
        for (tbl, rid), entries in self.history.items():
            if not entries:
                continue
            last = entries[-1]
            if last[1] is not None:
                continue  # 最新一筆是存在 -> 沒有墓碑
            version = None
            for e in reversed(entries[:-1]):
                if e[1] is not None:
                    version = e[1]
                    break
            if version is None:
                continue
            seq, _, session = last
            c = self.commits[seq]
            rows[tombstone_key(tbl, rid)] = Tombstone(tbl, rid, seq, c["time_ms"],
                                                      version, session)
        self.tombstones = rows

    def rebuild_derived(self):
        """整檔重寫／.vidx 遺失後，只靠物件重建出一樣的墓碑表。"""
        self._sync_tombstones()
        return dict(self.tombstones)

    # -- 會話 -----------------------------------------------------------------
    def open_session(self, actor: str) -> bytes:
        self._session_counter += 1
        sid = vr.sha256(DOM_OBJECT + bytes([KIND_SESSION])
                        + actor.encode("utf-8")
                        + vr.leb128(self._session_counter))
        self.sessions[sid] = SessionHeader(sid, actor)
        return sid

    def _require_session(self, sid: bytes):
        if sid not in self.sessions:
            raise SessionNotFound("by 沒有 _sessions 標頭")

    # -- 一般寫入（Normal） ----------------------------------------------------
    def put(self, table: str, rid: str, fields, by: bytes, now_ms=None) -> dict:
        """insert / replace：新提交；同 (表,id) 的墓碑同一交易刪掉。"""
        self._require_session(by)
        if isinstance(fields, dict):
            fields = list(fields.items())
        fields = [(str(n), v) for n, v in fields]
        for n, v in fields:
            vr._check_value(v)
            if "\x00" in n:
                raise Invalid("欄位名不准含 NUL")
        tb = table.encode("utf-8")
        if not (1 <= len(tb) <= vr.LIMIT_TABLE_NAME_BYTES) or "\x00" in table:
            raise Invalid("表名必須 1~128 位元組、不含 NUL")
        if "\x00" in rid or len(rid.encode("utf-8")) > vr.LIMIT_ID_BYTES:
            raise LimitError("id 限制")

        present = rid in self.state.get(table, {})
        prev = None
        if present:
            prev = self._record_of(self.state[table][rid])

        # _origin：建立後不可改（meta）；刪除後重建 -> 新建立者。
        origin = vr.Str(vr.short_display(by))
        if present and prev is not None:
            for f in prev.fields:
                if f.name == "_origin":
                    origin = f.value
        names = [n for n, _ in fields]
        if "_origin" in names:
            raise Invalid("_origin 由引擎管理")
        all_fields = fields + [("_origin", origin)]

        # nonce 規則
        out_fields = []
        prev_by_name = {f.name: f for f in prev.fields} if (present and prev) else {}
        for n, v in all_fields:
            ce = vr.ce_encode(v)
            old = prev_by_name.get(n)
            if present and old is not None and vr.ce_encode(old.value) == ce:
                nonce = old.nonce            # 沿用
            else:
                nonce = self.nonce_source()  # 新建／CE 不同／刪除後重建
            out_fields.append(vr.Field(n, nonce, v))

        record = vr.Record(table, rid, out_fields)
        try:
            data = record.encode()           # 含遮蔽版大小准入檢查
        except vr.LimitError as e:
            raise LimitError(str(e))
        h = record.hash()

        # 空間：一般寫入上限，預覽階段拒絕，不寫到一半失敗。
        dr_preview, payload = db_root_of(self._prospective_state(table, rid, h))
        added = len(data) + COMMIT_UPPER + len(payload) + HISTORY_ROW + SEQCOMMIT_ROW \
            + TIMESEQ_ROW + SESSIONIDX_ROW + FIELDWRITES_ROW
        if self.file_bytes + added > self.guard.max_file_bytes:
            comp = self.composition()
            raise Full(Growth(comp["history_bytes"], comp["unreferenced_bytes"]),
                       self.file_bytes, self.guard.max_file_bytes)

        if h not in self.pool:
            self._add_object(data, h, "full", "record")
        self.state.setdefault(table, {})[rid] = h
        self.history.setdefault((table, rid), []).append(
            (len(self.commits), h, by))
        self.attrib[(table, rid)] = (len(self.commits), by)
        self.sessions[by].touched.add((table, rid))
        return self._append_commit("put", by, now_ms)

    def _prospective_state(self, table, rid, h):
        snap = {tbl: dict(rows) for tbl, rows in self.state.items()}
        snap.setdefault(table, {})[rid] = h
        return snap

    def _record_of(self, h: bytes) -> vr.Record:
        o = self.pool.get(h)
        if o is None:
            raise NotFound("版本物件不存在")
        if o["repr"] == "masked":
            raise Purged("遮蔽版")
        rec = vr.parse_record_object(o["data"])
        if rec.hash() != h:
            raise Corrupt("物件雜湊前綴對不上")
        return rec

    # -- 讀取 --------------------------------------------------------------------
    def read(self, table: str, rid: str, version: bytes | None = None) -> vr.Record:
        if version is None:
            h = self.state.get(table, {}).get(rid)
            if h is None:
                raise NotFound("(表, id) 不在目前狀態")
        else:
            h = version
        return self._record_of(h)

    # -- 刪除（第①層） ----------------------------------------------------------
    def delete(self, table: str, rid: str, by: bytes, reason: str | None = None,
               now_ms=None) -> dict:
        self._require_session(by)
        if rid not in self.state.get(table, {}):
            raise NotFound("(表, id) 不在目前狀態")
        if reason is not None:
            if not valid_reason_code(reason):
                raise Invalid("原因代碼不合文法")
            self.sessions[by].deletes[(table, rid)] = reason
        h = self.state[table].pop(rid)
        if not self.state[table]:
            del self.state[table]
        self.history.setdefault((table, rid), []).append(
            (len(self.commits), None, by))
        self.attrib.pop((table, rid), None)
        # 版本物件不動：歷史提交仍引用，永不釋放。
        return self._append_commit("delete", by, now_ms)

    # -- 回收站 ------------------------------------------------------------------
    def trash(self, filter: dict | None = None) -> list:
        return self.trash_with(no_reasons, filter)

    def trash_with(self, reasons, filter: dict | None = None) -> list:
        """支援以 table/session/since_ms/until_ms 篩選回收站列。"""
        f = filter or {}
        rows = []
        for ts in self.tombstones.values():
            if "table" in f and ts.table != f["table"]:
                continue
            if "session" in f and ts.session != f["session"]:
                continue
            if "since_ms" in f and ts.time_ms < f["since_ms"]:
                continue
            if "until_ms" in f and ts.time_ms > f["until_ms"]:
                continue
            row = TrashRow(ts.table, ts.id, ts.seq, ts.time_ms,
                           ts.version_hash, ts.session)
            row.reason = reasons(row)
            rows.append(row)
        rows.sort(key=lambda r: (r.seq, r.table, r.id))
        return rows

    def session_reasons(self, row: TrashRow):
        """trash_with 掛點：從刪除提交的工作階段標頭 deletes 讀原因代碼。"""
        hdr = self.sessions.get(row.session)
        if hdr is None:
            return None
        return hdr.deletes.get((row.table, row.id))

    # -- undelete 預覽 -----------------------------------------------------------
    def _record_versions(self, table, rid):
        seen, out = set(), []
        for e in self.history.get((table, rid), []):
            if e[1] is not None and e[1] not in seen:
                seen.add(e[1])
                out.append(e[1])
        return out

    def preview_undelete(self, table: str, rid: str,
                         version: bytes | None = None) -> ImpactReport:
        if rid in self.state.get(table, {}):
            raise Invalid("紀錄還在")
        entries = self.history.get((table, rid))
        if not entries:
            raise NotFound("紀錄从未存在")
        ts = self.tombstones.get(tombstone_key(table, rid))
        if ts is None:
            raise NotFound("沒有墓碑（最新歷史不是刪除）")
        versions = self._record_versions(table, rid)
        if version is None:
            version = ts.version_hash      # 刪除前最後一版
        if version not in versions:
            raise NotFound("指定版本未在 head 鏈上出現過")
        obj = self.pool.get(version)
        if obj is None:
            raise NotFound("版本物件不存在")
        if obj["repr"] == "masked":
            raise Purged("該版本已遮蔽")

        baseline = ts.seq - 1              # 刪除前一個提交
        dr, payload = db_root_of(self._prospective_state(table, rid, version))
        # 最壞預算：紀錄物件本來就在、不算。
        budget = (COMMIT_UPPER + len(payload) + PATH_NODE_UPPER
                  + SEQCOMMIT_ROW + TIMESEQ_ROW + HISTORY_ROW + SESSIONIDX_ROW
                  + FIELDWRITES_ROW + TOMBSTONE_ROW)
        change = (COMMIT_UPPER + len(payload) + SEQCOMMIT_ROW + TIMESEQ_ROW
                  + HISTORY_ROW + SESSIONIDX_ROW + FIELDWRITES_ROW)
        have = self.guard.remedy_available(self.reserve_used)
        if have <= 0:
            raise Full(ReserveExhausted(), self.file_bytes, self.guard.max_file_bytes)
        if budget > have:
            raise Full(ReserveInsufficient(budget, have),
                       self.file_bytes, self.guard.max_file_bytes)
        report = ImpactReport(table, rid, version, ts.seq, ts.time_ms, ts.session,
                              baseline, dr, change, budget, ZERO32)
        report.report_hash = report.compute_report_hash()
        return report

    # -- undelete 落地（Remedy） -------------------------------------------------
    def undelete_apply(self, table: str, rid: str, version: bytes | None = None, *,
                       by: bytes, now_ms=None, intent=None, confirmations=None,
                       guard=None, expected_base: int, report_hash: bytes,
                       tighten: bool = False) -> dict:
        """接受 intent 參數但不寫進提交（提交不帶自由文字）。"""
        self._require_session(by)          # 標頭必須已在 _sessions
        report = self.preview_undelete(table, rid, version)  # 鎖外先比（含預算）
        # 鎖內再比：expected_base 與重算的 report_hash
        if expected_base != report.baseline_seq or report_hash != report.report_hash:
            if tighten:
                raise Invalid("Tighten：基準／報告對不上")
            raise Stale("expected_base / report_hash 對不上")
        g = guard or AllowRemedy()
        view = {"state": self.state, "head": self.head["seq"]}
        if not g.judge(view, report, confirmations):
            raise GuardRejected("RemedyGuard 拒絕；什麼都不寫")
        # 類別與空間在提交前決定（Remedy）；預算記入保留空間。
        self.reserve_used += report.space_budget
        h = report.version_hash
        self.state.setdefault(table, {})[rid] = h
        self.history.setdefault((table, rid), []).append(
            (len(self.commits), h, by))
        # 歸屬照現狀：存在性與欄位都指 undelete 提交。
        self.attrib[(table, rid)] = (len(self.commits), by)
        c = self._append_commit("undelete_apply", by, now_ms)
        # 寫完引擎自己核對
        if self.state.get(table, {}).get(rid) != report.version_hash:
            raise TrashError("自我核對失敗：樹葉 != 預覽版本")
        if tombstone_key(table, rid) in self.tombstones:
            raise TrashError("自我核對失敗：墓碑未刪")
        return c

    # -- 撤銷工作階段（簡化版，Remedy） ---------------------------------------------
    def revert_session(self, by: bytes, now_ms=None) -> dict:
        """簡化撤銷：目前存在、且存在性歸屬指 by 的紀錄全部刪除（第①層，新提交）。

        用途：驗證歸屬規則——撤銷 undelete 的 by，紀錄要再消失。
        """
        self._require_session(by)
        targets = [(t, i) for (t, i), (seq, s) in self.attrib.items()
                   if s == by and i in self.state.get(t, {})]
        budget = COMMIT_UPPER + len(targets) * (HISTORY_ROW + TOMBSTONE_ROW)
        have = self.guard.remedy_available(self.reserve_used)
        if have <= 0:
            raise Full(ReserveExhausted())
        if budget > have:
            raise Full(ReserveInsufficient(budget, have))
        self.reserve_used += budget
        for (t, i) in targets:
            h = self.state[t].pop(i)
            if not self.state[t]:
                del self.state[t]
            self.history.setdefault((t, i), []).append((len(self.commits), None, by))
            self.attrib.pop((t, i), None)
        return self._append_commit("revert_session", by, now_ms)

    # -- suspend / freeze（急停額度） ------------------------------------------------
    def _emergency_write(self, op: str, by: bytes, now_ms=None) -> dict:
        self._require_session(by)
        need = SUSPEND_FREEZE_WORST
        have = self.guard.emergency_bytes - self.emergency_used
        if have < need:
            raise Full(ReserveExhausted(), self.file_bytes, self.guard.max_file_bytes)
        self.emergency_used += need
        self.suspends.append({"op": op, "session": by.hex(),
                              "seq": len(self.commits)})
        return self._append_commit(op, by, now_ms)

    def suspend(self, by: bytes, now_ms=None) -> dict:
        return self._emergency_write("suspend", by, now_ms)

    def freeze(self, by: bytes, now_ms=None) -> dict:
        return self._emergency_write("freeze", by, now_ms)

    # -- compact（Remedy，整檔重寫清沒人引用的物件） ------------------------------------
    def compact(self, now_ms=None) -> dict:
        before = self.file_bytes
        self._build_new_file()   # 只留可達物件；衍生表重建
        self.generation += 1
        c = self._append_commit("compact", ZERO32, now_ms)
        c["freed_bytes"] = before - self.file_bytes
        return c

    # -- 讀者與開檔鎖 ----------------------------------------------------------------
    def open_reader(self) -> int:
        self._reader_counter += 1
        self.readers[self._reader_counter] = self.clock()
        self.paged.reader_count += 1
        return self._reader_counter

    def close_reader(self, token: int):
        if token in self.readers:
            del self.readers[token]
            self.paged.reader_count = max(0, self.paged.reader_count - 1)

    def add_external_open(self):
        self.external_opens += 1

    def close_external(self):
        self.external_opens = max(0, self.external_opens - 1)

    # -- recycle_status ---------------------------------------------------------------
    def recycle_status(self, now_ms=None) -> dict:
        now = int(now_ms) if now_ms is not None else self.clock()
        comp = self.composition()
        g = self.guard
        paged = self.paged.status(now)
        return {
            "file_bytes": self.file_bytes,
            "max_file_bytes": g.max_file_bytes,
            "warn_file_bytes": g.warn_file_bytes,
            "warn": self.file_bytes >= g.warn_file_bytes,
            "distance_to_warn": max(0, g.warn_file_bytes - self.file_bytes),
            "distance_to_cap": max(0, g.max_file_bytes - self.file_bytes),
            "reserve_total": g.reserve_total,
            "reserve_used": self.reserve_used,
            "reserve_remaining": g.reserve_total - self.reserve_used,
            "remedy_available": g.remedy_available(self.reserve_used),
            "emergency_bytes": g.emergency_bytes,
            "emergency_used": self.emergency_used,
            "emergency_remaining": g.emergency_bytes - self.emergency_used,
            "readers_blocking": bool(self.readers),
            "reader_count": len(self.readers),
            "window": {
                "min_age_days": g.min_age_days,
                "min_bytes": g.min_bytes,
                "in_effect": paged["window_in_effect"],
                "note": ("not in effect: nothing is pruned, nothing is overwritten"
                         if not paged["window_in_effect"] else "in effect"),
                "active_half": paged["active_half"],
            },
            "composition": comp,
            "generation": self.generation,
            "rewrite_state": self.rewrite_state.tag,
        }

    # -- _guard 變更（A10） --------------------------------------------------------------
    def update_guard(self, changes: dict, owner_confirmed: bool = False) -> dict:
        new = Guard(**{**self.guard.__dict__,
                       "retention": Retention(**self.guard.retention.__dict__)})
        for k, v in changes.items():
            if k == "retention":
                new.retention = Retention(**v)
            else:
                setattr(new, k, v)
        new.validate()
        classes = classify_guard_change(self.guard, new)
        if any(c in ("critical", "high") for c in classes.values()) and not owner_confirmed:
            raise NotAuthorized("A10 critical/high 需要擁有者確認")
        self.guard = new
        self.paged.guard = new
        return classes

    def enable_pruning(self):
        """修剪模擬開關（測試用）；預設停用修剪。"""
        self.pruning_enabled = True
        self.paged.pruning_enabled = True

    def prune(self, now_ms=None):
        if not self.pruning_enabled:
            raise StageError("修剪尚未啟用：Retention 固定全留")
        raise Invalid("本參考實作只模擬修剪佇列與視窗（見 Recycler.free_pruned）")

    # -- 立即抹除 --------------------------------------------------------------------------
    def _target_version_hashes(self, t: PurgeTarget):
        versions = self._record_versions(t.table, t.id)
        if t.versions == "All":
            return list(versions)
        wanted = set(t.versions)
        return [h for h in versions if h in wanted]

    def _target_values(self, targets):
        """回 (目標值 CE 集合, 目標位置集合, nonce 對照)。"""
        ces, locs, nonces = set(), set(), {}
        for t in targets:
            for h in self._target_version_hashes(t):
                o = self.pool.get(h)
                if o is None or o["repr"] == "masked":
                    continue
                rec = vr.parse_record_object(o["data"])
                for f in rec.fields:
                    if t.fields != "All" and f.name not in t.fields:
                        continue
                    ce = vr.ce_encode(f.value)
                    ces.add(ce)
                    locs.add(_loc_key(_loc(t.table, t.id, h, f.name)))
                    nonces.setdefault(f.name, set()).add(f.nonce)
        return ces, locs, nonces

    def purge_preview(self, targets, allow_keep=()) -> PurgePreview:
        targets = list(targets)
        ces, target_locs, nonces = self._target_values(targets)
        if not ces:
            raise Invalid("沒有可遮蔽的目標版本（可能已遮蔽）")
        norm_ces = {normalize_ce(c) for c in ces}
        allow_keep = [_loc_key(k) if isinstance(k, dict) else k for k in allow_keep]
        allow_set = set(allow_keep)

        mask_versions, copies, nonce_reuse = [], [], []
        mask_set = set()
        for t in targets:
            for h in self._target_version_hashes(t):
                o = self.pool.get(h)
                if o and o["repr"] == "full" and h not in mask_set:
                    mask_versions.append((t.table, t.id, h))
                    mask_set.add(h)

        # 非目標物件含目標值的每一個位置
        for h, o in self.pool.items():
            if o["kind"] != "record" or o["repr"] != "full" or h in mask_set:
                continue
            rec = vr.parse_record_object(o["data"])
            for f in rec.fields:
                ce = vr.ce_encode(f.value)
                if ce in ces or normalize_ce(ce) in norm_ces:
                    loc = _loc(rec.table, rec.id, h, f.name)
                    if _loc_key(loc) not in target_locs:
                        copies.append(loc)
                # nonce 沿用：同欄位同 nonce 的留下版本一律列為目標
                if f.name in nonces and f.nonce in nonces[f.name]:
                    if h not in mask_set and _loc_key(_loc(rec.table, rec.id, h, f.name)) not in allow_set:
                        nonce_reuse.append((rec.table, rec.id, h))
                        mask_set.add(h)
                        mask_versions.append((rec.table, rec.id, h))
        # 工作階段標頭（actor 文字）
        for sid, hdr in self.sessions.items():
            actor_ce = vr.ce_encode(vr.Str(hdr.actor))
            if actor_ce in ces or normalize_ce(actor_ce) in norm_ces:
                copies.append(_loc("_sessions", sid.hex(), None, "actor"))

        # nonce 沿用自動列為目標後，那些版本不再是「非目標位置」。
        masked_display = {vr.display(h) for h in mask_set}
        copies = [c for c in copies if c["version_hash"] not in masked_display]
        seen_nr, nr_dedup = set(), []
        for item in nonce_reuse:
            if item[2] not in seen_nr:
                seen_nr.add(item[2])
                nr_dedup.append(item)
        nonce_reuse = nr_dedup

        # (表, id) 不在抹除範圍
        unerasable = []
        all_keys = set(self.state) | {i for rows in self.state.values() for i in rows}
        for hist_key in self.history:
            all_keys.add(hist_key[0])
            all_keys.add(hist_key[1])
        for hdr in self.sessions.values():
            for (t, i) in hdr.deletes:
                all_keys.add(t)
                all_keys.add(i)
        for ce in ces:
            try:
                v, _ = vr.ce_decode(ce)
            except vr.CretulaError:
                continue
            text = None
            if isinstance(v, (vr.Str, vr.Ref)):
                text = v.text if isinstance(v, vr.Str) else v.id
            elif isinstance(v, vr.Num):
                text = v.text
            elif isinstance(v, vr.Bytes):
                try:
                    text = v.data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
            if text is not None and text in all_keys:
                unerasable.append(text)

        budget = COMMIT_UPPER + PATH_NODE_UPPER + len(targets) * FIELDWRITES_ROW
        plan = {
            "mask": [[t, i, h.hex()] for t, i, h in mask_versions],
            "copies": copies, "allow_keep": [list(k) for k in allow_keep],
            "unerasable": unerasable,
        }
        plan_hash = vr.sha256(DOM_OBJECT + bytes([KIND_PURGE_PLAN]) + canon_json(plan))
        return PurgePreview(mask_versions, copies, nonce_reuse, unerasable,
                            [dict(zip(("table", "id", "version_hash", "field"), k))
                             for k in allow_keep],
                            budget, self.external_opens > 0, plan_hash,
                            ["備份／快照／SSD 重映射可能仍留舊區塊；抹除保證的是檔案的邏輯位元組"])

    def purge(self, targets, reason: str, owner_key: bytes, allow_keep=(),
              by: bytes | None = None, now_ms=None, guard=None,
              confirmations=()) -> PurgeOutcome:
        """owner_key 是遮蔽授權；第一階段的刪除另走一般閘門：
        guard.judge(view, preview, confirmations) 不放行就拒絕、什麼都不寫。
        預設 AllowRemedy 放行（本模型不算 A1～A15，同 undelete_apply 的掛點）。"""
        if reason not in PURGE_REASONS:
            raise Invalid("原因必須在封閉清單：%s" % (PURGE_REASONS,))
        if bytes(owner_key) != self.owner_key:
            raise NotAuthorized("需要擁有者金鑰確認（high）")
        if self.external_opens > 0:
            raise Busy("開檔鎖獨占拿不到；什麼都還沒做")
        if self.rewrite_state.tag != "None":
            raise Busy("已有抹除在進行；用 resume_purge 接手")
        targets = list(targets)
        preview = self.purge_preview(targets, allow_keep)
        allow_set = {_loc_key(k) for k in preview.allow_keep}
        # 每個副本位置要嘛加進目標、要嘛明許保留；未決 -> 拒絕。
        unresolved = [c for c in preview.copies if _loc_key(c) not in allow_set]
        if unresolved:
            raise Invalid("有未決的副本位置（加進目標或明許保留）：%s" % unresolved[:3])
        g = guard or AllowRemedy()
        view = {"state": self.state, "head": self.head["seq"]}
        if not g.judge(view, preview, confirmations):
            raise GuardRejected("第一階段的一般閘門不放行（確認、凍結、停權或不變量）；什麼都不寫")

        self._purge_counter += 1
        purge_id = vr.sha256(DOM_OBJECT + bytes([KIND_PURGE_ID])
                             + vr.leb128(self._purge_counter) + preview.plan_hash)
        session = by if by is not None else ZERO32
        if by is not None:
            self._require_session(by)

        # 檢查基準：抹除前非目標物件的位元組快照（保留紀錄要逐位元組相同）。
        mask_hashes = {h for _, _, h in preview.mask_versions}
        kept_snapshot = {h: o["data"] for h, o in self.pool.items()
                         if h not in mask_hashes}
        target_ces, _, _ = self._target_values(targets)

        # ---- 第一階段：遮蔽＋刪除＋證詞＋RewriteState=Masked，同一提交。
        for (t, i, h) in preview.mask_versions:
            if self.pool[h]["repr"] == "masked":
                continue
            full = vr.parse_record_object(self.pool[h]["data"])
            masked = full.mask()                 # mask_object：同雜湊、不同表示
            if masked.hash() != h:
                raise TrashError("遮蔽版雜湊與原版本不同")
            self._add_object(masked.encode(), h, "masked", "record")
        for t in targets:
            cur = self.state.get(t.table, {}).get(t.id)
            if cur is not None and (t.versions == "All" or cur in mask_hashes):
                # 一律從目前狀態刪除被遮蔽的目標紀錄。
                self.state[t.table].pop(t.id)
                if not self.state[t.table]:
                    del self.state[t.table]
                self.history.setdefault((t.table, t.id), []).append(
                    (len(self.commits), None, session))
                self.attrib.pop((t.table, t.id), None)
        self.claims.append({
            "kind": "purge", "targets": [[t.table, t.id] for t in targets],
            "version_hashes": [vr.display(h) for _, _, h in preview.mask_versions],
            "reason": reason, "confirmer": "owner",
        })
        self.rewrite_state = RewriteMasked(purge_id, preview.plan_hash)
        self._append_commit("purge_p1", session, now_ms)

        # ---- 整檔重寫
        return self._rewrite_phase(purge_id, kept_snapshot, target_ces, allow_set)

    def _rewrite_phase(self, purge_id, kept_snapshot, target_ces, allow_set):
        if self.fail_rewrite == "after_p1":
            # 第一階段已落盤、還沒開始重寫：狀態停在 Masked。
            return PurgeOutcome("MaskedPendingRewrite", "crash after P1", self.generation)
        source = self.commits[-1]["commit_hash"]
        self.rewrite_state = RewriteRewriting(purge_id, b"", source)
        try:
            self.pending_file = self._build_new_file()
            if self.fail_rewrite == "disk_full":
                raise OSError("disk full")
            if self.fail_rewrite == "rename_blocked":
                raise OSError("rename blocked")
        except OSError as e:
            # 明確回 MaskedPendingRewrite，不回一般 Io；一般寫入照常可做。
            return PurgeOutcome("MaskedPendingRewrite", str(e), self.generation)
        # 換名、同步資料夾、刪舊檔（模擬）；新檔 RewriteState=None。
        self._acceptance_scan(kept_snapshot, target_ces, allow_set)
        self.pending_file = None
        self.rewrite_state = REWRITE_NONE
        self.generation += 1
        return PurgeOutcome("Done", "", self.generation)

    def _build_new_file(self) -> bytes:
        """只複製還可達的物件；遮蔽版只留遮蔽形式；衍生表重建。"""
        reach = self._reachable_hashes()
        new_pool = {h: o for h, o in self.pool.items() if h in reach}
        self.pool = new_pool
        self.rebuild_derived()
        if self.fail_rewrite == "disk_full":
            # 寫到一半：pending 只有一半（模擬不完整新檔）
            items = sorted(new_pool.items(), key=lambda kv: kv[0])
            half = items[:len(items) // 2]
            return b"".join(o["data"] for _, o in half)
        return b"".join(o["data"] for _, o in sorted(new_pool.items(), key=lambda kv: kv[0]))

    def _acceptance_scan(self, kept_snapshot, target_ces, allow_set):
        """重寫後檢查：每個命中都要在明許保留清單上；保留紀錄逐位元組相同。"""
        norm_ces = {normalize_ce(c) for c in target_ces}
        for h, o in self.pool.items():
            if o["kind"] != "record" or o["repr"] != "full":
                continue
            rec = vr.parse_record_object(o["data"])
            for f in rec.fields:
                ce = vr.ce_encode(f.value)
                if ce in target_ces or normalize_ce(ce) in norm_ces:
                    if _loc_key(_loc(rec.table, rec.id, h, f.name)) not in allow_set:
                        raise AcceptanceError("清單外命中：%s/%s" % (rec.table, rec.id))
        for sid, hdr in self.sessions.items():
            ace = vr.ce_encode(vr.Str(hdr.actor))
            if ace in target_ces or normalize_ce(ace) in norm_ces:
                if _loc_key(_loc("_sessions", sid.hex(), None, "actor")) not in allow_set:
                    raise AcceptanceError("清單外命中：工作階段標頭 actor")
        for h, data in kept_snapshot.items():
            if h in self.pool and self.pool[h]["data"] != data:
                raise AcceptanceError("保留紀錄位元組被改變")

    def resume_purge(self, now_ms=None) -> PurgeOutcome:
        """冪等接手：Masked 從重寫步驟重來；Rewriting 先刪不完整新檔再重來。"""
        st = self.rewrite_state
        if st.tag == "None":
            raise Invalid("沒有進行中的抹除")
        if st.tag == "Rewriting":
            self.pending_file = None     # 刪掉不完整的新檔
        # 重建檢查基準：以目前 pool 中非遮蔽物件為準（第一階段已落地）。
        kept_snapshot = {h: o["data"] for h, o in self.pool.items()
                         if o["repr"] != "masked"}
        # 遮蔽後原目標值已不可得，resume 的檢查以「保留物件位元組不變」為條件；
        # 目標值命中檢查在首次 purge 的第一階段前預覽與落地時已做。
        return self._rewrite_phase(st.purge_id, kept_snapshot, set(), set())

    # -- 測試鉤子 -------------------------------------------------------------------
    def inject_orphan_object(self, data: bytes):
        h = vr.sha256(DOM_OBJECT + b"\x00" + data)
        self._add_object(data, h, "full", "record")
        return h

    def tamper_object(self, h: bytes, data: bytes):
        self.pool[h]["data"] = data


# ---------------------------------------------------------------------------
# trash_vectors.json：固定操作序列 -> 期望狀態與雜湊
# ---------------------------------------------------------------------------
def _store_snapshot(s: Store) -> dict:
    return {
        "head_seq": s.head["seq"],
        "head_op": s.head["op"],
        "commit_hash": vr.display(s.head["commit_hash"]),
        "commit_time_ms": s.head["time_ms"],
        "db_root": vr.display(s.head["db_root"]),
        "state_hash": vr.display(s.head["state_hash"]),
        "file_bytes": s.file_bytes,
        "generation": s.generation,
        "rewrite_state": s.rewrite_state.tag,
        "tombstones": [
            {"table": t.table, "id": t.id, "seq": t.seq,
             "version_hash": vr.display(t.version_hash)}
            for t in sorted(s.tombstones.values(), key=lambda x: (x.table, x.id))
        ],
        "state": {tbl: {i: vr.display(h) for i, h in sorted(rows.items())}
                  for tbl, rows in sorted(s.state.items()) if rows},
    }


def build_vectors() -> dict:
    """決定性操作序列；nonce 與時鐘皆注入，任何機器重算相同。"""
    times = iter([1_000_000 + 1000 * i for i in range(200)])
    clock = lambda: next(times)
    s = Store(nonce_source=DeterministicNonce(b"trash-vectors-v1"), clock=clock)
    steps = []

    def step(op, args, fn):
        try:
            result = fn()
            err = None
        except TrashError as e:
            result = None
            err = {"type": type(e).__name__, "message": str(e)}
            if isinstance(e, Full):
                err["cause"] = e.cause.to_json()
        entry = {"i": len(steps), "op": op, "args": args}
        if err is not None:
            entry["expect_error"] = err
        else:
            entry["expect"] = result
        entry["store"] = _store_snapshot(s)
        steps.append(entry)

    alice = s.open_session("alice")
    bob = s.open_session("bob")
    sid_hex = {"alice": alice.hex(), "bob": bob.hex()}

    step("open_session", {"actor": "alice"}, lambda: {"session": alice.hex()})
    step("open_session", {"actor": "bob"}, lambda: {"session": bob.hex()})

    phone = vr.Str("0900-000-000")
    step("put", {"table": "contacts", "id": "c1", "by": "alice"},
         lambda: {"commit_hash": vr.display(s.put(
             "contacts", "c1", [("name", vr.Str("Ann")), ("phone", phone)],
             alice)["commit_hash"])})
    step("put", {"table": "contacts", "id": "c2", "by": "alice"},
         lambda: {"commit_hash": vr.display(s.put(
             "contacts", "c2", [("name", vr.Str("Bob")), ("phone", vr.Str("0900-000-003"))],
             alice)["commit_hash"])})
    # c1 改電話 -> 新 nonce（CE 不同）
    step("put", {"table": "contacts", "id": "c1", "change": "phone", "by": "alice"},
         lambda: {"commit_hash": vr.display(s.put(
             "contacts", "c1", [("name", vr.Str("Ann")), ("phone", vr.Str("0900-000-002"))],
             alice)["commit_hash"])})
    step("delete", {"table": "contacts", "id": "c1", "by": "alice",
                    "reason": "wrong-entry"},
         lambda: {"commit_hash": vr.display(s.delete(
             "contacts", "c1", alice, reason="wrong-entry")["commit_hash"])})
    step("trash", {}, lambda: {"rows": [r.to_json() for r in s.trash()]})
    step("trash_with_session_reasons", {},
         lambda: {"rows": [r.to_json() for r in s.trash_with(s.session_reasons)]})

    report = {}

    def do_preview():
        r = s.preview_undelete("contacts", "c1")
        report["r"] = r
        return r.to_json()

    step("preview_undelete", {"table": "contacts", "id": "c1"}, do_preview)

    def do_undelete():
        r = report["r"]
        c = s.undelete_apply("contacts", "c1", by=bob,
                             expected_base=r.baseline_seq,
                             report_hash=r.report_hash)
        return {"commit_hash": vr.display(c["commit_hash"]),
                "restored_hash": vr.display(s.state["contacts"]["c1"])}

    step("undelete_apply", {"table": "contacts", "id": "c1", "by": "bob"}, do_undelete)
    step("delete", {"table": "contacts", "id": "c2", "by": "alice"},
         lambda: {"commit_hash": vr.display(s.delete("contacts", "c2", alice)["commit_hash"])})
    # c3 帶與 c1 第一版相同的電話 -> 抹除預覽的副本位置
    step("put", {"table": "contacts", "id": "c3", "by": "bob"},
         lambda: {"commit_hash": vr.display(s.put(
             "contacts", "c3", [("name", vr.Str("Copy")), ("phone", phone)],
             bob)["commit_hash"])})

    preview_holder = {}

    def do_purge_preview():
        p = s.purge_preview([PurgeTarget("contacts", "c1", fields=["phone"])])
        preview_holder["p"] = p
        return p.to_json()

    step("purge_preview", {"target": ["contacts", "c1", "All", ["phone"]]},
         do_purge_preview)

    def do_purge():
        p = preview_holder["p"]
        keep = [c for c in p.copies if c["table"] == "contacts" and c["id"] == "c3"]
        out = s.purge([PurgeTarget("contacts", "c1", fields=["phone"])],
                      "privacy", b"owner-key", allow_keep=keep, by=bob)
        return {"outcome": out.tag, "generation": out.generation,
                "allow_keep": keep}

    step("purge", {"reason": "privacy", "fields": ["phone"],
                   "allow_keep": "c3 phone"}, do_purge)

    def read_purged():
        versions = s._record_versions("contacts", "c1")
        s.read("contacts", "c1", version=versions[0])
        return {}

    step("read_masked_version", {"table": "contacts", "id": "c1"}, read_purged)
    step("preview_undelete_purged", {"table": "contacts", "id": "c1"},
         lambda: s.preview_undelete("contacts", "c1").to_json())
    step("recycle_status", {}, lambda: s.recycle_status())

    # _guard：keep_since < min_age 被拒（訊息逐字）
    step("update_guard_invalid_keep_since",
         {"retention": {"keep_since_ms": 1000}},
         lambda: s.update_guard({"retention": {"keep_since_ms": 1000}},
                                owner_confirmed=True))
    # 時間單調：系統時間倒退
    step("put_clock_backward", {"now_ms": 1},
         lambda: {"commit_time_ms": s.put(
             "contacts", "c4", [("name", vr.Str("Back"))], alice, now_ms=1)["time_ms"]})

    # 最舊先回收（記憶體頁號模擬）：取代佇列 FIFO、視窗 OR
    def recycle_demo():
        r = s.paged
        r.reachable.update(range(12))
        r.high_water = 12
        r.free_replaced(0, 2, txn=1)
        r.free_replaced(2, 2, txn=1)
        r.commit(1)
        got = r.allocate(3, txn=2, now_ms=2_000_000)
        return {"allocated_pages": got, "replaced_left": len(r.replaced),
                "high_water": r.high_water}

    step("recycle_replaced_fifo", {}, recycle_demo)

    def window_demo():
        r = s.paged
        r.pruning_enabled = True
        r.reachable.update(range(12, 20))
        r.high_water = 20
        r.free_pruned(12, 2, txn=2, now_ms=1_000_000)
        r.commit(2)
        young = r.reusable_pruned(r.pruned[0], now_ms=1_000_000 + 10 * DAY_MS)
        old_but_small = r.reusable_pruned(r.pruned[0], now_ms=1_000_000 + 40 * DAY_MS)
        return {"protected_at_10d": not young,
                "protected_at_40d_bytes_half": not old_but_small,
                "active_half_at_10d": r.active_half(1_000_000 + 10 * DAY_MS)}

    step("recycle_window_or", {}, window_demo)

    return {
        "meta": {
            "generator": "trash_ref.build_vectors",
            "spec": "trash and erase wire format",
            "nonce_source": "DeterministicNonce(b'trash-vectors-v1')",
            "clock": "1_000_000 + 1000*i (monotonic rule applies)",
            "hash_display": "v1: + 64 hex (cretula_ref.display)",
            "assumptions": "see trash_ref.py",
            "sessions": sid_hex,
        },
        "steps": steps,
    }


def main():
    import os
    vectors = build_vectors()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trash_vectors.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(vectors, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("wrote %s (%d steps)" % (path, len(vectors["steps"])))


if __name__ == "__main__":
    main()
