# -*- coding: utf-8 -*-
"""evidence_ref.py -- Independent Python 3 reference for claims, seals, and trust anchors.

Standard library only; Ed25519 is verify-only (ed25519_ref), CE and hashing use cretula_ref.

Objects and domains (legacy reference formulas):

    claim_id   = SHA256("cretula/v1/claim\\0"  || CE(7-element List))
    seal_id    = SHA256("cretula/v1/seal\\0"   || CE(11-key Map with signature))
    seal sign  =          "cretula/v1/seal\\0" || CE(10-key Map without signature)
    anchor_id  = SHA256("cretula/v1/anchor\\0" || CE(8-key Map with sigs))
    state_hash = SHA256("cretula/v1/state\\0"  || db_root || LEB128(l) || l*(level u8 || root))
    batch leaf = SHA256("cretula/v1/batch\\0"  || kind u8 || CE(value))

These legacy formulas intentionally differ from Rust (`src/evidence`). This
module and `evidence_vectors.json` serve as a Python self-regression lock;
Rust golden vectors for `tests/e4_evidence.rs` and `tests/e4_chain.rs` are
recomputed by `e4_evidence_ref.py` and checked by `test_e4_evidence_ref.py`.
Known differences:

  * seal_id: uses `seal` domain here; Rust uses `seal-id` (`seal` is signing only).
  * anchor_id: uses `anchor` domain and 8-field statement here; Rust uses
    `anchor-id` and the extended statement layout (`automation_keys`,
    `release_floor`, `withdrawn`).
  * batch leaf: uses SHA256(batch || kind || CE(value)) here; Rust uses
    SHA256(batch-leaf || kind || raw bytes), and batch root adds actor and counts.
  * signing messages: grant/suspend/freeze use per-kind domains + CE map here;
    Rust uses `grant-sig || grant_id`, `suspend-sig || suspend_id`, and
    `freeze-sig || CE(List[reason, 8-byte epoch])`.

三條線：
  * 解碼層（`*_ce`、`*_id`）：只驗欄位、型別與「id = 內容 id」。
  * 值域／範圍層（`claim_malformed`、`signed_claim_malformed`、`seal_check`、
    `anchor_check`）：規格稱 malformed／bad-scope／limit，寫入時拒收。
  * 密碼層（`verify_*`）：用 ed25519_ref；RSA 依規格「尚未實作」一律回 False。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Sequence, Tuple

import ed25519_ref
import cretula_ref as V
from names import (
    DOM_ANCHOR,
    DOM_BATCH,
    DOM_CLAIM,
    DOM_FREEZE,
    DOM_GRANT,
    DOM_SEAL,
    DOM_STATE,
    DOM_SUSPEND,
)

__all__ = [
    "Claim",
    "VersionSubject",
    "KeySubject",
    "ClaimSubject",
    "BatchSubject",
    "ChangeSubject",
    "Seal",
    "SealState",
    "Anchor",
    "Revocation",
    "SshSig",
    "BatchProof",
    "Grant",
    "SuspendNotice",
    "FreezeNotice",
    "claim_id",
    "claim_ce",
    "claim_signing_message",
    "claim_malformed",
    "signed_claim_malformed",
    "verify_claim_signature",
    "batch_item_leaf",
    "batch_claim_leaf",
    "batch_session_leaf",
    "batch_root",
    "merkle_path",
    "merkle_root_from_path",
    "verify_inclusion",
    "state_hash",
    "seal_id",
    "seal_ce",
    "seal_signing_message",
    "seal_check",
    "verify_seal_signature",
    "anchor_id",
    "anchor_ce",
    "anchor_check",
    "grant_signing_message",
    "suspend_signing_message",
    "freeze_signing_message",
    "verify_grant_signature",
    "verify_suspend_signature",
    "verify_freeze_signature",
]

# ---------------------------------------------------------------------------
# Domains and size limits
# ---------------------------------------------------------------------------
# 網域在 names.py（PREFIX + /v1/ + 名字 + NUL）。

# 證詞 CE ≤ 4 KiB、purge ≤ 4 MiB；封印 ≤ 4 KiB；錨條目 ≤ 32 KiB
LIMIT_CLAIM = 4 * 1024
LIMIT_PURGE = 4 * 1024 * 1024
LIMIT_SEAL = 4 * 1024
LIMIT_ANCHOR = 32 * 1024

# 8.1：kind 與 body 欄名 [a-z][a-z0-9_]{0,31}；代碼字串 [a-z0-9._:-]{1,64}
KIND_RE = re.compile(r"[a-z][a-z0-9_]{0,31}", re.ASCII)
CODE_RE = re.compile(r"[a-z0-9._:-]{1,64}", re.ASCII)
# void 主體：Key("void", "<種類>:<64 位十六進位>")
VOID_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,31}:[0-9a-f]{64}", re.ASCII)
# carry_over 是 git 提交雜湊字串（SHA-1 40 或 SHA-256 64 位十六進位）
GIT_HEX_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.ASCII)

# Seal scopes and algorithms
SCOPE_BATCH = "batch"
SCOPE_SNAPSHOT = "snapshot"
SCOPE_RELEASE = "release"
SCOPE_CARRY = "carry"
SCOPES = (SCOPE_BATCH, SCOPE_SNAPSHOT, SCOPE_RELEASE, SCOPE_CARRY)

ALG_ED25519 = "sshsig-ed25519"
ALG_RSA = "sshsig-rsa-sha2-512"

# Closed algorithm registry: codes 3 and 4 are reserved; 0 and 5..255 are unassigned.
# Any key length or seal algorithm outside this table is rejected.
REGISTRY = (
    (1, 32, 64, ALG_ED25519),
    (2, 535, 512, ALG_RSA),
)
OUTSIDE_KEY_LENS = (31, 33, 534, 536, 1344, 1847, 1984, 2487)
OUTSIDE_ALGS = (
    "ssh-mldsa44-ed25519",
    "ssh-ed448",
    "ssh-ed25519",
    "sshsig-ed448",
)


def registry_slot(key):
    """Return (code, sig_len, alg) if key matches the closed registry, else None."""
    key = bytes(key)
    for code, klen, slen, alg in REGISTRY:
        if len(key) != klen:
            continue
        if code == 1:
            return None if key == V.ZERO32 else (code, slen, alg)
        if _rsa_pk_ok(key):
            return (code, slen, alg)
        return None
    return None

RESERVED_ACTOR = "automation"
UNATTRIBUTED = "unattributed"
RSA_ALLOWED_ACTORS = ("owner", "maintainer", "release")


class EvidenceError(V.CretulaError):
    """本檔的編碼／驗證錯誤。"""


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_hash(v) -> bool:
    return isinstance(v, (bytes, bytearray)) and len(v) == 32


def _hash_ok(v) -> bool:
    """32 位元組且非零（8.1「雜湊不得為零」）。"""
    return _is_hash(v) and bytes(v) != V.ZERO32


def _record_name_ok(s, max_bytes: int) -> bool:
    """紀錄表名／id 規則（3.1）：1～上限位元組、不含 NUL。"""
    if not isinstance(s, str) or not s or "\x00" in s:
        return False
    n = len(s.encode("utf-8"))
    return 1 <= n <= max_bytes


def _chain_ok(s) -> bool:
    if not isinstance(s, str) or not s or "\x00" in s:
        return False
    return 1 <= len(s.encode("utf-8")) <= 128


def _to_ce_value(v) -> V.Value:
    """把 Python 原生值轉成 CE 值（只管型別，不管 8.1 的值域）。"""
    if v is None:
        return V.NULL
    if isinstance(v, bool):
        return V.Bool(v)
    if isinstance(v, int):
        return V.Int(v)
    if isinstance(v, (bytes, bytearray)):
        return V.Bytes(bytes(v))
    if isinstance(v, str):
        return V.Str(v)
    if isinstance(v, (list, tuple)):
        return V.List([_to_ce_value(x) for x in v])
    if isinstance(v, dict):
        return V.Map([(str(k), _to_ce_value(x)) for k, x in v.items()])
    raise EvidenceError("不支援的值型別：%r" % (type(v),))


def _body_scalar_ok(v) -> bool:
    if v is None or isinstance(v, bool):
        return True
    if isinstance(v, int):
        return V.I64_MIN <= v <= V.I64_MAX
    if isinstance(v, (bytes, bytearray)):
        return len(v) <= 64
    if isinstance(v, str):
        return CODE_RE.fullmatch(v) is not None
    return False


def _body_value_ok(v) -> bool:
    """8.1：null／bool／int／≤64 B bytes／代碼字串／這些的清單（≤256 項）。"""
    if isinstance(v, (list, tuple)):
        return len(v) <= 256 and all(_body_scalar_ok(x) for x in v)
    return _body_scalar_ok(v)


def normalize_body(entries) -> Tuple[Tuple[str, Any], ...]:
    """依欄名 UTF-8 位元組序排序並檢查嚴格遞增（一個值只有一種寫法）。"""
    entries = [(n, v) for n, v in entries]
    for n, _ in entries:
        if not isinstance(n, str):
            raise EvidenceError("body 欄名必須是字串：%r" % (n,))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    for i in range(1, len(entries)):
        if entries[i][0].encode("utf-8") <= entries[i - 1][0].encode("utf-8"):
            raise EvidenceError("body 欄名重複或未嚴格遞增：%r" % (entries[i][0],))
    return tuple(entries)


# ---------------------------------------------------------------------------
# 主體（Subject，8.1）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class VersionSubject:
    table: str
    id: str
    content_hash: bytes


@dataclass(frozen=True)
class KeySubject:
    ns: str
    key: str


@dataclass(frozen=True)
class ClaimSubject:
    claim_id: bytes


@dataclass(frozen=True)
class BatchSubject:
    batch_root: bytes


@dataclass(frozen=True)
class ChangeSubject:
    change_digest: bytes


def _subject_value(s) -> V.Value:
    if isinstance(s, VersionSubject):
        return V.List(
            [V.Str("version"), V.Str(s.table), V.Str(s.id), V.Bytes(bytes(s.content_hash))]
        )
    if isinstance(s, KeySubject):
        return V.List([V.Str("key"), V.Str(s.ns), V.Str(s.key)])
    if isinstance(s, ClaimSubject):
        return V.List([V.Str("claim"), V.Bytes(bytes(s.claim_id))])
    if isinstance(s, BatchSubject):
        return V.List([V.Str("batch"), V.Bytes(bytes(s.batch_root))])
    if isinstance(s, ChangeSubject):
        return V.List([V.Str("change"), V.Bytes(bytes(s.change_digest))])
    raise EvidenceError("不認識的 Subject：%r" % (s,))


def _subject_malformed(s) -> Optional[str]:
    if isinstance(s, VersionSubject):
        if not _record_name_ok(s.table, V.LIMIT_TABLE_NAME_BYTES):
            return "subject"
        if not _record_name_ok(s.id, V.LIMIT_ID_BYTES):
            return "subject"
        if not _is_hash(s.content_hash):
            return "subject"
        return None if _hash_ok(s.content_hash) else "zero_hash"
    if isinstance(s, KeySubject):
        if not isinstance(s.ns, str) or not KIND_RE.fullmatch(s.ns):
            return "subject_ns"
        if not isinstance(s.key, str) or not s.key or "\x00" in s.key:
            return "subject_key"
        if len(s.key.encode("utf-8")) > V.LIMIT_ID_BYTES:
            return "subject_key"
        return None
    if isinstance(s, ClaimSubject):
        if not _is_hash(s.claim_id):
            return "subject"
        return None if _hash_ok(s.claim_id) else "zero_hash"
    if isinstance(s, BatchSubject):
        if not _is_hash(s.batch_root):
            return "subject"
        return None if _hash_ok(s.batch_root) else "zero_hash"
    if isinstance(s, ChangeSubject):
        if not _is_hash(s.change_digest):
            return "subject"
        return None if _hash_ok(s.change_digest) else "zero_hash"
    return "subject"


# ---------------------------------------------------------------------------
# 證詞（8.1）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Claim:
    """七欄：kind、subject、actor、valid_ms、body、session、supersedes。"""

    kind: str
    subject: Any
    actor: str
    valid_ms: int
    body: Tuple[Tuple[str, Any], ...] = ()
    session: bytes = b""
    supersedes: Optional[bytes] = None

    def __post_init__(self):
        object.__setattr__(self, "body", tuple(tuple(e) for e in self.body))
        object.__setattr__(self, "session", bytes(self.session))
        if self.supersedes is not None:
            object.__setattr__(self, "supersedes", bytes(self.supersedes))


def _claim_value(c: Claim) -> V.Value:
    entries = []
    prev = None
    for name, val in c.body:
        if not isinstance(name, str):
            raise EvidenceError("body 欄名必須是字串")
        nb = name.encode("utf-8")
        if prev is not None and nb <= prev:
            raise EvidenceError("body 欄名未依位元組序嚴格遞增")
        prev = nb
        entries.append((name, _to_ce_value(val)))
    return V.List(
        [
            V.Str(c.kind),
            _subject_value(c.subject),
            V.Str(c.actor),
            V.Int(c.valid_ms),
            V.Map(entries),
            V.Bytes(c.session),
            V.NULL if c.supersedes is None else V.Bytes(c.supersedes),
        ]
    )


def claim_ce(c: Claim) -> bytes:
    return V.ce_encode(_claim_value(c))


def claim_id(c: Claim) -> bytes:
    return V.sha256(DOM_CLAIM + claim_ce(c))


# Legacy claim signing message (raw claim_id without domain prefix).
CLAIM_SIG_DOMAIN = b""


def claim_signing_message(claim_or_id) -> bytes:
    cid = claim_id(claim_or_id) if isinstance(claim_or_id, Claim) else bytes(claim_or_id)
    if len(cid) != 32:
        raise EvidenceError("claim_id 必須 32 位元組")
    return CLAIM_SIG_DOMAIN + cid


def _purge_targets_ok(targets) -> bool:
    if not isinstance(targets, (list, tuple)):
        return False
    if not (1 <= len(targets) <= 4096):
        return False
    prev = None
    for t in targets:
        if not isinstance(t, (list, tuple)) or len(t) != 3:
            return False
        table, rid, h = t
        if not _record_name_ok(table, V.LIMIT_TABLE_NAME_BYTES):
            return False
        if not _record_name_ok(rid, V.LIMIT_ID_BYTES):
            return False
        if not _hash_ok(h):
            return False
        key = (table.encode("utf-8"), rid.encode("utf-8"))
        if prev is not None and key <= prev:
            return False
        prev = key
    return True


def _claim_malformed(c: Claim) -> Optional[str]:
    if not isinstance(c.kind, str) or not KIND_RE.fullmatch(c.kind):
        return "kind"
    if (
        not isinstance(c.actor, str)
        or not CODE_RE.fullmatch(c.actor)
        or c.actor == UNATTRIBUTED
    ):
        return "actor"
    if not _is_int(c.valid_ms) or not (1 <= c.valid_ms <= V.I64_MAX):
        return "valid_ms"
    if not _is_hash(c.session):
        return "session"
    if bytes(c.session) == V.ZERO32:
        return "zero_hash"
    r = _subject_malformed(c.subject)
    if r is not None:
        return r
    if not isinstance(c.body, tuple):
        return "body"
    if len(c.body) > 32:
        return "body_count"
    prev = None
    for entry in c.body:
        if len(entry) != 2:
            return "body"
        name, val = entry
        if not isinstance(name, str) or not KIND_RE.fullmatch(name):
            return "body_field_name"
        nb = name.encode("utf-8")
        if prev is not None and nb <= prev:
            return "body_order"
        prev = nb
        # purge 的 targets 是 [[表, id, record_hash]…]，比一般 body 值域更特別；
        # 由下面的封閉形狀檢查（_purge_targets_ok）負責。
        if c.kind == "purge" and name == "targets":
            continue
        if not _body_value_ok(val):
            return "body_value"

    body = dict(c.body)

    # 封閉形狀（8.1）
    if c.kind == "retract":
        if not isinstance(c.subject, ClaimSubject):
            return "retract_shape"
        if c.supersedes is None or c.supersedes != bytes(c.subject.claim_id):
            return "retract_shape"
        if [n for n, _ in c.body] != ["reason"]:
            return "retract_shape"
        if not isinstance(body.get("reason"), str) or not CODE_RE.fullmatch(body["reason"]):
            return "retract_shape"
    elif c.kind == "purge":
        if c.actor != "owner" or not isinstance(c.subject, ChangeSubject):
            return "purge_shape"
        if [n for n, _ in c.body] != ["reason", "targets"]:
            return "purge_shape"
        if not isinstance(body.get("reason"), str) or not CODE_RE.fullmatch(body["reason"]):
            return "purge_shape"
        if not _purge_targets_ok(body.get("targets")):
            return "purge_shape"
    elif c.kind == "void":
        if c.actor != "owner" or not isinstance(c.subject, KeySubject):
            return "void_shape"
        if c.subject.ns != "void" or not VOID_KEY_RE.fullmatch(c.subject.key):
            return "void_shape"
    elif c.kind == "confirm":
        if "expires_ms" in body:
            v = body["expires_ms"]
            if not _is_int(v) or not (1 <= v <= V.I64_MAX):
                return "expires"

    if c.actor == RESERVED_ACTOR and c.kind not in ("confirm", "retract"):
        return "automation_kind"

    limit = LIMIT_PURGE if c.kind == "purge" else LIMIT_CLAIM
    if len(claim_ce(c)) > limit:
        return "limit"
    return None


def claim_malformed(c: Claim) -> Optional[str]:
    """回 None 或原因碼（8.1 的 `Claim::malformed`）。"""
    try:
        return _claim_malformed(c)
    except V.LimitError:
        return "limit"
    except (V.CretulaError, TypeError, ValueError):
        return "invalid"


def signed_claim_malformed(c: Claim, sig: Optional["SshSig"]) -> Optional[str]:
    """`SignedClaim::malformed`：證詞本身加上簽章範圍（RSA 只准三個角色）。"""
    r = claim_malformed(c)
    if r is not None:
        return r
    if sig is None:
        return None
    key = bytes(sig.key)
    ssig = bytes(sig.sig)
    if len(key) == 32:
        return None if len(ssig) == 64 else "invalid"
    if len(key) == 535:
        if not _rsa_pk_ok(key):
            return "invalid"
        if c.actor not in RSA_ALLOWED_ACTORS:
            return "malformed"
        return None if len(ssig) == 512 else "invalid"
    return "invalid"


# 8.1 的推導小工具
def retract_target(c: Claim):
    if c.kind != "retract" or not isinstance(c.subject, ClaimSubject):
        return None
    if c.supersedes is None or c.supersedes != bytes(c.subject.claim_id):
        return None
    return bytes(c.subject.claim_id)


def purge_targets(c: Claim):
    if c.kind != "purge":
        return None
    body = dict(c.body)
    targets = body.get("targets")
    if not _purge_targets_ok(targets):
        return None
    return [tuple(t) for t in targets]


def void_target(c: Claim):
    if c.kind != "void" or not isinstance(c.subject, KeySubject):
        return None
    if c.subject.ns != "void" or not VOID_KEY_RE.fullmatch(c.subject.key):
        return None
    kind, digest = c.subject.key.split(":")
    return (kind, bytes.fromhex(digest))


def confirm_expires_ms(c: Claim) -> Optional[int]:
    """回 None（無期限）或 expires_ms；形狀不對回 None 並由 malformed 擋。"""
    if c.kind != "confirm":
        return None
    v = dict(c.body).get("expires_ms")
    return v if _is_int(v) else None


def confirm_usable_at(c: Claim, t: int) -> bool:
    """`confirm_usable_at(t)` = 無期限或 t < expires_ms（8.1）。"""
    exp = confirm_expires_ms(c)
    return exp is None or t < exp


# ---------------------------------------------------------------------------
# 批次與納入證明（7.1）
# ---------------------------------------------------------------------------
def _check_hash32(h, what: str) -> bytes:
    h = bytes(h)
    if len(h) != 32:
        raise EvidenceError("%s 必須 32 位元組" % (what,))
    return h


def batch_item_leaf(table: str, rid: str, record_hash: bytes) -> bytes:
    """items 的葉：kind 0x00 ＋ CE([表, id, record_hash])。"""
    if not isinstance(table, str) or not isinstance(rid, str):
        raise EvidenceError("表名與 id 必須是字串")
    h = _check_hash32(record_hash, "record_hash")
    return V.sha256(
        DOM_BATCH + b"\x00" + V.ce_encode(V.List([V.Str(table), V.Str(rid), V.Bytes(h)]))
    )


def batch_claim_leaf(cid: bytes) -> bytes:
    """claims 的葉：kind 0x01 ＋ CE(Bytes(claim_id))。"""
    return V.sha256(DOM_BATCH + b"\x01" + V.ce_encode(V.Bytes(_check_hash32(cid, "claim_id"))))


def batch_session_leaf(session: bytes) -> bytes:
    """sessions 的葉：kind 0x02 ＋ CE(Bytes(session))。"""
    return V.sha256(
        DOM_BATCH + b"\x02" + V.ce_encode(V.Bytes(_check_hash32(session, "session")))
    )


def batch_root(items, claims, sessions) -> bytes:
    """三個清單依序接起來的 MerkleList 根（RFC 6962 切法）。"""
    leaves = [batch_item_leaf(*it) for it in items]
    leaves += [batch_claim_leaf(c) for c in claims]
    leaves += [batch_session_leaf(s) for s in sessions]
    return V.merkle_list(leaves)


def _mth(leaves, lo: int, hi: int) -> bytes:
    n = hi - lo
    if n == 0:
        return V.ZERO32
    if n == 1:
        return leaves[lo]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return V.sha256(V.DOM_MERKLE + _mth(leaves, lo, lo + k) + _mth(leaves, lo + k, hi))


def merkle_path(leaves, index: int) -> list:
    """RFC 6962 的 PATH：由葉往上的兄弟節點，第一個元素是最靠近葉的。"""
    leaves = list(leaves)
    if not (0 <= index < len(leaves)):
        raise EvidenceError("葉索引超出範圍")
    for lf in leaves:
        _check_hash32(lf, "Merkle 葉")
    path = []

    def rec(lo: int, hi: int) -> None:
        n = hi - lo
        if n <= 1:
            return
        k = 1
        while (k << 1) < n:
            k <<= 1
        if index < lo + k:
            rec(lo, lo + k)
            path.append(_mth(leaves, lo + k, hi))
        else:
            rec(lo + k, hi)
            path.append(_mth(leaves, lo, lo + k))

    rec(0, len(leaves))
    return path


def merkle_root_from_path(index: int, size: int, leaf: bytes, path) -> Optional[bytes]:
    """RFC 6962 §2.1.3 的路徑驗證；失敗回 None。"""
    if not _is_int(index) or not _is_int(size):
        return None
    if size <= 0 or not (0 <= index < size):
        return None
    if not _is_hash(leaf):
        return None
    fn = index
    sn = size - 1
    r = bytes(leaf)
    for p in path:
        if not _is_hash(p):
            return None
        if sn == 0:
            return None
        p = bytes(p)
        if (fn & 1) or fn == sn:
            r = V.sha256(V.DOM_MERKLE + p + r)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = V.sha256(V.DOM_MERKLE + r + p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_inclusion(leaf: bytes, index: int, size: int, path, root: bytes) -> bool:
    got = merkle_root_from_path(index, size, leaf, path)
    return got is not None and _is_hash(root) and got == bytes(root)


KIND_ITEM = "item"
KIND_CLAIM = "claim"
KIND_SESSION = "session"
KINDS = (KIND_ITEM, KIND_CLAIM, KIND_SESSION)


@dataclass(frozen=True)
class BatchProof:
    """`Batch::prove`／`BatchProof::verify`：帶 actor 與三個清單長度。

    三個清單長度由證明自己帶；驗證者若手上有批次紀錄，要用
    `expected_lengths` 再對一次（根本身沒有把段落邊界編進去）。
    """

    actor: str
    item_len: int
    claim_len: int
    session_len: int
    index: int
    kind: str
    leaf: Any
    path: Tuple[bytes, ...]

    @staticmethod
    def prove(items, claims, sessions, index: int, actor: str) -> "BatchProof":
        items = list(items)
        claims = list(claims)
        sessions = list(sessions)
        total = len(items) + len(claims) + len(sessions)
        if not _is_int(index) or not (0 <= index < total):
            raise EvidenceError("索引超出批次範圍")
        leaves = [batch_item_leaf(*it) for it in items]
        leaves += [batch_claim_leaf(c) for c in claims]
        leaves += [batch_session_leaf(s) for s in sessions]
        if index < len(items):
            kind = KIND_ITEM
            leaf = tuple(items[index])
        elif index < len(items) + len(claims):
            kind = KIND_CLAIM
            leaf = bytes(claims[index - len(items)])
        else:
            kind = KIND_SESSION
            leaf = bytes(sessions[index - len(items) - len(claims)])
        return BatchProof(
            actor=actor,
            item_len=len(items),
            claim_len=len(claims),
            session_len=len(sessions),
            index=index,
            kind=kind,
            leaf=leaf,
            path=tuple(merkle_path(leaves, index)),
        )

    def _leaf_hash(self) -> bytes:
        if self.kind == KIND_ITEM:
            if not isinstance(self.leaf, (tuple, list)) or len(self.leaf) != 3:
                raise EvidenceError("item 葉必須是 [表, id, record_hash]")
            table, rid, h = self.leaf
            if not isinstance(table, str) or not isinstance(rid, str):
                raise EvidenceError("item 葉的表名與 id 必須是字串")
            return batch_item_leaf(table, rid, h)
        if self.kind == KIND_CLAIM:
            return batch_claim_leaf(self.leaf)
        if self.kind == KIND_SESSION:
            return batch_session_leaf(self.leaf)
        raise EvidenceError("不認識的葉種類：%r" % (self.kind,))

    def verify(
        self,
        root: bytes,
        expected_actor: Optional[str] = None,
        expected_lengths: Optional[Sequence[int]] = None,
    ) -> bool:
        try:
            lens = (self.item_len, self.claim_len, self.session_len)
            if any(not _is_int(x) or x < 0 for x in lens):
                return False
            total = sum(lens)
            if not _is_int(self.index) or not (0 <= self.index < total):
                return False
            if self.index < self.item_len:
                expected = KIND_ITEM
            elif self.index < self.item_len + self.claim_len:
                expected = KIND_CLAIM
            else:
                expected = KIND_SESSION
            if self.kind != expected:
                return False
            if expected_actor is not None and self.actor != expected_actor:
                return False
            if expected_lengths is not None and tuple(expected_lengths) != lens:
                return False
            if len(self.path) > 64:
                return False
            leaf = self._leaf_hash()
            got = merkle_root_from_path(self.index, total, leaf, self.path)
            return got is not None and _is_hash(root) and got == bytes(root)
        except (V.CretulaError, TypeError, ValueError, AttributeError):
            return False

    # -- CE 編碼（方便存檔與測試） -------------------------------------
    def _value(self) -> V.Value:
        if self.kind == KIND_ITEM:
            leaf = V.List(
                [V.Str(self.leaf[0]), V.Str(self.leaf[1]), V.Bytes(bytes(self.leaf[2]))]
            )
        else:
            leaf = V.Bytes(bytes(self.leaf))
        return V.Map(
            [
                ("actor", V.Str(self.actor)),
                ("items", V.Int(self.item_len)),
                ("claims", V.Int(self.claim_len)),
                ("sessions", V.Int(self.session_len)),
                ("index", V.Int(self.index)),
                ("kind", V.Str(self.kind)),
                ("leaf", leaf),
                ("path", V.List([V.Bytes(bytes(p)) for p in self.path])),
            ]
        )

    def encode(self) -> bytes:
        return V.ce_encode(self._value())

    @staticmethod
    def decode(data: bytes) -> "BatchProof":
        val, end = V.ce_decode(data)
        if end != len(data):
            raise EvidenceError("BatchProof 尾端有多餘位元組")
        if not isinstance(val, V.Map):
            raise EvidenceError("BatchProof 必須是對照表")
        names = [k for k, _ in val.entries]
        if names != ["actor", "items", "claims", "sessions", "index", "kind", "leaf", "path"]:
            raise EvidenceError("BatchProof 欄位不符")
        d = dict(val.entries)
        if not isinstance(d["actor"], V.Str):
            raise EvidenceError("actor 必須是字串")
        ints = {}
        for name in ("items", "claims", "sessions", "index"):
            if not isinstance(d[name], V.Int):
                raise EvidenceError("%s 必須是 Int" % (name,))
            ints[name] = d[name].value
        if not isinstance(d["kind"], V.Str):
            raise EvidenceError("kind 必須是字串")
        if not isinstance(d["path"], V.List):
            raise EvidenceError("path 必須是清單")
        path = []
        for p in d["path"].items:
            if not isinstance(p, V.Bytes) or len(p.data) != 32:
                raise EvidenceError("path 元素必須是 32 位元組")
            path.append(p.data)
        kind = d["kind"].text
        if kind == KIND_ITEM:
            lf = d["leaf"]
            if (
                not isinstance(lf, V.List)
                or len(lf.items) != 3
                or not isinstance(lf.items[0], V.Str)
                or not isinstance(lf.items[1], V.Str)
                or not isinstance(lf.items[2], V.Bytes)
            ):
                raise EvidenceError("item 葉形狀不符")
            leaf = (lf.items[0].text, lf.items[1].text, lf.items[2].data)
        elif kind in (KIND_CLAIM, KIND_SESSION):
            lf = d["leaf"]
            if not isinstance(lf, V.Bytes) or len(lf.data) != 32:
                raise EvidenceError("葉必須是 32 位元組")
            leaf = lf.data
        else:
            raise EvidenceError("不認識的葉種類")
        return BatchProof(
            actor=d["actor"].text,
            item_len=ints["items"],
            claim_len=ints["claims"],
            session_len=ints["sessions"],
            index=ints["index"],
            kind=kind,
            leaf=leaf,
            path=tuple(path),
        )


# ---------------------------------------------------------------------------
# 封印（7.1、7.4；3.3 的 state_hash）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SealState:
    db_root: bytes
    level_roots: Tuple[Tuple[int, bytes], ...] = ()


@dataclass(frozen=True)
class Seal:
    scope: str
    root: bytes
    chain: str
    seq: int
    actor: str
    time_ms: int
    alg: str
    public_key: bytes
    signature: bytes
    state: Optional[SealState] = None
    prev: Optional[bytes] = None

    def __post_init__(self):
        object.__setattr__(self, "root", bytes(self.root))
        object.__setattr__(self, "public_key", bytes(self.public_key))
        object.__setattr__(self, "signature", bytes(self.signature))
        if self.prev is not None:
            object.__setattr__(self, "prev", bytes(self.prev))
        if self.state is not None:
            object.__setattr__(
                self,
                "state",
                SealState(
                    bytes(self.state.db_root),
                    tuple((int(l), bytes(r)) for l, r in self.state.level_roots),
                ),
            )


def state_hash(state: SealState) -> bytes:
    """3.3：SHA256("cretula/v1/state\\0" || db_root || LEB128(l) || l×(level u8 || root))。"""
    db = bytes(state.db_root)
    if len(db) != 32:
        raise EvidenceError("db_root 必須 32 位元組")
    lr = tuple((int(l), bytes(r)) for l, r in state.level_roots)
    out = bytearray(DOM_STATE)
    out += db
    out += V.leb128(len(lr))
    prev = -1
    for lvl, root in lr:
        if not (0 <= lvl <= 255) or lvl <= prev:
            raise EvidenceError("level_roots 必須依級別嚴格遞增且介於 0..255")
        if len(root) != 32:
            raise EvidenceError("級別根必須 32 位元組")
        prev = lvl
        out.append(lvl)
        out += root
    return V.sha256(bytes(out))


def _state_value(state: Optional[SealState]) -> V.Value:
    if state is None:
        return V.NULL
    lr = [
        V.List([V.Int(int(l)), V.Bytes(bytes(r))])
        for l, r in state.level_roots
    ]
    return V.Map([("db_root", V.Bytes(bytes(state.db_root))), ("level_roots", V.List(lr))])


def _seal_value(s: Seal, include_signature: bool = True) -> V.Value:
    entries = [
        ("scope", V.Str(s.scope)),
        ("root", V.Bytes(bytes(s.root))),
        ("state", _state_value(s.state)),
        ("chain", V.Str(s.chain)),
        ("prev", V.NULL if s.prev is None else V.Bytes(bytes(s.prev))),
        ("seq", V.Int(s.seq)),
        ("actor", V.Str(s.actor)),
        ("time_ms", V.Int(s.time_ms)),
        ("alg", V.Str(s.alg)),
        ("public_key", V.Bytes(bytes(s.public_key))),
    ]
    if include_signature:
        entries.append(("signature", V.Bytes(bytes(s.signature))))
    return V.Map(entries)


def seal_ce(s: Seal, include_signature: bool = True) -> bytes:
    return V.ce_encode(_seal_value(s, include_signature))


def seal_id(s: Seal) -> bytes:
    return V.sha256(DOM_SEAL + seal_ce(s, True))


def seal_signing_message(s: Seal) -> bytes:
    """7.1：`"cretula/v1/seal\\0" || CE(封印去掉 signature 欄)`。"""
    return DOM_SEAL + seal_ce(s, False)


def _rsa_pk_ok(pk: bytes) -> bool:
    """535 B：固定 23 B 前綴、模數 512 B（4096 位）且為奇數。"""
    pk = bytes(pk)
    if len(pk) != 535:
        return False
    if pk[:11] != b"\x00\x00\x00\x07ssh-rsa":
        return False
    e_len = int.from_bytes(pk[11:15], "big")
    m_len = int.from_bytes(pk[19:23], "big")
    if e_len != 4 or m_len != 512:
        return False
    n = pk[23:]
    return len(n) == 512 and (n[-1] & 1) == 1 and (n[0] & 0x80) != 0


def _pk_kind(pk) -> Optional[str]:
    pk = bytes(pk)
    if len(pk) == 32:
        return "ed25519" if pk != V.ZERO32 else None
    if len(pk) == 535 and _rsa_pk_ok(pk):
        return "rsa"
    return None


def _seal_check(s: Seal) -> Optional[str]:
    try:
        ce = seal_ce(s, True)
    except (V.CretulaError, TypeError, ValueError):
        return "invalid"
    if len(ce) > LIMIT_SEAL:
        return "limit"
    if s.scope not in SCOPES:
        return "bad-scope"
    if not _is_int(s.seq) or not (0 <= s.seq <= V.I64_MAX):
        return "invalid"
    if not _is_hash(s.root):
        return "invalid"
    if bytes(s.root) == V.ZERO32:
        return "invalid"
    if s.scope == SCOPE_SNAPSHOT:
        if s.state is None:
            return "bad-scope"
        try:
            if state_hash(s.state) != bytes(s.root):
                return "bad-scope"
        except V.CretulaError:
            return "bad-scope"
    elif s.state is not None:
        return "bad-scope"
    if not _chain_ok(s.chain):
        return "invalid"
    if s.seq == 0:
        if s.prev is not None:
            return "invalid"
    else:
        if not _hash_ok(s.prev):
            return "invalid"
    if (
        not isinstance(s.actor, str)
        or not CODE_RE.fullmatch(s.actor)
        or s.actor == UNATTRIBUTED
    ):
        return "invalid"
    if not _is_int(s.time_ms) or not (V.I64_MIN <= s.time_ms <= V.I64_MAX):
        return "invalid"
    kind = _pk_kind(s.public_key)
    if kind is None:
        return "invalid"
    if s.alg != (ALG_ED25519 if kind == "ed25519" else ALG_RSA):
        return "invalid"
    if len(bytes(s.signature)) != (64 if kind == "ed25519" else 512):
        return "invalid"
    return None


def seal_check(s: Seal) -> Optional[str]:
    """`Seal::check`：回 None 或 bad-scope／invalid／limit。"""
    return _seal_check(s)


def verify_seal_signature(s: Seal) -> bool:
    if _pk_kind(s.public_key) != "ed25519" or len(bytes(s.signature)) != 64:
        return False
    try:
        msg = seal_signing_message(s)
    except V.CretulaError:
        return False
    return ed25519_ref.verify(bytes(s.public_key), msg, bytes(s.signature))


# ---------------------------------------------------------------------------
# 信任錨（7.4）
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Revocation:
    key: bytes
    kind: str  # "retired" | "compromised"
    from_seq: Optional[int] = None

    def __post_init__(self):
        object.__setattr__(self, "key", bytes(self.key))


@dataclass(frozen=True)
class SshSig:
    key: bytes
    sig: bytes

    def __post_init__(self):
        object.__setattr__(self, "key", bytes(self.key))
        object.__setattr__(self, "sig", bytes(self.sig))


@dataclass(frozen=True)
class Anchor:
    seq: int
    prev: Optional[bytes]
    owner_keys: Tuple[bytes, ...] = ()
    maintainer_keys: Tuple[bytes, ...] = ()
    release_keys: Tuple[bytes, ...] = ()
    revoked: Tuple[Revocation, ...] = ()
    carry_over: Optional[str] = None
    sigs: Tuple[SshSig, ...] = ()

    def __post_init__(self):
        if self.prev is not None:
            object.__setattr__(self, "prev", bytes(self.prev))
        object.__setattr__(self, "owner_keys", tuple(bytes(k) for k in self.owner_keys))
        object.__setattr__(
            self, "maintainer_keys", tuple(bytes(k) for k in self.maintainer_keys)
        )
        object.__setattr__(self, "release_keys", tuple(bytes(k) for k in self.release_keys))
        object.__setattr__(self, "revoked", tuple(self.revoked))
        object.__setattr__(self, "sigs", tuple(self.sigs))


def _anchor_value(a: Anchor) -> V.Value:
    revoked = []
    for r in a.revoked:
        revoked.append(
            V.Map(
                [
                    ("key", V.Bytes(bytes(r.key))),
                    ("kind", V.Str(r.kind)),
                    ("from_seq", V.NULL if r.from_seq is None else V.Int(r.from_seq)),
                ]
            )
        )
    sigs = [V.Map([("key", V.Bytes(bytes(s.key))), ("sig", V.Bytes(bytes(s.sig)))]) for s in a.sigs]
    return V.Map(
        [
            ("seq", V.Int(a.seq)),
            ("prev", V.NULL if a.prev is None else V.Bytes(bytes(a.prev))),
            ("owner_keys", V.List([V.Bytes(k) for k in a.owner_keys])),
            ("maintainer_keys", V.List([V.Bytes(k) for k in a.maintainer_keys])),
            ("release_keys", V.List([V.Bytes(k) for k in a.release_keys])),
            ("revoked", V.List(revoked)),
            ("carry_over", V.NULL if a.carry_over is None else V.Str(a.carry_over)),
            ("sigs", V.List(sigs)),
        ]
    )


def anchor_ce(a: Anchor) -> bytes:
    return V.ce_encode(_anchor_value(a))


def anchor_id(a: Anchor) -> bytes:
    return V.sha256(DOM_ANCHOR + anchor_ce(a))


def _anchor_check(a: Anchor) -> Optional[str]:
    try:
        ce = anchor_ce(a)
    except (V.CretulaError, TypeError, ValueError):
        return "invalid"
    if len(ce) > LIMIT_ANCHOR:
        return "limit"
    if not _is_int(a.seq) or not (0 <= a.seq <= V.I64_MAX):
        return "invalid"
    if a.seq == 0:
        if a.prev is not None:
            return "invalid"
    elif not _hash_ok(a.prev):
        return "invalid"
    for group in (a.owner_keys, a.maintainer_keys, a.release_keys):
        for k in group:
            if _pk_kind(k) is None:
                return "invalid"
    if len(a.owner_keys) == 0:
        return "invalid"
    for r in a.revoked:
        if _pk_kind(r.key) is None:
            return "invalid"
        if r.kind == "retired":
            if r.from_seq is not None:
                return "invalid"
        elif r.kind == "compromised":
            if not _is_int(r.from_seq) or r.from_seq < 0:
                return "invalid"
        else:
            return "invalid"
    if a.carry_over is not None:
        if not isinstance(a.carry_over, str) or not GIT_HEX_RE.fullmatch(a.carry_over):
            return "invalid"
    for sg in a.sigs:
        kind = _pk_kind(sg.key)
        if kind is None:
            return "invalid"
        if len(sg.sig) != (64 if kind == "ed25519" else 512):
            return "invalid"
    return None


def anchor_check(a: Anchor) -> Optional[str]:
    return _anchor_check(a)


# ---------------------------------------------------------------------------
# Additional signing payloads (grant / suspend / freeze; legacy reference layout)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Grant:
    actor: str
    kind: str
    issued_ms: int
    expires_ms: Optional[int] = None


@dataclass(frozen=True)
class SuspendNotice:
    session: bytes
    by: str
    reason: str

    def __post_init__(self):
        object.__setattr__(self, "session", bytes(self.session))


@dataclass(frozen=True)
class FreezeNotice:
    chain: str
    root: bytes
    seq: int
    time_ms: int
    actor: str

    def __post_init__(self):
        object.__setattr__(self, "root", bytes(self.root))


def grant_signing_message(g: Grant) -> bytes:
    return DOM_GRANT + V.ce_encode(
        V.Map(
            [
                ("actor", V.Str(g.actor)),
                ("kind", V.Str(g.kind)),
                ("issued_ms", V.Int(g.issued_ms)),
                (
                    "expires_ms",
                    V.NULL if g.expires_ms is None else V.Int(g.expires_ms),
                ),
            ]
        )
    )


def suspend_signing_message(s: SuspendNotice) -> bytes:
    return DOM_SUSPEND + V.ce_encode(
        V.Map(
            [
                ("session", V.Bytes(bytes(s.session))),
                ("by", V.Str(s.by)),
                ("reason", V.Str(s.reason)),
            ]
        )
    )


def freeze_signing_message(f: FreezeNotice) -> bytes:
    return DOM_FREEZE + V.ce_encode(
        V.Map(
            [
                ("chain", V.Str(f.chain)),
                ("root", V.Bytes(bytes(f.root))),
                ("seq", V.Int(f.seq)),
                ("time_ms", V.Int(f.time_ms)),
                ("actor", V.Str(f.actor)),
            ]
        )
    )


def _verify_message(message: bytes, public_key, signature) -> bool:
    pk = bytes(public_key)
    sig = bytes(signature)
    if len(pk) == 32:
        if len(sig) != 64:
            return False
        return ed25519_ref.verify(pk, message, sig)
    # 7.1 實作備註：RSA 驗章尚未實作，回 Invalid（此處 False）。
    return False


def verify_claim_signature(c: Claim, public_key, signature) -> bool:
    try:
        return _verify_message(claim_signing_message(c), public_key, signature)
    except (V.CretulaError, TypeError, ValueError):
        return False


def verify_grant_signature(g: Grant, public_key, signature) -> bool:
    return _verify_message(grant_signing_message(g), public_key, signature)


def verify_suspend_signature(s: SuspendNotice, public_key, signature) -> bool:
    return _verify_message(suspend_signing_message(s), public_key, signature)


def verify_freeze_signature(f: FreezeNotice, public_key, signature) -> bool:
    return _verify_message(freeze_signing_message(f), public_key, signature)
