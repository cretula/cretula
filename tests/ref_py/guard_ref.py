"""guard_ref.py -- Independent Python reference for guard overlay, impact counting, detectors, and confirmation rules.

Standard library only; imports cretula_ref for hashing.
Scope:
  1. Operation overlay: apply proposal ops (insert / patch / replace / delete) onto a base state.
  2. Impact counting: removed / changed / inserted (each record counted once); the
     commit's own session header (_sessions, id = session hex) is excluded.
  3. Severity and reason codes: reason-code grammar, detectors A1-A15,
     Verdict = Allow | NeedsConfirmation | Reject, revert downgrades, and grant coverage.
  4. Confirmation claim validity: matching change_digest, per-reason coverage in
     reasons_acked, max_severity, impact_bounds_seen (unlisted groups default to 0),
     and strict expiry check t < expires_ms.

Pure reference logic: performs no I/O, installation, or network calls.
"""

from __future__ import annotations

import hashlib
import json

from names import DOM_CHANGE_DIGEST
from cretula_ref import (
    Bool,
    Bytes,
    Field,
    Int,
    List,
    Map,
    NULL,
    Num,
    Record,
    Ref,
    Str,
    Value,
    ce_encode,
    content_hash,
    leb128,
    record_hash,
    sha256,
)

# ---------------------------------------------------------------------------
# 基本常數
# ---------------------------------------------------------------------------

SEV_LOW = "low"
SEV_HIGH = "high"
SEV_CRITICAL = "critical"
SEV_REJECT = "reject"          # Verdict outcome, not a severity level
SEVERITIES = (SEV_LOW, SEV_HIGH, SEV_CRITICAL, SEV_REJECT)
_SEV_RANK = {SEV_LOW: 0, SEV_HIGH: 1, SEV_CRITICAL: 2, SEV_REJECT: 3}

SESSIONS_TABLE = "_sessions"
CANARY_TABLE = "_canary"
RULE_TABLES = ("_guard", "_policy", "_schema", "_actors")
REVERT_SUSPEND_TABLES = ("_reverts", "_suspends")

# Detectors covered by a valid grant within limits; quality detectors (A3/A4/A8/A11), A9, and A10 are not grant-covered.
GRANT_COVERED_DETECTORS = frozenset(
    ("A1", "A2", "A5", "A6", "A7", "A12", "A13", "A14", "A15")
)

# Reference change_digest encoding using names.DOM_CHANGE_DIGEST and CE.

# Deterministic nonce domain for reference tests only.
DOM_REF_NONCE = b"guard-ref/nonce\0"


class GuardError(ValueError):
    """Operation, verdict, or input validation error."""


def severity_rank(sev: str) -> int:
    if sev not in _SEV_RANK:
        raise GuardError("不認識的嚴重度：%r" % (sev,))
    return _SEV_RANK[sev]


# ---------------------------------------------------------------------------
# Reason code grammar: 1..32 UTF-8 bytes matching ^[a-z]+(-[a-z]+)*$
# (lowercase ASCII segments separated by single hyphens; checked manually).
# ---------------------------------------------------------------------------
def is_reason_code(s) -> bool:
    if not isinstance(s, str):
        return False
    b = s.encode("utf-8", errors="surrogatepass")
    if not (1 <= len(b) <= 32):
        return False
    # 只准 ASCII a-z 與 -
    prev_hyphen = True  # 開頭視同剛接過 -，第一個字元必须是 a-z
    for ch in s:
        if "a" <= ch <= "z":
            prev_hyphen = False
        elif ch == "-":
            if prev_hyphen:
                return False
            prev_hyphen = True
        else:
            return False
    return not prev_hyphen


def check_reason_code(s) -> str:
    if not is_reason_code(s):
        raise GuardError("不是理由代碼：%r" % (s,))
    return s


# ---------------------------------------------------------------------------
# 1. 操作疊層（11A.2：提案是明確的操作清單；缺席不等於刪除）
# ---------------------------------------------------------------------------
class Insert:
    __slots__ = ("record",)

    def __init__(self, record: Record):
        self.record = record

    @property
    def key(self):
        return (self.record.table, self.record.id)


class Patch:
    __slots__ = ("table", "id", "set", "unset")

    def __init__(self, table: str, rid: str, set=None, unset=None):
        self.table = table
        self.id = rid
        self.set = list(set or [])      # [(path, Value)]
        self.unset = list(unset or [])  # [path]

    @property
    def key(self):
        return (self.table, self.id)


class Replace:
    __slots__ = ("table", "id", "record", "why")

    def __init__(self, table: str, rid: str, record: Record, why: str):
        self.table = table
        self.id = rid
        self.record = record
        self.why = why

    @property
    def key(self):
        return (self.table, self.id)


class Delete:
    __slots__ = ("table", "id", "reason")

    def __init__(self, table: str, rid: str, reason: str):
        self.table = table
        self.id = rid
        self.reason = reason

    @property
    def key(self):
        return (self.table, self.id)


def deterministic_nonce(table: str, rid: str, path: str, seq: int) -> bytes:
    """參考實作用的確定性 nonce。

    僅供測試與向量重現使用；正式路徑應使用外部密碼學亂數。
    """
    return sha256(
        DOM_REF_NONCE
        + table.encode("utf-8") + b"\0"
        + rid.encode("utf-8") + b"\0"
        + path.encode("utf-8") + b"\0"
        + leb128(seq)
    )[:16]


def _parse_path(path: str):
    # Dot-separated map traversal only (list element paths are not supported here).
    if not isinstance(path, str) or not path:
        raise GuardError("路徑必須是非空字串")
    parts = path.split(".")
    if any(p == "" for p in parts):
        raise GuardError("路徑有空段：%r" % (path,))
    return parts


def _map_set(entries, key: str, value: Value):
    out = []
    found = False
    for k, v in entries:
        if k == key:
            out.append((k, value))
            found = True
        else:
            out.append((k, v))
    if not found:
        out.append((key, value))
    return out


def _map_unset(entries, key: str):
    out = [(k, v) for k, v in entries if k != key]
    if len(out) == len(entries):
        raise GuardError("unset 的路徑不存在：%r" % (key,))
    return out


def _set_path(fields, parts, value: Value, nonce: bytes):
    """回新的 fields 清單。值相同時不換 nonce（寫入前後相同不算寫入，11A.8）。"""
    name = parts[0]
    idx = _field_index_like(fields, name)
    if len(parts) == 1:
        if idx is not None and fields[idx].value == value:
            return list(fields)  # 同值回寫：不動
        nf = Field(name, nonce, value)
        if idx is None:
            return list(fields) + [nf]
        out = list(fields)
        out[idx] = nf
        return out
    if idx is None:
        raise GuardError("set 路徑的頂層欄位不存在：%r" % (name,))
    old = fields[idx]
    new_val = _set_in_value(old.value, parts[1:], value)
    if new_val == old.value:
        return list(fields)
    out = list(fields)
    out[idx] = Field(name, nonce, new_val)
    return out


def _field_index_like(fields, name):
    for i, f in enumerate(fields):
        if f.name == name:
            return i
    return None


def _set_in_value(v: Value, parts, value: Value) -> Value:
    if not isinstance(v, Map):
        raise GuardError("路徑中間不是對照表，不能往下走")
    key = parts[0]
    entries = v.entries
    if len(parts) == 1:
        return Map(_map_set(entries, key, value))
    sub = None
    for k, sv in entries:
        if k == key:
            sub = sv
            break
    if sub is None:
        raise GuardError("set 路徑的中間鍵不存在：%r" % (key,))
    new_sub = _set_in_value(sub, parts[1:], value)
    return Map(_map_set(entries, key, new_sub))


def _unset_path(fields, parts):
    name = parts[0]
    idx = _field_index_like(fields, name)
    if idx is None:
        raise GuardError("unset 的路徑不存在：%r" % (name,))
    if len(parts) == 1:
        return [f for i, f in enumerate(fields) if i != idx]
    old = fields[idx]
    new_val = _unset_in_value(old.value, parts[1:])
    out = list(fields)
    out[idx] = Field(old.name, old.nonce, new_val)
    return out


def _unset_in_value(v: Value, parts) -> Value:
    if not isinstance(v, Map):
        raise GuardError("路徑中間不是對照表，不能往下走")
    key = parts[0]
    if len(parts) == 1:
        return Map(_map_unset(v.entries, key))
    sub = None
    for k, sv in v.entries:
        if k == key:
            sub = sv
            break
    if sub is None:
        raise GuardError("unset 路徑的中間鍵不存在：%r" % (key,))
    return Map(_map_set(v.entries, key, _unset_in_value(sub, parts[1:])))


def apply_ops(base: dict, ops, nonce_fn=None) -> dict:
    """把操作依序疊到 base（{(table, id): Record}）上，回新狀態；base 不被改動。

    Semantics:
      * Insert: target must not exist.
      * Patch: target must exist; set runs before unset; intermediate segments must be Maps.
      * Replace: target must exist; why must be non-empty.
      * Delete: target must exist; reason must match reason-code grammar.
      * Absence is not deletion: only Delete removes a record.
    """
    if nonce_fn is None:
        nonce_fn = deterministic_nonce
    state = dict(base)
    seq = 0
    for op in ops:
        if isinstance(op, Insert):
            key = op.key
            if key in state:
                raise GuardError("insert 的目標已存在：%r" % (key,))
            state[key] = op.record
        elif isinstance(op, Patch):
            key = op.key
            if key not in state:
                raise GuardError("patch 的目標不存在：%r" % (key,))
            rec = state[key]
            fields = list(rec.fields)
            for path, value in op.set:
                parts = _parse_path(path)
                nonce = nonce_fn(rec.table, rec.id, path, seq)
                seq += 1
                fields = _set_path(fields, parts, value, nonce)
            for path in op.unset:
                parts = _parse_path(path)
                fields = _unset_path(fields, parts)
            state[key] = Record(rec.table, rec.id, fields)
        elif isinstance(op, Replace):
            key = op.key
            if key not in state:
                raise GuardError("replace 的目標不存在：%r" % (key,))
            if not isinstance(op.why, str) or not op.why:
                raise GuardError("replace 必須附原因（why）")
            if (op.record.table, op.record.id) != key:
                raise GuardError("replace 的紀錄表／id 與目標不符")
            state[key] = op.record
        elif isinstance(op, Delete):
            key = op.key
            check_reason_code(op.reason)
            if key not in state:
                raise GuardError("delete 的目標不存在：%r" % (key,))
            del state[key]
        else:
            raise GuardError("不認識的操作：%r" % (op,))
    return state


# ---------------------------------------------------------------------------
# 2. 影響計數（11A.4）
# ---------------------------------------------------------------------------
def change_digest(entries) -> bytes:
    """每條 (表, id, 改前 record_hash 或「無」, 改後 record_hash 或「無」)，
    依 (表, id) 位元組序排序後雜湊。不含確認證詞本身。

    使用網域 DOM_CHANGE_DIGEST 與 CE 編碼。
    """
    items = []
    for table, rid, before, after in entries:
        if before is not None and len(before) != 32:
            raise GuardError("改前雜湊必須 32 位元組")
        if after is not None and len(after) != 32:
            raise GuardError("改後雜湊必須 32 位元組")
        items.append((table.encode("utf-8"), rid.encode("utf-8"), before, after))
    items.sort(key=lambda x: (x[0], x[1]))
    rows = []
    for tb, ib, before, after in items:
        rows.append(List([
            Str(tb.decode("utf-8")),
            Str(ib.decode("utf-8")),
            Bytes(before) if before is not None else NULL,
            Bytes(after) if after is not None else NULL,
        ]))
    return sha256(DOM_CHANGE_DIGEST + ce_encode(List(rows)))


def _default_is_content(name: str) -> bool:
    # 只改 meta 欄位不算內容變更——預設把頂層欄位名
    # 恰好是 "meta" 的排除；哪些欄位算 meta 屬政策，可由 is_content 覆寫。
    return name != "meta"


def _level_getter(levels):
    if levels is None:
        return lambda key: 0
    if callable(levels):
        return levels
    return lambda key: levels.get(key, 0)


class ImpactReport:
    """影響計數與信任損失。每筆紀錄只落在 inserted / removed / changed 之一。"""

    def __init__(self):
        self.inserted = []          # [(table, id)]，依位元組序
        self.removed = []
        self.changed = []
        self.groups = {}            # group -> {before, after, inserted, removed, changed}
        self.loss_weight = 0
        self.records_dropped = []   # [(from, to, count)]
        self.audits_invalidated = 0
        self.export_delta_bytes = 0
        self.change_digest = None   # bytes
        self.score_tenths = 0       # A1 加權分數 ×10（整數，避免浮點誤差）
        self.after = None           # 疊層後狀態（方便偵測器；不進向量）

    @property
    def score(self) -> float:
        return self.score_tenths / 10.0

    def counts(self):
        return {
            "inserted": len(self.inserted),
            "removed": len(self.removed),
            "changed": len(self.changed),
        }


LEVEL_WEIGHTS = {0: 1, 1: 2, 2: 4, 3: 8, 4: 16}  # D0=1 … D4=16（11A.5 A1）


def analyze(base: dict, ops, session_hex=None, *, nonce_fn=None, group_of=None,
            level_before=None, level_after=None, is_content=None, audits=None,
            export_delta_bytes=0) -> ImpactReport:
    """疊層後計數。

    * session_hex: 64-char lowercase hex id of the commit's session; its own
      header (_sessions, session_hex) is excluded from impact counts. Other
      _sessions records are counted normally.
    * group_of: Record -> group key string (defaults to table name). Changed
      records count in their pre-change group; inserted records count in their new group.
    * level_before / level_after：{(table,id): 0..4} 或 callable；預設 D0。
      級別由規則評估器推導（外部），這裡當輸入。
    * is_content：content_hash 的欄位篩選（預設排除 "meta"）。
    * audits：{(table,id): 綁在舊內容的審查數}；內容雜湊改了的紀錄其審查作廢。
    """
    if session_hex is not None:
        if (not isinstance(session_hex, str) or len(session_hex) != 64
                or any(c not in "0123456789abcdef" for c in session_hex)):
            raise GuardError("session_hex 必須是 64 位小寫十六進位")
    after = apply_ops(base, ops, nonce_fn=nonce_fn)
    if group_of is None:
        group_of = lambda rec: rec.table
    if is_content is None:
        is_content = _default_is_content
    lb = _level_getter(level_before)
    la = _level_getter(level_after)
    audits = audits or {}

    skip = (SESSIONS_TABLE, session_hex) if session_hex else None

    rep = ImpactReport()
    rep.after = after
    rep.export_delta_bytes = export_delta_bytes

    keys = set(base) | set(after)
    entries = []
    dropped = {}
    for key in sorted(keys, key=lambda k: (k[0].encode("utf-8"), k[1].encode("utf-8"))):
        if key == skip:
            continue
        b = base.get(key)
        a = after.get(key)
        if b is None and a is None:
            continue
        if b is None:
            rep.inserted.append(key)
            entries.append((key[0], key[1], None, record_hash(a)))
            rep.score_tenths += LEVEL_WEIGHTS.get(la(key), 1) * 2
            g = group_of(a)
            _group_add(rep.groups, g, "inserted")
        elif a is None:
            rep.removed.append(key)
            entries.append((key[0], key[1], record_hash(b), None))
            rep.score_tenths += LEVEL_WEIGHTS.get(lb(key), 1) * 30
            g = group_of(b)
            _group_add(rep.groups, g, "removed")
        else:
            hb, ha = record_hash(b), record_hash(a)
            if hb == ha:
                continue  # 沒變不計
            rep.changed.append(key)
            entries.append((key[0], key[1], hb, ha))
            # Weight modifications using the pre-change level.
            rep.score_tenths += LEVEL_WEIGHTS.get(lb(key), 1) * 10
            g = group_of(b)
            _group_add(rep.groups, g, "changed")
            cb = content_hash(b, is_content)
            ca = content_hash(a, is_content)
            if cb != ca:
                old, new = lb(key), la(key)
                if old > new:
                    dropped[(old, new)] = dropped.get((old, new), 0) + 1
                    rep.loss_weight += old - new
                rep.audits_invalidated += audits.get(key, 0)

    # 各組 before / after 大小（同样排除本提交自己的標頭）
    for key, rec in base.items():
        if key == skip:
            continue
        _group_size(rep.groups, group_of(rec), "before")
    for key, rec in after.items():
        if key == skip:
            continue
        _group_size(rep.groups, group_of(rec), "after")

    rep.records_dropped = [(f, t, n) for (f, t), n in sorted(dropped.items())]
    rep.change_digest = change_digest(entries)
    return rep


def _group_add(groups, g, bucket):
    d = groups.setdefault(g, {"before": 0, "after": 0, "inserted": 0, "removed": 0, "changed": 0})
    d[bucket] += 1


def _group_size(groups, g, which):
    d = groups.setdefault(g, {"before": 0, "after": 0, "inserted": 0, "removed": 0, "changed": 0})
    d[which] += 1


def impact_numbers(rep: ImpactReport) -> dict:
    """確認證詞 impact_bounds_seen 對照用的影響數字（11A.3 / 11A.6）。"""
    return {
        "groups": {
            g: {"inserted": d["inserted"], "removed": d["removed"], "changed": d["changed"]}
            for g, d in sorted(rep.groups.items())
        },
        "loss_weight": rep.loss_weight,
        "records_dropped": sum(n for _, _, n in rep.records_dropped),
        "audits_invalidated": rep.audits_invalidated,
        "export_delta_bytes": rep.export_delta_bytes,
    }


# ---------------------------------------------------------------------------
# 3. 嚴重度與理由代碼判定（11A.5 / 11A.8A / 11A.14）
# ---------------------------------------------------------------------------
class Trigger:
    __slots__ = ("detector", "reason", "severity")

    def __init__(self, detector: str, reason: str, severity: str):
        check_reason_code(reason)
        if severity not in SEVERITIES:
            raise GuardError("不認識的嚴重度：%r" % (severity,))
        self.detector = detector
        self.reason = reason
        self.severity = severity

    def __repr__(self):
        return "Trigger(%r, %r, %r)" % (self.detector, self.reason, self.severity)

    def __eq__(self, other):
        return (isinstance(other, Trigger) and self.detector == other.detector
                and self.reason == other.reason and self.severity == other.severity)

    def to_json(self):
        return {"detector": self.detector, "reason": self.reason, "severity": self.severity}


class Verdict:
    __slots__ = ("kind", "severity", "reasons")

    def __init__(self, kind: str, severity, reasons):
        self.kind = kind            # "allow" | "needs-confirmation" | "reject"
        self.severity = severity    # allow / reject 時為 None
        self.reasons = tuple(reasons)

    def __repr__(self):
        return "Verdict(%r, %r, %r)" % (self.kind, self.severity, self.reasons)

    def __eq__(self, other):
        return (isinstance(other, Verdict) and self.kind == other.kind
                and self.severity == other.severity and self.reasons == other.reasons)

    def to_json(self):
        return {"kind": self.kind, "severity": self.severity, "reasons": list(self.reasons)}


def a1_severity(score_tenths: int):
    """A1 爆炸半徑門檻（>400 low、>2000 high、>4000 reject；整數十分位比較）。

    回傳嚴重度或 None（未觸發）。>4000 的 reject 可被擁有者簽的憑證涵蓋（11A.14），
    那在 judge 的 grant 處理，不在這裡。
    """
    if score_tenths > 40000:
        return SEV_REJECT
    if score_tenths > 20000:
        return SEV_HIGH
    if score_tenths > 4000:
        return SEV_LOW
    return None


def judge(triggers, *, grant_status=None, revert_class=False, revert_semantics_ok=False) -> Verdict:
    """11A.5 判定：多條觸發取最高嚴重度；Reject 不能被確認放行。

    * grant_status：None（無憑證）| "within" | "exceeded" | "expired" | "out-of-scope"。
      within → GRANT_COVERED_DETECTORS 的觸發不再要確認；
      exceeded / expired / out-of-scope → 拒絕（11A.14）。
    * revert_class + revert_semantics_ok：11A.8A 第 2 點，reject 降 high、
      critical 降 high，只有 A9 仍 critical。語意檢查不成立 → 照一般規則。
    """
    ts = list(triggers)
    if grant_status is not None:
        if grant_status == "within":
            ts = [t for t in ts if t.detector not in GRANT_COVERED_DETECTORS]
        elif grant_status in ("exceeded", "expired", "out-of-scope"):
            reason = {"exceeded": "grant-exceeded", "expired": "grant-expired",
                      "out-of-scope": "grant-scope"}[grant_status]
            ts.append(Trigger("grant", reason, SEV_REJECT))
        else:
            raise GuardError("不認識的 grant_status：%r" % (grant_status,))
    if revert_class and revert_semantics_ok:
        downgraded = []
        for t in ts:
            if t.detector == "A9":
                downgraded.append(t)
            elif t.severity in (SEV_REJECT, SEV_CRITICAL):
                downgraded.append(Trigger(t.detector, t.reason, SEV_HIGH))
            else:
                downgraded.append(t)
        ts = downgraded
    if not ts:
        return Verdict("allow", None, ())
    reasons = tuple(sorted({t.reason for t in ts}))
    top = max(ts, key=lambda t: severity_rank(t.severity))
    if top.severity == SEV_REJECT:
        return Verdict("reject", None, reasons)
    return Verdict("needs-confirmation", top.severity, reasons)


# ---------------------------------------------------------------------------
# Detectors (A1-A15). Read precomputed impact analysis and external inputs;
# optional external baselines are passed via arguments or omitted.
# ---------------------------------------------------------------------------
class Policy:
    """_guard 門檻的預設初值（11A.5；回放校準前的初值）。"""

    def __init__(self, **kw):
        self.a2_p_tenths = 3              # p = 0.3
        self.coverage_min = None          # 由上層應用提供；None = 不查覆蓋
        self.a3_pct = 2                   # > 2%
        self.a3_count = 5                 # 或 >= 5 條
        self.protected_fields = ()        # 保護欄位路徑清單
        self.a5_dup_pct = 5               # 重複率 > 5%
        self.template_field = "body.text"  # 模板前綴檢查的預設欄位
        self.template_prefix_len = 16
        self.template_prefix_count = 5
        self.a7_loss = 50                 # loss_weight > 50
        self.tidy_repeat_pct = 80
        self.tidy_pass_pct = 95
        self.a8_spike_pct = 10
        self.a8_caps = (255, 500, 1000) + tuple(2 ** k for k in range(7, 17))
        self.a14_limit_tenths = 20000     # > 2000
        self.a14_window_ms = 24 * 3600 * 1000
        self.a15_low_pct = 3
        self.a15_high_pct = 10
        self.a15_min_group = 20
        self.lexicon = ()                 # A11 多語詞表（上層提供）
        for k, v in kw.items():
            if not hasattr(self, k):
                raise GuardError("不認識的政策欄位：%r" % (k,))
            setattr(self, k, v)


# A5 正規化內容指紋：只雜欄位名＋值（不含表／id／nonce），CE 編碼後 SHA-256。
DOM_CONTENT_FINGERPRINT = b"guard-ref/content-fingerprint\0"


def content_fingerprint(rec: Record) -> bytes:
    """A5 用的內容指紋：相同欄位名與值（依欄位順序）→ 相同指紋，與 id、nonce 無關。"""
    return sha256(DOM_CONTENT_FINGERPRINT + ce_encode(Map([(f.name, f.value) for f in rec.fields])))


def _walk_strings(value: Value, path=""):
    """递迴走 Map / List 裡的 Str 葉；回 (路徑, 字串)。"""
    if isinstance(value, Str):
        yield (path, value.text)
    elif isinstance(value, Map):
        for k, v in value.entries:
            yield from _walk_strings(v, (path + "." + k) if path else k)
    elif isinstance(value, List):
        for i, v in enumerate(value.items):
            yield from _walk_strings(v, "%s.%d" % (path, i) if path else str(i))


def _record_strings(rec: Record):
    out = {}
    for f in rec.fields:
        for p, s in _walk_strings(f.value, f.name):
            out[p] = s
    return out


def _has_mojibake(s: str) -> bool:
    if "\ufffd" in s or "\u00ef\u00bf\u00bd" in s or "\u00e2\u20ac" in s:
        return True
    for i, ch in enumerate(s):
        if ch == "\u00c3" and i + 1 < len(s) and "\u0080" <= s[i + 1] <= "\u00bf":
            return True
    return False


def _has_format_residue(s: str) -> bool:
    return ("\ufeff" in s or "\r" in s or "\\n" in s or "\\u" in s)


def _has_model_residue(s: str, lexicon) -> bool:
    if "```" in s or "Here is the updated" in s:
        return True
    for word in lexicon:
        if word in s:
            return True
    # 方括號待辦標記：[TODO] / [FIXME]（大小寫不拘）
    i = 0
    while True:
        i = s.find("[", i)
        if i < 0:
            break
        j = s.find("]", i + 1)
        if j > i + 1:
            inner = s[i + 1:j]
            if inner.upper() in ("TODO", "FIXME") and inner.isascii() and inner.isalpha():
                return True
        i += 1
    # 沒替換掉的範本變數：{identifier}
    i = 0
    while True:
        i = s.find("{", i)
        if i < 0:
            break
        j = s.find("}", i + 1)
        if j > i + 1:
            inner = s[i + 1:j]
            if inner and (inner[0].isalpha() or inner[0] == "_") and all(
                c.isalnum() or c == "_" for c in inner
            ) and inner.isascii():
                return True
        i += 1
    return False


def detect(rep: ImpactReport, base: dict, after: dict, *, policy=None,
           group_of=None, scope=None, has_grant=False, scope_declared=False,
           unattributed=0, rule_classes=None, reviews=None,
           rate_history=None, now_ms=None, drift=None) -> list:
    """回 Trigger 清單。

    選用輸入（規格需要外部資料處）：
      * group_of：與 analyze 相同的分組函式（A6 用）；預設表名。
      * scope: Record -> bool scope predicate (supplied externally by the query layer).
        has_grant 時用憑證的 scope；scope_declared 時用工作階段宣告的。
      * rule_classes：{(table,id): "loosening"|"tightening"}，A10 新舊比較的分類
        （比較演算法細節規格未完整提供；_actors 不用分類，一律 critical）。
      * reviews：[{"reason_hash": str, "passed": bool}]，A7 建議審查批次。
      * rate_history：[(ts_ms, score_tenths)]，同一行為者過去 24 小時各階段分數。
      * drift：{group: (seal_count, prior_removed_changed)}，A15 上一個發佈封印基準。
    """
    if policy is None:
        policy = Policy()
    if group_of is None:
        group_of = lambda rec: rec.table
    ts = []
    touched = rep.inserted + rep.removed + rep.changed

    # A1 爆炸半徑
    sev = a1_severity(rep.score_tenths)
    if sev is not None:
        ts.append(Trigger("A1", "blast-radius", sev))
    total_base = len(base)
    for g, d in sorted(rep.groups.items()):
        if d["before"] >= 20 and (d["removed"] + d["changed"]) * 100 > d["before"] * 3:
            ts.append(Trigger("A1", "group-churn", SEV_LOW))
            break

    # A2 驟降與覆蓋崩塌
    for g, d in sorted(rep.groups.items()):
        b, a = d["before"], d["after"]
        if b > 0 and a * 10 < b * (10 - policy.a2_p_tenths):
            ts.append(Trigger("A2", "sudden-drop", SEV_LOW))
        if b > 0 and a == 0:
            ts.append(Trigger("A2", "group-zeroed", SEV_HIGH))
    if policy.coverage_min is not None:
        before_ok = sum(1 for d in rep.groups.values() if d["before"] >= policy.coverage_min)
        after_ok = sum(1 for d in rep.groups.values() if d["after"] >= policy.coverage_min)
        if after_ok < before_ok:
            ts.append(Trigger("A2", "coverage-loss", SEV_LOW))

    # A3 欄位被清空、縮水（只比 changed 紀錄兩邊都有的字串路徑）
    cleared_records = 0
    protected_hit = False
    protected = set(policy.protected_fields)
    for key in rep.changed:
        bstr = _record_strings(base[key])
        astr = _record_strings(after[key])
        hit = False
        for p, bv in bstr.items():
            av = astr.get(p)
            if av is None:
                continue
            if (bv != "" and av == "") or (bv != "" and len(av) * 5 < len(bv)):
                hit = True
                if p in protected:
                    protected_hit = True
        if hit:
            cleared_records += 1
    if protected_hit:
        ts.append(Trigger("A3", "protected-field", SEV_REJECT))
    if cleared_records >= policy.a3_count or (
        total_base > 0 and cleared_records * 100 > total_base * policy.a3_pct
    ):
        ts.append(Trigger("A3", "fields-cleared", SEV_LOW))

    # A4 / A11：掃新寫入的字串（inserted 整筆、changed 的改後值）
    new_strings = []
    for key in rep.inserted:
        new_strings.extend(_record_strings(after[key]).values())
    for key in rep.changed:
        new_strings.extend(_record_strings(after[key]).values())
    if any(_has_mojibake(s) for s in new_strings):
        ts.append(Trigger("A4", "mojibake", SEV_REJECT))
    if any(_has_format_residue(s) for s in new_strings):
        ts.append(Trigger("A4", "format-residue", SEV_LOW))
    # Extended A4 checks (control/invisible chars, HTML entities, script drift) require external baselines and are omitted here.

    # A5 flood and exact content duplication (SimHash near-duplicates are handled in e8_t2_ref.py)
    if rep.inserted:
        base_fps = {content_fingerprint(r) for r in base.values()}
        seen = set()
        dup = 0
        for key in rep.inserted:
            h = content_fingerprint(after[key])
            if h in base_fps or h in seen:
                dup += 1
            seen.add(h)
        if dup * 100 > len(rep.inserted) * policy.a5_dup_pct:
            ts.append(Trigger("A5", "duplication", SEV_LOW))
        prefixes = {}
        for key in rep.inserted:
            rec = after[key]
            parts = _parse_path(policy.template_field)
            v = _get_path_value(rec, parts)
            if isinstance(v, Str):
                pre = v.text[: policy.template_prefix_len]
                prefixes[pre] = prefixes.get(pre, 0) + 1
        if any(n >= policy.template_prefix_count for n in prefixes.values()):
            ts.append(Trigger("A5", "template-prefix", SEV_LOW))

    # A6 路徑錯置（新組鍵沒在基準出現過）
    base_groups = {group_of(r) for r in base.values()}
    for key in rep.inserted + rep.changed:
        if group_of(after[key]) not in base_groups:
            ts.append(Trigger("A6", "new-combination", SEV_LOW))
            break

    # A7 信任暴衝、審查太整齊
    if rep.loss_weight > policy.a7_loss:
        ts.append(Trigger("A7", "trust-loss", SEV_HIGH))
    if reviews:
        n = len(reviews)
        rh = {}
        for r in reviews:
            rh[r["reason_hash"]] = rh.get(r["reason_hash"], 0) + 1
        passed = sum(1 for r in reviews if r["passed"])
        if max(rh.values()) * 100 >= n * policy.tidy_repeat_pct or passed * 100 >= n * policy.tidy_pass_pct:
            ts.append(Trigger("A7", "tidy-reviews", SEV_LOW))

    # A8 截斷特徵
    if new_strings:
        caps = set(policy.a8_caps)
        hist = {}
        for s in new_strings:
            L = len(s)
            if L in caps:
                hist[L] = hist.get(L, 0) + 1
        if any(n * 100 > len(new_strings) * policy.a8_spike_pct for n in hist.values()):
            ts.append(Trigger("A8", "truncation-spike", SEV_LOW))

    # A9 誘餌
    if any(table == CANARY_TABLE for table, _ in touched):
        ts.append(Trigger("A9", "canary", SEV_CRITICAL))

    # A10 改規則與信任
    if rule_classes is None:
        rule_classes = {}
    for key in touched:
        table, _ = key
        if table == "_actors":
            ts.append(Trigger("A10", "actors-changed", SEV_CRITICAL))
            continue
        is_rule_change = table in RULE_TABLES
        is_revert_suspend_delete = table in REVERT_SUSPEND_TABLES and key in rep.removed
        if is_rule_change or is_revert_suspend_delete:
            cls = rule_classes.get(key)
            if cls not in ("loosening", "tightening"):
                raise GuardError(
                    "A10 需要 %r 的新舊比較分類（loosening/tightening）；規格未提供完整比較演算法" % (key,)
                )
            if cls == "loosening":
                ts.append(Trigger("A10", "rule-loosened", SEV_CRITICAL))
            else:
                ts.append(Trigger("A10", "rule-tightened", SEV_HIGH))

    # A11 模型殘留
    if any(_has_model_residue(s, policy.lexicon) for s in new_strings):
        ts.append(Trigger("A11", "model-residue", SEV_REJECT))

    # A12 範圍越界
    if has_grant or scope_declared:
        if scope is None:
            raise GuardError("scope predicate is required when a grant or scope is declared")
        if any(not scope(after[key]) for key in rep.inserted + rep.changed) or any(
            not scope(base[key]) for key in rep.removed
        ):
            ts.append(Trigger("A12", "scope-violation", SEV_REJECT if has_grant else SEV_LOW))
    else:
        # 11A.10 3a：上層應用規定兩者都沒有的提案直接 low 確認。
        ts.append(Trigger("A12", "scope-undeclared", SEV_LOW))

    # A13 沒有歸屬
    if unattributed > 0:
        ts.append(Trigger("A13", "unattributed", SEV_LOW))

    # A14 速率
    if rate_history is not None and now_ms is not None:
        lo = now_ms - policy.a14_window_ms
        total = rep.score_tenths + sum(s for t, s in rate_history if lo <= t <= now_ms)
        if total > policy.a14_limit_tenths:
            ts.append(Trigger("A14", "rate", SEV_HIGH))

    # A15 累積漂移
    if drift:
        for g, (seal_count, prior) in sorted(drift.items()):
            d = rep.groups.get(g, {"removed": 0, "changed": 0})
            cum = prior + d["removed"] + d["changed"]
            if seal_count >= policy.a15_min_group:
                if cum * 100 > seal_count * policy.a15_high_pct:
                    ts.append(Trigger("A15", "cumulative-drift", SEV_HIGH))
                elif cum * 100 > seal_count * policy.a15_low_pct:
                    ts.append(Trigger("A15", "cumulative-drift", SEV_LOW))

    return ts


def _get_path_value(rec: Record, parts):
    v = None
    for f in rec.fields:
        if f.name == parts[0]:
            v = f.value
            break
    for p in parts[1:]:
        if not isinstance(v, Map):
            return None
        nxt = None
        for k, sv in v.entries:
            if k == p:
                nxt = sv
                break
        v = nxt
        if v is None:
            return None
    return v


# ---------------------------------------------------------------------------
# 4. 確認證詞有效性（11A.3 / 11A.6）
# ---------------------------------------------------------------------------
def _as_hex(d):
    if isinstance(d, bytes):
        return d.hex()
    return d


def confirmation_failures(claim: dict, *, change_digest, triggers, numbers, t_ms=None) -> list:
    """回傳失效原因清單；空清單 = 有效。

    claim（SignedClaim.claim.body + subject 的 change_digest）：
      {change_digest, reasons_acked, max_severity, impact_bounds_seen,
       report_hash_seen?, expires_ms?}

    Landing conditions (all four required):
      1. Recomputed change_digest matches.
      2. Every triggered reason is listed in reasons_acked.
      3. Severity does not exceed max_severity; Reject cannot be confirmed.
      4. Every impact metric stays within impact_bounds_seen; unlisted groups
         and unlisted scalar metrics default to an upper bound of 0.

    If `expires_ms` is present on the claim, strict expiry (`t < expires_ms`)
    is enforced via `not_expired`. `report_hash_seen` is signed on the claim
    but not part of the four landing checks here.
    """
    fails = []
    if _as_hex(claim.get("change_digest")) != _as_hex(change_digest):
        fails.append("change-digest-mismatch")

    ts = list(triggers)
    if any(t.severity == SEV_REJECT for t in ts):
        fails.append("reject-not-confirmable")
    else:
        max_sev = claim.get("max_severity")
        if max_sev not in (SEV_LOW, SEV_HIGH, SEV_CRITICAL):
            fails.append("bad-max-severity")
        elif ts:
            top = max(severity_rank(t.severity) for t in ts)
            if top > severity_rank(max_sev):
                fails.append("severity-exceeds-max")

    acked = set(claim.get("reasons_acked", ()))
    for t in ts:
        if t.reason not in acked:
            fails.append("reason-not-acked:" + t.reason)

    fails.extend(_bounds_failures(claim.get("impact_bounds_seen", {}), numbers))

    if "expires_ms" in claim:
        if t_ms is None:
            fails.append("expiry-needs-time")
        elif not not_expired(t_ms, claim["expires_ms"]):
            fails.append("expired")
    return fails


def confirmation_valid(claim: dict, *, change_digest, triggers, numbers, t_ms=None) -> bool:
    return not confirmation_failures(claim, change_digest=change_digest,
                                     triggers=triggers, numbers=numbers, t_ms=t_ms)


def _bounds_failures(bounds: dict, numbers: dict) -> list:
    """每個影響數字 <= 看過的 bound；未列的組（與純量）上限 0。"""
    fails = []
    bgroups = bounds.get("groups", {})
    for g, counts in sorted(numbers.get("groups", {}).items()):
        bg = bgroups.get(g, {})
        for bucket in ("inserted", "removed", "changed"):
            actual = counts.get(bucket, 0)
            bound = bg.get(bucket, 0)
            if actual > bound:
                fails.append("bounds:groups.%s.%s" % (g, bucket))
    for name in ("loss_weight", "records_dropped", "audits_invalidated", "export_delta_bytes"):
        actual = numbers.get(name, 0)
        bound = bounds.get(name, 0)
        if actual > bound:
            fails.append("bounds:" + name)
    return fails


def not_expired(t_ms: int, expires_ms: int) -> bool:
    """Valid only when t < expires_ms (strict inequality; t == expires_ms is expired)."""
    return t_ms < expires_ms


# ---------------------------------------------------------------------------
# Grant credentials
# ---------------------------------------------------------------------------
class Grant:
    def __init__(self, *, actor, scope, tables, limits, max_level_touched,
                 max_loss_weight, expires_ms, instruction_ref, instruction_hash,
                 issued_by):
        if expires_ms < 1:
            raise GuardError("expires_ms 必須 >= 1（_grants 系統表規則）")
        for k in ("insert", "modify", "delete"):
            if k not in limits:
                raise GuardError("limits 缺 %r" % (k,))
        self.actor = actor
        self.scope = scope
        self.tables = list(tables)
        self.limits = dict(limits)
        self.max_level_touched = max_level_touched
        self.max_loss_weight = max_loss_weight
        self.expires_ms = expires_ms
        self.instruction_ref = instruction_ref
        self.instruction_hash = instruction_hash
        self.issued_by = issued_by


def grant_check(grant: Grant, *, usage: dict, t_ms: int, level_touched: int,
                loss_weight: int, scope_ok=True, tables_ok=True):
    """逐項比額度。回 (status, detail)。

    status："within" | "exceeded" | "expired" | "out-of-scope"。
    usage 是「同一張憑證下所有工作階段的累計」（11A.14：額度是累計的，
    從簽發提交逐筆重放；重放本身屬引擎／CI，這裡當輸入）。
    """
    if not not_expired(t_ms, grant.expires_ms):
        return ("expired", ["expires_ms"])
    if not scope_ok or not tables_ok:
        return ("out-of-scope", [k for k, ok in (("scope", scope_ok), ("tables", tables_ok)) if not ok])
    over = []
    for k in ("insert", "modify", "delete"):
        if usage.get(k, 0) > grant.limits[k]:
            over.append("limits." + k)
    if level_touched > grant.max_level_touched:
        over.append("max_level_touched")
    if loss_weight > grant.max_loss_weight:
        over.append("max_loss_weight")
    if over:
        return ("exceeded", over)
    return ("within", [])


# ---------------------------------------------------------------------------
# JSON 序列化（guard_vectors.json 用；確定性、可跨實作重播）
# ---------------------------------------------------------------------------
def value_to_json(v: Value):
    if v is NULL or v.__class__.__name__ == "_Null":
        return {"t": "null"}
    if isinstance(v, Bool):
        return {"t": "bool", "v": v.value}
    if isinstance(v, Int):
        return {"t": "int", "v": v.value}
    if isinstance(v, Num):
        return {"t": "num", "v": v.text}
    if isinstance(v, Str):
        return {"t": "str", "v": v.text}
    if isinstance(v, Bytes):
        return {"t": "bytes", "hex": v.data.hex()}
    if isinstance(v, Ref):
        return {"t": "ref", "v": v.id}
    if isinstance(v, List):
        return {"t": "list", "v": [value_to_json(x) for x in v.items]}
    if isinstance(v, Map):
        return {"t": "map", "v": [[k, value_to_json(x)] for k, x in v.entries]}
    raise GuardError("不認識的值：%r" % (v,))


def value_from_json(j) -> Value:
    t = j["t"]
    if t == "null":
        return NULL
    if t == "bool":
        return Bool(j["v"])
    if t == "int":
        return Int(j["v"])
    if t == "num":
        return Num(j["v"])
    if t == "str":
        return Str(j["v"])
    if t == "bytes":
        return Bytes(bytes.fromhex(j["hex"]))
    if t == "ref":
        return Ref(j["v"])
    if t == "list":
        return List([value_from_json(x) for x in j["v"]])
    if t == "map":
        return Map([(k, value_from_json(x)) for k, x in j["v"]])
    raise GuardError("不認識的 JSON 值型別：%r" % (t,))


def record_to_json(rec: Record):
    return {
        "table": rec.table,
        "id": rec.id,
        "fields": [
            {"name": f.name, "nonce": f.nonce.hex(), "value": value_to_json(f.value)}
            for f in rec.fields
        ],
    }


def record_from_json(j) -> Record:
    return Record(j["table"], j["id"], [
        Field(f["name"], bytes.fromhex(f["nonce"]), value_from_json(f["value"]))
        for f in j["fields"]
    ])


def state_to_json(state: dict):
    return [record_to_json(state[k]) for k in sorted(state)]


def state_from_json(arr) -> dict:
    out = {}
    for j in arr:
        rec = record_from_json(j)
        out[(rec.table, rec.id)] = rec
    return out


def op_to_json(op):
    if isinstance(op, Insert):
        return {"op": "insert", "record": record_to_json(op.record)}
    if isinstance(op, Patch):
        return {"op": "patch", "table": op.table, "id": op.id,
                "set": [[p, value_to_json(v)] for p, v in op.set],
                "unset": list(op.unset)}
    if isinstance(op, Replace):
        return {"op": "replace", "table": op.table, "id": op.id,
                "record": record_to_json(op.record), "why": op.why}
    if isinstance(op, Delete):
        return {"op": "delete", "table": op.table, "id": op.id, "reason": op.reason}
    raise GuardError("不認識的操作：%r" % (op,))


def op_from_json(j):
    t = j["op"]
    if t == "insert":
        return Insert(record_from_json(j["record"]))
    if t == "patch":
        return Patch(j["table"], j["id"],
                     set=[(p, value_from_json(v)) for p, v in j["set"]],
                     unset=j["unset"])
    if t == "replace":
        return Replace(j["table"], j["id"], record_from_json(j["record"]), j["why"])
    if t == "delete":
        return Delete(j["table"], j["id"], j["reason"])
    raise GuardError("不認識的 JSON 操作：%r" % (t,))


def report_to_json(rep: ImpactReport):
    return {
        "inserted": [list(k) for k in rep.inserted],
        "removed": [list(k) for k in rep.removed],
        "changed": [list(k) for k in rep.changed],
        "groups": rep.groups,
        "counts": rep.counts(),
        "loss_weight": rep.loss_weight,
        "records_dropped": [list(x) for x in rep.records_dropped],
        "audits_invalidated": rep.audits_invalidated,
        "export_delta_bytes": rep.export_delta_bytes,
        "change_digest": rep.change_digest.hex(),
        "score_tenths": rep.score_tenths,
    }


# ---------------------------------------------------------------------------
# 黃金向量（guard_vectors.json）
# ---------------------------------------------------------------------------
N0 = bytes(range(16))
N1 = sha256(b"guard-ref-vector-nonce-1")[:16]
N2 = sha256(b"guard-ref-vector-nonce-2")[:16]


def _rec(table, rid, fields, nonce=N0):
    return Record(table, rid, [Field(n, nonce, v) for n, v in fields])


def build_vectors() -> dict:
    """產生確定性黃金向量；test_guard_ref.py 會比對檔案與此輸出。"""
    v = {}

    # -- 理由代碼值域 --
    codes = ["a", "undeclared", "duplicate-entry", "a-b-c", "z" * 32,
             "", "z" * 33, "A", "a1", "a_b", "a-", "-a", "a--b", "-",
             "a b", "a\nb", "é", "ok-code"]
    v["reason_codes"] = [{"code": c, "valid": is_reason_code(c)} for c in codes]

    # -- 操作疊層 --
    base = {
        ("t", "a"): _rec("t", "a", [("x", Int(1)), ("body", Map([("text", Str("hello"))]))]),
        ("t", "c"): _rec("t", "c", [("x", Int(3))]),
    }
    ops = [
        Patch("t", "a", set=[("body.text", Str("world"))]),
        Insert(_rec("t", "b", [("x", Int(2))], nonce=N1)),
        Delete("t", "c", "stale-entry"),
    ]
    after = apply_ops(base, ops)
    v["overlay"] = {
        "base": state_to_json(base),
        "ops": [op_to_json(o) for o in ops],
        "after": state_to_json(after),
        "after_hashes": {("%s/%s" % k): record_hash(after[k]).hex() for k in sorted(after)},
    }

    # -- 影響計數（含本提交工作階段標頭不計）--
    session_hex = sha256(b"vector-session").hex()
    base2 = {
        ("t", "a"): _rec("t", "a", [("x", Int(1))]),
        ("t", "gone"): _rec("t", "gone", [("x", Int(9))]),
        ("t", "same"): _rec("t", "same", [("x", Int(7))]),
    }
    ops2 = [
        Patch("t", "a", set=[("x", Int(2))]),
        Delete("t", "gone", "stale-entry"),
        Insert(_rec("t", "new", [("x", Int(5))], nonce=N1)),
        Insert(_rec(SESSIONS_TABLE, session_hex, [("actor", Str("tester"))], nonce=N2)),
    ]
    rep2 = analyze(base2, ops2, session_hex,
                   level_before={("t", "a"): 3, ("t", "gone"): 4},
                   level_after={("t", "a"): 1, ("t", "new"): 2},
                   audits={("t", "a"): 2})
    v["impact"] = {
        "base": state_to_json(base2),
        "ops": [op_to_json(o) for o in ops2],
        "session_hex": session_hex,
        "level_before": [["t", "a", 3], ["t", "gone", 4]],
        "level_after": [["t", "a", 1], ["t", "new", 2]],
        "audits": [["t", "a", 2]],
        "report": report_to_json(rep2),
        "numbers": impact_numbers(rep2),
    }

    # -- change_digest：排序無關、改前雜湊變動即變 --
    h1, h2, h3 = sha256(b"h1"), sha256(b"h2"), sha256(b"h3")
    entries = [("t", "b", None, h2), ("t", "a", h1, h3)]
    v["change_digest"] = {
        "entries": [
            ["t", "b", None, h2.hex()],
            ["t", "a", h1.hex(), h3.hex()],
        ],
        "digest": change_digest(entries).hex(),
        "digest_reordered": change_digest(list(reversed(entries))).hex(),
    }

    # -- A1 門檻邊界（十分位）--
    v["a1_boundaries"] = [
        {"score_tenths": s, "severity": a1_severity(s)}
        for s in (0, 4000, 4001, 20000, 20001, 40000, 40001)
    ]

    # -- 判定 --
    def tj(det, reason, sev):
        return Trigger(det, reason, sev).to_json()

    v["verdicts"] = [
        {"triggers": [], "verdict": judge([]).to_json()},
        {"triggers": [tj("A1", "blast-radius", "low"), tj("A7", "trust-loss", "high")],
         "verdict": judge([Trigger("A1", "blast-radius", SEV_LOW),
                           Trigger("A7", "trust-loss", SEV_HIGH)]).to_json()},
        {"triggers": [tj("A4", "mojibake", "reject"), tj("A1", "blast-radius", "low")],
         "verdict": judge([Trigger("A4", "mojibake", SEV_REJECT),
                           Trigger("A1", "blast-radius", SEV_LOW)]).to_json()},
        {"triggers": [tj("A1", "blast-radius", "reject"), tj("A9", "canary", "critical")],
         "revert_class": True, "revert_semantics_ok": True,
         "verdict": judge([Trigger("A1", "blast-radius", SEV_REJECT),
                           Trigger("A9", "canary", SEV_CRITICAL)],
                          revert_class=True, revert_semantics_ok=True).to_json()},
        {"triggers": [tj("A1", "blast-radius", "high"), tj("A5", "duplication", "low")],
         "grant_status": "within",
         "verdict": judge([Trigger("A1", "blast-radius", SEV_HIGH),
                           Trigger("A5", "duplication", SEV_LOW)],
                          grant_status="within").to_json()},
    ]

    # -- 確認證詞 --
    digest = sha256(b"vector-digest")
    nums = {
        "groups": {"t": {"inserted": 1, "removed": 1, "changed": 1}},
        "loss_weight": 2, "records_dropped": 1, "audits_invalidated": 2,
        "export_delta_bytes": 100,
    }
    good_claim = {
        "change_digest": digest.hex(),
        "reasons_acked": ["blast-radius"],
        "max_severity": "low",
        "impact_bounds_seen": {
            "groups": {"t": {"inserted": 1, "removed": 1, "changed": 1}},
            "loss_weight": 2, "records_dropped": 1, "audits_invalidated": 2,
            "export_delta_bytes": 100,
        },
        "report_hash_seen": sha256(b"vector-report").hex(),
    }
    ts1 = [Trigger("A1", "blast-radius", SEV_LOW)]
    cases = []
    cases.append({"name": "valid", "claim": good_claim,
                  "failures": confirmation_failures(good_claim, change_digest=digest,
                                                    triggers=ts1, numbers=nums)})
    bad = dict(good_claim, change_digest=sha256(b"other").hex())
    cases.append({"name": "digest-mismatch", "claim": bad,
                  "failures": confirmation_failures(bad, change_digest=digest,
                                                    triggers=ts1, numbers=nums)})
    bad = dict(good_claim, reasons_acked=[])
    cases.append({"name": "reason-missing", "claim": bad,
                  "failures": confirmation_failures(bad, change_digest=digest,
                                                    triggers=ts1, numbers=nums)})
    bad = dict(good_claim, max_severity="low")
    ts_high = [Trigger("A7", "trust-loss", SEV_HIGH)]
    cases.append({"name": "severity-exceeded", "claim": bad,
                  "failures": confirmation_failures(bad, change_digest=digest,
                                                    triggers=ts_high, numbers=nums)})
    bigger = json.loads(json.dumps(nums))
    bigger["loss_weight"] = 3
    cases.append({"name": "bounds-exceeded", "claim": good_claim, "numbers_override": bigger,
                  "failures": confirmation_failures(good_claim, change_digest=digest,
                                                    triggers=ts1, numbers=bigger)})
    unlisted = json.loads(json.dumps(nums))
    unlisted["groups"]["other"] = {"inserted": 1, "removed": 0, "changed": 0}
    cases.append({"name": "unlisted-group-cap-zero", "claim": good_claim,
                  "numbers_override": unlisted,
                  "failures": confirmation_failures(good_claim, change_digest=digest,
                                                    triggers=ts1, numbers=unlisted)})
    exp_claim = dict(good_claim, expires_ms=1000)
    cases.append({"name": "expiry-before", "claim": exp_claim, "t_ms": 999,
                  "failures": confirmation_failures(exp_claim, change_digest=digest,
                                                    triggers=ts1, numbers=nums, t_ms=999)})
    cases.append({"name": "expiry-at", "claim": exp_claim, "t_ms": 1000,
                  "failures": confirmation_failures(exp_claim, change_digest=digest,
                                                    triggers=ts1, numbers=nums, t_ms=1000)})
    v["confirmations"] = {"change_digest": digest.hex(), "numbers": nums, "cases": cases}

    # -- 憑證過期邊界 --
    v["grant_expiry"] = [
        {"t_ms": t, "expires_ms": 1000, "valid": not_expired(t, 1000)}
        for t in (0, 999, 1000, 1001)
    ]

    return v


def vectors_json_text() -> str:
    return json.dumps(build_vectors(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    import sys
    sys.stdout.write(vectors_json_text())