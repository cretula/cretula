# -*- coding: utf-8 -*-
"""e8_ref.py -- Guard hashed structures, confirmations, grants, freeze rows, and materialization.

Uses `cretula_ref` for canonical encoding and does not read Rust outputs.
Domain strings live under `cretula/v1/...` (defined in `names.py`).

Covers `change_digest`, 22-key impact reports, the closed reason-code table,
confirmation state, grant admission, freeze-row classification, unique-rule
instance keys, record byte length, materialization, nominal sessions, exclusion
predicates, group counts, and budgets. `_grants.sigs` framing lives in
`systables_ref.py`. Detectors live in `e8_t2_ref.py`.
"""

from __future__ import annotations

import hashlib
import re

import cretula_ref as V
import prolly_ref as P
import systables_ref as S
from names import (
    DOM_CHANGE,
    DOM_CHANGE_PARAMS,
    DOM_CLAIM,
    DOM_CLAIM_SIG,
    DOM_CONFIRM_BOUND,
    DOM_CONFIRM_REASON,
    DOM_FREEZE_SIG,
    DOM_INV_INSTANCE,
    DOM_REPORT,
    DOM_TRUST_VIEW,
)

# ---------------------------------------------------------------------------
# Hash domains (defined in names.py), including freeze-sig alongside freeze rows.
# ---------------------------------------------------------------------------
DOMAINS = {
    "change": DOM_CHANGE,
    "change-params": DOM_CHANGE_PARAMS,
    "report": DOM_REPORT,
    "confirm-reason": DOM_CONFIRM_REASON,
    "confirm-bound": DOM_CONFIRM_BOUND,
    "freeze-sig": DOM_FREEZE_SIG,
}

DOM_CHANGE = DOMAINS["change"]
DOM_CHANGE_PARAMS = DOMAINS["change-params"]
DOM_REPORT = DOMAINS["report"]
DOM_CONFIRM_REASON = DOMAINS["confirm-reason"]
DOM_CONFIRM_BOUND = DOMAINS["confirm-bound"]
DOM_FREEZE_SIG = DOMAINS["freeze-sig"]

OP_KINDS = ("work", "migration", "revert", "maintenance")
ENTRY_CODES = (
    "commit",
    "promote",
    "merge",
    "revert-sessions",
    "restore-at",
    "undelete",
    "purge",
    "suspend",
    "freeze",
    "unfreeze",
    "lift",
    "add-grant",
    "adopt",
    "replay",
)
REVERT_BATCH_ARGS_VERSION = 1
NULL_ARG_ENTRIES = frozenset(
    c for c in ENTRY_CODES if c not in ("restore-at", "undelete", "purge", "freeze", "suspend")
)

REPORT_KEYS = (
    "version",
    "op",
    "session",
    "actor",
    "instruction_ref",
    "policy",
    "trust_view",
    "change_digest",
    "groups",
    "fields",
    "trust",
    "export",
    "grant",
    "drift",
    "rate",
    "invariants",
    "reasons",
    "unverified",
    "disabled",
    "roots",
    "verdict",
    "budget",
)

# 確認 body 是開放欄位表，鍵依 UTF-8 位元組序。expires_ms 可省。
CONFIRM_KEYS = (
    "expires_ms",
    "impact_bounds_seen",
    "max_severity",
    "reasons_acked",
    "report_hash_seen",
)
CONFIRM_REQUIRED = CONFIRM_KEYS[1:]

METRIC_GROUP = ("inserted", "changed", "removed", "moved_in")
METRIC_GLOBAL = ("loss_weight", "records_dropped", "audits_invalidated", "export_bytes")
METRICS = METRIC_GROUP + METRIC_GLOBAL

SEVERITY_VOCAB = ("none", "low", "high", "critical", "reject")
_SEV_RANK = {name: i for i, name in enumerate(SEVERITY_VOCAB)}
CONFIRM_SEVERITY = ("low", "high", "critical")
VERDICT_KINDS = ("allow", "confirm", "reject")
GRANT_STATUS = ("ok", "expired", "voided", "invalid")
EXPORT_KIND = ("exact", "estimate")
INVARIANT_STATUS = ("ok", "violated", "unverified")
UNVERIFIED_CAUSE = (
    "masked-input",
    "no-baseline",
    "resource-limit",
    "no-index",
    "missing-input",
)
DETECTORS = tuple("a%d" % n for n in range(1, 16))

REPORT_MAX_BYTES = 4 * 1024 * 1024
SAMPLE_BUDGETS = (20, 5, 0)
MAX_BOUND_PAIRS = 128
MAX_REASONS_ACKED = 256
CONFIRM_BODY_MAX = 4 * 1024
CLAIM_MAX_BYTES = 4 * 1024
THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000
HOUR_MS = 3_600_000
MAX_DIMS = 8
DIM_INT_MAX = 9999
LEVEL_WEIGHT = (1, 2, 4, 8, 16)
CONTROL_TABLES = ("_guard", "_schema", "_policy", "_actors", "_reverts", "_suspends")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DIM_STR_RE = re.compile(r"^[a-z0-9]+([-_.][a-z0-9]+)*$")
_RULE_ID_RE = re.compile(r"^a[0-9]+$")
_DETECTOR_RULE_RE = _RULE_ID_RE

# A1 以五分之一分計：2,000／10,000／20,000 對上舊的 400／2,000／4,000。
A1_LOW_FIFTHS = 2000
A1_HIGH_FIFTHS = 10000
A1_REJECT_FIFTHS = 20000

GUARD_ROW_IDS = (
    "freeze",
    "detectors",
    "groups",
    "protected",
    "lexicon",
    "recycle",
    "retention",
    "limits",
    "grants",
)
FREEZE_FIELDS = ("frozen", "freeze_epoch", "reason", "sig")
FREEZE_SIGNERS = ("owner", "maintainer", "automation")

_OMITTED = object()


class E8Error(ValueError):
    """kind 是 Invalid、Limit 或 Unparseable。"""

    def __init__(self, kind, message):
        self.kind = kind
        super(E8Error, self).__init__("%s: %s" % (kind, message))


def _bad(message):
    raise E8Error("Invalid", message)


def _limit(message):
    raise E8Error("Limit", message)


def _unparseable(message):
    raise E8Error("Unparseable", message)


def sha256(data):
    return hashlib.sha256(data).digest()


def _i64(n, what, lo=None, hi=None):
    if type(n) is not int:
        _bad(what)
    if lo is None:
        lo = V.I64_MIN
    if hi is None:
        hi = V.I64_MAX
    if not lo <= n <= hi:
        _bad(what)
    return n


def _nn(n, what):
    """非負 i64。"""
    return _i64(n, what, 0, V.I64_MAX)


def _b32(data, what):
    if not isinstance(data, (bytes, bytearray)):
        _bad(what)
    raw = bytes(data)
    if len(raw) != 32:
        _bad(what)
    return raw


def _text(s, what):
    if not isinstance(s, str) or s == "" or "\x00" in s:
        _bad(what)
    return s


def _table_name(s):
    text = _text(s, "表")
    if not 1 <= len(text.encode("utf-8")) <= 128:
        _bad("表")
    return text


def _record_id(s):
    text = _text(s, "id")
    if not 1 <= len(text.encode("utf-8")) <= 512:
        _bad("id")
    return text


def _field_name(s):
    text = _text(s, "欄位")
    if text == "_k" or not 1 <= len(text.encode("utf-8")) <= 255:
        _bad("欄位")
    return text


def _hex64(s, what):
    if not isinstance(s, str) or _HEX64_RE.fullmatch(s) is None:
        _bad(what)
    return s


def _rule_id(s):
    text = _text(s, "規則")
    if _DETECTOR_RULE_RE.fullmatch(text) is not None:
        _bad("規則")
    return text


def _as_value(v):
    if isinstance(v, V.Value):
        return v
    if v is None:
        return V.NULL
    if type(v) is bool:
        return V.Bool(v)
    if type(v) is int:
        return V.Int(v)
    if isinstance(v, str):
        return V.Str(v)
    if isinstance(v, (bytes, bytearray)):
        return V.Bytes(bytes(v))
    _bad("值")


def _is_scalar(v):
    return v is V.NULL or isinstance(v, (V.Bool, V.Int, V.Num, V.Str, V.Bytes))


def _utf8(s):
    return s.encode("utf-8")


def is_reason_code(s):
    """Reason code grammar: 1..32 UTF-8 bytes matching `^[a-z]+(-[a-z]+)*$`."""
    if not isinstance(s, str):
        return False
    raw = s.encode("utf-8")
    if not (1 <= len(raw) <= 32):
        return False
    prev_hyphen = True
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


def _strict_sorted(items, key):
    keyed = [(key(it), it) for it in items]
    keyed.sort(key=lambda pair: pair[0])
    for i in range(1, len(keyed)):
        if keyed[i][0] == keyed[i - 1][0]:
            _bad("未嚴格遞增")
    return [it for _, it in keyed]


# ---------------------------------------------------------------------------
# Closed reason-code table. Unknown codes are Invalid on encode and decode.
# Unverified shapes depend solely on which input is missing.
# Reject reasons allow severity "reject" only, with fixed per-code shapes.
# ---------------------------------------------------------------------------
def _codes():
    table = {}

    def add(code, shapes, sevs, confirmable=True):
        if isinstance(sevs, str):
            sevs = (sevs,)
        if isinstance(shapes, str):
            shapes = (shapes,)
        table[code] = (shapes, frozenset(sevs), confirmable)

    add("a1-blast-radius", "all-null", ("low", "high", "reject"))
    add("a1-group-churn", "group", "low")
    add("a1-unverified", "all-null", "high")
    add("a2-sudden-drop", "group", "low")
    add("a2-group-zeroed", "group", "high")
    add("a2-coverage-loss", "table", "low")
    add("a2-unverified", ("table", "all-null"), "low")
    add("a3-fields-cleared", "field", "low")
    add("a3-protected-field", "field", "reject")
    add("a3-unverified", ("table", "all-null"), "high")
    add("a4-replacement-char", "field", "reject")
    add("a4-mojibake", "field", "reject")
    add("a4-technical-garble", "field", "low")
    add("a4-format-residue", "field", "low")
    add("a4-script-drift", "field", "low")
    add("a4-unverified", ("table", "all-null"), "high")
    add("a5-duplicate-exact", "table", "low")
    add("a5-duplicate-near", "table", "low")
    add("a5-template-prefix", "table", "low")
    add("a5-unverified", ("table", "all-null"), "low")
    add("a6-new-combination", "group", "low")
    add("a6-unverified", ("table", "all-null"), "low")
    add("a7-trust-loss", "all-null", "high")
    add("a7-tidy-reviews", "all-null", "low")
    add("a7-unverified", "all-null", "low")
    add("a8-truncation-spike", "field", "low")
    add("a8-unverified", ("table", "all-null"), "low")
    add("a9-canary", "canary", "critical")
    add("a9-unverified", ("canary", "table", "all-null"), "low")
    add("a10-rule-loosened", "control", "critical")
    add("a10-rule-tightened", "control", "high")
    add("a10-actors-changed", "control", "critical")
    add("a10-trust-anchor", "anchor", "critical")
    add("a10-revert-removed", "control", "critical")
    add("a10-suspend-lift", "control", "high")
    add("a10-unfreeze", "guard-freeze", "critical")
    add("a10-capacity", "guard-limits", "low")
    add("a10-unverified", ("control", "table", "all-null"), "low")
    add("a11-model-residue", "field", "reject")
    add("a11-unverified", ("table", "all-null"), "high")
    add("a12-scope-violation", "table", ("low", "reject"))
    add("a12-scope-undeclared", "all-null", "low")
    add("a12-unverified", ("table", "all-null"), ("low", "high"))
    add("a13-unattributed", "table", "low")
    add("a13-unverified", ("table", "all-null"), "low")
    add("a14-rate", "actor", "high")
    add("a14-unverified", "actor", "low")
    add("a15-cumulative-drift", "group", ("low", "high"))
    add("a15-unverified", ("table", "all-null"), "low")
    add("revert-attribution-collapsed", "field", "low")
    add("restore-own", "all-null", "low")
    add("restore-others", "all-null", "high")

    for code in (
        "nonce-reissue",
        "declaration-mismatch",
        "undeclared-delete",
        "duplicate-id",
        "replace-missing-required",
        "append-only",
        "purge-target-reintroduced",
    ):
        add(code, "table", "reject", False)
    add("dimension-value", "field", "reject", False)
    for code in (
        "no-intent",
        "stale",
        "store-frozen",
        "purge-pending",
        "purge-closes-pending",
        "purge-output-hit",
        "host-unverified",
    ):
        add(code, "all-null", "reject", False)
    add("guard-freeze-direct", "guard-freeze", "reject", False)
    for code in ("control-row-invalid", "purge-active-control"):
        add(code, "control", "reject", False)
    add("session-suspended", "session", "reject", False)
    add("claim-future", "claim", "reject", False)
    for code in (
        "grant-missing",
        "grant-masked",
        "grant-mismatch",
        "grant-unsigned",
        "grant-bad-signature",
        "grant-role",
        "grant-same-step",
        "grant-expired",
        "grant-expiring",
        "grant-voided",
        "grant-exceeded-insert",
        "grant-exceeded-modify",
        "grant-exceeded-delete",
        "grant-exceeded-level",
        "grant-exceeded-loss",
    ):
        add(code, "grant", "reject", False)
    for code in ("inv-violated", "inv-unverified"):
        add(code, "inv-rule", "reject", False)
    return table


CODES = _codes()
CONFIRMABLE = frozenset(code for code, (_s, _v, ok) in CODES.items() if ok)
UNCONFIRMABLE = frozenset(CODES) - CONFIRMABLE


def is_confirmable(code):
    return code in CONFIRMABLE


def detector_label(code):
    """劇本標籤取第一個 `-` 之前。`a12-…` → `A12`。撤銷類沒有標籤。"""
    if code not in CODES:
        _bad("理由代碼")
    head, sep, _rest = code.partition("-")
    if not sep or len(head) < 2 or head[0] != "a" or not head[1:].isdigit():
        return None
    number = int(head[1:])
    if not 1 <= number <= 15 or head != "a%d" % number:
        return None
    return "A%d" % number


def _dim_code_ok(value):
    """維度代碼：Null、Bool、Int 0～9999，或合文法的 Str。"""
    if value is V.NULL:
        return True
    if isinstance(value, V.Bool):
        return True
    if isinstance(value, V.Int):
        return 0 <= value.value <= DIM_INT_MAX
    if isinstance(value, V.Str):
        raw = value.text.encode("utf-8")
        if not 1 <= len(raw) <= 32 or _DIM_STR_RE.fullmatch(value.text) is None:
            return False
        return sum(1 for ch in value.text if "0" <= ch <= "9") <= 4
    return False


def _dim_list(dims):
    if dims is None:
        _bad("維度")
    items = []
    for dim in dims:
        value = _as_value(dim)
        if not _dim_code_ok(value):
            _bad("維度")
        items.append(value)
    if len(items) > MAX_DIMS:
        _bad("維度")
    return V.List(items)


def dim_project(value):
    """單欄投影。不存在與 Null → Null；合規 → 原值；其餘 → Null。

    清單與對照表也是 Null，不回 Invalid。整筆讀不到時維度清單是 Null，
    由呼叫端處理，不進這個函式。
    """
    if value is None or isinstance(value, (list, tuple, dict)):
        return V.NULL
    if isinstance(value, V.Value):
        if not _is_scalar(value):
            return V.NULL
    else:
        value = _as_value(value)
    if _dim_code_ok(value):
        return value
    return V.NULL


def _slots_for_shape(shape, table, dims, target):
    if shape == "all-null":
        if table is not None or dims is not None or target is not None:
            _bad("對象")
        return V.NULL, V.NULL, V.NULL
    if shape == "group":
        if dims is None or target is not None:
            _bad("對象")
        return V.Str(_table_name(table)), _dim_list(dims), V.NULL
    if shape == "table":
        if dims is not None or target is not None:
            _bad("對象")
        return V.Str(_table_name(table)), V.NULL, V.NULL
    if shape == "field":
        if dims is not None:
            _bad("對象")
        return V.Str(_table_name(table)), V.NULL, V.Str(_field_name(target))
    if shape == "canary":
        if table != "_canary" or dims is not None:
            _bad("對象")
        return V.Str("_canary"), V.NULL, V.Str(_record_id(target))
    if shape == "anchor":
        if table is not None or dims is not None or target != "trust/anchor.vtx":
            _bad("對象")
        return V.NULL, V.NULL, V.Str("trust/anchor.vtx")
    if shape == "actor":
        if table is not None or dims is not None:
            _bad("對象")
        return V.NULL, V.NULL, V.Str(_text(target, "行為者"))
    if shape == "control":
        if dims is not None or table not in CONTROL_TABLES:
            _bad("對象")
        return V.Str(table), V.NULL, V.Str(_record_id(target))
    if shape == "guard-freeze":
        if table != "_guard" or dims is not None or target != "freeze":
            _bad("對象")
        return V.Str("_guard"), V.NULL, V.Str("freeze")
    if shape == "guard-limits":
        if table != "_guard" or dims is not None or target != "limits":
            _bad("對象")
        return V.Str("_guard"), V.NULL, V.Str("limits")
    if shape == "session":
        if table != "_sessions" or dims is not None:
            _bad("對象")
        return V.Str("_sessions"), V.NULL, V.Str(_hex64(target, "id"))
    if shape == "claim":
        if table != "_claims" or dims is not None:
            _bad("對象")
        return V.Str("_claims"), V.NULL, V.Str(_hex64(target, "id"))
    if shape == "grant":
        if table != "_grants" or dims is not None:
            _bad("對象")
        return V.Str("_grants"), V.NULL, V.Str(_hex64(target, "id"))
    if shape == "inv-rule":
        if table != "_guard" or dims is not None:
            _bad("對象")
        return V.Str("_guard"), V.NULL, V.Str(_rule_id(target))
    _bad("對象")


def _object_slots(shapes, table, dims, target):
    last = None
    for shape in shapes:
        try:
            return _slots_for_shape(shape, table, dims, target)
        except E8Error as exc:
            last = exc
    if last is not None:
        raise last
    _bad("對象")


def reason_instance(code, table=None, dims=None, target=None, version=1):
    """實例 = List[代碼, 語意版本, List[表或 Null, 維度或 Null, 目標或 Null]]。"""
    if code not in CODES:
        _bad("理由代碼")
    if type(version) is not int or version != 1:
        _bad("語意版本")
    slots = _object_slots(CODES[code][0], table, dims, target)
    return V.List([V.Str(code), V.Int(1), V.List(list(slots))])


def parse_reason_instance(value):
    """解碼路徑。表外代碼、版本不是 1、三格不合，都是 Invalid。回實例本身。"""
    if not isinstance(value, V.List) or len(value.items) != 3:
        _bad("理由實例")
    code_v, ver_v, obj = value.items
    if not isinstance(code_v, V.Str) or not isinstance(ver_v, V.Int) or not isinstance(obj, V.List):
        _bad("理由實例")
    if len(obj.items) != 3:
        _bad("理由實例")
    if code_v.text not in CODES or ver_v.value != 1:
        _bad("理由代碼")
    again = reason_instance(code_v.text, *_slots_to_args(code_v.text, obj.items), version=1)
    if V.ce_encode(again) != V.ce_encode(value):
        _bad("對象")
    return value


def _slots_to_args(code, slots):
    s0, s1, s2 = slots
    table = s0.text if isinstance(s0, V.Str) else None
    if s0 is not V.NULL and not isinstance(s0, V.Str):
        _bad("對象")
    if s1 is V.NULL:
        dims = None
    elif isinstance(s1, V.List):
        dims = []
        for dim in s1.items:
            if not _dim_code_ok(dim):
                _bad("維度")
            dims.append(dim)
    else:
        _bad("對象")
    if s2 is V.NULL:
        target = None
    elif isinstance(s2, V.Str):
        target = s2.text
    else:
        _bad("對象")
    shapes = CODES[code][0]
    if shapes == ("all-null",):
        return None, None, None
    if shapes == ("anchor",):
        return None, None, target
    if shapes == ("actor",):
        return None, None, target
    return table, dims, target


def reason_key(instance):
    """SHA256("cretula/v1/confirm-reason\\0" ‖ CE(實例))。"""
    parse_reason_instance(instance)
    return sha256(DOM_CONFIRM_REASON + V.ce_encode(instance))


def group_value(table, dims):
    """適用組 = List[Str 表, List 或 Null]。空維度是空清單。組不明是 Null，不是空清單。"""
    _table_name(table)
    second = V.NULL if dims is None else _dim_list(dims)
    return V.List([V.Str(table), second])


def bound_key(group, metric):
    """項目鍵。group 是 None（全域）或 (表, 維度序列或 None)。"""
    if metric in METRIC_GROUP:
        if group is None:
            _bad("指標代碼")
        table, dims = group
        group_v = group_value(table, dims)
    elif metric in METRIC_GLOBAL:
        if group is not None:
            _bad("指標代碼")
        group_v = V.NULL
    else:
        _bad("指標代碼")
    return sha256(DOM_CONFIRM_BOUND + V.ce_encode(V.List([group_v, V.Str(metric)])))


def _dims_tuple(dims):
    if dims is None:
        return None
    return tuple(dims)


def without_own_session_header(impacts, table="_sessions", dims=()):
    """Exclude the commit's own session header from group impact counts.

    Subtracts 1 from inserted for the target group and removes the entry if 0.
    Raises Invalid if the group has no inserted count or would go negative.
    """
    target = (table, _dims_tuple(dims))
    found = False
    out = []
    for group, metric, value in impacts:
        number = _nn(value, "影響")
        key = None if group is None else (group[0], _dims_tuple(group[1]))
        if key == target and metric == "inserted":
            if found:
                _bad("影響")
            found = True
            if number < 1:
                _bad("影響")
            number -= 1
            if number == 0:
                continue
        out.append((group, metric, number))
    if not found:
        _bad("影響")
    return out


def nominal_session_id(headers):
    """重放：本步新增、actor 不是 unattributed 的標頭裡，id 的 UTF-8 序最小者。

    沒有就回 None（呼叫端改用合成標頭）。只選名義那一筆，扣影響時仍只扣 1。
    """
    chosen = None
    for rid, actor in headers:
        _record_id(rid)
        if actor == "unattributed":
            continue
        if not isinstance(actor, str):
            _bad("行為者")
        if chosen is None or _utf8(rid) < _utf8(chosen):
            chosen = rid
    return chosen


# ---------------------------------------------------------------------------
# change_digest
# ---------------------------------------------------------------------------
class Change(object):
    """一筆 (表, id, 改前, 改後)。

    claim_kind 只在「新增的 _claims」有意義：字串 "confirm" 不進清單；
    None 表示讀不出 kind（遮蔽版），照列。省略跟 None 一樣。
    """

    __slots__ = ("table", "id", "before", "after", "claim_kind")

    def __init__(self, table, rid, before, after, claim_kind=_OMITTED):
        self.table = _text(table, "表")
        self.id = _text(rid, "id")
        self.before = None if before is None else _b32(before, "改前")
        self.after = None if after is None else _b32(after, "改後")
        if claim_kind is _OMITTED or claim_kind is None or isinstance(claim_kind, str):
            self.claim_kind = claim_kind
        else:
            _bad("kind")


def _excluded(row):
    if row.before is not None:
        return False
    if row.table == "_reports":
        return True
    if row.table == "_claims" and row.claim_kind == "confirm":
        return True
    return False


def normalize_changes(rows):
    """拿掉不進清單的筆，再依 (表, id) 的 UTF-8 位元組序嚴格遞增。"""
    kept = []
    for row in rows:
        if not isinstance(row, Change):
            _bad("改動")
        if row.before == row.after:
            continue
        if _excluded(row):
            continue
        kept.append(row)
    kept = _strict_sorted(kept, lambda row: (_utf8(row.table), _utf8(row.id)))
    return kept


def _hash_or_null(raw):
    if raw is None:
        return V.NULL
    return V.Bytes(raw)


def collect_revert_sessions(pairs, commit_session):
    """新增的 _reverts 裡，by_session 等於提交工作階段的那些 session。

    pairs 是 (by_session, session)，都是 32 位元組。還沒排序去重。
    """
    commit = _b32(commit_session, "session")
    found = []
    for by_session, session in pairs:
        if _b32(by_session, "by_session") == commit:
            found.append(_b32(session, "session"))
    return found


def op_params_value(op_kind, revert_sessions=()):
    """P。revert 是排序去重的 List[Bytes32]（可以是空清單）；其餘是 Null。"""
    if op_kind not in OP_KINDS:
        _bad("op_kind")
    if op_kind != "revert":
        if revert_sessions:
            _bad("op_params")
        return V.NULL
    uniq = []
    seen = set()
    for raw in revert_sessions:
        digest = _b32(raw, "session")
        if digest not in seen:
            seen.add(digest)
            uniq.append(digest)
    uniq.sort()
    return V.List([V.Bytes(item) for item in uniq])


def op_params_hash(op_kind, revert_sessions=()):
    params = op_params_value(op_kind, revert_sessions)
    return sha256(DOM_CHANGE_PARAMS + V.ce_encode(params))


def change_map(op_kind, rows, revert_sessions=()):
    """四鍵 Map，順序固定，不排序。"""
    if op_kind not in OP_KINDS:
        _bad("op_kind")
    changes = []
    for row in normalize_changes(rows):
        changes.append(
            V.List(
                [
                    V.Str(row.table),
                    V.Str(row.id),
                    _hash_or_null(row.before),
                    _hash_or_null(row.after),
                ]
            )
        )
    return V.Map(
        [
            ("version", V.Int(1)),
            ("op_kind", V.Str(op_kind)),
            ("op_params", V.Bytes(op_params_hash(op_kind, revert_sessions))),
            ("changes", V.List(changes)),
        ]
    )


def change_digest(op_kind, rows, revert_sessions=()):
    """SHA256("cretula/v1/change\\0" ‖ CE(Map))。"""
    return sha256(DOM_CHANGE + V.ce_encode(change_map(op_kind, rows, revert_sessions)))


# 規格寫出的 Map 開頭。每張 change map 都該以這段起頭。
CHANGE_MAP_HEAD = bytes([0x08, 0x04, 0x07]) + b"version" + bytes([0x03, 0x02])


# ---------------------------------------------------------------------------
# 報告
# ---------------------------------------------------------------------------
def _op_args(entry, args):
    if entry not in ENTRY_CODES:
        _bad("entry")
    if entry == "revert-sessions" and args is not None:
        # Batched revert args v1: List[Int 1, List[Bytes32 session],
        # List[List[Str table, Str id]], Bool is_last], with sessions and
        # record keys strictly sorted; whole-step revert keeps Null.
        version, sessions, records, last = args
        if version != REVERT_BATCH_ARGS_VERSION or not isinstance(last, bool) or not sessions or not records:
            _bad("args")
        hashes = _strict_sorted([V.Bytes(_b32(s, "session")) for s in sessions], lambda b: b.data)
        rows = _strict_sorted(
            [V.List([V.Str(_table_name(t)), V.Str(_record_id(r))]) for t, r in records],
            lambda row: (_utf8(row.items[0].text), _utf8(row.items[1].text)),
        )
        return V.List([V.Int(REVERT_BATCH_ARGS_VERSION), V.List(hashes), V.List(rows), V.Bool(last)])
    if entry in NULL_ARG_ENTRIES:
        if args is not None:
            _bad("args")
        return V.NULL
    if entry == "restore-at":
        # Deduplicated keys sorted in (table, id) UTF-8 order.
        millis, keys = args
        _i64(millis, "T0")
        unique = set()
        for table, rid in keys:
            unique.add((_utf8(_table_name(table)), _utf8(_record_id(rid)), table, rid))
        rows = [V.List([V.Str(table), V.Str(rid)]) for _t, _r, table, rid in sorted(unique)]
        return V.List([V.Int(millis), V.List(rows)])
    if entry == "undelete":
        rows = []
        seen = set()
        for table, rid, digest in args:
            table = _table_name(table)
            rid = _record_id(rid)
            key = (_utf8(table), _utf8(rid))
            if key in seen:
                _bad("args")
            seen.add(key)
            rows.append(
                V.List(
                    [
                        V.Str(table),
                        V.Str(rid),
                        V.Bytes(_b32(digest, "版本")),
                    ]
                )
            )
        rows = _strict_sorted(rows, lambda row: (_utf8(row.items[0].text), _utf8(row.items[1].text)))
        return V.List(rows)
    if entry == "purge":
        return V.Bytes(_b32(args, "plan_hash"))
    if entry == "freeze":
        reason, epoch = args
        if not is_reason_code(reason):
            _bad("原因代碼")
        _nn(epoch, "世代")
        return V.List([V.Str(reason), V.Bytes(epoch_bytes(epoch))])
    if entry == "suspend":
        return V.Bytes(_b32(args, "suspend_id"))
    _bad("entry")


def build_op(kind, params, entry, args=None):
    """報告裡的 op。params 是 P 本身，不是雜湊。"""
    if kind not in OP_KINDS:
        _bad("op_kind")
    if entry not in ENTRY_CODES:
        _bad("entry")
    if kind == "revert":
        if not isinstance(params, (list, tuple)):
            _bad("op_params")
        params_v = op_params_value("revert", params)
    else:
        if params is not None:
            _bad("op_params")
        params_v = V.NULL
    return V.Map(
        [
            ("kind", V.Str(kind)),
            ("params", params_v),
            ("entry", V.Str(entry)),
            ("args", _op_args(entry, args)),
        ]
    )


def _root_or_null(value, what):
    if value is None:
        return V.NULL
    return V.Bytes(_b32(value, what))


def build_policy(guard, policy, schema):
    return V.Map(
        [
            ("guard", _root_or_null(guard, "guard")),
            ("policy", _root_or_null(policy, "policy")),
            ("schema", _root_or_null(schema, "schema")),
        ]
    )


def _group_second(dims):
    if dims is None:
        return V.NULL
    return _dim_list(dims)


def _group_key(table, dims):
    return (_utf8(table), V.ce_encode(_group_second(dims)))


def build_groups(rows):
    """Each row: table, dims or Null, before, inserted, changed, removed, moved_in, after.

    Unknown group (second element Null) requires before == 0 and after == 0.
    Rows with all four change counters equal to 0 are non-canonical and rejected
    on encode and decode.
    """
    built = []
    for row in rows:
        table, dims, before, inserted, changed, removed, moved_in, after = row
        _table_name(table)
        nums = [_nn(n, "組") for n in (before, inserted, changed, removed, moved_in, after)]
        if dims is None and (nums[0] != 0 or nums[5] != 0):
            _bad("組")
        if nums[1:5] == [0, 0, 0, 0]:
            _bad("組")
        built.append((table, dims, nums))
    built = _strict_sorted(built, lambda item: _group_key(item[0], item[1]))
    out = []
    for table, dims, nums in built:
        out.append(V.List([V.Str(table), _group_second(dims)] + [V.Int(n) for n in nums]))
    return V.List(out)


def build_fields(rows):
    """Rows with cleared == shrunk == changed == 0 are non-canonical and rejected on encode and decode."""
    built = []
    for table, field, baseline, cleared, shrunk, changed in rows:
        _table_name(table)
        _field_name(field)
        nums = [_nn(n, "欄位") for n in (baseline, cleared, shrunk, changed)]
        if nums[1:] == [0, 0, 0]:
            _bad("欄位")
        built.append((table, field, nums))
    built = _strict_sorted(built, lambda item: (_utf8(item[0]), _utf8(item[1])))
    return V.List(
        [
            V.List([V.Str(table), V.Str(field)] + [V.Int(n) for n in nums])
            for table, field, nums in built
        ]
    )


def build_trust(
    loss_weight=0,
    records_dropped=(),
    audits_invalidated=0,
    claims_gained=0,
    claims_lost=0,
    a1_score=0,
):
    summed = {}
    for src, dst, count in records_dropped:
        src_n = _i64(src, "級別")
        dst_n = _i64(dst, "級別")
        count_n = _nn(count, "筆數")
        if src_n <= dst_n:
            _bad("級別")
        key = (src_n, dst_n)
        summed[key] = summed.get(key, 0) + count_n
        if summed[key] > V.I64_MAX:
            _limit("筆數")
    ordered = _strict_sorted(
        [(src_n, dst_n, count_n) for (src_n, dst_n), count_n in summed.items() if count_n != 0],
        lambda item: (item[0], item[1]),
    )
    drops = [V.List([V.Int(src_n), V.Int(dst_n), V.Int(count_n)]) for src_n, dst_n, count_n in ordered]
    return V.Map(
        [
            ("loss_weight", V.Int(_nn(loss_weight, "loss_weight"))),
            ("records_dropped", V.List(drops)),
            ("audits_invalidated", V.Int(_nn(audits_invalidated, "audits_invalidated"))),
            ("claims_gained", V.Int(_nn(claims_gained, "claims_gained"))),
            ("claims_lost", V.Int(_nn(claims_lost, "claims_lost"))),
            ("a1_score", V.Int(_nn(a1_score, "a1_score"))),
        ]
    )


def build_export(rows):
    built = []
    for name, before, after, kind, version in rows:
        _text(name, "匯出")
        if kind not in EXPORT_KIND:
            _bad("匯出")
        built.append(
            (
                name,
                _nn(before, "匯出"),
                _nn(after, "匯出"),
                kind,
                _nn(version, "匯出"),
            )
        )
    built = _strict_sorted(built, lambda item: _utf8(item[0]))
    return V.List(
        [
            V.List([V.Str(name), V.Int(before), V.Int(after), V.Str(kind), V.Int(version)])
            for name, before, after, kind, version in built
        ]
    )


def _l5(values):
    if len(values) != 5:
        _bad("額度")
    return V.List([V.Int(_nn(n, "額度")) for n in values])


def build_grant(grant_id, status, used_before, used_after, limits):
    if status not in GRANT_STATUS:
        _bad("憑證")
    return V.Map(
        [
            ("id", V.Bytes(_b32(grant_id, "grant"))),
            ("status", V.Str(status)),
            ("used_before", _l5(used_before)),
            ("used_after", _l5(used_after)),
            ("limits", _l5(limits)),
        ]
    )


def build_drift(baseline, groups):
    built = []
    for table, dims, base_count, cumulative in groups:
        _table_name(table)
        built.append((table, dims, _nn(base_count, "漂移"), _nn(cumulative, "漂移")))
    built = _strict_sorted(built, lambda item: _group_key(item[0], item[1]))
    rows = []
    for table, dims, base_count, cumulative in built:
        rows.append(
            V.List(
                [
                    V.Str(table),
                    _group_second(dims),
                    V.Int(base_count),
                    V.Int(cumulative),
                ]
            )
        )
    return V.Map([("baseline", V.Bytes(_b32(baseline, "baseline"))), ("groups", V.List(rows))])


def build_rate(window_sum=0, events=()):
    """事件依時間數值序嚴格遞增。同一毫秒兩筆是 Invalid。本次事件不放進 events。"""
    built = []
    for when, score in events:
        built.append((_i64(when, "時間"), _nn(score, "分數")))
    built = _strict_sorted(built, lambda item: (item[0],))
    return V.Map(
        [
            ("window_sum", V.Int(_nn(window_sum, "window_sum"))),
            (
                "events",
                V.List([V.List([V.Int(when), V.Int(score)]) for when, score in built]),
            ),
        ]
    )


def _sample_sort_key(row):
    table = _utf8(row.items[0].text)
    rid = _utf8(row.items[1].text)
    path = row.items[2]
    if path is V.NULL:
        path_key = (0,)
    else:
        path_key = (1, _utf8(path.text))
    return (table, rid, path_key)


def _sample_tuple_key(sample):
    table, rid, path = sample
    path_key = (0,) if path is None else (1, _utf8(path))
    return (_utf8(table), _utf8(rid), path_key)


def build_invariants(rows):
    """每列四格：規則 id、狀態、違反筆數、違反項。違反項至多 20，筆數照實。"""
    built = []
    for rule_id, status, count, violations in rows:
        rule_id = _rule_id(rule_id)
        if status not in INVARIANT_STATUS:
            _bad("不變量")
        count_n = _nn(count, "違反筆數")
        pairs = []
        for key, magnitude in violations:
            pairs.append(V.List([V.Str(_hex64(key, "違反鍵")), V.Int(_nn(magnitude, "幅度"))]))
        if len(pairs) > SAMPLE_BUDGETS[0]:
            _bad("違反項")
        if count_n < len(pairs):
            _bad("違反筆數")
        pairs = _strict_sorted(pairs, lambda pair: _utf8(pair.items[0].text))
        built.append((rule_id, status, count_n, pairs))
    built = _strict_sorted(built, lambda item: _utf8(item[0]))
    out = []
    for rule_id, status, count_n, pairs in built:
        out.append(V.List([V.Str(rule_id), V.Str(status), V.Int(count_n), V.List(pairs)]))
    return V.List(out)


def _sample_rows(samples):
    rows = []
    for table, rid, path in samples:
        path_v = V.NULL if path is None else V.Str(_field_name(path))
        rows.append(V.List([V.Str(_table_name(table)), V.Str(_record_id(rid)), path_v]))
    rows = _strict_sorted(rows, _sample_sort_key)
    if len(rows) > SAMPLE_BUDGETS[0]:
        _bad("樣本")
    return rows


def _severity(name, what):
    if name not in SEVERITY_VOCAB:
        _bad(what)
    return name


def build_reasons(rows):
    """每列：代碼、版本、對象、原始、豁免後、有效、筆數、樣本。"""
    built = []
    for instance, raw, waived, effective, count, samples in rows:
        parse_reason_instance(instance)
        code = instance.items[0].text
        allowed = CODES[code][1]
        if not CODES[code][2]:
            if (raw, waived, effective) != ("reject", "reject", "reject"):
                _bad("嚴重度")
        elif raw not in allowed:
            _bad("嚴重度")
        _severity(waived, "嚴重度")
        _severity(effective, "嚴重度")
        obj = instance.items[2]
        sample_rows = _sample_rows(samples)
        built.append(
            (
                code,
                1,
                V.ce_encode(obj),
                instance,
                raw,
                waived,
                effective,
                _nn(count, "筆數"),
                sample_rows,
            )
        )
    built = _strict_sorted(built, lambda item: (item[0], item[1], item[2]))
    out = []
    for item in built:
        _code, _ver, _ce, instance, raw, waived, effective, count, sample_rows = item
        out.append(
            V.List(
                [
                    instance.items[0],
                    instance.items[1],
                    instance.items[2],
                    V.Str(raw),
                    V.Str(waived),
                    V.Str(effective),
                    V.Int(count),
                    V.List(sample_rows),
                ]
            )
        )
    return V.List(out)


def aggregate_reason_hits(hits):
    """同一理由鍵合成一列。hits 是 (實例, 原始嚴重度, 單位, 樣本或 None)。

    筆數是單位去重後的個數。原始嚴重度取最大。樣本是位置去重、排序後的前 20 個。
    回 (實例, 原始, 筆數, 樣本)。豁免後與有效嚴重度由呼叫端再填。
    """
    grouped = {}
    order = []
    for instance, raw, unit, sample in hits:
        parse_reason_instance(instance)
        if raw not in SEVERITY_VOCAB:
            _bad("嚴重度")
        key = reason_key(instance)
        if key not in grouped:
            grouped[key] = {
                "instance": instance,
                "raw": raw,
                "units": [],
                "samples": [],
            }
            order.append(key)
        else:
            if V.ce_encode(grouped[key]["instance"]) != V.ce_encode(instance):
                _bad("理由")
        bucket = grouped[key]
        if _SEV_RANK[raw] > _SEV_RANK[bucket["raw"]]:
            bucket["raw"] = raw
        if unit not in bucket["units"]:
            bucket["units"].append(unit)
        if sample is not None and sample not in bucket["samples"]:
            bucket["samples"].append(sample)
    out = []
    for key in order:
        bucket = grouped[key]
        samples = sorted(bucket["samples"], key=_sample_tuple_key)[: SAMPLE_BUDGETS[0]]
        out.append((bucket["instance"], bucket["raw"], len(bucket["units"]), samples))
    return out


def inv_instance_key(parts):
    """SHA256("cretula/v1/inv-instance\\0" ‖ CE(L))。回 32 位元組。

    unique 的 L 是 [Str 表, Str 組內最小 id]。違反鍵是這個值的 64 位小寫十六進位。
    """
    values = []
    for part in parts:
        values.append(part if isinstance(part, V.Value) else _as_value(part))
    return sha256(DOM_INV_INSTANCE + V.ce_encode(V.List(values)))


def violation_key(parts):
    return inv_instance_key(parts).hex()


def _path_value(fields, name):
    """Field lookup for unique rules: match top-level field first, otherwise traverse
    dotted nested map segments (e.g., `body.text` reads `text` inside map `body`).
    Returns None if absent; accepts dict or V.Map.
    """
    if fields is None:
        return None
    if name in fields:
        return fields[name]
    segs = name.split(".")
    if len(segs) < 2 or segs[0] not in fields:
        return None
    cur = fields[segs[0]]
    for seg in segs[1:]:
        if isinstance(cur, V.Map):
            cur = dict(cur.entries)
        if not isinstance(cur, dict) or seg not in cur:
            return None
        cur = cur[seg]
    return cur


def _field_ce(fields, name):
    value = _path_value(fields, name)
    if value is None:
        return V.ce_encode(V.NULL)
    return V.ce_encode(_as_value(value))


def unique_conflict_groups(records, scope_fields, target_field):
    """records 是 (id, 欄位或 None)。None 是讀不到，不入組。

    目標不存在或 Null 不入組。範圍欄位不存在當 Null。比原值的 CE，不做維度投影。
    欄位名照 `_path_value`：先找同名頂層，找不到才讀巢狀。
    回 (最小 id, id 清單, 幅度)。幅度是組內筆數 − 1。
    """
    buckets = {}
    for rid, fields in records:
        _record_id(rid)
        value = _path_value(fields, target_field)
        if value is None:
            continue
        target = _as_value(value)
        if target is V.NULL:
            continue
        scope = tuple(_field_ce(fields, name) for name in scope_fields)
        key = (scope, V.ce_encode(target))
        buckets.setdefault(key, []).append(rid)
    groups = []
    for ids in buckets.values():
        if len(ids) < 2:
            continue
        ordered = sorted(ids, key=_utf8)
        groups.append((ordered[0], ordered, len(ordered) - 1))
    groups.sort(key=lambda item: _utf8(item[0]))
    return groups


def unique_revoke_not_worse(after_groups, current_groups, baseline_groups):
    """撤銷後每個衝突組的 id 集合，要是目前或基準裡某一組的子集。"""
    pool = [set(group) for group in list(current_groups) + list(baseline_groups)]
    for group in after_groups:
        ids = set(group)
        if not any(ids <= other for other in pool):
            return False
    return True


def build_unverified(rows):
    """相同的 (id, 原因) 只留一列（去重），再依 UTF-8 序。"""
    built = set()
    for name, cause in rows:
        _text(name, "未核驗")
        if cause not in UNVERIFIED_CAUSE:
            _bad("未核驗")
        built.add((name, cause))
    ordered = sorted(built, key=lambda item: (_utf8(item[0]), _utf8(item[1])))
    return V.List([V.List([V.Str(name), V.Str(cause)]) for name, cause in ordered])


def build_disabled(names):
    """去重後依 UTF-8 序，所以 a10 在 a2 前。"""
    built = set()
    for name in names:
        if name not in DETECTORS:
            _bad("偵測器")
        built.add(name)
    return V.List([V.Str(name) for name in sorted(built, key=_utf8)])


def build_roots(db, levels=None):
    """第 1 版 levels 固定 Null。空清單留給以後「算過但沒有級別」。"""
    if levels is not None:
        _bad("roots.levels")
    return V.Map([("db", V.Bytes(_b32(db, "db"))), ("levels", V.NULL)])


def build_verdict(kind, severity=None):
    """只准 allow/Null、confirm/low|high|critical、reject/Null。"""
    if kind == "allow" or kind == "reject":
        if severity is not None:
            _bad("判定")
        sev = V.NULL
    elif kind == "confirm":
        if severity not in ("low", "high", "critical"):
            _bad("判定")
        sev = V.Str(severity)
    else:
        _bad("判定")
    return V.Map([("kind", V.Str(kind)), ("severity", sev)])


def _leb_len(n):
    if type(n) is not int or n < 0:
        _bad("長度")
    length = 1
    while n > 0x7F:
        n >>= 7
        length += 1
        if length > 10:
            _limit("長度")
    return length


def record_len(table, rid, fields):
    """Full record object byte length (0x01 prefix, 16-byte nonces), excluding object header.

    fields 是 (名稱, 值) 的頂層欄位，順序照紀錄。值用 CE。
    """
    table_b = _table_name(table).encode("utf-8")
    rid_b = _record_id(rid).encode("utf-8")
    n = len(fields)
    total = 1 + _leb_len(len(table_b)) + len(table_b) + _leb_len(len(rid_b)) + len(rid_b) + _leb_len(n)
    bodies = []
    for name, value in fields:
        name_b = _field_name(name).encode("utf-8")
        encoded = V.ce_encode(_as_value(value))
        bodies.append(encoded)
        total += _leb_len(len(name_b)) + len(name_b) + 16 + _leb_len(len(encoded))
    for encoded in bodies:
        total += len(encoded)
    if total > V.I64_MAX:
        _limit("預算")
    return total


def budget_bytes(rows):
    """rows 是 (表, id, 欄位或 None)。None 是刪除、遮蔽或 PurgeHeld，計 0。"""
    total = 0
    for table, rid, fields in rows:
        if fields is None:
            continue
        total += record_len(table, rid, fields)
        if total > V.I64_MAX:
            _limit("預算")
    return total


def build_budget(objects, nbytes=None, rows=None):
    """objects 是改動清單列數。rows 有給時 bytes 由 record_len 相加。"""
    if rows is not None:
        nbytes = budget_bytes(rows)
    return V.Map(
        [
            ("objects", V.Int(_nn(objects, "預算"))),
            ("bytes", V.Int(_nn(nbytes, "預算"))),
        ]
    )


def build_report(
    op,
    session,
    actor,
    instruction_ref,
    policy,
    trust_view,
    digest,
    db,
    groups=(),
    fields=(),
    trust=None,
    export=(),
    grant=None,
    drift=None,
    rate=None,
    invariants=(),
    reasons=(),
    unverified=(),
    disabled=(),
    verdict=("allow", None),
    budget=(0, 0),
):
    """22 鍵、宣告順序，不是位元組序。"""
    if not isinstance(op, V.Map):
        _bad("op")
    if not isinstance(actor, str) or not isinstance(instruction_ref, str):
        _bad("報告")
    if trust is None:
        trust = build_trust()
    if rate is None:
        rate = build_rate()
    if grant is not None and not isinstance(grant, V.Map):
        _bad("憑證")
    if drift is not None and not isinstance(drift, V.Map):
        _bad("漂移")
    kind, severity = verdict
    report = V.Map(
        [
            ("version", V.Int(1)),
            ("op", op),
            ("session", V.Bytes(_b32(session, "session"))),
            ("actor", V.Str(actor)),
            ("instruction_ref", V.Str(instruction_ref)),
            ("policy", policy if isinstance(policy, V.Map) else build_policy(*policy)),
            ("trust_view", V.Bytes(_b32(trust_view, "trust_view"))),
            ("change_digest", V.Bytes(_b32(digest, "change_digest"))),
            ("groups", groups if isinstance(groups, V.List) else build_groups(groups)),
            ("fields", fields if isinstance(fields, V.List) else build_fields(fields)),
            ("trust", trust),
            ("export", export if isinstance(export, V.List) else build_export(export)),
            ("grant", V.NULL if grant is None else grant),
            ("drift", V.NULL if drift is None else drift),
            ("rate", rate),
            ("invariants", invariants if isinstance(invariants, V.List) else build_invariants(invariants)),
            ("reasons", reasons if isinstance(reasons, V.List) else build_reasons(reasons)),
            ("unverified", unverified if isinstance(unverified, V.List) else build_unverified(unverified)),
            ("disabled", disabled if isinstance(disabled, V.List) else build_disabled(disabled)),
            ("roots", build_roots(db)),
            ("verdict", build_verdict(kind, severity)),
            ("budget", build_budget(budget[0], budget[1])),
        ]
    )
    if [key for key, _value in report.entries] != list(REPORT_KEYS):
        _bad("報告")
    return report


def _truncate_samples(report, budget):
    """樣本與第 16 鍵的違反項一起截到 budget。筆數與違反筆數不改。"""
    entries = []
    for key, value in report.entries:
        if key == "reasons":
            rows = []
            for row in value.items:
                samples = row.items[-1]
                if len(samples.items) > budget:
                    samples = V.List(samples.items[:budget])
                rows.append(V.List(list(row.items[:-1]) + [samples]))
            value = V.List(rows)
        elif key == "invariants":
            rows = []
            for row in value.items:
                pairs = row.items[3]
                if len(pairs.items) > budget:
                    pairs = V.List(pairs.items[:budget])
                rows.append(V.List(list(row.items[:3]) + [pairs]))
            value = V.List(rows)
        entries.append((key, value))
    return V.Map(entries)


def report_body_bytes(report, max_bytes=REPORT_MAX_BYTES):
    """樣本上限 20。本文超過 max_bytes 就改成 5、再改成 0。仍超過是 Limit。

    筆數欄不跟著縮。初始超過 20 個樣本或違反項是 Invalid，不先截。
    """
    if [key for key, _value in report.entries] != list(REPORT_KEYS):
        _bad("報告")
    fields = dict(report.entries)
    for row in fields["reasons"].items:
        if len(row.items[-1].items) > SAMPLE_BUDGETS[0]:
            _bad("樣本")
    for row in fields["invariants"].items:
        if len(row.items) != 4 or len(row.items[3].items) > SAMPLE_BUDGETS[0]:
            _bad("違反項")
    current = report
    for index, budget in enumerate(SAMPLE_BUDGETS):
        if index:
            current = _truncate_samples(report, budget)
        raw = V.ce_encode(current)
        if len(raw) <= max_bytes:
            return raw
    _limit("report")


def report_hash(body):
    """SHA256("cretula/v1/report\\0" ‖ 本文位元組)。"""
    if not isinstance(body, (bytes, bytearray)):
        _bad("報告")
    return sha256(DOM_REPORT + bytes(body))


def report_id(body):
    """_reports 的 id：雜湊的 64 位小寫十六進位。"""
    return report_hash(body).hex()


def _map_keys(value, keys, what):
    if not isinstance(value, V.Map) or [key for key, _val in value.entries] != list(keys):
        _bad(what)
    return dict(value.entries)


def _vs(value):
    if not isinstance(value, V.Str):
        _bad("型別")
    return value.text


def _vi(value):
    if not isinstance(value, V.Int):
        _bad("型別")
    return value.value


def _vb(value):
    if not isinstance(value, V.Bytes):
        _bad("型別")
    return value.data


def _vb32(value):
    return _b32(_vb(value), "雜湊")


def _opt_vb32(value):
    if value is V.NULL:
        return None
    return _vb32(value)


def _items(value):
    if not isinstance(value, V.List):
        _bad("型別")
    return value.items


def _tuple(value, count):
    items = _items(value)
    if len(items) != count:
        _bad("格數")
    return items


def _dims_arg(value):
    if value is V.NULL:
        return None
    return list(_items(value))


def _op_args_from_value(entry, value):
    if entry == "revert-sessions" and value is not V.NULL:
        version, sessions, records, last = _tuple(value, 4)
        if not isinstance(last, V.Bool):
            _bad("args")
        return (
            _vi(version),
            [_vb(s) for s in _items(sessions)],
            [tuple(_vs(item) for item in _tuple(key, 2)) for key in _items(records)],
            last.value,
        )
    if entry == "restore-at":
        millis, keys = _tuple(value, 2)
        return (_vi(millis), [tuple(_vs(item) for item in _tuple(key, 2)) for key in _items(keys)])
    if entry == "undelete":
        rows = []
        for row in _items(value):
            table, rid, digest = _tuple(row, 3)
            rows.append((_vs(table), _vs(rid), _vb(digest)))
        return rows
    if entry in ("purge", "suspend"):
        return _vb(value)
    if entry == "freeze":
        reason, epoch = _tuple(value, 2)
        raw = _vb(epoch)
        if len(raw) != 8:
            _bad("世代")
        return (_vs(reason), int.from_bytes(raw, "big"))
    return None if value is V.NULL else value


def _rebuild_op(value):
    fields = _map_keys(value, ("kind", "params", "entry", "args"), "op")
    kind = _vs(fields["kind"])
    entry = _vs(fields["entry"])
    params = None
    if fields["params"] is not V.NULL:
        params = [_vb(item) for item in _items(fields["params"])]
    return build_op(kind, params, entry, _op_args_from_value(entry, fields["args"]))


def _rebuild_report(value):
    """解出的值逐鍵轉回建構函式的輸入，再用同一套建構函式重編。"""
    f = _map_keys(value, REPORT_KEYS, "報告")
    if _vi(f["version"]) != 1:
        _bad("報告")
    policy = _map_keys(f["policy"], ("guard", "policy", "schema"), "policy")
    groups = []
    for row in _items(f["groups"]):
        items = _tuple(row, 8)
        groups.append((_vs(items[0]), _dims_arg(items[1])) + tuple(_vi(item) for item in items[2:]))
    fields = []
    for row in _items(f["fields"]):
        items = _tuple(row, 6)
        fields.append((_vs(items[0]), _vs(items[1])) + tuple(_vi(item) for item in items[2:]))
    trust = _map_keys(
        f["trust"],
        ("loss_weight", "records_dropped", "audits_invalidated", "claims_gained", "claims_lost", "a1_score"),
        "trust",
    )
    drops = [tuple(_vi(item) for item in _tuple(row, 3)) for row in _items(trust["records_dropped"])]
    export = []
    for row in _items(f["export"]):
        name, before, after, kind, version = _tuple(row, 5)
        export.append((_vs(name), _vi(before), _vi(after), _vs(kind), _vi(version)))
    grant = None
    if f["grant"] is not V.NULL:
        g = _map_keys(f["grant"], ("id", "status", "used_before", "used_after", "limits"), "憑證")
        grant = build_grant(
            _vb(g["id"]),
            _vs(g["status"]),
            [_vi(item) for item in _items(g["used_before"])],
            [_vi(item) for item in _items(g["used_after"])],
            [_vi(item) for item in _items(g["limits"])],
        )
    drift = None
    if f["drift"] is not V.NULL:
        d = _map_keys(f["drift"], ("baseline", "groups"), "漂移")
        rows = []
        for row in _items(d["groups"]):
            table, dims, base_count, cumulative = _tuple(row, 4)
            rows.append((_vs(table), _dims_arg(dims), _vi(base_count), _vi(cumulative)))
        drift = build_drift(_vb(d["baseline"]), rows)
    rate = _map_keys(f["rate"], ("window_sum", "events"), "rate")
    events = [tuple(_vi(item) for item in _tuple(row, 2)) for row in _items(rate["events"])]
    invariants = []
    for row in _items(f["invariants"]):
        rule, status, count, pairs = _tuple(row, 4)
        violations = []
        for pair in _items(pairs):
            key, magnitude = _tuple(pair, 2)
            violations.append((_vs(key), _vi(magnitude)))
        invariants.append((_vs(rule), _vs(status), _vi(count), violations))
    reasons = []
    for row in _items(f["reasons"]):
        items = _tuple(row, 8)
        samples = []
        for sample in _items(items[7]):
            table, rid, path = _tuple(sample, 3)
            samples.append((_vs(table), _vs(rid), None if path is V.NULL else _vs(path)))
        reasons.append(
            (
                V.List(list(items[:3])),
                _vs(items[3]),
                _vs(items[4]),
                _vs(items[5]),
                _vi(items[6]),
                samples,
            )
        )
    unverified = [tuple(_vs(item) for item in _tuple(row, 2)) for row in _items(f["unverified"])]
    disabled = [_vs(item) for item in _items(f["disabled"])]
    roots = _map_keys(f["roots"], ("db", "levels"), "roots")
    if roots["db"] is V.NULL:
        _bad("roots.db")
    if roots["levels"] is not V.NULL:
        _bad("roots.levels")
    verdict = _map_keys(f["verdict"], ("kind", "severity"), "判定")
    severity = None if verdict["severity"] is V.NULL else _vs(verdict["severity"])
    budget = _map_keys(f["budget"], ("objects", "bytes"), "預算")
    return build_report(
        _rebuild_op(f["op"]),
        _vb(f["session"]),
        _vs(f["actor"]),
        _vs(f["instruction_ref"]),
        build_policy(_opt_vb32(policy["guard"]), _opt_vb32(policy["policy"]), _opt_vb32(policy["schema"])),
        _vb(f["trust_view"]),
        _vb(f["change_digest"]),
        _vb(roots["db"]),
        groups=groups,
        fields=fields,
        trust=build_trust(
            loss_weight=_vi(trust["loss_weight"]),
            records_dropped=drops,
            audits_invalidated=_vi(trust["audits_invalidated"]),
            claims_gained=_vi(trust["claims_gained"]),
            claims_lost=_vi(trust["claims_lost"]),
            a1_score=_vi(trust["a1_score"]),
        ),
        export=export,
        grant=grant,
        drift=drift,
        rate=build_rate(_vi(rate["window_sum"]), events),
        invariants=invariants,
        reasons=reasons,
        unverified=unverified,
        disabled=disabled,
        verdict=(_vs(verdict["kind"]), severity),
        budget=(_vi(budget["objects"]), _vi(budget["bytes"])),
    )


def parse_report(body):
    """解碼報告本文並驗 22 鍵全形狀。不合回 Invalid。id 對不對由 load_report_record 查。

    做法：逐鍵讀成建構函式的輸入，用同一套建構函式重編，必須逐位元組等於原文。
    所以型別、格數、閉表、對象形狀、樣本與違反項上限、名稱長度、維度值域、
    排序與聚合，都由編碼那一側的同一份規則判。
    """
    if not isinstance(body, (bytes, bytearray)):
        _bad("報告")
    raw = bytes(body)
    if len(raw) > REPORT_MAX_BYTES:
        _bad("報告")
    try:
        value, pos = V.ce_decode(raw)
    except (V.CretulaError, UnicodeError):
        _bad("報告")
    if pos != len(raw) or not isinstance(value, V.Map):
        _bad("報告")
    if V.ce_encode(_rebuild_report(value)) != raw:
        _bad("報告")
    return value


def load_report_record(record_id, body):
    """_reports 載入。id 不等於本文雜湊，或本文解不出，都是 Unparseable。"""
    try:
        value = parse_report(body)
    except E8Error:
        _unparseable("報告")
    if record_id != report_id(body):
        _unparseable("報告")
    return value


# ---------------------------------------------------------------------------
# Projection for report keys 6 and 7
# ---------------------------------------------------------------------------
def projected_root(leaves):
    """步前有效葉 (id, 紀錄雜湊) 當成一張表，用資料根同一套表樹算根。

    沒有葉回 None：第 6 鍵編 CE Null。
    """
    if not leaves:
        return None
    items = []
    for rid, digest in leaves:
        items.append((_utf8(_record_id(rid)), _b32(digest, "葉")))
    items = _strict_sorted(items, lambda item: item[0])
    return P.build(items).root


def projected_policy(guard, policy, schema):
    return build_policy(projected_root(guard), projected_root(policy), projected_root(schema))


def projected_trust_view(anchor_id, actors):
    """第 7 鍵：view_id(錨, _actors 投影根)。沒有葉時用 prolly 空樹根（補定三）。"""
    root = projected_root(actors)
    if root is None:
        root = P.empty_root()
    return sha256(DOM_TRUST_VIEW + _b32(anchor_id, "anchor_id") + root)


# ---------------------------------------------------------------------------
# 確認何時算數
# ---------------------------------------------------------------------------
class Decision(object):
    """counts 為真：這一筆確認本身算數。

    critical 還要另一把不同角色的鑰匙，needs_pair 為真，單筆不夠完成動作。
    status 是第 5 節的十二個代碼或 ok。gaps 只供診斷，不參與相等。
    """

    __slots__ = ("counts", "status", "gaps", "needs_pair")

    def __init__(self, counts, status, gaps=(), needs_pair=False):
        self.counts = counts
        self.status = status
        self.gaps = tuple(gaps)
        self.needs_pair = needs_pair

    def __repr__(self):
        return "Decision(%r, %r, %r, needs_pair=%r)" % (
            self.counts,
            self.status,
            self.gaps,
            self.needs_pair,
        )

    def __eq__(self, other):
        return (
            isinstance(other, Decision)
            and self.counts == other.counts
            and self.status == other.status
            and self.needs_pair == other.needs_pair
        )


def confirm_body_map(expires_ms, bounds, max_severity, reasons, report_hash_seen):
    """五欄（expires 可省）依位元組序。bounds 是 (項目鍵, 上限) 序列。"""
    if max_severity not in CONFIRM_SEVERITY:
        _bad("max_severity")
    entries = []
    if expires_ms is not None:
        entries.append(("expires_ms", V.Int(_i64(expires_ms, "expires_ms", 1, V.I64_MAX))))
    entries.append(("impact_bounds_seen", _bounds_list(bounds)))
    entries.append(("max_severity", V.Str(max_severity)))
    entries.append(("reasons_acked", _acked_list(reasons)))
    entries.append(("report_hash_seen", V.Bytes(_b32(report_hash_seen, "report_hash"))))
    mapping = V.Map(entries)
    if len(V.ce_encode(mapping)) > CONFIRM_BODY_MAX:
        _limit("confirm body")
    return mapping


def confirm_claim_value(subject_digest, actor, valid_ms, session, body):
    """`confirm` claim written by signers: 7-element List with subject `["change", digest]`.

    The 4 KiB cap applies to the full claim CE, not only the body; exceeding it raises Limit.
    """
    if not isinstance(body, V.Map):
        _bad("confirm body")
    claim = V.List(
        [
            V.Str("confirm"),
            V.List([V.Str("change"), V.Bytes(_b32(subject_digest, "subject"))]),
            V.Str(_text(actor, "actor")),
            V.Int(_i64(valid_ms, "valid_ms", 1, V.I64_MAX)),
            body,
            V.Bytes(_b32(session, "session")),
            V.NULL,
        ]
    )
    if len(V.ce_encode(claim)) > CLAIM_MAX_BYTES:
        _limit("confirm claim")
    return claim


def claim_id(claim):
    """SHA256("cretula/v1/claim\\0" ‖ CE(七欄))。"""
    return sha256(DOM_CLAIM + V.ce_encode(claim))


def claim_signing_message(claim):
    """"cretula/v1/claim-sig\\0" ‖ claim_id。"""
    return DOM_CLAIM_SIG + claim_id(claim)


def _bounds_list(bounds):
    rows = []
    for key, limit in bounds:
        rows.append((_b32(key, "項目鍵"), _nn(limit, "上限")))
    if len(rows) > MAX_BOUND_PAIRS:
        _limit("impact_bounds_seen")
    rows = _strict_sorted(rows, lambda item: item[0])
    flat = []
    for key, limit in rows:
        flat.append(V.Bytes(key))
        flat.append(V.Int(limit))
    return V.List(flat)


def _acked_list(reasons):
    keys = [_b32(key, "理由鍵") for key in reasons]
    if len(keys) > MAX_REASONS_ACKED:
        _limit("reasons_acked")
    keys = _strict_sorted(keys, lambda key: key)
    return V.List([V.Bytes(key) for key in keys])


def _body_entries(body):
    if isinstance(body, V.Map):
        return list(body.entries)
    if isinstance(body, (list, tuple)):
        return [(name, _as_value(value) if not isinstance(value, V.Value) else value) for name, value in body]
    return None


def _decode_bounds(value):
    if not isinstance(value, V.List) or len(value.items) % 2 != 0:
        return None
    pairs = []
    for index in range(0, len(value.items), 2):
        key, limit = value.items[index], value.items[index + 1]
        if not isinstance(key, V.Bytes) or len(key.data) != 32 or not isinstance(limit, V.Int):
            return None
        if limit.value < 0:
            return None
        pairs.append((key.data, limit.value))
    if len(pairs) > MAX_BOUND_PAIRS:
        return None
    for index in range(1, len(pairs)):
        if pairs[index][0] <= pairs[index - 1][0]:
            return None
    return pairs


def _decode_acked(value):
    if not isinstance(value, V.List):
        return None
    keys = []
    for item in value.items:
        if not isinstance(item, V.Bytes) or len(item.data) != 32:
            return None
        keys.append(item.data)
    if len(keys) > MAX_REASONS_ACKED:
        return None
    for index in range(1, len(keys)):
        if keys[index] <= keys[index - 1]:
            return None
    return keys


def read_confirm_body(body):
    """Return (expires or None, bounds, max_severity, acked, report_hash).

    Returns None on extra/missing fields, wrong key order, malformed lists,
    counts above 128/256, or CE size above 4 KiB. Inbound Limit is enforced
    by evidence validation; signing-side Limit is enforced in confirm_body_map.
    """
    if isinstance(body, V.Map):
        try:
            if len(V.ce_encode(body)) > CONFIRM_BODY_MAX:
                return None
        except V.CretulaError:
            return None
    entries = _body_entries(body)
    if entries is None:
        return None
    names = [name for name, _value in entries]
    if len(names) != len(set(names)):
        return None
    allowed = set(CONFIRM_KEYS)
    if any(name not in allowed for name in names):
        return None
    if any(name not in names for name in CONFIRM_REQUIRED):
        return None
    if names != sorted(names):
        return None
    fields = dict(entries)
    expires = None
    if "expires_ms" in fields:
        raw = fields["expires_ms"]
        if not isinstance(raw, V.Int) or not 1 <= raw.value <= V.I64_MAX:
            return None
        expires = raw.value
    bounds = _decode_bounds(fields["impact_bounds_seen"])
    acked = _decode_acked(fields["reasons_acked"])
    severity = fields["max_severity"]
    seen = fields["report_hash_seen"]
    if bounds is None or acked is None:
        return None
    if not isinstance(severity, V.Str) or severity.text not in CONFIRM_SEVERITY:
        return None
    if not isinstance(seen, V.Bytes) or len(seen.data) != 32:
        return None
    return expires, bounds, severity.text, acked, seen.data


def _role_ok(role, max_severity, event_s):
    """(a) 角色能不能宣稱這個 max_severity。(b) 角色能不能批事件的 S。"""
    if role == "owner":
        claim_ok = max_severity in CONFIRM_SEVERITY
    elif role == "maintainer":
        claim_ok = max_severity in ("low", "critical")
    elif role == "automation":
        claim_ok = max_severity == "low"
    else:
        return False
    if not claim_ok:
        return False
    if event_s in ("none", "low"):
        return True
    if event_s == "high":
        return role == "owner"
    if event_s == "critical":
        return role in ("owner", "maintainer")
    return False


def _automation_window(expires, event_ms):
    if type(event_ms) is not int or not V.I64_MIN <= event_ms <= V.I64_MAX:
        _bad("event_ms")
    if event_ms > V.I64_MAX - THIRTY_DAYS_MS:
        _limit("automation window")
    return event_ms < expires <= event_ms + THIRTY_DAYS_MS


def _event_severity(triggered, event_severity):
    if event_severity is not None:
        if event_severity not in ("none", "low", "high", "critical"):
            _bad("嚴重度")
        return event_severity
    current = "none"
    for _instance, eff in triggered:
        if eff not in ("none", "low", "high", "critical", "reject"):
            _bad("嚴重度")
        if eff != "reject" and _SEV_RANK[eff] > _SEV_RANK[current]:
            current = eff
    return current


def confirmation_decision(
    body,
    subject,
    expected_subject,
    triggered,
    impacts,
    signer_role,
    verdict="allow",
    event_severity=None,
    t_ms=None,
    event_ms=None,
    signer_actor=None,
    signer_key=None,
    header_actors=(),
    header_keys=(),
    signer_is_new_key=False,
    own_session=None,
    ci=False,
):
    """這一筆確認算不算數。第一個不成立的狀態就是結果。

    triggered 是 (實例, 有效嚴重度)。只有 low／high／critical 要在 reasons_acked。
    report_hash_seen 不跟現時報告比。gaps 只供診斷，不參與相等。
    自簽比對本步全部新增標頭的行為者集合與金鑰集合。
    """
    parsed = read_confirm_body(body)
    if parsed is None:
        return Decision(False, "confirm-shape", ("shape",))
    expires, bounds, max_severity, acked, _seen = parsed
    if verdict not in VERDICT_KINDS:
        _bad("判定")
    if _b32(subject, "subject") != _b32(expected_subject, "subject"):
        return Decision(False, "confirm-subject", ("subject",))
    if verdict == "reject":
        return Decision(False, "confirm-unconfirmable", ("unconfirmable",))
    rows = []
    for item in triggered:
        if not isinstance(item, tuple) or len(item) != 2:
            _bad("理由")
        instance, eff = item
        parse_reason_instance(instance)
        if eff not in SEVERITY_VOCAB:
            _bad("嚴重度")
        rows.append((instance, eff))
    event_s = _event_severity(rows, event_severity)
    actors = set(header_actors)
    keys = set(bytes(key) for key in header_keys)
    if signer_actor is not None and signer_actor in actors:
        return Decision(False, "confirm-self", ("self",))
    if signer_key is not None and bytes(signer_key) in keys:
        return Decision(False, "confirm-self", ("self",))
    if signer_is_new_key:
        return Decision(False, "confirm-new-key", ("new-key",))
    if not _role_ok(signer_role, max_severity, event_s):
        return Decision(False, "confirm-role", ("role",))
    if signer_role == "automation":
        if expires is None or event_ms is None or not _automation_window(expires, event_ms):
            return Decision(False, "confirm-automation-window", ("automation-window",))
    if expires is not None:
        if type(t_ms) is not int:
            _bad("t_ms")
        if ci and t_ms > V.I64_MAX - HOUR_MS:
            _limit("confirmation window")
        if not t_ms < expires:
            return Decision(False, "confirmation-expired", ("expired",))
        if ci and t_ms + HOUR_MS >= expires:
            return Decision(False, "confirmation-expiring", ("expiring",))
    acked_set = set(acked)
    for instance, eff in rows:
        if eff in ("low", "high", "critical") and reason_key(instance) not in acked_set:
            return Decision(False, "confirm-reasons", ("reasons",))
    if event_s in ("low", "high", "critical") and _SEV_RANK[event_s] > _SEV_RANK[max_severity]:
        return Decision(False, "confirm-severity", ("severity",))
    if own_session is not None:
        impacts = without_own_session_header(impacts, own_session[0], own_session[1])
    bound_map = dict(bounds)
    for group, metric, value in impacts:
        number = _nn(value, "影響")
        if metric not in METRICS:
            _bad("指標代碼")
        if number <= 0:
            continue
        key = bound_key(group, metric)
        if number > bound_map.get(key, 0):
            return Decision(False, "confirm-bounds", ("bounds",))
    return Decision(True, "ok", (), event_s == "critical")


def quorum_ok(severity, signers, anchor_owner_half=False):
    """signers 是已經 ok 的 (角色, 公鑰, subject, body 的 CE 位元組)。

    none 不需要確認。low／high 有一筆即可。critical 按 (subject, CE(body)) 分組，
    同組要有基準 owner 與基準 maintainer、公鑰不同。anchor_owner_half 為真時，
    錨簽章算 owner 那一半，該組只要一把 maintainer。
    """
    if severity == "reject":
        return False
    if severity == "none":
        return True
    if severity in ("low", "high"):
        return len(signers) >= 1
    if severity != "critical":
        _bad("嚴重度")
    groups = {}
    for role, key, subject, body in signers:
        group_key = (bytes(subject), bytes(body))
        bucket = groups.setdefault(group_key, {"owner": set(), "maintainer": set()})
        raw = bytes(key)
        if role in bucket:
            bucket[role].add(raw)
    for bucket in groups.values():
        owners = bucket["owner"]
        maintainers = bucket["maintainer"]
        if any(owner != maintainer for owner in owners for maintainer in maintainers):
            return True
        if anchor_owner_half and maintainers:
            return True
    return False


def a1_severity(score_fifths):
    """五分之一分。>2000 low，>10000 high，>20000 reject，其餘 none。"""
    score = _nn(score_fifths, "a1")
    if score > A1_REJECT_FIFTHS:
        return "reject"
    if score > A1_HIGH_FIFTHS:
        return "high"
    if score > A1_LOW_FIFTHS:
        return "low"
    return "none"


def a1_primary_signer(score_fifths, d4_deleted, max_loss_weight):
    """≤10000、沒刪 D4、max_loss_weight ≤ 50：maintainer 或擁有者。否則擁有者。"""
    score = _nn(score_fifths, "a1")
    loss = _nn(max_loss_weight, "loss")
    if score <= A1_HIGH_FIFTHS and not d4_deleted and loss <= 50:
        return "maintainer-or-owner"
    return "owner"


def a1_needs_second_maintainer(score_fifths):
    """超過 20,000 另要一把不同的基準 maintainer 鑰匙簽同一個 grant_id。"""
    return _nn(score_fifths, "a1") > A1_REJECT_FIFTHS


def grant_w(delete, modify, insert, level):
    """W = (delete×15 + modify×5 + insert) × 級別權重。權重 1/2/4/8/16。

    級別只接受 0～4。乘積超過 i64 回 Limit。
    """
    counts = (_nn(delete, "delete"), _nn(modify, "modify"), _nn(insert, "insert"))
    if type(level) is not int or not 0 <= level <= 4:
        _bad("級別")
    acc = counts[0] * 15
    if acc > V.I64_MAX:
        _limit("憑證")
    extra = counts[1] * 5
    if extra > V.I64_MAX or acc > V.I64_MAX - extra:
        _limit("憑證")
    acc += extra
    if counts[2] > V.I64_MAX - acc:
        _limit("憑證")
    acc += counts[2]
    weight = LEVEL_WEIGHT[level]
    if acc > V.I64_MAX // weight:
        _limit("憑證")
    return acc * weight


def grant_is_small(w, level, delete_limit, max_loss_weight):
    """小額：W ≤ 10000，而且不准刪 D4，而且 max_loss_weight ≤ 50。"""
    loss = _nn(max_loss_weight, "loss")
    cap = _nn(delete_limit, "delete")
    return w <= 10000 and (level < 4 or cap == 0) and loss <= 50


def grant_decision(
    issued_by,
    sigs,
    limits,
    usage,
    max_level_touched,
    max_loss_weight,
    present=True,
    masked=False,
    same_step=False,
    voided=False,
    mismatch=False,
    expired=False,
    expiring=False,
    ci=False,
    op_level=0,
    op_loss=0,
):
    """整張憑證。sigs 是 (公鑰, 角色或 None, 數學是否通過)。

    結構類拒絕碼只回順序裡的第一個。都沒有才回全部成立的 grant-exceeded-*。
    空 tuple 是通過。同一把公鑰只算一次。角色不在視圖裡的簽章不計、也不讓憑證失效。
    任一筆數學失敗就是 grant-bad-signature。逾額是 used > limit。
    W is computed solely from the grant's signed limits and max_level_touched;
    usage is only compared against the limits. max_level_touched above 4 uses weight 4 (same as A1).
    """
    if not present:
        return ("grant-missing",)
    if masked:
        return ("grant-masked",)
    if same_step:
        return ("grant-same-step",)
    if not sigs:
        return ("grant-unsigned",)
    distinct = {}
    for pubkey, role, ok in sigs:
        if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) == 0:
            _bad("簽章")
        if not ok:
            return ("grant-bad-signature",)
        if role not in ("owner", "maintainer"):
            continue
        raw = bytes(pubkey)
        if raw not in distinct:
            distinct[raw] = role
    w = grant_w(limits["delete"], limits["modify"], limits["insert"], min(_nn(max_level_touched, "級別"), 4))
    small = grant_is_small(w, max_level_touched, limits["delete"], max_loss_weight)
    if small:
        role_ok = issued_by in ("owner", "maintainer")
    else:
        role_ok = issued_by == "owner"
    primary = [key for key, role in distinct.items() if role == issued_by]
    if not role_ok or not primary:
        return ("grant-role",)
    if w > 20000:
        primary_set = set(primary)
        if not any(role == "maintainer" and key not in primary_set for key, role in distinct.items()):
            return ("grant-role",)
    if voided:
        return ("grant-voided",)
    if mismatch:
        return ("grant-mismatch",)
    if expired:
        return ("grant-expired",)
    if ci and expiring:
        return ("grant-expiring",)
    caps = {name: _nn(limits[name], name) for name in ("insert", "modify", "delete")}
    used = {name: _nn(usage[name], name) for name in ("insert", "modify", "delete")}
    exceeded = []
    if used["insert"] > caps["insert"]:
        exceeded.append("grant-exceeded-insert")
    if used["modify"] > caps["modify"]:
        exceeded.append("grant-exceeded-modify")
    if used["delete"] > caps["delete"]:
        exceeded.append("grant-exceeded-delete")
    if _nn(op_level, "級別") > max_level_touched:
        exceeded.append("grant-exceeded-level")
    if _nn(op_loss, "loss") > _nn(max_loss_weight, "loss"):
        exceeded.append("grant-exceeded-loss")
    return tuple(exceeded)


# ---------------------------------------------------------------------------
# _guard 凍結列
# ---------------------------------------------------------------------------
class FreezeRow(object):
    __slots__ = ("frozen", "epoch", "reason", "sig")

    def __init__(self, frozen, epoch, reason, sig):
        self.frozen = frozen
        self.epoch = epoch
        self.reason = reason
        self.sig = sig

    def __eq__(self, other):
        return (
            isinstance(other, FreezeRow)
            and self.frozen == other.frozen
            and self.epoch == other.epoch
            and self.reason == other.reason
            and self.sig == other.sig
        )

    def __repr__(self):
        return "FreezeRow(%r, %r, %r, %r)" % (self.frozen, self.epoch, self.reason, self.sig)


def guard_row_id_ok(row_id):
    """固定列名，或 `inv-` 加非空規則 id。其他 id 拒收。"""
    if row_id in GUARD_ROW_IDS:
        return True
    if isinstance(row_id, str) and row_id.startswith("inv-") and row_id != "inv-":
        suffix = row_id[4:]
        return "\x00" not in suffix and suffix != ""
    return False


def epoch_bytes(epoch):
    """簽署原文裡的世代：同一個數的 u64、8 位元組大端。"""
    _nn(epoch, "世代")
    return epoch.to_bytes(8, "big")


def freeze_signing_message(reason, epoch):
    """"cretula/v1/freeze-sig\\0" ‖ CE(List[Str 原因, Bytes 8])。"""
    if not is_reason_code(reason):
        _bad("原因代碼")
    payload = V.List([V.Str(reason), V.Bytes(epoch_bytes(epoch))])
    return DOM_FREEZE_SIG + V.ce_encode(payload)


# RSA-4096 公鑰存成 535 位元組 OpenSSH blob 的固定前綴（與 Rust evidence::RSA_PREFIX 同）。
RSA_KEY_PREFIX = bytes([0, 0, 0, 7]) + b"ssh-rsa" + bytes([0, 0, 0, 3, 1, 0, 1, 0, 0, 2, 1, 0])


def _sig_shape(key, signature):
    """Signature shape (matching Rust PublicKey::from_bytes + Sig::new): Ed25519
    32-byte key / 64-byte sig, or RSA-4096 535-byte key (fixed prefix, high bit
    set, odd modulus) / 512-byte sig."""
    if not isinstance(key, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
        _bad("簽章")
    key, signature = bytes(key), bytes(signature)
    if len(key) == 32:
        want = 64
    elif len(key) == 535 and key.startswith(RSA_KEY_PREFIX):
        modulus = key[len(RSA_KEY_PREFIX):]
        if not (modulus[0] & 0x80 and modulus[-1] & 1):
            _bad("簽章公鑰")
        want = 512
    else:
        _bad("簽章公鑰")
    if len(signature) != want:
        _bad("簽章長度")
    return key, signature


def _sig_map(sig):
    if not isinstance(sig, tuple) or len(sig) != 2:
        _bad("簽章")
    key, signature = _sig_shape(sig[0], sig[1])
    return V.Map([("key", V.Bytes(key)), ("sig", V.Bytes(signature))])


def freeze_row(frozen, epoch, reason=None, sig=None):
    """四欄依序。沒有這一列才是「未凍結、世代 0」；frozen=false 的列世代必須 ≥ 1。"""
    if type(frozen) is not bool:
        _bad("凍結列")
    _nn(epoch, "世代")
    if frozen:
        if not is_reason_code(reason) or sig is None:
            _bad("凍結列")
        reason_v = V.Str(reason)
        sig_v = _sig_map(sig)
    else:
        if epoch < 1 or reason is not None or sig is not None:
            _bad("凍結列")
        reason_v = V.NULL
        sig_v = V.NULL
    return V.Map(
        [
            ("frozen", V.Bool(frozen)),
            ("freeze_epoch", V.Int(epoch)),
            ("reason", reason_v),
            ("sig", sig_v),
        ]
    )


def _as_freeze(before):
    if before is None:
        return absent_freeze()
    if isinstance(before, FreezeRow):
        return before
    if isinstance(before, V.Map):
        return parse_freeze_row(before)
    _bad("凍結列")


def parse_freeze_row(value):
    if not isinstance(value, V.Map):
        _bad("凍結列")
    names = [key for key, _val in value.entries]
    if names != list(FREEZE_FIELDS):
        _bad("凍結列")
    frozen_v, epoch_v, reason_v, sig_v = [item[1] for item in value.entries]
    if not isinstance(frozen_v, V.Bool) or not isinstance(epoch_v, V.Int):
        _bad("凍結列")
    if frozen_v.value:
        if not isinstance(reason_v, V.Str) or not is_reason_code(reason_v.text):
            _bad("凍結列")
        sig = _parse_sig(sig_v)
        row = FreezeRow(True, epoch_v.value, reason_v.text, sig)
    else:
        if reason_v is not V.NULL or sig_v is not V.NULL or epoch_v.value < 1:
            _bad("凍結列")
        row = FreezeRow(False, epoch_v.value, None, None)
    if V.ce_encode(freeze_row(row.frozen, row.epoch, row.reason, row.sig)) != V.ce_encode(value):
        _bad("凍結列")
    return row


def _parse_sig(value):
    if not isinstance(value, V.Map):
        _bad("凍結列")
    if [key for key, _val in value.entries] != ["key", "sig"]:
        _bad("凍結列")
    key, signature = value.entries[0][1], value.entries[1][1]
    if not isinstance(key, V.Bytes) or not isinstance(signature, V.Bytes):
        _bad("凍結列")
    return _sig_shape(key.data, signature.data)


def absent_freeze():
    """沒有凍結列：未凍結、世代 0。這不是一筆 frozen=false 的列。"""
    return FreezeRow(False, 0, None, None)


def apply_freeze(before, reason, epoch, sig, sig_ok, signer_role):
    """鎖內 freeze(reason)。回 ("unchanged", 原列) 或 ("write", 新 Map) 或 ("reject", 代碼)。

    Validation order: negative epoch, invalid reason code, or invalid {key, sig}
    shape raises Invalid (local input error, not guard-freeze-direct); then
    signature math (bad-signature), then step-before role owner/maintainer/automation
    (role); if already frozen at the same epoch, returns unchanged, otherwise
    epoch-mismatch. sig_ok represents signature math only.
    """
    _nn(epoch, "世代")
    freeze_signing_message(reason, epoch)
    _sig_map(sig)
    current = _as_freeze(before)
    if not sig_ok:
        return ("reject", "bad-signature")
    if signer_role not in FREEZE_SIGNERS:
        return ("reject", "role")
    if current.frozen and current.epoch == epoch:
        return ("unchanged", current)
    if current.frozen or current.epoch != epoch:
        return ("reject", "epoch-mismatch")
    return ("write", freeze_row(True, epoch, reason, sig))


def apply_unfreeze(before, signer_role):
    """寫 {false, 世代+1, Null, Null}。automation 不能解凍。溢位是 Limit。

    這一層只擋 automation 與名單外，owner 與 maintainer 都可寫；
    critical 需兩筆簽章由上層閘門把關。
    """
    current = _as_freeze(before)
    if signer_role == "automation":
        return ("reject", "role")
    if signer_role not in ("owner", "maintainer"):
        return ("reject", "role")
    if not current.frozen:
        return ("reject", "not-frozen")
    if current.epoch == V.I64_MAX:
        _limit("freeze_epoch")
    return ("write", freeze_row(False, current.epoch + 1))


def classify_direct_edit(before, after, sig_ok):
    """逐列結果，不代表整步。

    解不出的列是 control-row-invalid。合法凍結與內容沒變都不產生理由。
    合法解凍是 a10-unfreeze。其餘已解出的轉移是 guard-freeze-direct。
    """
    try:
        current = _as_freeze(before)
    except E8Error:
        return "control-row-invalid"
    if after is None:
        if not current.frozen and current.epoch == 0:
            return "no-reason"
        return "guard-freeze-direct"
    if not isinstance(after, V.Map):
        return "control-row-invalid"
    try:
        nxt = parse_freeze_row(after)
    except E8Error:
        return "control-row-invalid"
    if nxt == current or (before is None and nxt.frozen is False and nxt.epoch == 0):
        return "no-reason"
    if nxt.epoch < current.epoch:
        return "guard-freeze-direct"
    legal_freeze = (
        (not current.frozen)
        and nxt.frozen
        and nxt.epoch == current.epoch
        and nxt.reason is not None
        and nxt.sig is not None
        and sig_ok
    )
    if legal_freeze:
        return "no-reason"
    legal_unfreeze = (
        current.frozen
        and (not nxt.frozen)
        and nxt.epoch == current.epoch + 1
        and nxt.reason is None
        and nxt.sig is None
    )
    if legal_unfreeze:
        return "a10-unfreeze"
    return "guard-freeze-direct"


def closed_table_rows():
    """閉表逐碼輸出：「形狀,…|原始嚴重度,…|可否確認」。

    形狀照宣告順序；嚴重度照 none < low < high < critical < reject；
    可確認是 1，不能確認是 0。進 e8_vectors.json，Rust 逐碼比。
    """
    out = {}
    for code, (shapes, sevs, ok) in CODES.items():
        out[code] = "%s|%s|%d" % (
            ",".join(shapes),
            ",".join(name for name in SEVERITY_VOCAB if name in sevs),
            1 if ok else 0,
        )
    return out


# ---------------------------------------------------------------------------
# Materialization and group counting: apply explicit ops on an in-memory record
# map (absence is not deletion; nonces come from the plan). Order: new session
# headers -> attribution -> synthetic unattributed header if needed -> nominal
# session -> overlay with all headers -> change list.
# ---------------------------------------------------------------------------
class Version(object):
    """full：讀得到；masked：只知道雜湊；held：PurgeHeld，原位元組可能還在，一律當讀不到。"""

    __slots__ = ("kind", "record", "digest")

    def __init__(self, kind, record=None, digest=None):
        if kind not in ("full", "masked", "held"):
            _bad("版本")
        if kind == "masked":
            digest = _b32(digest, "版本")
        elif not isinstance(record, V.Record):
            _bad("版本")
        self.kind = kind
        self.record = record
        self.digest = digest

    @classmethod
    def full(cls, record):
        return cls("full", record=record)

    @classmethod
    def masked(cls, digest):
        return cls("masked", digest=digest)

    @classmethod
    def held(cls, record):
        return cls("held", record=record)

    def hash(self):
        if self.kind == "masked":
            return self.digest
        return V.record_hash(self.record)

    def readable(self):
        return self.record if self.kind == "full" else None

    def __eq__(self, other):
        return isinstance(other, Version) and self.kind == other.kind and self.hash() == other.hash()

    def __ne__(self, other):
        return not self.__eq__(other)


def _vhash(version):
    return None if version is None else version.hash()


def _record_field(record, name):
    for f in record.fields:
        if f.name == name:
            return f.value
    return None


def _key_check(key):
    table, rid = key
    _table_name(table)
    _record_id(rid)


def _version_check(key, version):
    if not isinstance(version, Version):
        _bad("版本")
    if version.kind in ("full", "held") and (version.record.table, version.record.id) != key:
        _bad("版本")
    version.hash()


def op_insert(key, version):
    return ("insert", key, version)


def op_replace(key, version):
    return ("replace", key, version)


def op_delete(key):
    return ("delete", key)


def op_patch(key, set_fields=(), unset=()):
    """set_fields 是帶計畫 nonce 的 V.Field；unset 是頂層欄位名。"""
    return ("patch", key, list(set_fields), list(unset))


def _patched(record, set_fields, unset):
    fields = list(record.fields)
    for f in set_fields:
        _field_name(f.name)
        index = None
        for i, old in enumerate(fields):
            if old.name == f.name:
                index = i
                break
        if index is None:
            fields.append(f)
        elif V.ce_encode(fields[index].value) != V.ce_encode(f.value):
            fields[index] = f
    for name in unset:
        kept = [f for f in fields if f.name != name]
        if len(kept) == len(fields):
            _bad("unset")
        fields = kept
    return V.Record(record.table, record.id, fields)


def apply_ops(base, ops):
    """回 {鍵: 版本或 None}，只含操作寫到的鍵；base 不變。"""
    over = {}
    for op in ops:
        kind, key = op[0], op[1]
        _key_check(key)
        current = over[key] if key in over else base.get(key)
        if kind == "insert":
            if current is not None:
                _bad("insert")
            _version_check(key, op[2])
            over[key] = op[2]
        elif kind == "replace":
            if current is None:
                _bad("replace")
            _version_check(key, op[2])
            over[key] = op[2]
        elif kind == "delete":
            if current is None:
                _bad("delete")
            over[key] = None
        elif kind == "patch":
            if current is None or current.kind != "full":
                _bad("patch")
            over[key] = Version.full(_patched(current.record, op[2], op[3]))
        else:
            _bad("操作")
    return over


def excluded(table, before, after):
    """唯一的排除述詞：改前為無，而且表是 _reports，或 _claims 讀得到且 kind 是 confirm。"""
    if before is not None:
        return False
    if table == "_reports":
        return True
    if table != "_claims" or after is None or after.readable() is None:
        return False
    kind = _record_field(after.record, "kind")
    return isinstance(kind, V.Str) and kind.text == "confirm"


class Materialized(object):
    __slots__ = ("nominal", "rows", "revert_sessions", "revert_semantics")

    def __init__(self, nominal, rows, revert_sessions, revert_semantics):
        self.nominal = nominal  # (session bytes, actor, instruction_ref, kind, synthetic)
        self.rows = rows  # [(表, id, 改前版本或 None, 改後版本或 None)]，(表, id) UTF-8 序
        self.revert_sessions = revert_sessions
        self.revert_semantics = revert_semantics

    def changes(self):
        return [Change(t, i, _vhash(b), _vhash(a)) for t, i, b, a in self.rows]

    def change_digest(self):
        return change_digest(self.nominal[3], self.changes(), self.revert_sessions)

    def budget(self):
        return budget_of(self.rows)


def _author_of(table, record):
    try:
        if table == "_adopts":
            return S.Adopt.from_record(record).by
        if table == "_reverts":
            return S.Revert.from_record(record).by_session
    except (S.SystableError, V.CretulaError):
        return None
    return None


def _nominal_of(session, rid, synthetic):
    return (_b32(bytes.fromhex(_hex64(rid, "session")), "session"), session.actor, session.instruction_ref, session.kind, synthetic)


def materialize(base, ops, committer):
    """committer 是 ("local", 提交工作階段 32 位元組) 或 ("replay", 引擎時間[, 鏈上出現過的標頭 id 集合])。

    Declarable headers must be newly added, readable, decodable, not
    unattributed, and (on replay) not previously seen on chain. Rows matched by
    the exclusion predicate (new _reports and readable new confirm claims) do
    not count as undeclared changes.
    """
    over = apply_ops(base, ops)
    changed = {}
    for key, after in over.items():
        before = base.get(key)
        if _vhash(before) != _vhash(after):
            changed[key] = (before, after)
    on_chain = frozenset(committer[2]) if committer[0] == "replay" and len(committer) > 2 else frozenset()
    real = {}
    for key, (before, after) in changed.items():
        if key[0] != "_sessions" or before is not None or after is None or after.readable() is None:
            continue
        if key[1] in on_chain:
            continue
        try:
            session = S.Session.from_record(after.record)
        except (S.SystableError, V.CretulaError):
            continue
        if session.actor != "unattributed":
            real[key[1]] = session
    if committer[0] == "local":
        rid = _b32(committer[1], "session").hex()
        if rid not in real:
            _bad("提交工作階段")
        nominal = _nominal_of(real[rid], rid, False)
    elif committer[0] == "replay":
        touched = []
        deleted = []
        for key, (before, after) in changed.items():
            if key[0] == "_sessions" and key[1] in real:
                continue
            if excluded(key[0], before, after):
                continue
            if after is not None and after.readable() is not None:
                by = _author_of(key[0], after.record)
                if by is not None and by.hex() in real:
                    continue
            deleting = after is None
            if deleting:
                declared = any(s.reason_for(key[0], key[1]) is not None for s in real.values())
            else:
                declared = any(tuple(key) in [tuple(p) for p in s.touched] for s in real.values())
            if not declared:
                (deleted if deleting else touched).append(key)
        synthetic = None
        if touched or deleted or not real:
            synthetic = S.Session.unattributed(touched, deleted, committer[1])
            record = synthetic.unattributed_record()
            key = ("_sessions", record.id)
            if key in over:
                _bad("合成標頭")
            after = Version.full(record)
            before = base.get(key)
            if _vhash(before) != after.hash():
                changed[key] = (before, after)
        chosen = nominal_session_id([(rid, s.actor) for rid, s in real.items()])
        if chosen is not None:
            nominal = _nominal_of(real[chosen], chosen, False)
        elif synthetic is not None:
            nominal = _nominal_of(synthetic, synthetic.id().hex(), True)
        else:
            _bad("名義工作階段")
    else:
        _bad("提交者")
    rows = []
    for key in sorted(changed, key=lambda k: (_utf8(k[0]), _utf8(k[1]))):
        before, after = changed[key]
        if not excluded(key[0], before, after):
            rows.append((key[0], key[1], before, after))
    revert_sessions = []
    semantics = True
    for table, _rid, before, after in rows:
        if table != "_reverts" or before is not None:
            continue
        record = None if after is None else after.readable()
        try:
            revert = None if record is None else S.Revert.from_record(record)
        except (S.SystableError, V.CretulaError):
            revert = None
        if revert is None:
            semantics = False
        elif nominal[3] == "revert" and revert.by_session == nominal[0]:
            revert_sessions.append(revert.session)
    return Materialized(nominal, rows, revert_sessions, semantics)


def group_of(table, version, dims):
    """讀得到：(表, 投影後的宣告維度)；讀不到：(表, None) 組不明。"""
    record = version.readable()
    if record is None:
        return (table, None)
    return (table, tuple(dim_project(_record_field(record, name)) for name in dims.get(table, ())))


def _gkey(group):
    return _group_key(group[0], group[1])


def count_groups(m, base, dims):
    """第 9 鍵每列：(表, 維度或 None, before, inserted, changed, removed, moved_in, after)。

    四格從改動清單計（搬組：舊組 changed、新組 moved_in）；before、after
    分別在基準與操作根實查；組不明兩者是 0。只列有變動的組，報告順序。
    """
    tally = {}

    def bump(group, cell):
        key = _gkey(group)
        if key not in tally:
            tally[key] = [group, 0, 0, 0, 0]
        tally[key][cell] += 1

    for table, _rid, before, after in m.rows:
        if before is None:
            bump(group_of(table, after, dims), 1)
        elif after is None:
            bump(group_of(table, before, dims), 3)
        else:
            old = group_of(table, before, dims)
            new = group_of(table, after, dims)
            if _gkey(old) != _gkey(new):
                bump(new, 4)
            bump(old, 2)
    written = {(t, i) for t, i, _b, _a in m.rows}
    out = []
    for key in sorted(tally):
        group, inserted, changed, removed, moved_in = tally[key]
        table, gdims = group
        before_n = after_n = 0
        if gdims is not None:
            gk = _gkey(group)
            before_n = sum(1 for k, v in base.items() if k[0] == table and _gkey(group_of(table, v, dims)) == gk)
            after_versions = [v for k, v in base.items() if k[0] == table and k not in written]
            after_versions += [a for t, _i, _b, a in m.rows if t == table and a is not None]
            after_n = sum(1 for v in after_versions if _gkey(group_of(table, v, dims)) == gk)
        out.append((table, gdims, before_n, inserted, changed, removed, moved_in, after_n))
    return out


def group_impacts(groups):
    out = []
    for table, gdims, _before, inserted, changed, removed, moved_in, _after in groups:
        for metric, value in zip(METRIC_GROUP, (inserted, changed, removed, moved_in)):
            if value > 0:
                out.append(((table, gdims), metric, value))
    return out


def bound_impacts(m, groups, dims):
    """When the nominal header is newly inserted in this step, subtract 1 from its group's inserted count."""
    impacts = group_impacts(groups)
    rid = m.nominal[0].hex()
    for table, row_id, before, after in m.rows:
        if table == "_sessions" and row_id == rid and before is None and after is not None:
            _table, own = group_of("_sessions", after, dims)
            return without_own_session_header(impacts, "_sessions", own)
    return impacts


def budget_of(rows):
    """(objects, bytes)：objects 是列數；bytes 只加改後讀得到的完整版長度。"""
    sized = []
    for table, rid, _before, after in rows:
        record = None if after is None else after.readable()
        fields = None if record is None else [(f.name, f.value) for f in record.fields]
        sized.append((table, rid, fields))
    return (len(rows), budget_bytes(sized))


def _self_check():
    if len(REPORT_KEYS) != 22:
        raise RuntimeError("report keys")
    if list(CONFIRM_REQUIRED) != sorted(CONFIRM_REQUIRED):
        raise RuntimeError("confirm key order")
    if not all(CONFIRM_KEYS[0] < key for key in CONFIRM_REQUIRED):
        raise RuntimeError("expires_ms order")
    if len(METRICS) != 8:
        raise RuntimeError("metrics")
    # The closed detector code table allows digits (e.g. a1-*), unlike freeze reason codes.


_self_check()
