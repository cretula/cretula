# -*- coding: utf-8 -*-
"""e8_t2_ref.py -- Guard detectors A1-A15, dimension-value, control-row-invalid,
and `_guard`/`_schema` row formats with A10 old-vs-new comparison.

Covers limits/recycle/retention decoding and A10 direction, reserved `grants`
row rejection, `inv-<rule_id>` invariant rules, `_suspends` insert classification
(Suspend/Lift) and append-only checks, freeze-row signature shape and step-before
leaf evaluation (`step_freeze`/`exempt_rows`), and always-on `a10-unfreeze` and
`a10-suspend-lift` rules unaffected by `detectors.off`.

Materialization and group counting reuse `e8_ref.materialize` / `count_groups`.
Does not read Rust outputs; vectors are emitted by `test_e8_t2_ref.py`.
"""

from __future__ import annotations

import cretula_ref as V
import e8_ref as E
import ed25519_ref as ED
import names
import rsa_sshsig_ref as R
import systables_ref as S
import text_ref as T

GUARD_TABLE = "_guard"
SCHEMA_TABLE = "_schema"
POLICY_TABLE = "_policy"
ACTORS_TABLE = "_actors"
GATED_TABLES = (ACTORS_TABLE, GUARD_TABLE, POLICY_TABLE, SCHEMA_TABLE)
GUARD_ROW_IDS = ("detectors", "freeze", "grants", "groups", "lexicon", "limits", "protected", "recycle", "retention")
DETECTORS_FIELDS = ("a2_coverage_min", "a2_drop_pct", "a3_count", "a3_pct", "a5_max_pairs", "a7_loss", "off")
LEXICON_FIELDS = ("case_fold", "longest_match", "terms", "version", "word_boundary")
FREEZE_FIELDS = ("frozen", "freeze_epoch", "reason", "sig")
PROFILE_RANK = {"raw": 0, "technical": 1, "prose": 2}
LANG_FIELD = "lang"
A4_SCRIPT_PCT = 1
SCRIPTS = (
    ("latin", ((0x41, 0x5A), (0x61, 0x7A), (0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0x24F), (0x1E00, 0x1EFF))),
    ("greek", ((0x370, 0x3FF),)),
    ("cyrillic", ((0x400, 0x4FF),)),
    ("hebrew", ((0x590, 0x5FF),)),
    ("arabic", ((0x600, 0x6FF),)),
    ("devanagari", ((0x900, 0x97F),)),
    ("thai", ((0xE00, 0xE7F),)),
    ("hangul", ((0x1100, 0x11FF), (0xAC00, 0xD7AF))),
    ("kana", ((0x3040, 0x30FF),)),
    ("han", ((0x3400, 0x4DBF), (0x4E00, 0x9FFF))),
)


def default_lexicon():
    return {"case_fold": False, "longest_match": False, "terms": [], "version": 1, "word_boundary": False}

A1_LOW = 2_000
A1_HIGH = 10_000
A1_REJECT = 20_000
LEVEL_WEIGHT = (1, 2, 4, 8, 16)
A1_DELETE, A1_MODIFY, A1_INSERT = 15, 5, 1
GROUP_MIN = 20
CHURN_PCT = 3
A14_LIMIT = 10_000
A14_WINDOW_MS = 86_400_000
A15_LOW_PCT, A15_HIGH_PCT = 3, 10
A3_SHRINK_MIN = 20
A5_NEAR = 3
A5_PREFIX = 16
A5_TEMPLATE_ROWS = 5
A7_MIN_REVIEWS = 5
A8_PCT, A8_MIN = 10, 5
I64_MAX = (1 << 63) - 1

_WHITE = set(chr(c) for c in list(range(0x9, 0xE)) + [0x20, 0x85, 0xA0, 0x1680] + list(range(0x2000, 0x200B))
             + [0x2028, 0x2029, 0x202F, 0x205F, 0x3000])
_CP1252_HIGH = set("\u20ac\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\u017d\u2018\u2019"
                   "\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\u017e\u0178")


def _bad(msg):
    raise E.E8Error("Invalid", "guard: " + msg)


def _limit(msg):
    raise E.E8Error("Limit", msg)


def _add(a, b):
    s = a + b
    if s > I64_MAX:
        _limit("sum")
    return s


def _u8(s):
    return s.encode("utf-8")


def _text_ok(s):
    return isinstance(s, str) and s != "" and "\0" not in s


def _table_ok(s):
    return _text_ok(s) and len(_u8(s)) <= 128


def _field_ok(s):
    return _text_ok(s) and s != "_k" and len(_u8(s)) <= 255


def _field(record, name):
    return E._record_field(record, name)


def _ce_eq(a, b):
    if a is None or b is None:
        return a is None and b is None
    return V.ce_encode(a) == V.ce_encode(b)


# ---------------------------------------------------------------------------
# Control row formats
# ---------------------------------------------------------------------------
def default_detectors():
    return {"a2_coverage_min": None, "a2_drop_pct": 30, "a3_count": 5, "a3_pct": 2,
            "a5_max_pairs": 5_000_000, "a7_loss": 50, "off": []}


def _int_in(v, lo, hi):
    if not isinstance(v, V.Int) or not lo <= v.value <= hi:
        _bad("控制列數字")
    return v.value


def _bool(v):
    if not isinstance(v, V.Bool):
        _bad("控制列 Bool")
    return v.value


def _list(v):
    if not isinstance(v, V.List):
        _bad("控制列清單")
    return v.items


def _str(v):
    if not isinstance(v, V.Str):
        _bad("控制列字串")
    return v.text


def _pair(v):
    items = _list(v)
    if len(items) != 2:
        _bad("控制列成對")
    return items


def _ascending(keys):
    for a, b in zip(keys, keys[1:]):
        if a >= b:
            _bad("控制列清單不是嚴格遞增")


def _named(fields, names):
    if [n for n, _v in fields] != list(names):
        _bad("控制列欄位")
    return [v for _n, v in fields]


def _rule_id_ok(s):
    detector_like = len(s) > 1 and s.startswith("a") and s[1:].isascii() and s[1:].isdigit()
    return _text_ok(s) and not detector_like


# ---------------------------------------------------------------------------
# Control rows: limits, recycle, retention, grants, inv-<rule_id>
# ---------------------------------------------------------------------------
LIMITS_FIELDS = ("emergency_bytes", "max_file_bytes", "reserve_percent", "warn_file_bytes")
RECYCLE_FIELDS = ("min_age_days", "min_bytes")
RETENTION_FIELDS = ("keep_last", "keep_sealed", "keep_since", "keep_tags")
BUILTIN_RULES = ("actors_not_anchor", "retention_ge_window")
RULE_ID_MAX = 128
RULE_FIELDS = {
    "not_empty": ("field", "kind", "strength", "table"),
    "forbid_field": ("field", "kind", "strength", "table"),
    "ref_exists": ("field", "kind", "strength", "table", "target"),
    "unique": ("field", "kind", "scope", "strength", "table"),
    "min_count": ("dims", "kind", "min", "required", "strength", "table"),
    "max_count": ("dims", "kind", "max", "strength", "table"),
}


def default_limits():
    return {"emergency_bytes": 16 << 20, "max_file_bytes": 4 << 30, "reserve_percent": 10,
            "warn_file_bytes": 2 << 30}


def default_recycle():
    return {"min_age_days": 30, "min_bytes": 256 << 20}


def default_retention():
    """第 1 版唯一的政策：全留。"""
    return {"keep_last": None, "keep_sealed": True, "keep_since": None, "keep_tags": True}


def _check_limits(d):
    if d["warn_file_bytes"] > d["max_file_bytes"]:
        _bad("limits warn")
    if d["emergency_bytes"] > d["max_file_bytes"] * d["reserve_percent"] // 100:
        _bad("limits emergency")
    return d


def _check_retention(d):
    if (d["keep_last"] is None) != (d["keep_since"] is None):
        _bad("retention 全留只有一種寫法")
    if d["keep_last"] is None and not (d["keep_sealed"] and d["keep_tags"]):
        _bad("retention 全留只有一種寫法")
    return d


def retention_ge_window(retention, recycle):
    return retention["keep_since"] is None or retention["keep_since"] >= recycle["min_age_days"]


def _user_table(v):
    t = _str(v)
    if not _table_ok(t) or t.startswith("_"):
        _bad("規則的表不是使用者表")
    return t


def _field_name(v):
    f = _str(v)
    if not _field_ok(f):
        _bad("規則欄位名")
    return f


def _inv_rule_id_ok(s):
    return (_rule_id_ok(s) and len(_u8(s)) <= RULE_ID_MAX and s not in GUARD_ROW_IDS
            and s not in BUILTIN_RULES)


def decode_rule(rule_id, fields):
    if not _inv_rule_id_ok(rule_id):
        _bad("規則 id")
    kinds = [v for n, v in fields if n == "kind"]
    if not kinds:
        _bad("規則沒有 kind")
    kind = _str(kinds[0])
    if kind not in RULE_FIELDS:
        _bad("規則種類不在閉集內")
    vals = dict(zip(RULE_FIELDS[kind], _named(fields, RULE_FIELDS[kind])))
    rule = {"id": rule_id, "kind": kind, "table": _user_table(vals["table"])}
    strength = _str(vals["strength"])
    if strength not in ("hard", "soft"):
        _bad("規則 strength")
    rule["strength"] = strength
    if kind in ("not_empty", "forbid_field", "ref_exists", "unique"):
        rule["field"] = _field_name(vals["field"])
    if kind == "ref_exists":
        rule["target"] = _user_table(vals["target"])
    if kind == "unique":
        scope = [_field_name(x) for x in _list(vals["scope"])]
        _ascending([_u8(s) for s in scope])
        if rule["field"] in scope:
            _bad("unique scope 含目標欄位")
        rule["scope"] = scope
    if kind in ("min_count", "max_count"):
        dims = [_field_name(x) for x in _list(vals["dims"])]
        if len(dims) > E.MAX_DIMS or len(set(dims)) != len(dims):
            _bad("計數規則 dims")
        rule["dims"] = dims
    if kind == "min_count":
        rule["min"] = _int_in(vals["min"], 0, I64_MAX)
        required = [list(_list(g)) for g in _list(vals["required"])]
        for g in required:
            if len(g) != len(dims) or not all(E._dim_code_ok(x) for x in g):
                _bad("required 組")
        _ascending([V.ce_encode(V.List(g)) for g in required])
        rule["required"] = required
    if kind == "max_count":
        rule["max"] = _int_in(vals["max"], 0, I64_MAX)
    return rule


def rule_fields(rule):
    vals = {"kind": V.Str(rule["kind"]), "strength": V.Str(rule["strength"]), "table": V.Str(rule["table"])}
    for name in ("field", "target"):
        if name in rule:
            vals[name] = V.Str(rule[name])
    for name in ("scope", "dims"):
        if name in rule:
            vals[name] = V.List([V.Str(x) for x in rule[name]])
    for name in ("min", "max"):
        if name in rule:
            vals[name] = V.Int(rule[name])
    if "required" in rule:
        vals["required"] = V.List([V.List(list(g)) for g in rule["required"]])
    return [(n, vals[n]) for n in RULE_FIELDS[rule["kind"]]]


def _rule_dir(o, n):
    loose = o["table"] != n["table"]
    tight = False
    if o["strength"] == "hard" and n["strength"] == "soft":
        loose = True
    if o["strength"] == "soft" and n["strength"] == "hard":
        tight = True
    if o["kind"] != n["kind"]:
        return True, tight
    kind = o["kind"]
    if kind == "unique":
        removed, added = _set_dir(o["scope"], n["scope"])
        loose |= o["field"] != n["field"] or added
        tight |= removed
    elif kind == "min_count":
        removed, added = _set_dir([V.ce_encode(V.List(g)) for g in o["required"]],
                                  [V.ce_encode(V.List(g)) for g in n["required"]])
        loose |= o["dims"] != n["dims"] or n["min"] < o["min"] or removed
        tight |= n["min"] > o["min"] or added
    elif kind == "max_count":
        loose |= o["dims"] != n["dims"] or n["max"] > o["max"]
        tight |= n["max"] < o["max"]
    else:
        loose |= any(o.get(k) != n.get(k) for k in ("field", "target"))
    return loose, tight


def _limits_dir(o, n):
    if n["reserve_percent"] < o["reserve_percent"] or n["emergency_bytes"] != o["emergency_bytes"]:
        return "loosened"
    if n["reserve_percent"] > o["reserve_percent"] or n["max_file_bytes"] < o["max_file_bytes"]:
        return "tightened"
    if n["max_file_bytes"] > o["max_file_bytes"] or n["warn_file_bytes"] != o["warn_file_bytes"]:
        return "capacity"
    return "same"


def _keep_dir(a, b):
    if a is None and b is None:
        return False, False
    if a is None:
        return True, False
    if b is None:
        return False, True
    return b < a, b > a


def _retention_dir(o, n):
    parts = [_keep_dir(o["keep_last"], n["keep_last"]), _keep_dir(o["keep_since"], n["keep_since"]),
             (o["keep_sealed"] and not n["keep_sealed"], not o["keep_sealed"] and n["keep_sealed"]),
             (o["keep_tags"] and not n["keep_tags"], not o["keep_tags"] and n["keep_tags"])]
    return any(p[0] for p in parts), any(p[1] for p in parts)


def decode_guard_fields(rid, fields):
    """回 ("detectors", dict)、("groups", [(表, [欄位])])、("protected", [(表, 欄位)])、
    ("lexicon", dict)、("freeze", tuple)、("limits"／"recycle"／"retention", dict)、
    ("inv", (列 id, 規則 dict))。grants 與其他 id 一律解不開。"""
    if rid == "detectors":
        cov, drop, count, pct, pairs, loss, off = _named(fields, DETECTORS_FIELDS)
        names = []
        for v in _list(off):
            s = _str(v)
            if s not in E.DETECTORS:
                _bad("off")
            names.append(s)
        _ascending([_u8(s) for s in names])
        return ("detectors", {
            "a2_coverage_min": None if cov is V.NULL else _int_in(cov, 1, I64_MAX),
            "a2_drop_pct": _int_in(drop, 1, 99),
            "a3_count": _int_in(count, 1, I64_MAX),
            "a3_pct": _int_in(pct, 0, 100),
            "a5_max_pairs": _int_in(pairs, 0, I64_MAX),
            "a7_loss": _int_in(loss, 0, I64_MAX),
            "off": names,
        })
    if rid == "groups":
        (tables,) = _named(fields, ("tables",))
        out = []
        for item in _list(tables):
            t, f = _pair(item)
            t = _str(t)
            if not _table_ok(t):
                _bad("groups 表")
            names = [_str(x) for x in _list(f)]
            if not names or len(names) > E.MAX_DIMS or len(set(names)) != len(names) or not all(_field_ok(x) for x in names):
                _bad("groups 欄位")
            out.append((t, names))
        _ascending([_u8(t) for t, _f in out])
        return ("groups", out)
    if rid == "protected":
        (items,) = _named(fields, ("fields",))
        out = []
        for item in _list(items):
            t, f = _pair(item)
            t, f = _str(t), _str(f)
            if not _table_ok(t) or not _field_ok(f):
                _bad("protected")
            out.append((t, f))
        _ascending([(_u8(t), _u8(f)) for t, f in out])
        return ("protected", out)
    if rid == "lexicon":
        fold, longest, terms, version, boundary = _named(fields, LEXICON_FIELDS)
        out = []
        for v in _list(terms):
            s = _str(v)
            if not _text_ok(s) or len(_u8(s)) > 255:
                _bad("lexicon")
            out.append(s)
        _ascending([_u8(s) for s in out])
        return ("lexicon", {"case_fold": _bool(fold), "longest_match": _bool(longest), "terms": out,
                            "version": _int_in(version, 1, I64_MAX), "word_boundary": _bool(boundary)})
    if rid == "freeze":
        frozen, epoch, reason, sig = _named(fields, FREEZE_FIELDS)
        frozen = _bool(frozen)
        epoch = _int_in(epoch, 0, I64_MAX)
        if frozen:
            reason = _str(reason)
            if not E.is_reason_code(reason):
                _bad("freeze reason")
            if not isinstance(sig, V.Map) or [k for k, _v in sig.entries] != ["key", "sig"] or not all(
                    isinstance(v, V.Bytes) for _k, v in sig.entries):
                _bad("freeze sig")
            # Signature shape matches e8_ref (Ed25519 32+64, RSA-4096 535+512).
            return ("freeze", (True, epoch, reason, E._sig_shape(sig.entries[0][1].data, sig.entries[1][1].data)))
        if reason is not V.NULL or sig is not V.NULL or epoch < 1:
            _bad("unfrozen row")
        return ("freeze", (False, epoch, None, None))
    if rid == "limits":
        vals = _named(fields, LIMITS_FIELDS)
        lows = (0, 1, 0, 0)
        highs = (I64_MAX, I64_MAX, 100, I64_MAX)
        return ("limits", _check_limits({n: _int_in(v, lo, hi) for n, v, lo, hi in zip(LIMITS_FIELDS, vals, lows, highs)}))
    if rid == "recycle":
        vals = _named(fields, RECYCLE_FIELDS)
        return ("recycle", {n: _int_in(v, 0, I64_MAX) for n, v in zip(RECYCLE_FIELDS, vals)})
    if rid == "retention":
        last, sealed, since, tags = _named(fields, RETENTION_FIELDS)
        return ("retention", _check_retention({
            "keep_last": None if last is V.NULL else _int_in(last, 1, I64_MAX),
            "keep_sealed": _bool(sealed),
            "keep_since": None if since is V.NULL else _int_in(since, 0, I64_MAX),
            "keep_tags": _bool(tags),
        }))
    if rid == "grants":
        _bad("grants row is reserved and never decodes")
    if rid.startswith("inv-"):
        return ("inv", (rid, decode_rule(rid[4:], fields)))
    _bad("_guard 列 id 不在列舉內")


def guard_fields(row):
    kind, body = row
    if kind == "detectors":
        vals = [V.NULL if body["a2_coverage_min"] is None else V.Int(body["a2_coverage_min"]),
                V.Int(body["a2_drop_pct"]), V.Int(body["a3_count"]), V.Int(body["a3_pct"]),
                V.Int(body["a5_max_pairs"]), V.Int(body["a7_loss"]), V.List([V.Str(s) for s in body["off"]])]
        return list(zip(DETECTORS_FIELDS, vals))
    if kind == "groups":
        return [("tables", V.List([V.List([V.Str(t), V.List([V.Str(x) for x in f])]) for t, f in body]))]
    if kind == "protected":
        return [("fields", V.List([V.List([V.Str(t), V.Str(f)]) for t, f in body]))]
    if kind == "lexicon":
        vals = [V.Bool(body["case_fold"]), V.Bool(body["longest_match"]), V.List([V.Str(s) for s in body["terms"]]),
                V.Int(body["version"]), V.Bool(body["word_boundary"])]
        return list(zip(LEXICON_FIELDS, vals))
    if kind == "freeze":
        frozen, epoch, reason, sig = body
        sig_v = V.NULL if sig is None else V.Map([("key", V.Bytes(sig[0])), ("sig", V.Bytes(sig[1]))])
        vals = [V.Bool(frozen), V.Int(epoch), V.NULL if reason is None else V.Str(reason), sig_v]
        return list(zip(FREEZE_FIELDS, vals))
    if kind in ("limits", "recycle"):
        names = LIMITS_FIELDS if kind == "limits" else RECYCLE_FIELDS
        return [(n, V.Int(body[n])) for n in names]
    if kind == "retention":
        opt = lambda x: V.NULL if x is None else V.Int(x)
        return [("keep_last", opt(body["keep_last"])), ("keep_sealed", V.Bool(body["keep_sealed"])),
                ("keep_since", opt(body["keep_since"])), ("keep_tags", V.Bool(body["keep_tags"]))]
    if kind == "inv":
        return rule_fields(body[1])
    _bad("沒有這種列")


def decode_schema_fields(rid, fields):
    if not _table_ok(rid) or rid.startswith("_"):
        _bad("_schema 列 id")
    (items,) = _named(fields, ("profiles",))
    out = []
    for item in _list(items):
        f, p = _pair(item)
        f, p = _str(f), _str(p)
        if not _field_ok(f) or p not in ("raw", "technical"):
            _bad("_schema 剖面")
        out.append((f, p))
    _ascending([_u8(f) for f, _p in out])
    return out


def schema_fields(profiles):
    return [("profiles", V.List([V.List([V.Str(f), V.Str(p)]) for f, p in profiles]))]


def decode_control(record):
    """回 ("guard", 列)、("schema", 剖面)、("policy", None)、("actors", None)。"""
    fields = [(f.name, f.value) for f in record.fields]
    if record.table == GUARD_TABLE:
        return ("guard", decode_guard_fields(record.id, fields))
    if record.table == SCHEMA_TABLE:
        return ("schema", decode_schema_fields(record.id, fields))
    if record.table == POLICY_TABLE:
        return ("policy", None)
    if record.table == ACTORS_TABLE:
        return ("actors", None)
    _bad("不是控制表")


class Config(object):
    def __init__(self):
        self.detectors = default_detectors()
        self.groups = {}
        self.protected = set()
        self.lexicon = default_lexicon()
        self.profiles = {}
        self.limits = default_limits()
        self.recycle = default_recycle()
        self.retention = default_retention()
        self.rules = {}

    def profile(self, table, field):
        return self.profiles.get((table, field), "prose")

    def retention_ge_window(self):
        return retention_ge_window(self.retention, self.recycle)


def config_from_effective(controls):
    cfg = Config()
    for (table, rid), version in controls.items():
        if table not in (GUARD_TABLE, SCHEMA_TABLE):
            continue
        record = version.readable()
        if record is None or (record.table, record.id) != (table, rid):
            _bad("有效列讀不到")
        kind, row = decode_control(record)
        if kind == "guard":
            if row[0] == "detectors":
                cfg.detectors = row[1]
            elif row[0] == "groups":
                cfg.groups = {t: list(f) for t, f in row[1]}
            elif row[0] == "protected":
                cfg.protected = set(row[1])
            elif row[0] == "lexicon":
                cfg.lexicon = row[1]
            elif row[0] == "limits":
                cfg.limits = row[1]
            elif row[0] == "recycle":
                cfg.recycle = row[1]
            elif row[0] == "retention":
                cfg.retention = row[1]
            elif row[0] == "inv":
                cfg.rules[row[1][1]["id"]] = row[1][1]
        elif kind == "schema":
            for f, p in row:
                cfg.profiles[(rid, f)] = p
    return cfg


def _default_like(row):
    kind, body = row
    if kind == "guard":
        if body[0] == "detectors":
            return ("guard", ("detectors", default_detectors()))
        if body[0] in ("groups", "protected"):
            return ("guard", (body[0], []))
        if body[0] == "lexicon":
            return ("guard", ("lexicon", default_lexicon()))
        defaults = {"limits": default_limits, "recycle": default_recycle, "retention": default_retention}
        if body[0] in defaults:
            return ("guard", (body[0], defaults[body[0]]()))
        return None
    if kind == "schema":
        return ("schema", [])
    return None


def _set_dir(old, new):
    return (bool(set(old) - set(new)), bool(set(new) - set(old)))


def compare_control(old, new):
    """回 "same"、"capacity"、"tightened"、"loosened"。None 是不存在，讀成該種類的預設；
    新增規則是收緊、刪除規則是放寬。"""
    is_inv = lambda row: row is not None and row[0] == "guard" and row[1][0] == "inv"
    if is_inv(old) and new is None:
        return "loosened"
    if old is None and is_inv(new):
        return "tightened"
    if old is not None and new is None:
        d = _default_like(old)
        if d is None:
            return "loosened"
        new = d
    elif old is None and new is not None:
        d = _default_like(new)
        if d is None:
            return "loosened"
        old = d
    elif old is None and new is None:
        return "same"
    loose = tight = False
    if old[0] == "guard" and new[0] == "guard" and old[1][0] == new[1][0] == "limits":
        return _limits_dir(old[1][1], new[1][1])
    if old[0] == "guard" and new[0] == "guard" and old[1][0] == new[1][0]:
        kind = old[1][0]
        o, n = old[1][1], new[1][1]
        if kind == "recycle":
            loose = any(n[k] < o[k] for k in RECYCLE_FIELDS)
            tight = any(n[k] > o[k] for k in RECYCLE_FIELDS)
        elif kind == "retention":
            loose, tight = _retention_dir(o, n)
        elif kind == "inv":
            loose, tight = _rule_dir(o[1], n[1])
        elif kind == "detectors":
            for name, up_loose in (("a2_drop_pct", True), ("a3_count", True), ("a3_pct", True),
                                   ("a5_max_pairs", False), ("a7_loss", True)):
                a, b = o[name], n[name]
                if not up_loose:
                    a, b = b, a
                loose |= b > a
                tight |= b < a
            a, b = o["a2_coverage_min"], n["a2_coverage_min"]
            if a is None and b is not None:
                tight = True
            elif a != b:
                loose = True
            removed, added = _set_dir(o["off"], n["off"])
            loose |= added
            tight |= removed
        elif kind == "groups":
            loose = o != n
        elif kind == "lexicon":
            loose, tight = _set_dir(o["terms"], n["terms"])
            for name, on_is_loose in (("case_fold", False), ("word_boundary", True), ("longest_match", True)):
                if o[name] != n[name]:
                    if n[name] == on_is_loose:
                        loose = True
                    else:
                        tight = True
        elif kind == "freeze":
            loose = True
        else:
            loose, tight = _set_dir(o, n)
    elif old[0] == "schema" and new[0] == "schema":
        om, nm = dict(old[1]), dict(new[1])
        for f in list(om) + list(nm):
            a = PROFILE_RANK[om.get(f, "prose")]
            b = PROFILE_RANK[nm.get(f, "prose")]
            loose |= b < a
            tight |= b > a
    else:
        loose = True
    if loose:
        return "loosened"
    if tight:
        return "tightened"
    return "same"


def release_controls(effective, rows, released):
    out = dict(effective)
    if not released:
        return out
    for table, rid, _before, after in rows:
        if table not in GATED_TABLES:
            continue
        if after is None:
            out.pop((table, rid), None)
            continue
        record = after.readable()
        if record is None:
            continue
        try:
            decode_control(record)
        except E.E8Error:
            continue
        out[(table, rid)] = after
    return out


# ---------------------------------------------------------------------------
# 偵測器
# ---------------------------------------------------------------------------
def _user(table):
    return not table.startswith("_")


def _kind(before, after):
    if before is None:
        return "insert"
    if after is None:
        return "delete"
    return "modify"


# Unfreezing and lifting a suspension are relaxations and remain active even if a10 is off.
ALWAYS_ON = ("a10-unfreeze", "a10-suspend-lift")


# ---------------------------------------------------------------------------
# Freeze row (mirrors Rust guard::emergency step_freeze / exempt_rows)
# ---------------------------------------------------------------------------
FREEZE_KEY = (GUARD_TABLE, "freeze")
ABSENT_FREEZE = (False, 0, None, None)


def _freeze_body(record):
    """Decode `_guard/freeze` (including signature shape); return (frozen, epoch, reason, sig)."""
    if (record.table, record.id) != FREEZE_KEY:
        _bad("不是 _guard/freeze")
    kind, row = decode_control(record)
    if kind != "guard" or row[0] != "freeze":
        _bad("不是凍結列")
    return row[1]


def freeze_sig_verifies(body):
    """凍結列的簽章對原因與世代的簽署原文數學驗得過（SSHSIG，命名空間 names.NS）。"""
    frozen, epoch, reason, sig = body
    if not frozen or sig is None or reason is None:
        return False
    key, signature = sig
    signed = R.signed_message(names.NS, E.freeze_signing_message(reason, epoch))
    if len(key) == 32:
        return ED.verify(key, signed, signature)
    return R.verify_pkcs1_v15_sha512(key[len(E.RSA_KEY_PREFIX):], signed, signature) is None


def effective_freeze(controls):
    """步前有效凍結葉；沒有是 None。讀不到或解不開：有效視圖損壞，整步 Invalid。"""
    version = controls.get(FREEZE_KEY)
    if version is None:
        return None
    record = version.readable()
    if record is None:
        _bad("有效凍結葉讀不到")
    return _freeze_body(record)


def step_freeze(controls, rows, roles):
    """本步凍結列對步前有效葉的判定：None（本步沒有這列）、same、freeze、unfreeze、
    direct、invalid、unverified。舊側一律取有效葉，不看列自己的改前版本。"""
    row = next((r for r in rows if (r[0], r[1]) == FREEZE_KEY), None)
    if row is None:
        return None
    cur = effective_freeze(controls) or ABSENT_FREEZE
    after = row[3]
    if after is None:
        return "same" if (not cur[0] and cur[1] == 0) else "direct"
    record = after.readable()
    if record is None:
        return "unverified"
    try:
        nxt = _freeze_body(record)
    except E.E8Error:
        return "invalid"
    if nxt == cur:
        return "same"
    if nxt[1] < cur[1]:
        return "direct"
    if (not cur[0]) and nxt[0] and nxt[1] == cur[1] and freeze_sig_verifies(nxt) and roles(nxt[3][0]) in E.FREEZE_SIGNERS:
        return "freeze"
    if cur[0] and not nxt[0] and nxt[1] == cur[1] + 1:
        return "unfreeze"
    return "direct"


def exempt_rows(controls, rows, roles):
    """本步不產生理由的列：至多凍結列本身（合法凍結或沒變）。"""
    return {FREEZE_KEY} if step_freeze(controls, rows, roles) in ("same", "freeze") else set()


def _unverified_raw(det, grant):
    sevs = sorted(E.CODES[det + "-unverified"][1], key=lambda s: E._SEV_RANK[s])
    return sevs[-1] if grant and len(sevs) > 1 else sevs[0]


class Sink(object):
    def __init__(self, off):
        self.off = list(off)
        self.hits = []
        self.unverified = []

    def on(self, det):
        return det not in self.off

    def hit(self, code, table, dims, target, raw, unit, sample):
        det = code.split("-")[0]
        if det.startswith("a") and not self.on(det) and code not in ALWAYS_ON:
            return
        inst = E.reason_instance(code, table, None if dims is None else tuple(dims), target)
        self.hits.append((inst, raw, unit, sample))

    def unv(self, det, cause, table, target, raw, unit, sample):
        if not self.on(det):
            return
        self.hit(det + "-unverified", table, None, target, raw, unit, sample)
        self.unverified.append((det, cause))

    def masked(self, det, table, rid):
        raw = _unverified_raw(det, False)
        if det in ("a1", "a7"):
            t, target = None, None
        elif det in ("a9", "a10"):
            t, target = table, rid
        else:
            t, target = table, None
        self.unv(det, "masked-input", t, target, raw, (table, rid), (table, rid, None))


class Detection(object):
    def __init__(self, hits, unverified, disabled, fields, trust, rate, drift):
        self.hits = hits
        self.unverified = unverified
        self.disabled = disabled
        self.fields = fields
        self.trust = trust
        self.rate = rate
        self.drift = drift

    def reasons(self):
        out = []
        for inst, raw, count, samples in E.aggregate_reason_hits(self.hits):
            code = inst.items[0].text
            if code.endswith("-unverified"):
                enc = V.ce_encode(inst)
                units = set(u for i, _r, u, _s in self.hits if V.ce_encode(i) == enc and u is not None)
                count = len(units)
            out.append((inst, raw, raw, raw, count, samples))
        return out


def detect(inp):
    """inp 是 dict：base、step（E.Materialized）、groups（count_groups）、config、controls、
    levels（dict 或 None）、trust（三個整數 dict）、reviews（清單或 None）、anchor_extended、
    scope（("undeclared",)、("session", f)、("grant", f)）、rate（(t, history) 或 None）、
    drift（("never",)、("missing",)、("baseline", 32 位元組, 組清單)）、missing（清單）、
    roles（公鑰位元組 → 步前錨角色名或 None；沒給＝誰都不是）。
    凍結列先對步前有效葉判定；合法凍結或沒變時只把這一列從整步拿掉，其他列照跑。"""
    roles = inp.get("roles") or (lambda _key: None)
    freeze = step_freeze(inp["controls"], inp["step"].rows, roles)
    exempt = exempt_rows(inp["controls"], inp["step"].rows, roles)
    if exempt:
        step = inp["step"]
        inp = dict(inp)
        inp["step"] = E.Materialized(step.nominal, [r for r in step.rows if (r[0], r[1]) not in exempt],
                                     step.revert_sessions, step.revert_semantics)
    cfg = inp["config"]
    sink = Sink(cfg.detectors["off"])
    actor = inp["step"].nominal[1]
    trust = _trust_and_a1(inp, sink)
    _a2(inp, sink)
    fields = _a3(inp, sink)
    _a4_a11(inp, sink)
    _a4_script(inp, sink)
    _a5(inp, sink)
    _a6(inp, sink)
    _a8(inp, sink)
    _a9_a10(inp, freeze, sink)
    _a12(inp, sink)
    _a13(inp, sink)
    rate = _a14(inp, trust["a1_score"], actor, sink)
    drift = _a15(inp, sink)
    _dimension_values(inp, sink)
    grant = inp["scope"][0] == "grant"
    for m in inp.get("missing", ()):
        _missing(m, actor, grant, sink)
    return Detection(sink.hits, sink.unverified, list(cfg.detectors["off"]), fields, trust, rate, drift)


def _missing(m, actor, grant, sink):
    det, table, target, cause = m
    if det not in E.DETECTORS:
        _bad("missing 偵測器")
    raw = _unverified_raw(det, grant and det == "a12")
    all_null = det in ("a1", "a7")
    if table is None and target is None and cause in ("missing-input", "no-baseline"):
        t, tg = None, None
    elif table is not None and target is None and cause in ("no-index", "resource-limit"):
        t, tg = (None, None) if all_null else (table, None)
    elif table is not None and target is not None and cause == "masked-input" and det in ("a9", "a10"):
        sink.masked(det, table, target)
        return
    else:
        _bad("missing 形狀")
    if det == "a14":
        t, tg = None, actor
    sink.unv(det, cause, t, tg, raw, None, None)


def _weight(level):
    return LEVEL_WEIGHT[min(level, 4)]


def _readable(version):
    return None if version is None else version.readable()


def _trust_and_a1(inp, sink):
    t = {"loss_weight": 0, "records_dropped": [], "a1_score": 0}
    t.update(inp.get("trust") or {"audits_invalidated": 0, "claims_gained": 0, "claims_lost": 0})
    levels = inp.get("levels")
    if levels is None:
        for det in ("a1", "a7"):
            sink.unv(det, "missing-input", None, None, _unverified_raw(det, False), None, None)
        return t

    def lv(key, before):
        pair = levels.get(key, (0, 0))
        return pair[0] if before else pair[1]

    rows = inp["step"].rows
    scored = []
    drops = []
    written = set((tb, rid) for tb, rid, _b, _a in rows)
    for tb, rid, before, after in rows:
        k = (tb, rid)
        br, ar = _readable(before), _readable(after)
        score = None
        if before is None and ar is not None:
            score = _weight(lv(k, False)) * A1_INSERT
        elif after is None and br is not None:
            score = _weight(lv(k, True)) * A1_DELETE
        elif before is not None and after is not None and br is not None and ar is not None:
            lb, la = lv(k, True), lv(k, False)
            if lb > la:
                drops.append((k, lb, la))
            score = _weight(max(lb, la)) * A1_MODIFY
        if score is None:
            sink.masked("a1", tb, rid)
            if _kind(before, after) == "modify":
                sink.masked("a7", tb, rid)
        else:
            t["a1_score"] = _add(t["a1_score"], score)
            scored.append(k)
    for k in sorted(levels, key=lambda k: (_u8(k[0]), _u8(k[1]))):
        if k in written:
            continue
        v = inp["base"].get(k)
        if v is None or v.readable() is None:
            _bad("級別指到的紀錄不在或讀不到")
        lb, la = levels[k]
        if lb > la:
            drops.append((k, lb, la))
    dropped = {}
    for _k, lb, la in drops:
        dropped[(lb, la)] = dropped.get((lb, la), 0) + 1
        t["loss_weight"] = _add(t["loss_weight"], lb - la)
    t["records_dropped"] = [(f, to, n) for (f, to), n in sorted(dropped.items())]
    score = t["a1_score"]
    sev = "reject" if score > A1_REJECT else "high" if score > A1_HIGH else "low" if score > A1_LOW else None
    if sev is not None:
        for tb, rid in scored:
            sink.hit("a1-blast-radius", None, None, None, sev, (tb, rid), (tb, rid, None))
    if t["loss_weight"] > inp["config"].detectors["a7_loss"]:
        for (tb, rid), _lb, _la in drops:
            sink.hit("a7-trust-loss", None, None, None, "high", (tb, rid), (tb, rid, None))
    reviews = inp.get("reviews")
    if reviews is not None:
        if len(set(c for c, _r, _p in reviews)) != len(reviews):
            _bad("審查重複")
        if len(reviews) >= A7_MIN_REVIEWS:
            n = len(reviews)
            by = {}
            for _c, reason, _p in reviews:
                by[reason] = by.get(reason, 0) + 1
            top = max(by.values())
            passed = sum(1 for _c, _r, p in reviews if p)
            if top * 100 >= n * 80 or passed * 100 >= n * 95:
                for c, _r, _p in reviews:
                    sink.hit("a7-tidy-reviews", None, None, None, "low", ("_claims", c.hex()), ("_claims", c.hex(), None))
    return t


def _a2(inp, sink):
    dims = inp["config"].groups
    leaving = {}
    unknown = []
    for tb, rid, before, _after in inp["step"].rows:
        if before is None:
            continue
        if before.readable() is None:
            unknown.append((tb, rid))
            continue
        leaving.setdefault(E._gkey(E.group_of(tb, before, dims)), []).append((tb, rid))
    p = inp["config"].detectors["a2_drop_pct"]
    by_table = {}
    for g in inp["groups"]:
        table, gdims, before, _ins, changed, removed, _mv, after = g
        if gdims is None:
            continue
        by_table.setdefault(table, []).append(g)
        units = leaving.get(E._gkey((table, gdims)), [])

        def emit(code, sev):
            for t, rid in units:
                sink.hit(code, table, gdims, None, sev, (t, rid), (t, rid, None))

        if before >= GROUP_MIN and (removed + changed) * 100 > before * CHURN_PCT:
            emit("a1-group-churn", "low")
        if before > 0 and after == 0:
            emit("a2-group-zeroed", "high")
        elif after * 100 < before * (100 - p):
            emit("a2-sudden-drop", "low")
    cmin = inp["config"].detectors["a2_coverage_min"]
    if cmin is not None:
        for table, gs in by_table.items():
            b = sum(1 for g in gs if g[2] >= cmin)
            a = sum(1 for g in gs if g[7] >= cmin)
            if a < b:
                for tb, rid, before, after in inp["step"].rows:
                    if tb != table or before is None or before.readable() is None:
                        continue
                    gone = after is None or E._gkey(E.group_of(tb, after, dims)) != E._gkey(E.group_of(tb, before, dims))
                    if gone:
                        sink.hit("a2-coverage-loss", table, None, None, "low", (table, rid), (table, rid, None))
    for tb, rid in unknown:
        sink.masked("a2", tb, rid)


def _empty(v):
    if v is None or v is V.NULL:
        return True
    if isinstance(v, V.Str):
        return all(c in _WHITE for c in v.text)
    if isinstance(v, V.List):
        return not v.items
    if isinstance(v, V.Map):
        return not v.entries
    return False


def _length(v):
    if isinstance(v, V.Str):
        return len(v.text)
    if isinstance(v, V.List):
        return len(v.items)
    if isinstance(v, V.Map):
        return len(v.entries)
    return None


def _a3(inp, sink):
    cfg = inp["config"].detectors
    tally = {}
    for tb, rid, before, after in inp["step"].rows:
        if not _user(tb) or _kind(before, after) != "modify":
            continue
        b, a = before.readable(), after.readable()
        if b is None or a is None:
            sink.masked("a3", tb, rid)
            continue
        names = []
        for f in list(b.fields) + list(a.fields):
            if f.name not in names:
                names.append(f.name)
        for f in names:
            if not _field_ok(f):
                continue
            o, n = _field(b, f), _field(a, f)
            if _ce_eq(o, n):
                continue
            cleared = not _empty(o) and _empty(n)
            lo, ln = _length(o), _length(n)
            shrunk = not _empty(n) and lo is not None and ln is not None and lo >= A3_SHRINK_MIN and ln * 5 < lo
            e = tally.setdefault((tb, f), [0, 0, 0, []])
            e[2] += 1
            if cleared:
                e[0] += 1
            if shrunk:
                e[1] += 1
            if cleared or shrunk:
                e[3].append(rid)
    out = []
    for (table, field), (cleared, shrunk, changed, ids) in tally.items():
        baseline = 0
        for (t, _rid), v in inp["base"].items():
            if t == table and v.readable() is not None and not _empty(_field(v.readable(), field)):
                baseline += 1
        hits = len(ids)
        if hits > 0 and (table, field) in inp["config"].protected:
            for rid in ids:
                sink.hit("a3-protected-field", table, None, field, "reject", (table, rid, field), (table, rid, field))
        if hits > 0 and (hits >= cfg["a3_count"] or hits * 100 > baseline * cfg["a3_pct"]):
            for rid in ids:
                sink.hit("a3-fields-cleared", table, None, field, "low", (table, rid, field), (table, rid, field))
        out.append((table, field, baseline, cleared, shrunk, changed))
    return out


def _strings(v, out):
    if isinstance(v, V.Str):
        out.append(v.text)
    elif isinstance(v, V.List):
        for x in v.items:
            _strings(x, out)
    elif isinstance(v, V.Map):
        for _k, x in v.entries:
            _strings(x, out)


F_REPLACEMENT, F_MOJIBAKE, F_BOM, F_CR, F_LIT_N, F_LIT_U, F_ENTITY, F_LEAD = 1, 2, 4, 8, 16, 32, 64, 128
F_RESIDUE = F_BOM | F_CR | F_LIT_N | F_LIT_U | F_ENTITY | F_LEAD


def _continuation(c):
    return c is not None and ("\u0080" <= c <= "\u00bf" or c in _CP1252_HIGH)


def _get(c, i):
    return c[i] if 0 <= i < len(c) else None


def _entity_at(c, i):
    j = i + 1

    def ok(j, n):
        return j > n and _get(c, j) == ";"

    if _get(c, j) == "#":
        j += 1
        if _get(c, j) in ("x", "X"):
            j += 1
            n = j
            while _get(c, j) is not None and _get(c, j) in "0123456789abcdefABCDEF":
                j += 1
            return ok(j, n)
        n = j
        while _get(c, j) is not None and _get(c, j) in "0123456789":
            j += 1
        return ok(j, n)
    n = j
    while _get(c, j) is not None and _get(c, j).isascii() and _get(c, j).isalnum():
        j += 1
    return ok(j, n)


def a4_features(s):
    c = list(s)
    f = 0
    if c and c[0] in "{[":
        f |= F_LEAD
    for i, ch in enumerate(c):
        nxt = _get(c, i + 1)
        if ch == "\ufffd":
            f |= F_REPLACEMENT
        elif ch == "\ufeff":
            f |= F_BOM
        elif ch == "\r":
            f |= F_CR
        elif ch == "\\" and nxt == "n":
            f |= F_LIT_N
        elif ch == "\\" and nxt == "u":
            f |= F_LIT_U
        elif ch == "&" and _entity_at(c, i):
            f |= F_ENTITY
        elif ch in ("\u00c3", "\u00c2") and _continuation(nxt):
            f |= F_MOJIBAKE
        elif ch == "\u00e2" and nxt == "\u20ac" and _continuation(_get(c, i + 2)):
            f |= F_MOJIBAKE
        elif ch == "\u00ef" and nxt == "\u00bf" and _get(c, i + 2) == "\u00bd":
            f |= F_MOJIBAKE
    return f


def lexicon_marks(s, lex):
    def prep(x):
        return T.normalize(x) if lex["case_fold"] else x

    txt = list(prep(s))
    terms = [(t, list(prep(t))) for t in lex["terms"]]
    terms = [(t, c) for t, c in terms if c]

    def word(i):
        return 0 <= i < len(txt) and T.classify(txt[i]) is T.Class.WORD

    def at(i, term):
        if i + len(term) > len(txt) or txt[i:i + len(term)] != term:
            return False
        return not lex["word_boundary"] or ((i == 0 or not word(i - 1)) and not word(i + len(term)))

    out = set()
    if lex["longest_match"]:
        i = 0
        while i < len(txt):
            found = [(t, c) for t, c in terms if at(i, c)]
            if found:
                n = max(len(c) for _t, c in found)
                t = min((t for t, c in found if len(c) == n), key=_u8)
                out.add("term:" + t)
                i += n
            else:
                i += 1
    else:
        for t, c in terms:
            if any(at(i, c) for i in range(len(txt))):
                out.add("term:" + t)
    return out


def dominant_script(texts):
    counts = [0] * len(SCRIPTS)
    for s in texts:
        for ch in s:
            u = ord(ch)
            for k, (_name, ranges) in enumerate(SCRIPTS):
                if any(lo <= u <= hi for lo, hi in ranges):
                    counts[k] += 1
                    break
    best = None
    for k, n in enumerate(counts):
        if n > 0 and (best is None or n > counts[best]):
            best = k
    return None if best is None else SCRIPTS[best][0]


def _a4_script(inp, sink):
    cfg = inp["config"]
    scripts = inp.get("scripts")
    tally = {}
    no_base = set()
    for tb, rid, before, after in inp["step"].rows:
        if not _user(tb) or after is None or after.readable() is None:
            continue
        a = after.readable()
        if before is not None and before.readable() is None:
            continue
        b = None if before is None else before.readable()
        lang = _field(a, LANG_FIELD)
        if not isinstance(lang, V.Str):
            continue
        for field in a.fields:
            f = field.name
            if f == LANG_FIELD or not _field_ok(f) or cfg.profile(tb, f) == "raw":
                continue
            new_s = []
            _strings(field.value, new_s)
            if not new_s:
                continue
            old = None if b is None else _field(b, f)
            if b is not None and _ce_eq(old, field.value):
                continue
            e = tally.setdefault((tb, f), [0, []])
            e[0] += 1
            if scripts is None or lang.text not in scripts:
                no_base.add(tb)
                continue
            old_s = []
            if old is not None:
                _strings(old, old_s)
            d = dominant_script(new_s)
            if d is not None and d not in scripts[lang.text] and dominant_script(old_s) != d:
                e[1].append(rid)
    for t in no_base:
        sink.unv("a4", "no-index", t, None, _unverified_raw("a4", False), None, None)
    for (table, field), (denom, ids) in tally.items():
        if ids and len(ids) * 100 > denom * A4_SCRIPT_PCT:
            for rid in ids:
                sink.hit("a4-script-drift", table, None, field, "low", (table, rid, field), (table, rid, field))


def residue_marks(s, lexicon):
    out = set()
    if "```" in s:
        out.add("fence")
    if "Here is the updated" in s:
        out.add("here-is")
    out |= lexicon_marks(s, lexicon)
    c = list(s)
    for i, ch in enumerate(c):
        if ch == "[":
            close = "]"
        elif ch == "{":
            close = "}"
        else:
            continue
        try:
            n = c[i + 1:].index(close)
        except ValueError:
            continue
        inner = "".join(c[i + 1:i + 1 + n])
        if close == "]":
            up = inner.upper() if inner.isascii() else inner
            if all(x.isascii() and x.isalpha() for x in inner) and up in ("TODO", "FIXME"):
                out.add("todo:" + up)
        else:
            if inner and (inner[0].isascii() and (inner[0].isalpha() or inner[0] == "_")) and all(
                    x.isascii() and (x.isalnum() or x == "_") for x in inner[1:]):
                out.add("var:" + inner)
    return out


def _a4_a11(inp, sink):
    cfg = inp["config"]
    for tb, rid, before, after in inp["step"].rows:
        if not _user(tb) or after is None:
            continue
        a = after.readable()
        b_ok = before is None or before.readable() is not None
        if a is None or not b_ok:
            sink.masked("a4", tb, rid)
            sink.masked("a11", tb, rid)
            continue
        b = None if before is None else before.readable()
        for field in a.fields:
            f = field.name
            if not _field_ok(f):
                continue
            profile = cfg.profile(tb, f)
            if profile == "raw":
                continue
            new_s, old_s = [], []
            _strings(field.value, new_s)
            if b is not None:
                _strings(_field(b, f), old_s)
            old_f = 0
            for s in old_s:
                old_f |= a4_features(s)
            new_f = 0
            for s in new_s:
                new_f |= a4_features(s)
            fresh = new_f & ~old_f
            unit = (tb, rid, f)

            def emit(code, sev):
                sink.hit(code, tb, None, f, sev, unit, unit)

            if fresh & F_REPLACEMENT:
                emit("a4-replacement-char", "reject") if profile == "prose" else emit("a4-technical-garble", "low")
            if fresh & F_MOJIBAKE:
                emit("a4-mojibake", "reject") if profile == "prose" else emit("a4-technical-garble", "low")
            if fresh & F_RESIDUE:
                emit("a4-format-residue", "low")
            if profile == "prose":
                nm, om = set(), set()
                for s in new_s:
                    nm |= residue_marks(s, cfg.lexicon)
                for s in old_s:
                    om |= residue_marks(s, cfg.lexicon)
                if nm - om:
                    emit("a11-model-residue", "reject")


def _text_of(record, candidate):
    content = []
    flat = []
    for f in record.fields:
        s = []
        _strings(f.value, s)
        if not s:
            continue
        n = [T.normalize(x) for x in s]
        flat.extend(n)
        content.append((f.name, tuple(n)))
    if not content:
        return None
    joined = " ".join(flat)
    prefix = joined[:A5_PREFIX] if len(joined) >= A5_PREFIX else None
    return {"id": record.id, "candidate": candidate, "content": tuple(content),
            "fp": T.fingerprint(flat), "prefix": prefix}


def _exact_candidates(items, cands):
    """完全相同的候選：鍵是正規化後的整筆欄位內容，不是雜湊。

    Order matches an unbounded pairwise scan (candidate order in the list).
    """
    order = sorted(range(len(items)), key=lambda i: (items[i]["content"], i))
    dup = [False] * len(items)
    i = 0
    n = len(order)
    while i < n:
        j = i + 1
        while j < n and items[order[j]]["content"] == items[order[i]]["content"]:
            j += 1
        if j - i >= 2:
            for k in range(i, j):
                dup[order[k]] = True
        i = j
    return [i for i in cands if dup[i]]


def _a5(inp, sink):
    rows = inp["step"].rows
    written = set((tb, rid) for tb, rid, _b, _a in rows)
    tables = {}
    for tb, rid, _before, after in rows:
        if not _user(tb) or after is None:
            continue
        rec = after.readable()
        if rec is None:
            sink.masked("a5", tb, rid)
            continue
        t = _text_of(rec, True)
        if t is not None:
            tables.setdefault(tb, []).append(t)
    max_pairs = inp["config"].detectors["a5_max_pairs"]
    for table, items in tables.items():
        for (t, rid), v in sorted(inp["base"].items(), key=lambda kv: (_u8(kv[0][0]), _u8(kv[0][1]))):
            if t != table or (t, rid) in written:
                continue
            rec = v.readable()
            if rec is not None:
                x = _text_of(rec, False)
                if x is not None:
                    items.append(x)
        cands = [i for i, x in enumerate(items) if x["candidate"]]
        # Use actual fingerprints even above the cap as an independent
        # check on Rust's feature-presence shortcut and strict 5% boundary.
        denom = sum(1 for i in cands if items[i]["fp"] is not None)
        pairs = len(cands) * max(len(items) - 1, 0)
        # a5_max_pairs bounds near-duplicate scans only; exact duplicates are grouped by normalized content without a pair cap.
        near_ok = pairs <= max_pairs
        exact = _exact_candidates(items, cands)
        near = []
        if near_ok:
            for i in cands:
                fi = items[i]["fp"]
                if fi is not None and any(
                        j != i and items[j]["fp"] is not None
                        and T.distance(fi, items[j]["fp"]) <= A5_NEAR
                        and items[j]["content"] != items[i]["content"] for j in range(len(items))):
                    near.append(i)
        if not near_ok:
            sink.unv("a5", "resource-limit", table, None, _unverified_raw("a5", False), None, None)

        def emit(code, which):
            for i in which:
                rid = items[i]["id"]
                sink.hit(code, table, None, None, "low", (table, rid), (table, rid, None))

        for code, which in (("a5-duplicate-exact", exact), ("a5-duplicate-near", near)):
            if len(which) >= 2 and len(which) * 20 > denom:
                emit(code, which)
        classes = {}
        for i in cands:
            if items[i]["prefix"] is not None:
                classes.setdefault(items[i]["prefix"], []).append(i)
        emit("a5-template-prefix", [i for c in classes.values() if len(c) >= A5_TEMPLATE_ROWS for i in c])


def _a6(inp, sink):
    dims = inp["config"].groups
    seen = {}
    for tb, rid, _before, after in inp["step"].rows:
        if not _user(tb) or not dims.get(tb) or after is None:
            continue
        if after.readable() is None:
            sink.masked("a6", tb, rid)
            continue
        if tb not in seen:
            seen[tb] = set(E._gkey(E.group_of(tb, v, dims))[1] for (t, _i), v in inp["base"].items()
                           if t == tb and v.readable() is not None)
        g = E.group_of(tb, after, dims)
        if E._gkey(g)[1] not in seen[tb]:
            sink.hit("a6-new-combination", tb, g[1], None, "low", (tb, rid), (tb, rid, None))


def _at_cap(n):
    return n in (255, 500, 1000) or (n >= 64 and n & (n - 1) == 0)


def _a8(inp, sink):
    tally = {}
    for tb, rid, before, after in inp["step"].rows:
        if not _user(tb) or after is None:
            continue
        a = after.readable()
        b_ok = before is None or before.readable() is not None
        if a is None or not b_ok:
            sink.masked("a8", tb, rid)
            continue
        b = None if before is None else before.readable()
        for field in a.fields:
            if not isinstance(field.value, V.Str) or not _field_ok(field.name):
                continue
            old = None if b is None else _field(b, field.name)
            if _ce_eq(old, field.value):
                continue
            oc = ob = None
            if isinstance(old, V.Str):
                oc, ob = len(old.text), len(_u8(old.text))
            s = field.value.text
            nc, nb = len(s), len(_u8(s))
            e = tally.setdefault((tb, field.name), [0, []])
            e[0] += 1
            if (_at_cap(nc) and oc != nc) or (_at_cap(nb) and ob != nb):
                e[1].append(rid)
    for (table, field), (denom, ids) in tally.items():
        if len(ids) >= A8_MIN and len(ids) * 100 > denom * A8_PCT:
            for rid in ids:
                sink.hit("a8-truncation-spike", table, None, field, "low", (table, rid, field), (table, rid, field))


def _a9_a10(inp, freeze, sink):
    if inp.get("anchor_extended"):
        sink.hit("a10-trust-anchor", None, None, "trust/anchor.vtx", "critical", None, None)
    for tb, rid, before, after in inp["step"].rows:
        sample = (tb, rid, None)
        kind = _kind(before, after)
        if tb == "_canary":
            sink.hit("a9-canary", tb, None, rid, "critical", None, sample)
            continue
        if tb == "_reverts":
            if kind != "insert":
                sink.hit("a10-revert-removed", tb, None, rid, "critical", None, sample)
            continue
        if tb == "_suspends":
            # Inserts classify as Suspend or Lift by body; updates/deletes emit
            # append-only here (not during materialization, and not as an A10 reason).
            if kind != "insert" or after is None:
                sink.hit("append-only", tb, None, None, "reject", None, sample)
                continue
            rec = after.readable()
            if rec is None:
                sink.masked("a10", tb, rid)
                continue
            try:
                if rec.id != rid:
                    _bad("_suspends 列 id 不是鍵")
                sus = S.Suspension.from_record(rec)
            except (S.SystableError, ValueError):
                sink.hit("control-row-invalid", tb, None, rid, "reject", None, None)
                continue
            code = "a10-rule-tightened" if sus.kind == "suspend" else "a10-suspend-lift"
            sink.hit(code, tb, None, rid, "high", None, sample)
            continue
        if (tb, rid) == FREEZE_KEY:
            # Judged against the step-before effective leaf; valid freezes and no-ops are already exempted.
            if freeze == "unverified":
                sink.masked("a10", tb, rid)
            elif freeze == "invalid":
                sink.hit("control-row-invalid", tb, None, rid, "reject", None, None)
            elif freeze == "unfreeze":
                sink.hit("a10-unfreeze", tb, None, rid, "critical", None, sample)
            elif freeze == "direct":
                sink.hit("guard-freeze-direct", tb, None, rid, "reject", None, sample)
            continue
        if tb not in GATED_TABLES:
            continue
        old = inp["controls"].get((tb, rid))
        if (None if old is None else old.hash()) == (None if after is None else after.hash()):
            continue
        new = None
        if after is not None:
            rec = after.readable()
            if rec is None:
                sink.masked("a10", tb, rid)
                continue
            try:
                new = decode_control(rec)
            except E.E8Error:
                sink.hit("control-row-invalid", tb, None, rid, "reject", None, None)
                continue
        old_row = None
        if old is not None:
            rec = old.readable()
            if rec is None:
                sink.masked("a10", tb, rid)
                code = "a10-actors-changed" if tb == ACTORS_TABLE else "a10-rule-loosened"
                sink.hit(code, tb, None, rid, "critical", None, sample)
                continue
            old_row = decode_control(rec)
        if tb == ACTORS_TABLE:
            sink.hit("a10-actors-changed", tb, None, rid, "critical", None, sample)
            continue
        d = compare_control(old_row, new)
        if d == "loosened":
            sink.hit("a10-rule-loosened", tb, None, rid, "critical", None, sample)
        elif d == "tightened":
            sink.hit("a10-rule-tightened", tb, None, rid, "high", None, sample)
        elif d == "capacity":
            sink.hit("a10-capacity", tb, None, rid, "low", None, sample)


def _a12(inp, sink):
    scope = inp["scope"]
    if scope[0] == "undeclared":
        sink.hit("a12-scope-undeclared", None, None, None, "low", None, None)
        return
    allows, grant = scope[1], scope[0] == "grant"
    for tb, rid, before, after in inp["step"].rows:
        if not _user(tb):
            continue
        sides = []
        unreadable = False
        for v in (before, after):
            if v is None:
                continue
            rec = v.readable()
            if rec is None:
                unreadable = True
            else:
                sides.append(rec)
        if unreadable:
            sink.unv("a12", "masked-input", tb, None, _unverified_raw("a12", grant), (tb, rid), (tb, rid, None))
            continue
        if any(not allows(tb, rec) for rec in sides):
            sink.hit("a12-scope-violation", tb, None, None, "reject" if grant else "low", (tb, rid), (tb, rid, None))


def _a13(inp, sink):
    for tb, rid, before, after in inp["step"].rows:
        if tb != "_sessions" or before is not None:
            continue
        rec = after.readable()
        if rec is None:
            sink.masked("a13", tb, rid)
            continue
        try:
            s = S.Session.from_record(rec)
        except (S.SystableError, V.CretulaError):
            sink.masked("a13", tb, rid)
            continue
        if s.actor != "unattributed":
            continue
        keys = [tuple(p) for p in s.touched] + [(d.table, d.id) for d in s.deletes]
        for t, i in keys:
            sink.hit("a13-unattributed", t, None, None, "low", (t, i), (t, i, None))


def _a14(inp, score, actor, sink):
    if not _text_ok(actor):
        _bad("名義行為者")
    rate = inp.get("rate")
    if rate is None:
        sink.unv("a14", "missing-input", None, actor, _unverified_raw("a14", False), None, None)
        return (0, [])
    t, history = rate
    events = []
    for ms, s in history:
        if ms >= t or s < 0:
            _bad("速率事件")
        if ms > t - A14_WINDOW_MS:
            events.append((ms, s))
    events.sort()
    for a, b in zip(events, events[1:]):
        if a[0] == b[0]:
            _bad("速率事件同時")
    total = score
    for _ms, s in events:
        total = _add(total, s)
    if total > A14_LIMIT:
        for ms in [e[0] for e in events] + [t]:
            sink.hit("a14-rate", None, None, actor, "high", ms, None)
    return (total, events)


def _a15(inp, sink):
    drift = inp.get("drift", ("never",))
    if drift[0] == "never":
        if sink.on("a15"):
            sink.unverified.append(("a15", "no-baseline"))
        return None
    if drift[0] == "missing":
        sink.unv("a15", "missing-input", None, None, _unverified_raw("a15", False), None, None)
        return None
    _kind_, baseline, groups = drift
    rows = []
    for table, gdims, base_count, release, drifted in groups:
        cur = set(drifted)
        for tb, rid, _before, after in inp["step"].rows:
            if tb != table or rid not in release:
                continue
            if (None if after is None else after.hash()) == release[rid]:
                cur.discard(rid)
            else:
                cur.add(rid)
        cum = len(cur)
        if base_count >= GROUP_MIN and gdims is not None:
            sev = "high" if cum * 100 > base_count * A15_HIGH_PCT else "low" if cum * 100 > base_count * A15_LOW_PCT else None
            if sev is not None:
                for rid in cur:
                    sink.hit("a15-cumulative-drift", table, gdims, None, sev, (table, rid), None)
        rows.append((table, gdims, base_count, cum))
    return (baseline, rows)


def _bad_dim(v):
    return v is not None and v is not V.NULL and not E._dim_code_ok(v)


def _dimension_values(inp, sink):
    dims = inp["config"].groups
    rows = inp["step"].rows

    def emit(t, rid, f):
        sink.hit("dimension-value", t, None, f, "reject", (t, rid, f), (t, rid, f))

    for tb, rid, before, after in rows:
        fields = dims.get(tb)
        a = _readable(after)
        if fields is None or a is None:
            continue
        b = _readable(before)
        for f in fields:
            v = _field(a, f)
            unchanged = before is not None and b is not None and _ce_eq(_field(b, f), v)
            if not unchanged and _bad_dim(v):
                emit(tb, rid, f)
    declared = [r for r in rows if r[0] == GUARD_TABLE and r[1] == "groups"]
    if not declared or declared[0][3] is None or declared[0][3].readable() is None:
        return
    try:
        kind, row = decode_control(declared[0][3].readable())
    except E.E8Error:
        return
    if kind != "guard" or row[0] != "groups":
        return
    written = dict(((tb, rid), after) for tb, rid, _b, after in rows)
    for table, fields in row[1]:
        old = dims.get(table)
        fresh = [f for f in fields if not (old is not None and f in old)]
        if not fresh:
            continue
        visible = [v for (t, rid), v in inp["base"].items() if t == table and (t, rid) not in written]
        visible += [v for (t, _rid), v in written.items() if t == table and v is not None]
        for v in visible:
            rec = v.readable()
            if rec is None:
                continue
            for f in fresh:
                if _bad_dim(_field(rec, f)):
                    emit(table, rec.id, f)


def detection_report(m, groups, det, entry="commit"):
    """把偵測結果放進一份報告（向量用）：判定 allow、政策根 Null、視圖與 db 固定。"""
    nominal = m.nominal
    drift = None if det.drift is None else E.build_drift(det.drift[0], det.drift[1])
    tr = det.trust
    return E.report_body_bytes(E.build_report(
        E.build_op(nominal[3], None, entry),
        nominal[0],
        nominal[1],
        nominal[2],
        E.build_policy(None, None, None),
        bytes([0x32]) * 32,
        m.change_digest(),
        bytes([0x33]) * 32,
        groups=groups,
        fields=det.fields,
        trust=E.build_trust(tr["loss_weight"], tr["records_dropped"], tr["audits_invalidated"],
                            tr["claims_gained"], tr["claims_lost"], tr["a1_score"]),
        drift=drift,
        rate=E.build_rate(det.rate[0], det.rate[1]),
        reasons=det.reasons(),
        unverified=det.unverified,
        disabled=det.disabled,
        budget=m.budget(),
    ))
