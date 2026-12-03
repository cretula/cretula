# -*- coding: utf-8 -*-
"""profile_ref.py -- Formal ReleaseProfile and empty level root reference.

schema_version is declared by the publisher and is not a source witness; it
does not replace verifying that every field present in RECS appears in columns.

CE and hashing reuse cretula_ref; empty level roots reuse prolly_ref.db_root.
This module does not read Rust outputs.
"""

from __future__ import annotations

import cretula_ref as V
import prolly_ref
from names import domain

DOMAIN = domain("release-profile")

# 寫入順序就是唯一合法的 CE 鍵序。解碼看到別的順序就拒。
PROFILE_KEYS = ("version", "tree", "tables")
TABLE_KEYS = ("name", "schema_version", "columns", "cut_prefixes", "cut_fields")

MINOR_SUPPORTED = 1
MAX_SECTIONS = 64
KNOWN_KIND_MAX = 15
LEVEL_MAX = 255
NAME_MAX = V.LIMIT_TABLE_NAME_BYTES


class ProfileError(ValueError):
    """kind 是 unsupported、corrupt、limit、reject 之一。"""

    def __init__(self, kind, what):
        self.kind = kind
        self.what = what
        super().__init__("%s: %s" % (kind, what))


def empty_level_root():
    """空級別根 = hashing::db_root(&[])，不是零雜湊，也不是另創的空根。"""
    return prolly_ref.db_root([])


def profile_hash(ce_bytes):
    """profile_hash = SHA256(domain || CE(profile))。"""
    if not isinstance(ce_bytes, (bytes, bytearray)):
        raise ProfileError("reject", "profile bytes")
    return V.sha256(DOMAIN + bytes(ce_bytes))


def check_formal_minor(minor):
    """正式 reader 只收 minor = 1，其他 minor 回不支援。"""
    if isinstance(minor, bool) or not isinstance(minor, int):
        raise ProfileError("reject", "minor")
    if minor != MINOR_SUPPORTED:
        raise ProfileError("unsupported", "minor")


def check_section_count(count):
    """外框區段數上限 64。64 收，65 回 limit。"""
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ProfileError("reject", "sections")
    if count > MAX_SECTIONS:
        raise ProfileError("limit", "pack sections")


def check_section(kind, required):
    """已知段 1～15 必須設 required bit。

    kind >= 16 且設了 required bit：舊 reader 回不支援。
    kind >= 16 且沒設：驗界限與 CRC 是呼叫端的事，這裡回 skip。
    """
    if isinstance(kind, bool) or not isinstance(kind, int) or kind < 1 or kind > 0xFFFF:
        raise ProfileError("corrupt", "section kind")
    if not isinstance(required, bool):
        raise ProfileError("reject", "section flag")
    if kind <= KNOWN_KIND_MAX:
        if not required:
            raise ProfileError("corrupt", "section flag")
        return "keep"
    if required:
        raise ProfileError("unsupported", "section")
    return "skip"


def check_can_pack_level(level, policy_levels):
    """沒有政策時沒有級別清單，Level 不可建包。空級別本身可以。"""
    if isinstance(level, bool) or not isinstance(level, int):
        raise ProfileError("reject", "level")
    if not (0 <= level <= LEVEL_MAX):
        raise ProfileError("reject", "level")
    if not policy_levels:
        raise ProfileError("reject", "no policy")
    for item in policy_levels:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ProfileError("reject", "policy")
    if level not in policy_levels:
        raise ProfileError("reject", "level")


def check_recs_columns(tables, recs):
    """RECS 實際出現的欄位都必須在該表的 columns 裡。多出一欄就拒。"""
    declared = {}
    for table in tables:
        declared[table["name"]] = set(table["columns"])
    if not isinstance(recs, dict):
        raise ProfileError("reject", "recs")
    for name in recs:
        if name not in declared:
            raise ProfileError("reject", "recs table")
        fields = recs[name]
        if isinstance(fields, (str, bytes)):
            raise ProfileError("reject", "recs")
        for field in fields:
            if field not in declared[name]:
                raise ProfileError("reject", "recs column")


def encode_profile(tree, tables):
    """tree 是 ('db',) 或 ('level', L)。tables 是留表，須已按名稱遞增。"""
    value = _profile_value(tree, tables)
    return _ce(value)


def decode_profile(buf):
    """解一個 profile。鍵序、尾端多餘位元組、非最短 LEB 都拒。"""
    if not isinstance(buf, (bytes, bytearray)):
        raise ProfileError("reject", "profile bytes")
    value = _ce_decode(bytes(buf))
    return _profile_from_value(value)


def _ce(value):
    try:
        return V.ce_encode(value)
    except V.LimitError as exc:
        raise ProfileError("limit", "ce") from exc
    except V.CretulaError as exc:
        raise ProfileError("corrupt", "ce") from exc


def _ce_decode(buf):
    try:
        value, pos = V.ce_decode(buf)
    except V.LimitError as exc:
        raise ProfileError("limit", "ce") from exc
    except V.CretulaError as exc:
        raise ProfileError("corrupt", "ce") from exc
    if pos != len(buf):
        raise ProfileError("corrupt", "trailing")
    return value


def _profile_value(tree, tables):
    rows = _tables_in(tables)
    return V.Map([
        ("version", V.Int(1)),
        ("tree", _tree_value(tree)),
        ("tables", V.List([_table_value(row) for row in rows])),
    ])


def _profile_from_value(value):
    fields = _exact_map(value, PROFILE_KEYS, "profile")
    version = fields["version"]
    if not isinstance(version, V.Int) or version.value != 1:
        raise ProfileError("reject", "version")
    tree = _tree_from(fields["tree"])
    tables_v = fields["tables"]
    if not isinstance(tables_v, V.List):
        raise ProfileError("corrupt", "tables")
    tables = [_table_from(item) for item in tables_v.items]
    _names_ascending([row["name"] for row in tables])
    return {"tree": tree, "tables": tables}


def _exact_map(value, keys, what):
    if not isinstance(value, V.Map):
        raise ProfileError("corrupt", what)
    got = tuple(key for key, _val in value.entries)
    if got != keys:
        raise ProfileError("reject", "key order")
    return dict(value.entries)


def _tree_value(tree):
    if tree == ("db",):
        return V.List([V.Str("db")])
    if (
        isinstance(tree, tuple)
        and len(tree) == 2
        and tree[0] == "level"
        and _level_ok(tree[1])
    ):
        return V.List([V.Str("level"), V.Int(tree[1])])
    raise ProfileError("reject", "tree")


def _tree_from(value):
    if not isinstance(value, V.List):
        raise ProfileError("corrupt", "tree")
    items = value.items
    if len(items) == 1 and isinstance(items[0], V.Str) and items[0].text == "db":
        return ("db",)
    if (
        len(items) == 2
        and isinstance(items[0], V.Str)
        and items[0].text == "level"
        and isinstance(items[1], V.Int)
        and _level_ok(items[1].value)
    ):
        return ("level", items[1].value)
    raise ProfileError("reject", "tree")


def _level_ok(level):
    return (not isinstance(level, bool)) and isinstance(level, int) and 0 <= level <= LEVEL_MAX


def _tables_in(tables):
    if isinstance(tables, (str, bytes)) or not isinstance(tables, list):
        raise ProfileError("reject", "tables")
    rows = []
    for row in tables:
        if not isinstance(row, dict) or set(row.keys()) != set(TABLE_KEYS):
            raise ProfileError("reject", "table")
        rows.append({
            "name": _name(row["name"]),
            "schema_version": _schema(row["schema_version"]),
            "columns": _strings(row["columns"], "columns", False),
            "cut_prefixes": _strings(row["cut_prefixes"], "cut_prefixes", True),
            "cut_fields": _strings(row["cut_fields"], "cut_fields", False),
        })
    _names_ascending([row["name"] for row in rows])
    return rows


def _table_value(row):
    return V.Map([
        ("name", V.Str(row["name"])),
        ("schema_version", V.Int(row["schema_version"])),
        ("columns", V.List([V.Str(item) for item in row["columns"]])),
        ("cut_prefixes", V.List([V.Str(item) for item in row["cut_prefixes"]])),
        ("cut_fields", V.List([V.Str(item) for item in row["cut_fields"]])),
    ])


def _table_from(value):
    fields = _exact_map(value, TABLE_KEYS, "table")
    row = {
        "name": _name_value(fields["name"]),
        "schema_version": _schema_value(fields["schema_version"]),
        "columns": _strings_value(fields["columns"], "columns", False),
        "cut_prefixes": _strings_value(fields["cut_prefixes"], "cut_prefixes", True),
        "cut_fields": _strings_value(fields["cut_fields"], "cut_fields", False),
    }
    return row


def _name(text):
    if not isinstance(text, str):
        raise ProfileError("reject", "name")
    return _name_text(text)


def _name_value(value):
    if not isinstance(value, V.Str):
        raise ProfileError("corrupt", "name")
    return _name_text(value.text)


def _name_text(text):
    if "\x00" in text:
        raise ProfileError("reject", "name")
    size = len(text.encode("utf-8"))
    if not (1 <= size <= NAME_MAX):
        raise ProfileError("reject", "name")
    return text


def _schema(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProfileError("reject", "schema_version")
    if value < 1 or value > V.I64_MAX:
        raise ProfileError("reject", "schema_version")
    return value


def _schema_value(value):
    if not isinstance(value, V.Int):
        raise ProfileError("corrupt", "schema_version")
    return _schema(value.value)


def _strings(items, what, prefixes):
    if isinstance(items, (str, bytes)) or not isinstance(items, list):
        raise ProfileError("reject", what)
    texts = []
    for item in items:
        if not isinstance(item, str):
            raise ProfileError("reject", what)
        texts.append(_item_text(item, what))
    _ordered(texts, what, prefixes)
    return texts


def _strings_value(value, what, prefixes):
    if not isinstance(value, V.List):
        raise ProfileError("corrupt", what)
    texts = []
    for item in value.items:
        if not isinstance(item, V.Str):
            raise ProfileError("corrupt", what)
        texts.append(_item_text(item.text, what))
    _ordered(texts, what, prefixes)
    return texts


def _item_text(text, what):
    if text == "" or "\x00" in text:
        raise ProfileError("reject", what)
    return text


def _ordered(texts, what, prefixes):
    raw = [text.encode("utf-8") for text in texts]
    for index in range(1, len(raw)):
        if raw[index] <= raw[index - 1]:
            raise ProfileError("reject", what + " order")
    if prefixes:
        for index in range(1, len(raw)):
            if raw[index].startswith(raw[index - 1]):
                raise ProfileError("reject", "cut_prefixes")


def _names_ascending(names):
    raw = [name.encode("utf-8") for name in names]
    for index in range(1, len(raw)):
        if raw[index] <= raw[index - 1]:
            raise ProfileError("reject", "table order")
