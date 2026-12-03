#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""merge_ref -- Independent three-way merge reference for `.vtx` files and trees.

Standard library only; parsing and writing use `vtx_ref`, and nonce merging uses
`cretula_ref.merge_nonce`. Does not read any Rust outputs.

Public API
----------
    merge_file(base: bytes, ours: bytes, theirs: bytes)
        -> ("clean", bytes) | ("conflict", [Reason, ...])
    merge_tree(base: {path: bytes}, ours: ..., theirs: ...)
        -> ("clean", {path: bytes}) | ("conflict", [Reason, ...])
    Reason(code, table, rid, path, detail)

`merge_file` merges a single `.vtx` document; `merge_tree` merges a multi-file
`db/` tree where one table may span multiple files, matching `merge_file` on a
single-file directory.
"""

from __future__ import annotations

import difflib
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

import cretula_ref as vr
import vtx_ref as vtx

__all__ = ["Reason", "merge_file", "merge_tree", "merge_documents"]


# ---------------------------------------------------------------------------
# 衝突原因
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Reason:
    """One conflict reason code.

    table／rid／path 是位置；path 用傾印寫法（空字串代表整筆）。
    """

    code: str
    table: str = ""
    rid: str = ""
    path: str = ""
    detail: str = ""

    def __str__(self) -> str:
        loc = ""
        if self.table or self.rid:
            loc = " %s/%s" % (self.table, self.rid)
        if self.path:
            loc += " " + self.path
        tail = (" (%s)" % self.detail) if self.detail else ""
        return "%s%s%s" % (self.code, loc, tail)

    def sort_key(self):
        return (self.table, self.rid, self.path, self.code, self.detail)


class _Ctx:
    """目前合併位置，只用來產生原因碼的路徑。"""

    __slots__ = ("table", "rid", "path")

    def __init__(self, table: str, rid: str, path: str = ""):
        self.table = table
        self.rid = rid
        self.path = path

    def key(self, name: str) -> "_Ctx":
        seg = _enc_name(name)
        if self.path:
            seg = "." + seg
        return _Ctx(self.table, self.rid, self.path + seg)

    def index(self) -> "_Ctx":
        return _Ctx(self.table, self.rid, self.path + "[+]")

    def ekey(self, key: str) -> "_Ctx":
        return _Ctx(self.table, self.rid, self.path + "[k=%s]" % key)

    def reason(self, code: str, detail: str = "") -> Reason:
        return Reason(code, self.table, self.rid, self.path, detail)


def _enc_name(name: str) -> str:
    """跟 vtx_ref 相同的路徑名稱寫法（純 ASCII 名稱不加引號）。"""
    return vtx._enc_name(name)


def _sorted_reasons(reasons: Iterable[Reason]) -> List[Reason]:
    # 同樣的原因只留一個；固定排序讓左右對調的輸出逐字元相同
    uniq = {}
    for r in reasons:
        uniq[(r.code, r.table, r.rid, r.path, r.detail)] = r
    return sorted(uniq.values(), key=Reason.sort_key)


# ---------------------------------------------------------------------------
# 值的小工具
# ---------------------------------------------------------------------------

_SCALAR_KINDS = frozenset(("str", "int", "num", "bool", "null", "ref", "b64"))


def _is_scalar(v) -> bool:
    return v[0] in _SCALAR_KINDS


def _list_ident(item):
    """清單元素身分。

    Map elements with a persistent element key use `_k`; other elements use
    值本身（等於「標準編碼雜湊」，同值同碼）。
    """
    if item[0] == "mapel":
        return ("k", item[1])
    return ("v", item)


def _conservative(b, o, t, ctx: _Ctx) -> List[Reason]:
    """Conservative conflict rules when both sides modify the same list.

    `b`／`o`／`t` 都是值 tuple；只在 o、t 都是清單時呼叫。`o == t != b`
    （兩邊改成一樣）也要跑，這是規格明講的。
    """
    if b[0] == "list":
        for v in (b, o, t):
            if any(item[0] == "list" for item in v[1]):
                return [ctx.reason("NestedList", "清單裡有清單")]
        base_items = b[1]
        for v in (o, t):
            if v[0] != "list":
                continue
            items = v[1]
            cb = Counter(x for x in base_items if _is_scalar(x))
            cs = Counter(x for x in items if _is_scalar(x))
            for value in set(cb) | set(cs):
                if cb.get(value, 0) <= 1 and cs.get(value, 0) <= 1:
                    continue
                pb = [i for i, x in enumerate(base_items) if x == value]
                ps = [i for i, x in enumerate(items) if x == value]
                if pb != ps:
                    return [ctx.reason(
                        "DuplicateScalar",
                        "重複純量 %r 的索引跟 base 不同" % (value,))]
    return []


def _merge_value(b, o, t, ctx: _Ctx):
    """值的三方合併。回傳 (value, reasons)；value 為 None 表示衝突。"""
    if o == t:
        if o == b:
            return b, []
        if o[0] == "list":
            rs = _conservative(b, o, t, ctx)
            if rs:
                return None, rs
        return o, []
    if b == o:
        return t, []
    if b == t:
        return o, []

    if o[0] == "list" and t[0] == "list":
        rs = _conservative(b, o, t, ctx)
        if rs:
            return None, rs
        return _merge_list(b, o, t, ctx)
    if o[0] == "map" and t[0] == "map":
        return _merge_map(b, o, t, ctx)
    if (o[0] == "str" and t[0] == "str" and b[0] == "str"
            and "\n" in (b[1] + o[1] + t[1])):
        return _merge_text(b, o, t, ctx)

    return None, [ctx.reason("BothChanged", "兩邊改成不同的值")]


def _merge_text(b, o, t, ctx: _Ctx):
    """Line-level diff3 for multiline strings (matching git behavior)."""
    base_lines = b[1].split("\n")
    ours_lines = o[1].split("\n")
    theirs_lines = t[1].split("\n")
    merged, reasons = _merge_seq(
        base_lines, ours_lines, theirs_lines, lambda line: line, None, ctx
    )
    if reasons:
        return None, [ctx.reason("TextBothChanged", "多行字串同一行兩邊都改")]
    return ("str", "\n".join(merged)), []


def _merge_list(b, o, t, ctx: _Ctx):
    base_items = b[1] if b[0] == "list" else []
    merged, reasons = _merge_seq(
        base_items, o[1], t[1], _list_ident, _merge_list_item, ctx
    )
    if reasons:
        return None, reasons
    return ("list", merged), []


def _merge_list_item(b, o, t, ctx: _Ctx):
    """同一個 `_k` 元素三方都有時，合併它的對照表內容。"""
    if o == t:
        return o, []
    if b == o:
        return t, []
    if b == t:
        return o, []
    if o[0] == "mapel" and t[0] == "mapel" and b[0] == "mapel":
        entries, reasons = _merge_seq(
            b[2], o[2], t[2], lambda kv: kv[0], _merge_map_entry,
            ctx.ekey(o[1]),
        )
        if reasons:
            return None, reasons
        return ("mapel", o[1], entries), []
    return None, [ctx.reason("BothChanged", "同一個清單元素兩邊改成不同值")]


def _merge_map(b, o, t, ctx: _Ctx):
    base_entries = b[1] if b[0] == "map" else []
    merged, reasons = _merge_seq(
        base_entries, o[1], t[1], lambda kv: kv[0], _merge_map_entry, ctx
    )
    if reasons:
        return None, reasons
    return ("map", merged), []


def _merge_map_entry(b, o, t, ctx: _Ctx):
    name = o[0]
    ctx = ctx.key(name)
    value, reasons = _merge_value(b[1], o[1], t[1], ctx)
    if reasons:
        return None, reasons
    return (name, value), []


def _merge_field(b: Optional[vtx.Field], o: Optional[vtx.Field],
                 t: Optional[vtx.Field], ctx: _Ctx):
    """Top-level field three-way merge including nonce rules."""
    name = (b or o or t).name
    ctx = ctx.key(name)
    if b is None:
        if o is None:
            return t, []
        if t is None:
            return o, []
        if o.value == t.value:
            return vtx.Field(o.name, min(o.nonce, t.nonce), o.value), []
        return None, [ctx.reason("BothAdded", "兩邊新增同名欄位但值不同")]

    if o is None and t is None:
        return None, []
    if o is None:
        if t.value == b.value and t.nonce == b.nonce:
            return None, []
        return None, [ctx.reason("DeleteModify", "一邊刪欄位、另一邊改了它")]
    if t is None:
        if o.value == b.value and o.nonce == b.nonce:
            return None, []
        return None, [ctx.reason("DeleteModify", "一邊刪欄位、另一邊改了它")]

    bv, ov, tv = b.value, o.value, t.value
    bn, on, tn = b.nonce, o.nonce, t.nonce

    if ov == bv and tv == bv:
        # 三邊的值承諾相同：只有 nonce 可能換過
        if on == bn:
            nonce = tn
        elif tn == bn:
            nonce = on
        elif on == tn:
            nonce = on
        else:
            nonce = min(on, tn)
        return vtx.Field(name, nonce, bv), []

    # 只有一邊改值：整欄取那邊（含沿用 base nonce 的例外，不判 NonceReused）
    if ov == bv:
        return vtx.Field(name, tn, tv), []
    if tv == bv:
        return vtx.Field(name, on, ov), []

    # 兩邊都改值
    if ov == tv:
        value, reasons = _merge_value(bv, ov, tv, ctx)
        if reasons:
            return None, reasons
        nonce = on if on == tn else min(on, tn)
        return vtx.Field(name, nonce, value), []
    if on == tn:
        return None, [ctx.reason("NonceReused", "同一個 nonce 承諾不同的值")]

    value, reasons = _merge_value(bv, ov, tv, ctx)
    if reasons:
        return None, reasons
    if value == ov:
        nonce = on
    elif value == tv:
        nonce = tn
    else:
        nonce = vr.merge_nonce(bytes.fromhex(on), bytes.fromhex(tn)).hex()
    return vtx.Field(name, nonce, value), []


# ---------------------------------------------------------------------------
# Sequence three-way merge (shared by fields, map keys, list elements, and text lines)
# ---------------------------------------------------------------------------

def _diff(base_keys, side_items, side_keys):
    """回傳 (blocks, match)。

    blocks: [(base_start, base_end, side_items)]，表示 base[i:j] 換成那些元素。
    match:  base 索引 -> side 索引（只有真正保留下來的元素）。
    """
    sm = difflib.SequenceMatcher(a=list(base_keys), b=list(side_keys), autojunk=False)
    blocks = []
    match = {}
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                match[i1 + k] = j1 + k
        elif tag in ("replace", "delete", "insert"):
            blocks.append((i1, i2, list(side_items[j1:j2])))
    return blocks, match


def _moved(base_keys, side_keys, match) -> bool:
    """這一邊是不是「搬動了 base 元素」（而不是刪除＋新增）。"""
    cb = Counter(base_keys)
    cs = Counter(side_keys)
    if any(cs[k] < cb[k] for k in cb):
        return False  # 有刪除，交給一般的區塊處理
    matched = set(match.values())
    spare = Counter()
    for j, k in enumerate(side_keys):
        if j not in matched and k in cb:
            spare[k] += 1
    for k, n in spare.items():
        if n > max(0, cs[k] - cb[k]):
            return True
    return False


def _same_seq(a, b, same) -> bool:
    return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))


def _merge_seq(base_items, ours_items, theirs_items, ident, merge_item, ctx,
               same=None):
    """通用序列三方合併。回傳 (items, reasons)。

    `same(a, b)` 只用來比較「內容是否相同」（Field 帶行號，不能直接 ==）。
    """
    if same is None:
        same = lambda a, b: a == b
    bk = [ident(x) for x in base_items]
    ok = [ident(x) for x in ours_items]
    tk = [ident(x) for x in theirs_items]

    blocks_o, match_o = _diff(bk, ours_items, ok)
    blocks_t, match_t = _diff(bk, theirs_items, tk)

    moved_o = _moved(bk, ok, match_o)
    moved_t = _moved(bk, tk, match_t)
    if moved_o or moved_t:
        if moved_o and moved_t:
            return None, [ctx.reason("Order", "兩邊都搬動了 base 元素")]
        if moved_o:
            if tk != bk:
                return None, [ctx.reason("Order", "一邊搬動 base 元素、另一邊也改了序列")]
            return _take_order(ours_items, base_items, theirs_items, ident, merge_item, ctx)
        if ok != bk:
            return None, [ctx.reason("Order", "一邊搬動 base 元素、另一邊也改了序列")]
        return _take_order(theirs_items, base_items, ours_items, ident, merge_item, ctx)

    reasons: List[Reason] = []

    # 1) 兩邊區塊重疊
    for s1, e1, it1 in blocks_o:
        for s2, e2, it2 in blocks_t:
            if max(s1, s2) >= min(e1, e2):
                continue
            if not it1 and not it2:
                continue  # 兩邊都只是刪除：取聯集
            if (s1, e1) == (s2, e2) and _same_seq(it1, it2, same):
                continue  # 相同區塊只算一次
            if not it1 or not it2:
                reasons.append(ctx.reason("DeleteModify", "一邊刪、另一邊改"))
            else:
                reasons.append(ctx.reason("SamePosition", "兩邊在同一段各換上不同內容"))

    inserts_o = [(s, e, it) for (s, e, it) in blocks_o if s == e]
    inserts_t = [(s, e, it) for (s, e, it) in blocks_t if s == e]

    # 2) 插入落在另一邊「有替換內容」的區段內部
    for s, _e, _it in inserts_o:
        for s2, e2, it2 in blocks_t:
            if e2 > s2 and s2 < s < e2 and it2:
                reasons.append(ctx.reason("SamePosition", "插入落在另一邊的替換區段內"))
    for s, _e, _it in inserts_t:
        for s2, e2, it2 in blocks_o:
            if e2 > s2 and s2 < s < e2 and it2:
                reasons.append(ctx.reason("SamePosition", "插入落在另一邊的替換區段內"))

    deleted_o = set()
    for s, e, _it in blocks_o:
        deleted_o.update(range(s, e))
    deleted_t = set()
    for s, e, _it in blocks_t:
        deleted_t.update(range(s, e))

    # 3) 一邊刪掉、另一邊改了留下來的那個元素
    for i in sorted(deleted_o - deleted_t):
        j = match_t.get(i)
        if j is not None and not same(theirs_items[j], base_items[i]):
            reasons.append(ctx.reason("DeleteModify", "一邊刪、另一邊改"))
    for i in sorted(deleted_t - deleted_o):
        j = match_o.get(i)
        if j is not None and not same(ours_items[j], base_items[i]):
            reasons.append(ctx.reason("DeleteModify", "一邊刪、另一邊改"))

    survivors = [i for i in range(len(base_items))
                 if i not in deleted_o and i not in deleted_t]

    def eff(gap: int) -> int:
        return sum(1 for i in survivors if i < gap)

    # 4) 兩個插入塌到同一個存活位置，而且內容不同
    ins_list: List[Tuple[int, str, List[Any]]] = []
    for s, _e, it in inserts_o:
        ins_list.append((s, "ours", it))
    for s, _e, it in inserts_t:
        ins_list.append((s, "theirs", it))
    ins_list.sort(key=lambda x: x[0])

    by_pos: Dict[int, List[Tuple[str, List[Any]]]] = {}
    for gap, side, it in ins_list:
        by_pos.setdefault(eff(gap), []).append((side, it))
    for pos, lst in by_pos.items():
        if len({side for side, _ in lst}) > 1:
            first = lst[0][1]
            if any(not _same_seq(it, first, same) for _side, it in lst):
                reasons.append(ctx.reason("SamePosition", "兩邊在同一位置插入不同元素"))

    final_ins: Dict[int, List[Any]] = {}
    seen_pos: Dict[int, List[Any]] = {}
    for gap, _side, it in ins_list:
        pos = eff(gap)
        if pos in seen_pos:
            if _same_seq(seen_pos[pos], it, same):
                continue  # 同一點插入相同內容：只算一次
            # 內容不同已在上面判過 SamePosition
        seen_pos[pos] = it
        final_ins.setdefault(gap, []).extend(it)

    if reasons:
        return None, _sorted_reasons(reasons)

    # 5) 組結果
    repl: Dict[int, List[Any]] = {}
    for s, e, it in blocks_o + blocks_t:
        if e > s and it:
            if s in repl and not _same_seq(repl[s], it, same):
                return None, [ctx.reason("SamePosition", "兩邊在同一段換上不同內容")]
            repl[s] = it

    out: List[Any] = []
    emitted = set()

    def emit(gap: int) -> None:
        if gap in final_ins and gap not in emitted:
            out.extend(final_ins[gap])
            emitted.add(gap)

    for i in range(len(base_items)):
        emit(i)
        if i in deleted_o or i in deleted_t:
            if i in repl:
                out.extend(repl[i])
            continue
        if merge_item is None:
            out.append(base_items[i])
        else:
            value, rs = merge_item(base_items[i], ours_items[match_o[i]],
                                   theirs_items[match_t[i]], ctx)
            if rs:
                return None, _sorted_reasons(rs)
            if value is not None:
                out.append(value)
    emit(len(base_items))

    # 6) 兩邊各自插入了同一個身分（例如同名的新欄位）：相同就只留一個
    seen: Dict[Any, Any] = {}
    deduped: List[Any] = []
    for item in out:
        k = ident(item)
        if k in seen:
            if same(seen[k], item):
                continue
            return None, [ctx.reason("SamePosition", "同一個身分被兩邊各插入一次（內容不同）")]
        seen[k] = item
        deduped.append(item)
    return deduped, []


def _take_order(order_items, base_items, other_items, ident, merge_item, ctx):
    """一邊搬動了 base 元素的順序、另一邊只改值時，照搬動那邊的順序組結果。"""
    base_by = {ident(x): x for x in base_items}
    other_by = {ident(x): x for x in other_items}
    out = []
    for item in order_items:
        k = ident(item)
        if merge_item is not None and k in base_by and k in other_by:
            value, rs = merge_item(base_by[k], item, other_by[k], ctx)
            if rs:
                return None, _sorted_reasons(rs)
            if value is not None:
                out.append(value)
        else:
            out.append(item)
    return out, []


# ---------------------------------------------------------------------------
# 紀錄與文件
# ---------------------------------------------------------------------------

def _field_state(f: vtx.Field):
    return (f.name, f.nonce, f.value)


def _field_same(a: vtx.Field, b: vtx.Field) -> bool:
    return _field_state(a) == _field_state(b)


def _record_state(r):
    return (type(r).__name__, r.id, tuple(_field_state(f) for f in r.fields))


def _masked_state(m: vtx.Masked):
    return ("Masked", m.id, m.hash, tuple(m.leaves))


def _entry_state(e):
    return _record_state(e) if isinstance(e, vtx.Record) else _masked_state(e)


def _merge_record(b, o, t, table: str):
    """回傳 (Record | None, reasons)。"""
    ctx = _Ctx(table, o.id if o is not None else (b.id if b is not None else t.id))

    if isinstance(o, vtx.Masked) or isinstance(t, vtx.Masked) or isinstance(b, vtx.Masked):
        if o is not None and t is not None and _entry_state(o) == _entry_state(t):
            return o, []
        if b is not None and o is not None and _entry_state(b) == _entry_state(o):
            return t, []
        if b is not None and t is not None and _entry_state(b) == _entry_state(t):
            return o, []
        return None, [ctx.reason("Masked", "遮蔽版無法驗證內容")]

    if b is None:
        if o is None:
            return t, []
        if t is None:
            return o, []
        if _entry_state(o) == _entry_state(t):
            return o, []
        return None, [ctx.reason("BothAdded", "兩邊新增同一筆但內容不同")]

    if o is None and t is None:
        return None, []
    if o is None:
        if _entry_state(t) == _entry_state(b):
            return None, []
        return None, [ctx.reason("DeleteModify", "一邊刪紀錄、另一邊改了它")]
    if t is None:
        if _entry_state(o) == _entry_state(b):
            return None, []
        return None, [ctx.reason("DeleteModify", "一邊刪紀錄、另一邊改了它")]

    fields, reasons = _merge_seq(
        b.fields, o.fields, t.fields, lambda f: f.name, _merge_field, ctx,
        same=_field_same,
    )
    if reasons:
        return None, _sorted_reasons(reasons)
    return vtx.Record(o.id, fields), []


def merge_documents(base: vtx.Document, ours: vtx.Document, theirs: vtx.Document):
    """三個 Document（同一個檔）合併。回傳 (Document | None, reasons)。"""
    table = ours.table
    if not (base.table == ours.table == theirs.table
            and base.scope == ours.scope == theirs.scope):
        return None, [Reason("Header", table, "", "",
                             "table/scope 不一致：%s/%s、%s/%s、%s/%s"
                             % (base.table, base.scope, ours.table, ours.scope,
                                theirs.table, theirs.scope))]

    bmap = {e.id: e for e in base.entries}
    omap = {e.id: e for e in ours.entries}
    tmap = {e.id: e for e in theirs.entries}

    entries = []
    reasons: List[Reason] = []
    for rid in sorted(set(bmap) | set(omap) | set(tmap)):
        entry, rs = _merge_record(bmap.get(rid), omap.get(rid), tmap.get(rid), table)
        reasons.extend(rs)
        if entry is not None:
            entries.append(entry)

    if reasons:
        return None, _sorted_reasons(reasons)
    entries.sort(key=lambda e: e.id.encode("utf-8"))
    return vtx.Document(table, ours.scope, entries), []


def merge_file(base: bytes, ours: bytes, theirs: bytes):
    """單檔 `.vtx` 三方合併。回傳 ("clean", bytes) 或 ("conflict", [Reason])。"""
    try:
        bdoc = vtx.parse(base)
        odoc = vtx.parse(ours)
        tdoc = vtx.parse(theirs)
    except (vtx.VtxError, ValueError) as exc:
        return "conflict", [Reason("Header", "", "", "", "無法解析：%s" % exc)]

    doc, reasons = merge_documents(bdoc, odoc, tdoc)
    if reasons:
        return "conflict", reasons
    try:
        data = vtx.write(doc)
    except ValueError as exc:
        return "conflict", [Reason("Header", doc.table, "", "", "無法寫出：%s" % exc)]
    return "clean", data


# ---------------------------------------------------------------------------
# 整棵樹（一表分多檔）
# ---------------------------------------------------------------------------

def _parse_tree(files: Dict[str, bytes], side: str):
    """回傳 ({path: Document}, {(table, id): (path, entry)}, reasons)。"""
    docs: Dict[str, vtx.Document] = {}
    index: Dict[Tuple[str, str], Tuple[str, Any]] = {}
    reasons: List[Reason] = []
    for path in sorted(files):
        try:
            doc = vtx.parse(files[path])
        except (vtx.VtxError, ValueError) as exc:
            reasons.append(Reason("Header", "", "", path, "無法解析：%s" % exc))
            continue
        docs[path] = doc
        for entry in doc.entries:
            key = (doc.table, entry.id)
            if key in index:
                reasons.append(Reason("SamePosition", doc.table, entry.id,
                                      "", "同一棵樹裡一筆出現在兩個檔（%s）"
                                      % index[key][0]))
                continue
            index[key] = (path, entry)
    return docs, index, reasons


def merge_tree(base: Dict[str, bytes], ours: Dict[str, bytes],
               theirs: Dict[str, bytes]):
    """整棵樹（相對路徑 -> 位元組）三方合併。

    回傳 ("clean", {path: bytes}) 或 ("conflict", [Reason])。
    """
    bdocs, bidx, reasons = _parse_tree(base, "base")
    odocs, oidx, r2 = _parse_tree(ours, "ours")
    tdocs, tidx, r3 = _parse_tree(theirs, "theirs")
    reasons = reasons + r2 + r3

    rows = []
    for key in sorted(set(bidx) | set(oidx) | set(tidx)):
        b = bidx.get(key)
        o = oidx.get(key)
        t = tidx.get(key)
        table, rid = key
        ctx = _Ctx(table, rid)

        if b is not None and o is not None and t is not None:
            if o[0] != t[0]:
                reasons.append(ctx.reason(
                    "Placement", "兩邊把同一筆放進不同檔：%s / %s"
                    % tuple(sorted((o[0], t[0])))))
                continue
            entry, rs = _merge_record(b[1], o[1], t[1], table)
            reasons.extend(rs)
            if entry is not None:
                rows.append((o[0], entry))
        elif b is not None:
            side = o if o is not None else t
            name = "ours" if o is not None else "theirs"
            if side[0] == b[0] and _entry_state(side[1]) == _entry_state(b[1]):
                continue  # 一邊沒動、另一邊刪掉
            if side[0] != b[0]:
                reasons.append(ctx.reason("DeleteModify",
                                          "一邊刪紀錄、另一邊把它搬到 %s" % side[0]))
            else:
                reasons.append(ctx.reason("DeleteModify", "一邊刪紀錄、另一邊改了它"))
        else:
            if o is not None and t is not None:
                if o[0] != t[0]:
                    reasons.append(ctx.reason(
                        "Placement", "兩邊把同一筆放進不同檔：%s / %s"
                        % tuple(sorted((o[0], t[0])))))
                elif _entry_state(o[1]) == _entry_state(t[1]):
                    rows.append((o[0], o[1]))
                else:
                    reasons.append(ctx.reason("BothAdded", "兩邊新增同一筆但內容不同"))
            elif o is not None:
                rows.append((o[0], o[1]))
            else:
                rows.append((t[0], t[1]))

    if reasons:
        return "conflict", _sorted_reasons(reasons)

    # 每個路徑的檔頭（table/scope）必須一致
    out: Dict[str, vtx.Document] = {}
    paths = set(bdocs) | set(odocs) | set(tdocs)
    for path in sorted(paths):
        header = None
        for docs in (bdocs, odocs, tdocs):
            if path in docs:
                h = (docs[path].table, docs[path].scope)
                if header is None:
                    header = h
                elif header != h:
                    return "conflict", [Reason("Header", h[0], "", path,
                                               "同一個檔的 table/scope 不一致")]
        if header is None:
            continue
        out[path] = vtx.Document(header[0], header[1], [])

    for path, entry in rows:
        if path not in out:
            out[path] = vtx.Document("", "", [])
            return "conflict", [Reason("Placement", "", entry.id, path,
                                       "結果要放進不存在的檔")]
        out[path].entries.append(entry)

    result: Dict[str, bytes] = {}
    for path, doc in out.items():
        doc.entries.sort(key=lambda e: e.id.encode("utf-8"))
        result[path] = vtx.write(doc)
    return "clean", result
