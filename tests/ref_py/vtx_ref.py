#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vtx_ref -- Independent reference parser and writer for the `.vtx` text format.

Standard library only. Cross-checks the Rust `vtx::parse` and dump writer in
strict mode: any non-canonical input raises `VtxError` with a 1-based line
number.

對外介面
--------
    parse(data: bytes) -> Document
    write(doc: Document) -> bytes
    VtxError            # .line / .message / str() == "line N: ..."

結構
----
    Document(table, scope, entries)      entries: list[Record | Masked]，依 id 位元組序
    Record(id, fields, line)             fields: list[Field]，保持檔內順序
    Field(name, nonce, value, line)      name 是解碼後的頂層欄位名；nonce 是 32 位小寫十六進位
    Masked(id, hash, leaves, line)       hash 是 "v1:" + 64 位小寫十六進位
                                         leaves: list[(name, hex64)]

    值（全部是 tuple，方便直接比對）：
        ("str", s)              單行或多行字串，已解碼
        ("int", n)              INT，存成 Python int
        ("num", raw)            "#" 開頭的 Num，原文（規格 10.1「原文」）
        ("bool", True/False)
        ("null",)
        ("elist",)              空清單 "[]"
        ("emap",)               空對照表 "{}"
        ("ref", id)             "&" ID
        ("b64", raw)            "b64:" 之後的原文
        ("list", [item, ...])   清單；item 是上面的純量、("list", ...) 或 ("mapel", key, entries)
        ("map", [(k, v), ...])  對照表（保序）；v 可以是任何值
        ("mapel", key, entries) 清單裡帶持久元素鍵的對照表元素；key 是 "hex12-u64" 原文

    清單元素是空清單時寫成 `("list", [])`（對應 `@ l[+]` / `= []` / `/ l[+]`），
    不是 `("elist",)`；`("elist",)` 只當「值就是空清單」的葉值用。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field as _dc_field

import names
from typing import Any, List, Optional, Sequence, Tuple


# --------------------------------------------------------------------------
# 錯誤
# --------------------------------------------------------------------------

class VtxError(ValueError):
    """嚴格模式下的格式錯誤。line 是 1 起算的行號（EOF 錯誤用「最後一行 + 1」）。"""

    def __init__(self, line: int, message: str):
        self.line = line
        self.message = message
        super().__init__("line %d: %s" % (line, message))


# --------------------------------------------------------------------------
# 語法常數
# --------------------------------------------------------------------------

# NAME accepts ASCII alphanumerics, underscores, and hyphens
# (matching managed path segments such as [a-z0-9_-], e.g., scope gb-ie).
NAME = r"[A-Za-z0-9_-]+"
NAME_RE = re.compile(NAME)

HEX12 = r"[0-9a-f]{12}"
HEX32_RE = re.compile(r"[0-9a-f]{32}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
EKEY_RE = re.compile(r"(" + HEX12 + r")-(0|[1-9][0-9]*)")

HEADER_RE = re.compile(
    re.escape(names.VTX_HEADER_STEM) + r" table=(" + NAME + r") scope=(" + NAME + r")"
)
RECORD_RE = re.compile(r"record (\S+)")
MASKED_RE = re.compile(r"masked (\S+) (v1:[0-9a-f]{64})")
LEAF_RE = re.compile(r"leaf (.+) ([0-9a-f]{64})")

INT_RE = re.compile(r"-?(?:0|[1-9][0-9]*)")
# 規格沒有定義 NUM 的語法（只說 `#` 開頭、存原文）。這裡要求非空白的可列印 ASCII。
NUM_RE = re.compile(r"[!-~]+")
# 規格沒有定義 BASE64 的字元集。標準 base64（含必要的 = 補齊）。
B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)")

U64_MAX = (1 << 64) - 1

# 規格沒有給巢狀深度上限。這裡只是防止遞迴爆掉，取一個遠高於實際資料的數字。
MAX_DEPTH = 256


# --------------------------------------------------------------------------
# 結構
# --------------------------------------------------------------------------

@dataclass
class Field:
    name: str
    nonce: str
    value: Any
    line: int = 0


@dataclass
class Record:
    id: str
    fields: List[Field] = _dc_field(default_factory=list)
    line: int = 0


@dataclass
class Masked:
    id: str
    hash: str
    leaves: List[Tuple[str, str]] = _dc_field(default_factory=list)
    line: int = 0


@dataclass
class Document:
    table: str
    scope: str
    entries: List[Any] = _dc_field(default_factory=list)

    @property
    def records(self) -> List[Record]:
        return [e for e in self.entries if isinstance(e, Record)]

    @property
    def masked(self) -> List[Masked]:
        return [e for e in self.entries if isinstance(e, Masked)]


# --------------------------------------------------------------------------
# 共用小工具
# --------------------------------------------------------------------------

def _is_ctrl(cp: int) -> bool:
    """C0、DEL、C1：規格說這些要寫成 \\u{hhhh}。"""
    return cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F


def _first_line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _check_id(value: str, lineno: int, what: str = "紀錄 id") -> None:
    if not value:
        raise VtxError(lineno, "%s 不可為空" % what)
    for ch in value:
        if not (0x21 <= ord(ch) <= 0x7E):
            raise VtxError(lineno, "%s 只能是可列印 ASCII 且不含空白：%r" % (what, value))


def _enc_name(name: str, what: str = "欄位名") -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("%s 不可為空" % what)
    if NAME_RE.fullmatch(name):
        return name
    out = ['."']
    for ch in name:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif _is_ctrl(ord(ch)) or ord(ch) in (0x2028, 0x2029):
            raise ValueError("%s 含控制字元，無法寫進路徑：%r" % (what, name))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


# --------------------------------------------------------------------------
# 解析：位元組／文字前置檢查
# --------------------------------------------------------------------------

def parse(data, *, check_canonical: bool = True) -> Document:
    """把 `.vtx` 位元組解析成 Document。字串會先以 UTF-8 編成位元組。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("parse() 需要 bytes（或 str）")
    data = bytes(data)

    if data.startswith(b"\xef\xbb\xbf"):
        raise VtxError(1, "檔頭不得有 UTF-8 BOM（規格 10.1：UTF-8 無 BOM）")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VtxError(_first_line_of_bytes(data, exc.start), "不是合法的 UTF-8") from None

    doc = _parse_text(text)

    if check_canonical:
        rebuilt = write(doc)
        if rebuilt != data:
            raise VtxError(_first_diff_line(data, rebuilt),
                           "file is not in canonical form: re-encoded output differs")
    return doc


def _first_line_of_bytes(data: bytes, index: int) -> int:
    return data.count(b"\n", 0, index) + 1


def _first_diff_line(a: bytes, b: bytes) -> int:
    la = a.decode("utf-8", "replace").split("\n")
    lb = b.decode("utf-8", "replace").split("\n")
    for i, (x, y) in enumerate(zip(la, lb)):
        if x != y:
            return i + 1
    return min(len(la), len(lb)) + 1


def _parse_text(text: str) -> Document:
    if not text:
        raise VtxError(1, "檔案是空的：至少要有一行檔頭")

    # 1) 裸 \r（含 CRLF）
    idx = text.find("\r")
    if idx >= 0:
        raise VtxError(_first_line_of(text, idx), "換行必須是 \\n：不得出現 \\r（含 CRLF）")

    # 2) TAB
    idx = text.find("\t")
    if idx >= 0:
        raise VtxError(_first_line_of(text, idx), "不得使用 TAB 字元")

    # 3) 未轉義的控制字元／U+2028／U+2029
    for i, ch in enumerate(text):
        cp = ord(ch)
        if ch == "\n":
            continue
        if _is_ctrl(cp) or cp in (0x2028, 0x2029):
            raise VtxError(_first_line_of(text, i),
                           "控制字元 U+%04X 必須寫成轉義（規格 10.1）" % cp)

    # 4) 檔尾恰好一個換行
    if not text.endswith("\n"):
        raise VtxError(text.count("\n") + 1, "檔尾必須有一個 \\n（規格 10.1）")

    lines = text[:-1].split("\n")

    # 5) 行尾不得有空白
    for i, line in enumerate(lines):
        if line.endswith(" ") or line.endswith("\t"):
            raise VtxError(i + 1, "行尾不得有空白（規格 10.1／R4）")

    return _parse_lines(lines)


# --------------------------------------------------------------------------
# 解析：行層
# --------------------------------------------------------------------------

class _Reader:
    def __init__(self, lines: Sequence[str]):
        self.lines = lines
        self.i = 0

    def eof(self) -> bool:
        return self.i >= len(self.lines)

    def peek(self) -> str:
        return self.lines[self.i]

    def error(self, message: str, offset: int = 0):
        raise VtxError(self.i + 1 + offset, message)

    def eof_error(self, message: str):
        raise VtxError(len(self.lines) + 1, message)


def _parse_lines(lines: Sequence[str]) -> Document:
    r = _Reader(lines)
    if r.eof():
        raise VtxError(1, "檔案是空的：至少要有一行檔頭")

    m = HEADER_RE.fullmatch(lines[0])
    if m is None:
        raise VtxError(
            1, "檔頭必須是 '%s table=NAME scope=NAME'" % names.VTX_HEADER_STEM
        )
    doc = Document(m.group(1), m.group(2), [])

    r.i = 1
    while not r.eof():
        if r.peek() != "":
            r.error("每個 record／masked 區塊前面必須恰好一個空行")
        r.i += 1
        if r.eof():
            r.eof_error("檔案在空行後結束：結尾不得有多餘空行")
        line = r.peek()
        if line.startswith("record "):
            doc.entries.append(_parse_record(r))
        elif line.startswith("masked "):
            doc.entries.append(_parse_masked(r))
        else:
            r.error("這裡必須是 'record …' 或 'masked …'")

    _check_order(doc)
    return doc


def _check_order(doc: Document) -> None:
    prev = None
    for entry in doc.entries:
        raw = entry.id.encode("utf-8")
        if prev is not None and raw <= prev:
            raise VtxError(entry.line,
                           "紀錄 id 必須依位元組序嚴格遞增（重複或順序錯誤）：%r" % entry.id)
        prev = raw


def _parse_record(r: _Reader) -> Record:
    start_line = r.i + 1
    m = RECORD_RE.fullmatch(r.peek())
    if m is None:
        r.error("紀錄行必須是 'record ID'（單一 token，不含空白）")
    rid = m.group(1)
    _check_id(rid, start_line)
    r.i += 1

    blocks: List["_Block"] = []
    while True:
        if r.eof():
            r.eof_error("紀錄缺少 end（id %r）" % rid)
        line = r.peek()
        if line == "end":
            r.i += 1
            break
        if line == "":
            r.error("紀錄內不得有空行")
        if line.startswith("@ "):
            blocks.append(_parse_block(r))
        else:
            r.error("紀錄內只能是 '@ path …' 區塊或 'end'")

    return Record(rid, _build_fields(blocks), start_line)


def _parse_masked(r: _Reader) -> Masked:
    start_line = r.i + 1
    m = MASKED_RE.fullmatch(r.peek())
    if m is None:
        r.error("遮蔽區塊行必須是 'masked ID v1:HEX64'")
    mid, digest = m.group(1), m.group(2)
    _check_id(mid, start_line, "遮蔽區塊 id")
    r.i += 1

    leaves: List[Tuple[str, str]] = []
    seen = set()
    while True:
        if r.eof():
            r.eof_error("遮蔽區塊缺少 end（id %r）" % mid)
        line = r.peek()
        if line == "end":
            r.i += 1
            break
        if line == "":
            r.error("遮蔽區塊內不得有空行")
        lm = LEAF_RE.fullmatch(line)
        if lm is None:
            r.error("遮蔽區塊內只能是 'leaf TOP HEX64' 或 'end'")
        name, segs = _parse_path(lm.group(1), r.i + 1)
        if segs:
            r.error("leaf 後面只能接頂層欄位名，不能再帶路徑段")
        if name in seen:
            r.error("遮蔽區塊重複的 leaf：%r" % name)
        seen.add(name)
        leaves.append((name, lm.group(2)))
        r.i += 1

    return Masked(mid, digest, leaves, start_line)


@dataclass
class _Block:
    top: str
    segs: Tuple[Tuple[Any, ...], ...]
    nonce: Optional[str]
    nonce_line: Optional[int]
    value: Any
    line: int


def _parse_block(r: _Reader) -> _Block:
    key_line = r.i + 1
    path_text = r.peek()[2:]
    top, segs = _parse_path(path_text, key_line)
    r.i += 1

    nonce = None
    nonce_line = None
    if not r.eof() and r.peek().startswith("~ "):
        nonce_line = r.i + 1
        nonce = r.peek()[2:]
        if HEX32_RE.fullmatch(nonce) is None:
            r.error("nonce 必須是 32 個小寫十六進位字元（3.2／10.1）")
        r.i += 1

    value = _parse_value(r)

    if r.eof():
        r.eof_error("欄位缺少結尾行 '/ %s'" % path_text)
    expected = "/ " + path_text
    if r.peek() != expected:
        r.error("欄位結尾必須逐字元等於 %r" % expected)
    r.i += 1

    return _Block(top, segs, nonce, nonce_line, value, key_line)


def _parse_value(r: _Reader) -> Any:
    if r.eof():
        r.eof_error("欄位缺少值行（'= 純量' 或 '=|'）")
    line = r.peek()
    lineno = r.i + 1

    if line == "=|":
        r.i += 1
        parts: List[str] = []
        while not r.eof() and r.peek().startswith("|"):
            text = r.peek()
            if text == "|":
                parts.append("")
            elif text.startswith("| "):
                parts.append(_decode_eline(text[2:], r.i + 1))
            else:
                r.error("多行字串的行必須是 '| 內容' 或單一個 '|'（空行不得有空白）")
            r.i += 1
        if not parts:
            raise VtxError(lineno, "多行字串至少要有一行內容")
        value = "\n".join(parts)
        if "\n" not in value:
            raise VtxError(lineno, "不含換行的字串必須用單行形式 '= \"…\"'")
        return ("str", value)

    if line.startswith("= "):
        text = line[2:]
        if not text:
            r.error("'= ' 後面缺少純量值")
        r.i += 1
        return _parse_scalar(text, lineno)

    if line.startswith("~ "):
        r.error("一個頂層欄位只能有一行 nonce，而且必須緊接第一個區塊的鍵行")

    r.error("欄位值必須是 '= 純量' 或 '=|'（多行）")


def _decode_eline(text: str, lineno: int) -> str:
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch != "\\":
            out.append(ch)
            pos += 1
            continue
        if pos + 1 >= n:
            raise VtxError(lineno, "多行字串內容以單一個反斜線結尾")
        esc = text[pos + 1]
        if esc == "\\":
            out.append("\\")
            pos += 2
        elif esc == "r":
            out.append("\r")
            pos += 2
        elif esc == "u" and text.startswith("{", pos + 2):
            cp, pos = _read_u_escape(text, pos, lineno, style="eline")
            out.append(chr(cp))
        else:
            raise VtxError(lineno, "多行字串內未知的跳脫 '\\%s'（只允許 \\\\、\\r、\\u{hhhh}）" % esc)
    return "".join(out)


def _read_u_escape(text: str, pos: int, lineno: int, style: str) -> Tuple[int, int]:
    """text[pos] == '\\'、text[pos+1] == 'u'、text[pos+2] == '{'。回傳 (codepoint, 新位置)。"""
    close = text.find("}", pos + 3)
    if close < 0:
        raise VtxError(lineno, "\\u{…} 缺少結尾的 '}'")
    digits = text[pos + 3:close]
    if re.fullmatch(r"[0-9A-Fa-f]{4}", digits) is None:
        raise VtxError(lineno, "\\u{…} 必須是 4 個十六進位數字：%r" % digits)
    cp = int(digits, 16)
    if 0xD800 <= cp <= 0xDFFF:
        raise VtxError(lineno, "\\u{%04X} 是 UTF-16 代理，不能出現在 UTF-8 檔裡" % cp)

    if style == "single":
        if cp in (0x09, 0x0A):
            raise VtxError(lineno, "單行字串的 TAB／LF 要寫成 '\\t'；含 LF 的字串要用 =| 多行形式")
    else:
        if cp == 0x0D:
            raise VtxError(lineno, "多行字串的 CR 要寫成 '\\r'（規格 10.1）")
    if not _is_ctrl(cp) and cp not in (0x2028, 0x2029):
        raise VtxError(lineno, "\\u{%04X} 不需要轉義，規範形式要直接寫出這個字元" % cp)
    return cp, close + 1


def _parse_scalar(text: str, lineno: int) -> Any:
    if text.startswith('"'):
        value, pos = _scan_string(text, 1, lineno)
        if pos != len(text):
            raise VtxError(lineno, "字串後面還有多餘內容：%r" % text[pos:])
        return ("str", value)

    if text == "true":
        return ("bool", True)
    if text == "false":
        return ("bool", False)
    if text == "null":
        return ("null",)
    if text == "[]":
        return ("elist",)
    if text == "{}":
        return ("emap",)

    if text.startswith("#"):
        raw = text[1:]
        if NUM_RE.fullmatch(raw) is None:
            raise VtxError(lineno, "Num（'#'）後面必須是非空白的可列印 ASCII 原文")
        return ("num", raw)

    if text.startswith("&"):
        ref = text[1:]
        _check_id(ref, lineno, "參照 id")
        return ("ref", ref)

    if text.startswith("b64:"):
        raw = text[4:]
        if B64_RE.fullmatch(raw) is None:
            raise VtxError(lineno, "'b64:' 後面必須是補齊過的標準 base64")
        return ("b64", raw)

    if INT_RE.fullmatch(text):
        if text == "-0":
            raise VtxError(lineno, "Int 不得寫成 '-0'")
        return ("int", int(text))

    raise VtxError(lineno, "無法辨識的純量值：%r" % text)


def _scan_string(text: str, pos: int, lineno: int) -> Tuple[str, int]:
    """text[pos-1] == '\"'；回傳 (解碼後字串, 結束引號之後的位置)。"""
    out: List[str] = []
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == '"':
            return "".join(out), pos + 1
        if ch != "\\":
            out.append(ch)
            pos += 1
            continue
        if pos + 1 >= n:
            raise VtxError(lineno, "字串以單一個反斜線結尾")
        esc = text[pos + 1]
        if esc == '"':
            out.append('"')
            pos += 2
        elif esc == "\\":
            out.append("\\")
            pos += 2
        elif esc == "n":
            raise VtxError(lineno, "含 LF 的字串必須用 =| 多行形式，不得寫成 '\\n'")
        elif esc == "t":
            out.append("\t")
            pos += 2
        elif esc == "u" and text.startswith("{", pos + 2):
            cp, pos = _read_u_escape(text, pos, lineno, style="single")
            out.append(chr(cp))
        else:
            raise VtxError(lineno,
                           "單行字串內未知的跳脫 '\\%s'（只允許 \\\"、\\\\、\\t、\\u{hhhh}）" % esc)
    raise VtxError(lineno, "字串缺少結尾的 '\"'")


def _parse_path(text: str, lineno: int) -> Tuple[str, Tuple[Tuple[Any, ...], ...]]:
    n = len(text)
    if not text:
        raise VtxError(lineno, "路徑是空的")

    if text.startswith('."'):
        top, pos = _scan_quoted_name(text, 2, lineno)
    else:
        m = NAME_RE.match(text)
        if m is None:
            raise VtxError(lineno, "路徑開頭不是合法的欄位名：%r" % text)
        top, pos = m.group(0), m.end()

    segs: List[Tuple[Any, ...]] = []
    while pos < n:
        if len(segs) >= MAX_DEPTH:
            raise VtxError(lineno, "路徑巢狀深度超過上限 %d" % MAX_DEPTH)
        ch = text[pos]
        if ch == ".":
            pos += 1
            if pos < n and text[pos] == '"':
                name, pos = _scan_quoted_name(text, pos + 1, lineno)
                segs.append(("key", name))
            else:
                m = NAME_RE.match(text, pos)
                if m is None:
                    raise VtxError(lineno, "'.' 後面不是合法的欄位名：%r" % text[pos:])
                segs.append(("key", m.group(0)))
                pos = m.end()
        elif text.startswith("[+]", pos):
            segs.append(("idx",))
            pos += 3
        elif text.startswith("[k=", pos):
            close = text.find("]", pos + 3)
            if close < 0:
                raise VtxError(lineno, "'[k=…' 缺少結尾的 ']'")
            key = text[pos + 3:close]
            m = EKEY_RE.fullmatch(key)
            if m is None:
                raise VtxError(lineno,
                               "元素鍵必須是 12 位小寫十六進位、'-'、不帶前導零的 u64：%r" % key)
            if int(m.group(2)) > U64_MAX:
                raise VtxError(lineno, "元素鍵的流水號超出 u64：%r" % key)
            segs.append(("ekey", key))
            pos = close + 1
        else:
            raise VtxError(lineno, "路徑有無法辨識的部分：%r" % text[pos:])

    return top, tuple(segs)


def _scan_quoted_name(text: str, pos: int, lineno: int) -> Tuple[str, int]:
    """text[pos-1] == '\"'；只允許 \\\" 與 \\\\。"""
    out: List[str] = []
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == '"':
            name = "".join(out)
            if not name:
                raise VtxError(lineno, "引號名稱不可為空")
            if NAME_RE.fullmatch(name):
                raise VtxError(lineno, "名稱 %r 不需要引號，規範形式要直接寫出" % name)
            return name, pos + 1
        if ch == "\\":
            if pos + 1 >= n:
                raise VtxError(lineno, "引號名稱以單一個反斜線結尾")
            esc = text[pos + 1]
            if esc == '"':
                out.append('"')
            elif esc == "\\":
                out.append("\\")
            else:
                raise VtxError(lineno, "引號名稱內未知的跳脫 '\\%s'（只允許 \\\" 與 \\\\）" % esc)
            pos += 2
        else:
            out.append(ch)
            pos += 1
    raise VtxError(lineno, "引號名稱缺少結尾的 '\"'")


# --------------------------------------------------------------------------
# 解析：把區塊重組成樹，順便做結構驗證
# --------------------------------------------------------------------------

def _build_fields(blocks: List[_Block]) -> List[Field]:
    groups: List[Tuple[str, List[_Block]]] = []
    seen_top = set()
    for block in blocks:
        if groups and groups[-1][0] == block.top:
            groups[-1][1].append(block)
        else:
            if block.top in seen_top:
                raise VtxError(block.line,
                               "同一個頂層欄位 %r 必須連續出現，不得重複或分散" % block.top)
            seen_top.add(block.top)
            groups.append((block.top, [block]))

    fields: List[Field] = []
    for top, group in groups:
        head = group[0]
        if head.nonce is None:
            raise VtxError(head.line,
                           "頂層欄位 %r 缺少 nonce 行（'~ 32 位小寫十六進位'，必須緊接第一個區塊的鍵行）"
                           % top)
        for block in group[1:]:
            if block.nonce is not None:
                raise VtxError(block.nonce_line,
                               "nonce 行只能出現在頂層欄位的第一個區塊（欄位 %r）" % top)
        fields.append(Field(top, head.nonce, _build_value(group), head.line))
    return fields


def _build_value(blocks: List[_Block]) -> Any:
    head = blocks[0]
    if not head.segs:
        if len(blocks) > 1:
            raise VtxError(blocks[1].line,
                           "純量欄位後面不得再有區塊（欄位 %r）" % head.top)
        return head.value

    rb = _Rebuilder(blocks)
    if head.segs[0][0] == "key":
        value = ("map", rb.read_map(()))
    else:
        value = ("list", rb.read_list(()))
    if rb.i != len(blocks):
        raise VtxError(blocks[rb.i].line,
                       "這個區塊的路徑不屬於欄位 %r 的結構" % head.top)
    return value


class _Rebuilder:
    def __init__(self, blocks: List[_Block]):
        self.blocks = blocks
        self.i = 0

    def _mismatch(self, segs, prefix) -> bool:
        return len(segs) <= len(prefix) or segs[:len(prefix)] != prefix

    def read_list(self, prefix: Tuple[Tuple[Any, ...], ...]) -> List[Any]:
        items: List[Any] = []
        seen_keys = set()
        while self.i < len(self.blocks):
            block = self.blocks[self.i]
            segs = block.segs
            if self._mismatch(segs, prefix):
                break
            rest = segs[len(prefix):]
            seg = rest[0]

            if seg[0] == "idx":
                if len(rest) != 1:
                    raise VtxError(block.line,
                                   "元素路徑帶了子段，但沒有 '= []' 元素起點區塊")
                self.i += 1
                if block.value == ("elist",):
                    items.append(("list", self.read_list(prefix + (seg,))))
                else:
                    items.append(block.value)
            elif seg[0] == "ekey":
                if len(rest) != 1:
                    raise VtxError(block.line,
                                   "元素欄位缺少 '%s[k=%s]' / '= {}' 起點區塊"
                                   % (block.top, seg[1]))
                if block.value != ("emap",):
                    raise VtxError(block.line,
                                   "對照表元素的起點值必須是 '= {}'（元素鍵 %r）" % seg[1])
                if seg[1] in seen_keys:
                    raise VtxError(block.line, "同一清單重複的元素鍵 %r（10.1／R4）" % seg[1])
                seen_keys.add(seg[1])
                self.i += 1
                items.append(("mapel", seg[1], self.read_map(prefix + (seg,))))
            else:
                break
        return items

    def read_map(self, prefix: Tuple[Tuple[Any, ...], ...]) -> List[Tuple[str, Any]]:
        entries: List[Tuple[str, Any]] = []
        seen = set()
        while self.i < len(self.blocks):
            block = self.blocks[self.i]
            segs = block.segs
            if self._mismatch(segs, prefix):
                break
            rest = segs[len(prefix):]
            seg = rest[0]
            if seg[0] != "key":
                break

            name = seg[1]
            if name in seen:
                raise VtxError(block.line, "同一個對照表出現重複的鍵 %r" % name)
            seen.add(name)

            if len(rest) == 1:
                self.i += 1
                entries.append((name, block.value))
            else:
                nxt = rest[1][0]
                sub = prefix + (seg,)
                if nxt == "key":
                    entries.append((name, ("map", self.read_map(sub))))
                elif nxt in ("idx", "ekey"):
                    entries.append((name, ("list", self.read_list(sub))))
                else:
                    raise VtxError(block.line, "無法辨識的路徑段")
        return entries


# --------------------------------------------------------------------------
# 寫出
# --------------------------------------------------------------------------

def write(doc: Document) -> bytes:
    """把 Document 寫成規範形式的位元組。紀錄依 id 位元組序輸出（規格 10.1）。"""
    return _write_text(doc).encode("utf-8")


def _write_text(doc: Document) -> str:
    if NAME_RE.fullmatch(doc.table or "") is None:
        raise ValueError("table 名稱不合法：%r" % (doc.table,))
    if NAME_RE.fullmatch(doc.scope or "") is None:
        raise ValueError("scope 名稱不合法：%r" % (doc.scope,))

    lines: List[str] = [
        "%s table=%s scope=%s" % (names.VTX_HEADER_STEM, doc.table, doc.scope)
    ]
    prev = None
    for entry in sorted(doc.entries, key=lambda e: e.id.encode("utf-8")):
        raw = entry.id.encode("utf-8")
        if prev is not None and raw == prev:
            raise ValueError("同一個檔案有重複的紀錄 id：%r" % entry.id)
        prev = raw
        lines.append("")
        if isinstance(entry, Record):
            _check_id(entry.id, 0)
            lines.append("record " + entry.id)
            for field in entry.fields:
                _emit_field(lines, field)
            lines.append("end")
        elif isinstance(entry, Masked):
            _check_id(entry.id, 0)
            if re.fullmatch(r"v1:[0-9a-f]{64}", entry.hash or "") is None:
                raise ValueError("遮蔽區塊的 HASH 必須是 'v1:' + 64 位小寫十六進位")
            lines.append("masked %s %s" % (entry.id, entry.hash))
            seen = set()
            for name, digest in entry.leaves:
                if HEX64_RE.fullmatch(digest) is None:
                    raise ValueError("leaf 的值承諾必須是 64 位小寫十六進位")
                if name in seen:
                    raise ValueError("遮蔽區塊重複的 leaf：%r" % name)
                seen.add(name)
                lines.append("leaf %s %s" % (_enc_name(name), digest))
            lines.append("end")
        else:
            raise TypeError("entries 裡只能放 Record 或 Masked：%r" % (entry,))

    return "\n".join(lines) + "\n"


def _emit_field(lines: List[str], field: Field) -> None:
    name = _enc_name(field.name)
    if HEX32_RE.fullmatch(field.nonce or "") is None:
        raise ValueError("頂層欄位 %r 的 nonce 必須是 32 位小寫十六進位" % field.name)

    state = {"first": True}

    def block(segs: Tuple[Tuple[Any, ...], ...], value: Any) -> None:
        path = name + "".join(_enc_seg(seg) for seg in segs)
        lines.append("@ " + path)
        if state["first"]:
            lines.append("~ " + field.nonce)
            state["first"] = False
        _emit_value(lines, value)
        lines.append("/ " + path)

    value = field.value
    if value[0] == "list":
        if value[1]:
            _emit_list(block, (), value[1])
        else:
            block((), ("elist",))
    elif value[0] == "map":
        if value[1]:
            _emit_map(block, (), value[1])
        else:
            block((), ("emap",))
    elif value[0] == "mapel":
        raise ValueError("頂層欄位不可能是 ('mapel', …)")
    else:
        block((), value)


def _emit_list(block, segs, items) -> None:
    for item in items:
        if item[0] == "list":
            sub = segs + (("idx",),)
            block(sub, ("elist",))
            _emit_list(block, sub, item[1])
        elif item[0] == "mapel":
            sub = segs + (("ekey", item[1]),)
            _validate_ekey(item[1])
            block(sub, ("emap",))
            _emit_map(block, sub, item[2])
        elif item[0] in ("map", "elist", "emap"):
            raise ValueError("清單元素只能是純量、清單或帶鍵對照表：%r" % (item,))
        else:
            block(segs + (("idx",),), item)


def _emit_map(block, segs, entries) -> None:
    if not isinstance(entries, (list, tuple)):
        raise ValueError("對照表必須是 (key, value) 序列")
    seen = set()
    for entry in entries:
        key, value = entry
        if key in seen:
            raise ValueError("同一個對照表出現重複的鍵：%r" % key)
        seen.add(key)
        sub = segs + (("key", key),)
        if value[0] == "mapel":
            raise ValueError("對照表的值不可能是 ('mapel', …)")
        if value[0] == "list" and value[1]:
            _emit_list(block, sub, value[1])
        elif value[0] == "map" and value[1]:
            _emit_map(block, sub, value[1])
        elif value[0] == "list":
            block(sub, ("elist",))
        elif value[0] == "map":
            block(sub, ("emap",))
        else:
            block(sub, value)


def _validate_ekey(key: str) -> None:
    m = EKEY_RE.fullmatch(key) if isinstance(key, str) else None
    if m is None or int(m.group(2)) > U64_MAX:
        raise ValueError("元素鍵不合法：%r" % (key,))


def _enc_seg(seg) -> str:
    kind = seg[0]
    if kind == "idx":
        return "[+]"
    if kind == "ekey":
        _validate_ekey(seg[1])
        return "[k=%s]" % seg[1]
    if kind == "key":
        return "." + _enc_name(seg[1])
    raise ValueError("無法辨識的路徑段：%r" % (seg,))


def _emit_value(lines: List[str], value) -> None:
    kind = value[0]

    if kind == "str":
        text = value[1]
        if "\n" in text:
            lines.append("=|")
            for part in text.split("\n"):
                if part == "":
                    lines.append("|")
                else:
                    lines.append("| " + _encode_eline(part))
        else:
            lines.append("= " + _encode_single(text))
        return

    if kind == "int":
        lines.append("= %d" % value[1])
        return
    if kind == "num":
        if NUM_RE.fullmatch(value[1] or "") is None:
            raise ValueError("Num 原文不合法：%r" % (value[1],))
        lines.append("= #" + value[1])
        return
    if kind == "bool":
        lines.append("= true" if value[1] else "= false")
        return
    if kind == "null":
        lines.append("= null")
        return
    if kind == "elist":
        lines.append("= []")
        return
    if kind == "emap":
        lines.append("= {}")
        return
    if kind == "ref":
        _check_id(value[1], 0, "參照 id")
        lines.append("= &" + value[1])
        return
    if kind == "b64":
        if B64_RE.fullmatch(value[1] or "") is None:
            raise ValueError("b64 內容不合法：%r" % (value[1],))
        lines.append("= b64:" + value[1])
        return

    raise ValueError("這個值不是葉值，不能直接寫成一行：%r" % (value,))


def _encode_single(text: str) -> str:
    out = ['"']
    for ch in text:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            raise ValueError("含 LF 的字串必須寫成多行形式")
        elif ch == "\t":
            out.append("\\t")
        elif _is_ctrl(cp) or cp in (0x2028, 0x2029):
            out.append("\\u{%04X}" % cp)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode_eline(text: str) -> str:
    out: List[str] = []
    for ch in text:
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\r":
            out.append("\\r")
        elif _is_ctrl(cp) or cp in (0x2028, 0x2029):
            out.append("\\u{%04X}" % cp)
        else:
            out.append(ch)
    return "".join(out)


__all__ = [
    "VtxError", "Document", "Record", "Field", "Masked",
    "parse", "write",
]
