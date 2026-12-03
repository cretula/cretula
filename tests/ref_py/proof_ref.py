"""Independent Python 3 verifier for Cretula "proof" text form (spec 6.6, v1).

Only the standard library is used.

Public API
----------
    parse_text(text) -> Proof        strict parse; raises ProofError
    verify_proof(proof) -> bool      recompute from the parsed binary
    verify_text(text) -> bool        parse + verify; never raises
    explain_text(text) -> (bool, str)

`parse_text` validates the text form exactly as specified: the body is
Base64-decoded, decoded into the binary proof, re-encoded from the parsed
content, and the whole text is rendered again; the result must equal the
input byte for byte.  `verify_proof` then rebuilds field leaves ->
MerkleList -> record_hash -> node hashes -> table root -> db root ->
state hash and compares with the `root` line.

The binary layout is documented in the module; implementation-specific framing
details match `tests/e2d_proof.rs`.
"""

from __future__ import annotations

import base64
import hashlib
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple, Union

import names as ref_names

# --------------------------------------------------------------------------
# limits (spec 6.6 "上限")

MAX_PROOF_BYTES = 64 * 1024 * 1024      # proof <= 64 MiB
MAX_FIELDS = 65_536                     # N <= 65,536
MAX_TABLE_BYTES = 128                   # 1..128 bytes, no NUL
MAX_ID_BYTES = 512                      # <= 512 bytes, no NUL
MAX_NAME_BYTES = 4 * 1024 * 1024        # single string <= 4 MiB
MAX_CE_BYTES = 16 * 1024 * 1024         # single record encoding <= 16 MiB

# --------------------------------------------------------------------------
# domain separation strings (spec 3.3)

D_FIELD = ref_names.DOM_FIELD
D_RECORD = ref_names.DOM_RECORD
D_NODE = ref_names.DOM_NODE
D_DB = ref_names.DOM_DB
D_MERKLE = ref_names.DOM_MERKLE
D_VCOMMIT = ref_names.DOM_VCOMMIT
D_STATE = ref_names.DOM_STATE

ZERO32 = b"\x00" * 32


class ProofError(Exception):
    """Any malformed input or verification failure."""


# --------------------------------------------------------------------------
# primitives


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _leb128(n: int) -> bytes:
    if n < 0:
        raise ProofError("negative LEB128 value")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _split_point(n: int) -> int:
    """RFC 6962 split: 1 << (63 - lz(n - 1)), i.e. largest power of two < n."""
    if n < 2:
        raise ProofError("split of a tree with fewer than two leaves")
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_list(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        return ZERO32
    if len(leaves) == 1:
        return leaves[0]
    k = _split_point(len(leaves))
    return _sha256(D_MERKLE + _merkle_list(leaves[:k]) + _merkle_list(leaves[k:]))


def _field_leaf(name: str, commit: bytes) -> bytes:
    nb = name.encode("utf-8")
    return _sha256(D_FIELD + _leb128(len(nb)) + nb + commit)


def _vcommit(nonce: bytes, ce: bytes) -> bytes:
    return _sha256(D_VCOMMIT + nonce + ce)


def _record_hash(table: str, rid: str, leaves: Sequence[bytes]) -> bytes:
    tb = table.encode("utf-8")
    ib = rid.encode("utf-8")
    return _sha256(
        D_RECORD + tb + b"\x00" + ib + b"\x00" + _leb128(len(leaves))
        + _merkle_list(leaves)
    )


def _node_hash(raw: bytes) -> bytes:
    return _sha256(D_NODE + raw)


def _db_root(pairs: Sequence[Tuple[str, bytes]]) -> bytes:
    body = bytearray()
    for name, root in sorted(pairs, key=lambda p: p[0].encode("utf-8")):
        nb = name.encode("utf-8")
        body += _leb128(len(nb)) + nb + root
    return _sha256(D_DB + bytes(body))


def _state_hash(db_root: bytes, levels: Sequence[Tuple[int, bytes]]) -> bytes:
    body = bytearray(db_root)
    body += _leb128(len(levels))
    for level, root in sorted(levels):
        if not 1 <= level <= 255:
            raise ProofError("level out of range")
        body.append(level)
        body += root
    return _sha256(D_STATE + bytes(body))


# --------------------------------------------------------------------------
# model


@dataclass(frozen=True)
class FieldPath:
    index: int
    name: str
    nonce: bytes
    ce: bytes
    siblings: Tuple[bytes, ...]


@dataclass(frozen=True)
class FieldPart:
    open: bool
    name: str
    nonce: Optional[bytes] = None
    ce: Optional[bytes] = None
    commit: Optional[bytes] = None


@dataclass(frozen=True)
class HashPart:
    digest: bytes


@dataclass(frozen=True)
class FieldsPart:
    parts: Tuple[FieldPart, ...]


@dataclass(frozen=True)
class PathsPart:
    count: int
    paths: Tuple[FieldPath, ...]


RecordPart = Union[HashPart, FieldsPart, PathsPart]


@dataclass(frozen=True)
class Node:
    height: int
    entries: Tuple[Tuple[str, bytes], ...]   # (id, hash), ascending
    raw: bytes


@dataclass(frozen=True)
class Anchor:
    kind: str                                  # "db" | "state"
    tree: str = "db"                           # "db" | "level"
    level: Optional[int] = None
    db_root: Optional[bytes] = None            # only for tree == "level"
    levels: Tuple[Tuple[int, bytes], ...] = ()  # other levels of the state


@dataclass(frozen=True)
class Proof:
    root: bytes
    anchor: Anchor
    table: str
    id: str
    tables: Tuple[Tuple[str, bytes], ...]      # other tables, ascending
    nodes: Tuple[Node, ...]                     # leaf .. root
    record: RecordPart
    raw: bytes                                  # canonical binary body


# --------------------------------------------------------------------------
# binary reader


class _Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def eof(self) -> bool:
        return self.pos == len(self.data)

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ProofError("truncated binary proof")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32be(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def leb(self) -> int:
        value = 0
        shift = 0
        start = self.pos
        for i in range(10):
            b = self.u8()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                # shortest LEB128: a multi-byte form may not end in 0x00
                if i > 0 and value < (1 << (7 * i)):
                    raise ProofError("non-minimal LEB128")
                return value
            shift += 7
        raise ProofError("LEB128 too long")

    def text(self, what: str, max_bytes: int = MAX_NAME_BYTES) -> str:
        n = self.leb()
        if n > max_bytes:
            raise ProofError(f"{what} too long")
        raw = self.take(n)
        try:
            out = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProofError(f"{what} is not UTF-8") from exc
        if "\x00" in out:
            raise ProofError(f"{what} contains NUL")
        return out


def _read_node(raw: bytes) -> Node:
    r = _Reader(raw)
    height = r.u8()
    entries: List[Tuple[str, bytes]] = []
    prev = b""
    while not r.eof():
        prefix = r.leb()
        if prefix > len(prev):
            raise ProofError("node prefix longer than previous key")
        suffix_len = r.leb()
        suffix = r.take(suffix_len)
        key_bytes = prev[:prefix] + suffix
        digest = r.take(32)
        if len(key_bytes) > MAX_ID_BYTES:
            raise ProofError("node key too long")
        if key_bytes <= prev and entries:
            raise ProofError("node keys are not strictly ascending")
        try:
            key = key_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProofError("node key is not UTF-8") from exc
        if "\x00" in key:
            raise ProofError("node key contains NUL")
        entries.append((key, digest))
        prev = key_bytes
    if not entries:
        raise ProofError("empty node")
    return Node(height=height, entries=tuple(entries), raw=raw)


# --------------------------------------------------------------------------
# binary proof decoder (matches src/proof.rs)


def _decode_proof(body: bytes) -> Proof:
    if len(body) > MAX_PROOF_BYTES:
        raise ProofError("proof too large")
    if len(body) < 40:
        raise ProofError("proof too short")
    r = _Reader(body)
    if r.u8() != 0x01:
        raise ProofError("unsupported proof format version")
    if r.u8() != 0x01:
        raise ProofError("not an inclusion proof (kind is not 0x01)")

    root = r.take(32)

    tag = r.u8()
    if tag == 0x00:
        anchor = Anchor(kind="db")
    elif tag == 0x01:
        tree_tag = r.u8()
        if tree_tag == 0x00:
            tree, level, db_root = "db", None, None
        elif tree_tag == 0x01:
            level = r.leb()
            if not 1 <= level <= 255:
                raise ProofError("level out of range")
            tree, db_root = "level", r.take(32)
        else:
            raise ProofError("unknown tree kind")
        nlevels = r.leb()
        if nlevels > 255:
            raise ProofError("too many level roots")
        levels: List[Tuple[int, bytes]] = []
        for _ in range(nlevels):
            lv = r.u8()
            if not 1 <= lv <= 255:
                raise ProofError("level out of range")
            levels.append((lv, r.take(32)))
        for a, b in zip(levels, levels[1:]):
            if a[0] >= b[0]:
                raise ProofError("level roots are not strictly ascending")
        anchor = Anchor(kind="state", tree=tree, level=level, db_root=db_root,
                        levels=tuple(levels))
    else:
        raise ProofError("unknown anchor kind")

    table = r.text("table name", MAX_TABLE_BYTES)
    if not table:
        raise ProofError("empty table name")
    rid = r.text("id", MAX_ID_BYTES)
    if not rid:
        raise ProofError("empty id")

    ntables = r.leb()
    if ntables > MAX_FIELDS:
        raise ProofError("too many table roots")
    tables: List[Tuple[str, bytes]] = []
    prev_name: Optional[bytes] = None
    for _ in range(ntables):
        name = r.text("table name", MAX_TABLE_BYTES)
        if not name:
            raise ProofError("empty table name")
        nb = name.encode("utf-8")
        if prev_name is not None and nb <= prev_name:
            raise ProofError("other table roots are not ascending")
        if nb == table.encode("utf-8"):
            raise ProofError("other table list contains this table")
        prev_name = nb
        tables.append((name, r.take(32)))

    nnodes = r.leb()
    if not 1 <= nnodes <= 256:
        raise ProofError("bad node count")
    nodes: List[Node] = []
    for _ in range(nnodes):
        raw = r.take(r.leb())
        nodes.append(_read_node(raw))

    ptag = r.u8()
    if ptag == 0x00:                                  # record part: hash only
        record: RecordPart = HashPart(r.take(32))
    elif ptag == 0x01:                                # record part: fields
        n = r.leb()
        if n > MAX_FIELDS:
            raise ProofError("too many fields")
        parts: List[FieldPart] = []
        for _ in range(n):
            parts.append(_read_field_part(r))
        record = FieldsPart(tuple(parts))
    elif ptag == 0x02:                                # record part: paths
        count = r.leb()
        if count > MAX_FIELDS:
            raise ProofError("field count too large")
        npaths = r.leb()
        if npaths > count:
            raise ProofError("more paths than fields")
        paths: List[FieldPath] = []
        for _ in range(npaths):
            index = r.leb()
            name = r.text("field name")
            nonce = r.take(16)
            ce = r.take(r.leb())
            nsib = r.leb()
            if nsib > 64:
                raise ProofError("too many siblings")
            siblings = tuple(r.take(32) for _ in range(nsib))
            paths.append(FieldPath(index, name, nonce, ce, siblings))
        record = PathsPart(count, tuple(paths))
    else:
        raise ProofError("unknown record part kind")

    if not r.eof():
        raise ProofError("trailing bytes after proof")

    proof = Proof(root, anchor, table, rid, tuple(tables), tuple(nodes),
                  record, body)

    # The body must be the canonical encoding of what was decoded.  The raw
    # node bytes are kept verbatim, but their length prefixes are re-encoded.
    if encode_proof(proof) != body:
        raise ProofError("non-canonical binary proof")
    return proof


def _read_field_part(r: _Reader) -> FieldPart:
    tag = r.u8()
    if tag == 0x00:                                    # open: name, nonce, CE
        name = r.text("field name")
        nonce = r.take(16)
        ce = r.take(r.leb())
        if len(ce) > MAX_CE_BYTES:
            raise ProofError("field encoding too large")
        return FieldPart(open=True, name=name, nonce=nonce, ce=ce)
    if tag == 0x01:                                    # sealed: name, commit
        name = r.text("field name")
        return FieldPart(open=False, name=name, commit=r.take(32))
    raise ProofError("unknown field part kind")


# --------------------------------------------------------------------------
# binary encoder (canonicalisation)


def _put_text(out: bytearray, s: str, max_bytes: int) -> None:
    nb = s.encode("utf-8")
    if len(nb) > max_bytes:
        raise ProofError("string too long")
    out += _leb128(len(nb)) + nb


def encode_proof(p: Proof) -> bytes:
    out = bytearray(b"\x01\x01")
    if len(p.root) != 32:
        raise ProofError("bad root length")
    out += p.root

    if p.anchor.kind == "db":
        out.append(0x00)
    elif p.anchor.kind == "state":
        out.append(0x01)
        if p.anchor.tree == "db":
            out.append(0x00)
        elif p.anchor.tree == "level":
            if p.anchor.level is None or not 1 <= p.anchor.level <= 255:
                raise ProofError("bad level")
            if p.anchor.db_root is None or len(p.anchor.db_root) != 32:
                raise ProofError("missing db root")
            out.append(0x01)
            out += _leb128(p.anchor.level)
            out += p.anchor.db_root
        else:
            raise ProofError("bad tree")
        out += _leb128(len(p.anchor.levels))
        for lv, rt in p.anchor.levels:
            out.append(lv)
            out += rt
    else:
        raise ProofError("bad anchor")

    _put_text(out, p.table, MAX_TABLE_BYTES)
    _put_text(out, p.id, MAX_ID_BYTES)
    out += _leb128(len(p.tables))
    for name, rt in p.tables:
        _put_text(out, name, MAX_TABLE_BYTES)
        out += rt
    out += _leb128(len(p.nodes))
    for node in p.nodes:
        out += _leb128(len(node.raw)) + node.raw

    rec = p.record
    if isinstance(rec, HashPart):
        out.append(0x00)
        out += rec.digest
    elif isinstance(rec, FieldsPart):
        out.append(0x01)
        out += _leb128(len(rec.parts))
        for part in rec.parts:
            if part.open:
                out.append(0x00)
                _put_text(out, part.name, MAX_NAME_BYTES)
                out += part.nonce or b""
                out += _leb128(len(part.ce or b"")) + (part.ce or b"")
            else:
                out.append(0x01)
                _put_text(out, part.name, MAX_NAME_BYTES)
                out += part.commit or b""
    elif isinstance(rec, PathsPart):
        out.append(0x02)
        out += _leb128(rec.count)
        out += _leb128(len(rec.paths))
        for path in rec.paths:
            out += _leb128(path.index)
            _put_text(out, path.name, MAX_NAME_BYTES)
            out += path.nonce
            out += _leb128(len(path.ce)) + path.ce
            out += _leb128(len(path.siblings))
            for sib in path.siblings:
                out += sib
    else:
        raise ProofError("bad record part")
    return bytes(out)


# --------------------------------------------------------------------------
# text form: escaping, parsing, rendering


def _escape(name: str) -> str:
    out = []
    for ch in name:
        if ch == "\\":
            out.append("\\\\")
        elif ch.isspace() or unicodedata.category(ch) == "Cc":
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def _unescape(raw: str) -> str:
    out = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            raise ProofError("dangling backslash in name")
        if raw[i] == "\\":
            out.append("\\")
            i += 1
            continue
        if raw[i] != "u" or i + 1 >= n or raw[i + 1] != "{":
            raise ProofError("bad escape in name")
        close = raw.find("}", i + 2)
        if close < 0:
            raise ProofError("unterminated escape in name")
        digits = raw[i + 2:close]
        if not digits or any(c not in "0123456789abcdef" for c in digits):
            raise ProofError("escape must use lowercase hex")
        cp = int(digits, 16)
        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            raise ProofError("escape is not a scalar value")
        out.append(chr(cp))
        i = close + 1
    value = "".join(out)
    if "\x00" in value:
        raise ProofError("name contains NUL")
    return value


def _canonical_uint(token: str, what: str) -> int:
    if not token or any(c not in "0123456789" for c in token):
        raise ProofError(f"bad {what}")
    if len(token) > 1 and token[0] == "0":
        raise ProofError(f"bad {what}")
    return int(token)


def parse_text(text: str) -> Proof:
    """Parse the text form, checking that it re-renders byte for byte."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProofError("text is not UTF-8") from exc
    if not isinstance(text, str):
        raise ProofError("text must be str")
    if text.startswith("\ufeff"):
        raise ProofError("UTF-8 BOM is not allowed")
    if "\r" in text:
        raise ProofError("CR is not allowed (LF only)")

    try:
        raw_text = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ProofError("text is not encodable as UTF-8") from exc

    lines = text.split("\n")
    if lines[-1] != "":
        raise ProofError("text must end with exactly one LF")
    lines = lines[:-1]
    if any(line == "" for line in lines):
        raise ProofError("empty line")
    if len(lines) < 8:
        raise ProofError("text too short")
    if lines[0] != ref_names.PROOF_HEADER:
        raise ProofError("unsupported text version")
    if lines[-1] != "end":
        raise ProofError("missing end line")

    # root
    root_line = lines[1]
    parts = root_line.split(" ")
    if len(parts) != 3 or parts[0] != "root" or parts[1] not in ("db", "state"):
        raise ProofError("bad root line")
    if len(parts[2]) != 67 or not parts[2].startswith("v1:"):
        raise ProofError("bad root hash")
    hexpart = parts[2][3:]
    if len(hexpart) != 64 or any(c not in "0123456789abcdef" for c in hexpart):
        raise ProofError("root hash must be 64 lowercase hex digits")
    root = bytes.fromhex(hexpart)
    root_kind = parts[1]

    # tree
    tree_line = lines[2].split(" ")
    if tree_line == ["tree", "db"]:
        tree, level = "db", None
    elif len(tree_line) == 3 and tree_line[0] == "tree" and tree_line[1] == "level":
        level = _canonical_uint(tree_line[2], "level")
        if not 1 <= level <= 255:
            raise ProofError("level out of range")
        tree = "level"
    else:
        raise ProofError("bad tree line")

    if not lines[3].startswith("table "):
        raise ProofError("missing table line")
    table = _unescape(lines[3][6:])
    if not table:
        raise ProofError("empty table name")
    if len(table.encode("utf-8")) > MAX_TABLE_BYTES:
        raise ProofError("table name too long")

    if not lines[4].startswith("id "):
        raise ProofError("missing id line")
    rid = _unescape(lines[4][3:])
    if not rid:
        raise ProofError("empty id")
    if len(rid.encode("utf-8")) > MAX_ID_BYTES:
        raise ProofError("id too long")

    open_tokens = lines[5].split(" ")
    if len(open_tokens) < 2 or open_tokens[0] != "open":
        raise ProofError("bad open line")
    k = _canonical_uint(open_tokens[1], "open count")
    if k > MAX_FIELDS:
        raise ProofError("too many open fields")
    open_names = [_unescape(t) for t in open_tokens[2:]]
    if len(open_names) != k:
        raise ProofError("open count does not match the listed fields")

    if lines[6] != "begin":
        raise ProofError("missing begin line")
    body_lines = lines[7:-1]
    if not body_lines:
        raise ProofError("empty proof body")
    for line in body_lines[:-1]:
        if len(line) != 64:
            raise ProofError("Base64 lines before the last must be 64 characters")
    if not 1 <= len(body_lines[-1]) <= 64:
        raise ProofError("bad last Base64 line")
    b64 = "".join(body_lines)
    if len(b64) > (MAX_PROOF_BYTES * 4) // 3 + 8:
        raise ProofError("proof too large")
    try:
        body = base64.b64decode(b64, validate=True)
    except Exception as exc:
        raise ProofError("invalid Base64") from exc
    if base64.b64encode(body).decode("ascii") != b64:
        raise ProofError("non-canonical Base64")
    if len(body) > MAX_PROOF_BYTES:
        raise ProofError("proof too large")

    proof = _decode_proof(body)

    # Root line, tree line and open line are derived from the binary; the
    # text is only accepted if rendering it again is byte-identical.
    if _hex(proof.root) != hexpart or root_kind != proof.anchor.kind:
        raise ProofError("root line does not match the binary proof")
    if proof.anchor.kind == "db":
        if tree != "db":
            raise ProofError("tree line does not match the binary proof")
    else:
        if proof.anchor.tree != tree or proof.anchor.level != level:
            raise ProofError("tree line does not match the binary proof")
    if open_names != _open_names(proof.record):
        raise ProofError("open line does not match the binary proof")

    rendered = render_text(proof)
    if rendered.encode("utf-8") != raw_text:
        raise ProofError("text does not re-render byte for byte")
    return proof


def _hex(b: bytes) -> str:
    return b.hex()


def _open_names(record: RecordPart) -> List[str]:
    if isinstance(record, HashPart):
        return []
    if isinstance(record, FieldsPart):
        return [p.name for p in record.parts if p.open]
    if isinstance(record, PathsPart):
        return [p.name for p in record.paths]
    raise ProofError("bad record part")


def render_text(p: Proof) -> str:
    lines = [ref_names.PROOF_HEADER,
             f"root {p.anchor.kind} v1:{_hex(p.root)}",
             "tree db" if p.anchor.kind == "db"
             else ("tree db" if p.anchor.tree == "db" else f"tree level {p.anchor.level}"),
             "table " + _escape(p.table),
             "id " + _escape(p.id)]
    names = _open_names(p.record)
    lines.append("open " + str(len(names)) + (" " + " ".join(_escape(n) for n in names)
                                               if names else ""))
    lines.append("begin")
    b64 = base64.b64encode(p.raw).decode("ascii")
    lines.extend(b64[i:i + 64] for i in range(0, len(b64), 64))
    lines.append("end")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# verification: rebuild everything and compare with the root line


def _path_root(leaf: bytes, index: int, count: int,
               siblings: Sequence[bytes]) -> bytes:
    if not 0 <= index < count:
        raise ProofError("field index out of range")
    it = iter(siblings)

    def rec(n: int, idx: int) -> bytes:
        if n == 1:
            return leaf
        k = _split_point(n)
        if idx < k:
            left = rec(k, idx)
            try:
                right = next(it)
            except StopIteration as exc:
                raise ProofError("too few siblings") from exc
            return _sha256(D_MERKLE + left + right)
        right = rec(n - k, idx - k)
        try:
            left = next(it)
        except StopIteration as exc:
            raise ProofError("too few siblings") from exc
        return _sha256(D_MERKLE + left + right)

    out = rec(count, index)
    try:
        next(it)
    except StopIteration:
        return out
    raise ProofError("too many siblings")


def _record_hash_verified(p: Proof) -> bytes:
    """Rebuild the record hash and check every Merkle path against it."""
    rec = p.record
    if isinstance(rec, HashPart):
        return rec.digest
    if isinstance(rec, FieldsPart):
        leaves = []
        for part in rec.parts:
            if part.open:
                leaves.append(_field_leaf(part.name,
                                          _vcommit(part.nonce or b"", part.ce or b"")))
            else:
                leaves.append(_field_leaf(part.name, part.commit or b""))
        return _record_hash(p.table, p.id, leaves)
    if isinstance(rec, PathsPart):
        # Every path must reconstruct to the same Merkle root; the record
        # hash then commits to that root with the field count N.
        merkle_root = None
        for path in rec.paths:
            leaf = _field_leaf(path.name, _vcommit(path.nonce, path.ce))
            this = _path_root(leaf, path.index, rec.count, path.siblings)
            if merkle_root is None:
                merkle_root = this
            elif merkle_root != this:
                raise ProofError("field paths disagree on the Merkle root")
        if merkle_root is None:
            raise ProofError("no field paths")
        tb = p.table.encode("utf-8")
        ib = p.id.encode("utf-8")
        return _sha256(D_RECORD + tb + b"\x00" + ib + b"\x00"
                       + _leb128(rec.count) + merkle_root)
    raise ProofError("bad record part")


def _verify(p: Proof) -> None:
    rec = p.record
    if isinstance(rec, FieldsPart) and len(rec.parts) > MAX_FIELDS:
        raise ProofError("too many fields")
    if isinstance(rec, PathsPart):
        if rec.count > MAX_FIELDS:
            raise ProofError("field count too large")
        if len(rec.paths) > rec.count:
            raise ProofError("more paths than fields")
        names = [x.name for x in rec.paths]
        idx = [x.index for x in rec.paths]
        if len(set(names)) != len(names) or len(set(idx)) != len(idx):
            raise ProofError("duplicate opened field")
        for x in rec.paths:
            if not 0 <= x.index < rec.count:
                raise ProofError("field index out of range")
    if isinstance(rec, FieldsPart):
        names = [x.name for x in rec.parts]
        if len(set(names)) != len(names):
            raise ProofError("duplicate field name")

    record_hash = _record_hash_verified(p)

    # --- node chain: leaf .. root -------------------------------------
    if not p.nodes:
        raise ProofError("no nodes")
    # The raw node bytes are authoritative: re-decode them so the hash chain
    # and the key checks always see the same bytes that are hashed.
    nodes = [_read_node(n.raw) for n in p.nodes]
    leaf = nodes[0]
    if leaf.height != 0:
        raise ProofError("first node is not a leaf")

    id_bytes = p.id.encode("utf-8")
    leaf_entry = None
    for key, digest in leaf.entries:
        if key.encode("utf-8") == id_bytes:
            leaf_entry = digest
            break
    if leaf_entry is None:
        raise ProofError("leaf does not contain the id")
    if leaf_entry != record_hash:
        raise ProofError("record hash does not match the leaf")

    child = leaf
    for parent in nodes[1:]:
        if parent.height != child.height + 1:
            raise ProofError("child height is not one less than the parent")
        child_hash = _node_hash(child.raw)
        match = None
        for pos, (key, digest) in enumerate(parent.entries):
            if digest == child_hash:
                match = (pos, key)
                break
        if match is None:
            raise ProofError("child node is not referenced by the parent")
        pos, key = match
        if key.encode("utf-8") != child.entries[-1][0].encode("utf-8"):
            raise ProofError("parent entry key is not the child's last key")
        if pos > 0:
            lower = parent.entries[pos - 1][0].encode("utf-8")
            if child.entries[0][0].encode("utf-8") <= lower:
                raise ProofError("child keys are outside the parent's range")
        child = parent

    root_node = nodes[-1]
    if root_node.height > 0 and len(root_node.entries) < 2:
        raise ProofError("root with children has fewer than two entries")
    table_root = _node_hash(root_node.raw)

    # --- table root -> db root / state hash ---------------------------
    tree_tables = [(p.table, table_root)] + list(p.tables)
    rebuilt_tree = _db_root(tree_tables)

    anchor = p.anchor
    if anchor.kind == "db":
        if rebuilt_tree != p.root:
            raise ProofError("rebuilt database root does not match the root line")
    else:
        if anchor.tree == "db":
            state_db_root = rebuilt_tree
            levels = list(anchor.levels)
        else:
            if anchor.level is None:
                raise ProofError("missing level in the anchor")
            if anchor.db_root is None:
                raise ProofError("missing db root in the anchor")
            state_db_root = anchor.db_root
            levels = [(anchor.level, rebuilt_tree)] + list(anchor.levels)
        lv = [x[0] for x in levels]
        if len(set(lv)) != len(lv):
            raise ProofError("duplicate level root")
        if len(levels) > 255:
            raise ProofError("too many level roots")
        if _state_hash(state_db_root, levels) != p.root:
            raise ProofError("rebuilt state hash does not match the root line")


def verify_proof(proof: Proof) -> bool:
    """Recompute the proof and compare with its root line."""
    try:
        _verify(proof)
        return True
    except Exception:
        # A Proof is normally produced by parse_text; a hand-built or damaged
        # object must still fail closed instead of raising.
        return False


def explain_text(text: str) -> Tuple[bool, str]:
    """Parse and verify; returns (ok, reason).  Never raises."""
    try:
        proof = parse_text(text)
    except ProofError as exc:
        return False, f"parse: {exc}"
    try:
        _verify(proof)
    except ProofError as exc:
        return False, f"verify: {exc}"
    except Exception as exc:  # damaged model, never accept
        return False, f"verify: {exc}"
    return True, "ok"


def verify_text(text: str) -> bool:
    """Parse and verify the text form; returns True only if everything holds."""
    return explain_text(text)[0]
