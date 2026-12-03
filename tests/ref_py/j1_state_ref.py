# -*- coding: utf-8 -*-
"""Six-root replay state and gate tree wire format reference.

Covers the six-root state (`0x04`), the five gate key spaces and blobs, the
100-byte control-key table-name cap, object-code names for void subjects,
checkpoint (`0x03`), and pointer (`0x02`) formats. Integers are big-endian
except LEB128 lengths. Each value has a single canonical encoding: decode
re-encodes and compares, and trailing bytes are refused.

This module does not import the engine. CE and SHA-256 come from cretula_ref
and names.
"""

from __future__ import annotations

import cretula_ref as ce
from names import DOM_ANCHOR_ID, DOM_NODE, DOM_OBJECT

STATE_FORMAT = 0x04
LEGACY_STATE_FORMAT = 0x01
POINTER_FORMAT = 0x02
POINTER_VERSION = 0x01
CHECKPOINT_FORMAT = 0x03
RULE_VERSION = 2
REBUILD_FROM_GIT = (
    "the store was replayed under other rules or policies; rebuild it from Git"
)

KEY_ANCHOR = 0x01
KEY_CONTROL = 0x02
KEY_STAMP = 0x03
KEY_GRANT = 0x04
KEY_WINDOW = 0x05

ANCHOR_TAG = 0x04
STAMP_TAG = 0x05
USAGE_TAG = 0x06
WINDOW_TAG = 0x07
BLOB_VERSION = 0x01

MAX_CONTROL_TABLE = 100
MAX_CONTROL_ID = 512
MAX_KEY_LEN = 1024
HASH_LEN = 32
MAX_WINDOW_ACTOR = MAX_KEY_LEN - 1 - 8 - 1 - HASH_LEN
MAX_REASON = 32
MAX_ANCHOR_LEN = 32 << 10
PENDING_KIND = 7
WINDOW_HORIZON_MS = 86_400_000
U64_MAX = (1 << 64) - 1

# Object kind codes; void subjects use these names rather than decimal codes.
OBJECT_CODES = (
    ("claim", 1),
    ("grant", 2),
    ("adopt", 3),
    ("revert", 4),
    ("seal", 5),
)
CODE_BY_NAME = dict(OBJECT_CODES)
NAME_BY_CODE = {c: n for n, c in OBJECT_CODES}


class Refused(Exception):
    """kind is corrupt, invalid, or rebuild."""

    def __init__(self, kind, what):
        super().__init__(what)
        self.kind = kind
        self.what = what


def _bad(kind, what):
    raise Refused(kind, what)


def empty_root():
    """Hash of the one-byte empty prolly node."""
    return ce.sha256(DOM_NODE + b"\x00")


def object_hash(kind, blob):
    return ce.sha256(DOM_OBJECT + bytes([kind]) + blob)


def be_u64(n):
    return int(n).to_bytes(8, "big", signed=False)


def be_i64(n):
    return int(n).to_bytes(8, "big", signed=True)


def rd_u64(b):
    return int.from_bytes(b, "big", signed=False)


def rd_i64(b):
    return int.from_bytes(b, "big", signed=True)


class Rd(object):
    def __init__(self, blob):
        self.b = bytes(blob)
        self.i = 0

    def take(self, n):
        end = self.i + n
        if n < 0 or end > len(self.b):
            _bad("corrupt", "truncated")
        out = self.b[self.i:end]
        self.i = end
        return out

    def u8(self):
        return self.take(1)[0]

    def hash(self):
        return self.take(HASH_LEN)

    def u64(self):
        return rd_u64(self.take(8))

    def i64(self):
        return rd_i64(self.take(8))

    def leb(self):
        try:
            value, pos = ce.read_leb128(self.b, self.i)
        except (ce.CretulaError, ce.LimitError):
            _bad("corrupt", "varint")
        self.i = pos
        return value

    def done(self):
        return self.i == len(self.b)


def _utf8(blob):
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError:
        _bad("corrupt", "utf-8")


def _name_ok(text, limit):
    raw = text.encode("utf-8")
    return 1 <= len(raw) <= limit and b"\x00" not in raw


def _reason_ok(text):
    raw = text.encode("utf-8")
    if not raw or len(raw) > MAX_REASON:
        return False
    return all(part and part.isascii() and part.islower() and part.isalpha() for part in text.split("-"))


# ---------------------------------------------------------------- state 0x04


class State(object):
    def __init__(self, id_len, cursor, commit, rule_version, config, files, paths, open_, closed, purged, gate):
        self.id_len = id_len
        self.cursor = bytes(cursor)
        self.commit = bytes(commit)
        self.rule_version = int(rule_version)
        self.config = bytes(config)
        self.files = bytes(files)
        self.paths = bytes(paths)
        self.open = bytes(open_)
        self.closed = bytes(closed)
        self.purged = bytes(purged)
        self.gate = bytes(gate)

    def roots(self):
        return (self.files, self.paths, self.open, self.closed, self.purged, self.gate)

    def __eq__(self, other):
        return isinstance(other, State) and self.__dict__ == other.__dict__


def encode_state(st):
    if st.id_len not in (20, 32) or len(st.cursor) != st.id_len:
        _bad("invalid", "replay state cursor is 20 or 32 bytes and matches id_len")
    if len(st.commit) != HASH_LEN or len(st.config) != HASH_LEN:
        _bad("invalid", "replay state hash")
    for root in st.roots():
        if len(root) != HASH_LEN:
            _bad("invalid", "replay state hash")
    out = bytearray()
    out.append(STATE_FORMAT)
    out.append(st.id_len)
    out += st.cursor
    out += st.commit
    out += ce.leb128(st.rule_version)
    out += st.config
    for root in st.roots():
        out += root
    return bytes(out)


def state_id(st):
    return object_hash(PENDING_KIND, encode_state(st))


def decode_state(blob):
    r = Rd(blob)
    tag = r.u8()
    if tag == LEGACY_STATE_FORMAT:
        _bad("rebuild", REBUILD_FROM_GIT)
    if tag in (POINTER_FORMAT, CHECKPOINT_FORMAT):
        _bad("corrupt", "a state pointer or checkpoint entry is not a replay state")
    if tag != STATE_FORMAT:
        _bad("corrupt", "unknown replay state format")
    id_len = r.u8()
    if id_len not in (20, 32):
        _bad("corrupt", "replay state git id length")
    st = State(
        id_len,
        r.take(id_len),
        r.hash(),
        r.leb(),
        r.hash(),
        r.hash(),
        r.hash(),
        r.hash(),
        r.hash(),
        r.hash(),
        r.hash(),
    )
    if not r.done() or encode_state(st) != bytes(blob):
        _bad("corrupt", "replay state is not canonical")
    return st


def legacy_roots(blob):
    """Five roots of a 0x01 state. A bad body is corrupt, not rebuild."""
    r = Rd(blob)
    if r.u8() != LEGACY_STATE_FORMAT:
        _bad("corrupt", "not a legacy replay state")
    id_len = r.u8()
    if id_len not in (20, 32):
        _bad("corrupt", "replay state git id length")
    r.take(id_len)
    r.hash()
    r.leb()
    r.hash()
    roots = tuple(r.hash() for _ in range(5))
    if not r.done():
        _bad("corrupt", "legacy replay state has trailing bytes")
    return roots


def encode_legacy(id_len, cursor, commit, rule_version, config, roots):
    out = bytearray([LEGACY_STATE_FORMAT, id_len])
    out += bytes(cursor)
    out += bytes(commit)
    out += ce.leb128(rule_version)
    out += bytes(config)
    for root in roots:
        out += bytes(root)
    return bytes(out)


# ---------------------------------------------------------------- pointer, checkpoint


def encode_pointer(state, checkpoints, erased, imports):
    """state is 32 bytes or None. Empty roots are encoded; decode refuses them."""
    out = bytearray([POINTER_FORMAT, POINTER_VERSION, 0 if state is None else 1])
    if state is not None:
        if len(state) != HASH_LEN:
            _bad("invalid", "pointer state")
        out += bytes(state)
    for root in (checkpoints, erased, imports):
        if len(root) != HASH_LEN:
            _bad("invalid", "pointer root")
        out += bytes(root)
    return bytes(out)


def decode_pointer(blob):
    r = Rd(blob)
    if r.u8() != POINTER_FORMAT:
        _bad("corrupt", "not a replay state pointer")
    if r.u8() != POINTER_VERSION:
        _bad("corrupt", "unknown replay state pointer version")
    flag = r.u8()
    if flag == 0:
        state = None
    elif flag == 1:
        state = r.hash()
    else:
        _bad("corrupt", "replay state pointer flags")
    roots = (r.hash(), r.hash(), r.hash())
    if not r.done() or roots == (empty_root(), empty_root(), empty_root()):
        _bad("corrupt", "replay state pointer is not canonical")
    return state, roots


def encode_checkpoint(state, commit):
    if len(state) != HASH_LEN or len(commit) != HASH_LEN:
        _bad("invalid", "checkpoint hash")
    return bytes([CHECKPOINT_FORMAT]) + bytes(state) + bytes(commit)


def decode_checkpoint(blob):
    r = Rd(blob)
    if r.u8() != CHECKPOINT_FORMAT:
        _bad("corrupt", "not a checkpoint entry")
    pair = (r.hash(), r.hash())
    if not r.done():
        _bad("corrupt", "checkpoint entry is not canonical")
    return pair


def walk(blob):
    """Children of one full pending object, in walker order."""
    if not blob:
        _bad("corrupt", "unknown replay object")
    tag = blob[0]
    if tag == STATE_FORMAT:
        return list(decode_state(blob).roots())
    if tag == LEGACY_STATE_FORMAT:
        return list(legacy_roots(blob))
    if tag == POINTER_FORMAT:
        state, roots = decode_pointer(blob)
        out = []
        if state is not None:
            out.append(state)
        out.extend(roots)
        return out
    if tag == CHECKPOINT_FORMAT:
        return list(decode_checkpoint(blob))
    _bad("corrupt", "unknown replay object")


# ---------------------------------------------------------------- gate keys


def _hash32(blob, what):
    if len(blob) != HASH_LEN:
        _bad("invalid", what)
    return bytes(blob)


def encode_key(key):
    kind = key[0]
    out = bytearray()
    if kind == "anchor":
        out.append(KEY_ANCHOR)
    elif kind == "control":
        table, ident = key[1], key[2]
        if not _name_ok(table, MAX_CONTROL_TABLE) or not _name_ok(ident, MAX_CONTROL_ID):
            _bad("invalid", "control key table is 1 to 100 bytes and id 1 to 512 bytes, without NUL")
        out.append(KEY_CONTROL)
        out += table.encode("utf-8")
        out.append(0)
        out += ident.encode("utf-8")
    elif kind == "stamp":
        code, obj = key[1], _hash32(key[2], "stamp id")
        if code not in NAME_BY_CODE:
            _bad("invalid", "unknown object code")
        out.append(KEY_STAMP)
        out.append(code)
        out += obj
    elif kind == "grant":
        out.append(KEY_GRANT)
        out += _hash32(key[1], "grant id")
    elif kind == "window":
        event_ms, actor, change = key[1], key[2], _hash32(key[3], "change")
        if not _name_ok(actor, MAX_WINDOW_ACTOR):
            _bad("invalid", "window key actor is not empty and has no NUL")
        out.append(KEY_WINDOW)
        out += be_u64(event_ms)
        out += actor.encode("utf-8")
        out.append(0)
        out += change
    else:
        _bad("invalid", "unknown gate key space")
    if not out or len(out) > MAX_KEY_LEN:
        _bad("invalid", "gate key length")
    return bytes(out)


def decode_key(blob):
    if not blob:
        _bad("corrupt", "gate key is empty")
    space, rest = blob[0], blob[1:]
    if space == KEY_ANCHOR:
        if rest:
            _bad("corrupt", "anchor key has trailing bytes")
        key = ("anchor",)
    elif space == KEY_CONTROL:
        cut = rest.find(b"\x00")
        if cut < 0:
            _bad("corrupt", "control key has no id")
        table = _utf8(rest[:cut])
        ident = _utf8(rest[cut + 1:])
        key = ("control", table, ident)
    elif space == KEY_STAMP:
        r = Rd(rest)
        code = r.u8()
        if code not in NAME_BY_CODE:
            _bad("corrupt", "unknown object code")
        key = ("stamp", code, r.hash())
        if not r.done():
            _bad("corrupt", "stamp key has trailing bytes")
    elif space == KEY_GRANT:
        r = Rd(rest)
        key = ("grant", r.hash())
        if not r.done():
            _bad("corrupt", "grant key has trailing bytes")
    elif space == KEY_WINDOW:
        if len(rest) < 8 + 1 + HASH_LEN:
            _bad("corrupt", "window key is truncated")
        if rest[-(HASH_LEN + 1)] != 0:
            _bad("corrupt", "window key actor is not ended by NUL")
        actor_b = rest[8:-(HASH_LEN + 1)]
        key = ("window", rd_u64(rest[:8]), _utf8(actor_b), rest[-HASH_LEN:])
    else:
        _bad("corrupt", "unknown gate key space")
    try:
        again = encode_key(key)
    except Refused as exc:
        if exc.kind == "invalid":
            _bad("corrupt", "gate key is not canonical")
        raise
    if again != bytes(blob):
        _bad("corrupt", "gate key is not canonical")
    return key


# ---------------------------------------------------------------- blobs


def _statement(seq, prev, owner):
    """Minimal anchor statement: one Ed25519 owner, no other keys, no sigs.

    The same shape as tests/j1_state.rs `statement`. Chain rules and signatures
    are not checked in this module.
    """
    if prev is None:
        prev_v = ce.NULL
    else:
        prev_v = ce.Bytes(bytes(prev))
    fields = [
        ("seq", ce.Int(seq)),
        ("prev", prev_v),
        ("owner_keys", ce.List([ce.Bytes(bytes(owner))])),
        ("maintainer_keys", ce.List([])),
        ("release_keys", ce.List([])),
        ("automation_keys", ce.List([])),
        ("revoked", ce.List([])),
        ("release_floor", ce.Int(0)),
        ("withdrawn", ce.List([])),
        ("sigs", ce.List([])),
    ]
    return ce.ce_encode(ce.Map(fields))


def anchor_id(raw):
    return ce.sha256(DOM_ANCHOR_ID + raw)


def chain_statements(owners):
    """owners: iterable of ints 0..255. seq starts at 0 and prev chains."""
    out = []
    prev = None
    for i, owner in enumerate(owners):
        raw = _statement(i, prev, bytes([owner]) * HASH_LEN)
        out.append(raw)
        prev = anchor_id(raw)
    return out


def encode_anchor(owners):
    parts = chain_statements(owners)
    if not parts:
        _bad("invalid", "an anchor leaf holds at least one statement")
    for i, raw in enumerate(parts):
        if len(raw) > MAX_ANCHOR_LEN:
            _bad("invalid", "anchor statement length")
        if _statement_seq(raw) != i:
            _bad("invalid", "anchor leaf statements are in seq order from 0")
    out = bytearray([ANCHOR_TAG, BLOB_VERSION])
    out += anchor_id(parts[-1])
    out += ce.leb128(len(parts))
    for raw in parts:
        out += ce.leb128(len(raw))
        out += raw
    return bytes(out)


def _statement_seq(raw):
    try:
        val, pos = ce.ce_decode(raw)
    except (ce.CretulaError, ce.LimitError):
        _bad("corrupt", "anchor leaf statement is not canonical")
    if pos != len(raw) or ce.ce_encode(val) != raw:
        _bad("corrupt", "anchor leaf statement is not canonical")
    if not isinstance(val, ce.Map) or not val.entries or val.entries[0][0] != "seq":
        _bad("corrupt", "anchor leaf statement is not canonical")
    seq = val.entries[0][1]
    if not isinstance(seq, ce.Int) or seq.value < 0:
        _bad("corrupt", "anchor leaf statement is not canonical")
    return seq.value


def decode_anchor(blob):
    r = Rd(blob)
    if r.u8() != ANCHOR_TAG or r.u8() != BLOB_VERSION:
        _bad("corrupt", "gate blob tag")
    tail = r.hash()
    n = r.leb()
    if n == 0:
        _bad("corrupt", "anchor leaf is empty")
    parts = []
    for i in range(n):
        ln = r.leb()
        if ln > MAX_ANCHOR_LEN:
            _bad("corrupt", "anchor leaf statement is too long")
        raw = r.take(ln)
        if _statement_seq(raw) != i:
            _bad("corrupt", "anchor leaf statements are not in seq order from 0")
        parts.append(raw)
    if not r.done():
        _bad("corrupt", "anchor leaf has trailing bytes")
    if anchor_id(parts[-1]) != tail:
        _bad("corrupt", "anchor leaf tail is not the last anchor_id")
    again = bytearray([ANCHOR_TAG, BLOB_VERSION])
    again += tail
    again += ce.leb128(len(parts))
    for raw in parts:
        again += ce.leb128(len(raw))
        again += raw
    if bytes(again) != bytes(blob):
        _bad("corrupt", "anchor leaf is not canonical")
    return tail, parts


def _stamp_fault(verdict, event_ms, reason, carry):
    if event_ms < 1:
        return "stamp event_ms is at least 1"
    if verdict != (reason == ""):
        return "a stamp has a reason exactly when it does not count"
    if not verdict and not _reason_ok(reason):
        return "stamp reason is 1 to 32 bytes of ^[a-z]+(-[a-z]+)*$"
    if carry is not None and verdict:
        return "only a stamp that does not count carries"
    if carry is not None and carry[1] < event_ms:
        return "carry_ms is at least event_ms"
    return None


def encode_stamp(verdict, event_ms, reason, carry):
    """carry is None or (seal_id, carry_ms)."""
    fault = _stamp_fault(bool(verdict), int(event_ms), reason, carry)
    if fault:
        _bad("invalid", fault)
    out = bytearray([STAMP_TAG, BLOB_VERSION, 1 if verdict else 0])
    out += be_i64(event_ms)
    raw = reason.encode("utf-8")
    out += ce.leb128(len(raw))
    out += raw
    if carry is None:
        out.append(0)
    else:
        out.append(1)
        out += _hash32(carry[0], "seal")
        out += be_i64(carry[1])
    return bytes(out)


def stamp_counts(verdict, carry):
    return bool(verdict) or carry is not None


def decode_stamp(blob):
    r = Rd(blob)
    if r.u8() != STAMP_TAG:
        _bad("corrupt", "gate blob tag")
    if r.u8() != BLOB_VERSION:
        _bad("corrupt", "gate blob version")
    flag = r.u8()
    if flag == 0:
        verdict = False
    elif flag == 1:
        verdict = True
    else:
        _bad("corrupt", "stamp verdict")
    event_ms = r.i64()
    ln = r.leb()
    if ln > MAX_REASON:
        _bad("corrupt", "stamp reason is too long")
    reason = _utf8(r.take(ln))
    mark = r.u8()
    if mark == 0:
        carry = None
    elif mark == 1:
        carry = (r.hash(), r.i64())
    else:
        _bad("corrupt", "stamp carry flag")
    if not r.done():
        _bad("corrupt", "stamp has trailing bytes")
    if _stamp_fault(verdict, event_ms, reason, carry):
        _bad("corrupt", "stamp is not canonical")
    if encode_stamp(verdict, event_ms, reason, carry) != bytes(blob):
        _bad("corrupt", "stamp is not canonical")
    return verdict, event_ms, reason, carry


def stamp_may_replace(old, new):
    """old and new are (verdict, event_ms, reason, carry)."""
    if old == new:
        return True
    return (
        old[3] is None
        and new[3] is not None
        and new[0] == old[0]
        and new[1] == old[1]
        and new[2] == old[2]
    )


def carry_fits(code, has_carry):
    """A carry seal is stored only on a claim or a grant.

    The key has no claim kind, so "the claim is not purge" is not decided here.
    """
    if not has_carry:
        return True
    return code in (1, 2)


def encode_usage(insert, modify, delete, level, loss):
    if not 0 <= level <= 255:
        _bad("invalid", "grant usage level")
    for n in (insert, modify, delete, loss):
        if not 0 <= int(n) <= U64_MAX:
            _bad("invalid", "grant usage counter")
    out = bytearray([USAGE_TAG, BLOB_VERSION])
    for n in (insert, modify, delete):
        out += be_u64(n)
    out.append(level)
    out += be_u64(loss)
    return bytes(out)


def decode_usage(blob):
    r = Rd(blob)
    if r.u8() != USAGE_TAG:
        _bad("corrupt", "gate blob tag")
    if r.u8() != BLOB_VERSION:
        _bad("corrupt", "gate blob version")
    row = (r.u64(), r.u64(), r.u64(), r.u8(), r.u64())
    if not r.done():
        _bad("corrupt", "grant usage has trailing bytes")
    return row


def usage_may_replace(old, new):
    return all(n >= o for o, n in zip(old, new))


def saturating_add(left, right):
    """A usage counter saturates at u64::MAX."""
    return min(int(left) + int(right), U64_MAX)


def encode_window(score):
    if not 0 <= int(score) <= U64_MAX:
        _bad("invalid", "window score")
    return bytes([WINDOW_TAG, BLOB_VERSION]) + be_u64(score)


def decode_window(blob):
    r = Rd(blob)
    if r.u8() != WINDOW_TAG:
        _bad("corrupt", "gate blob tag")
    if r.u8() != BLOB_VERSION:
        _bad("corrupt", "gate blob version")
    score = r.u64()
    if not r.done():
        _bad("corrupt", "window event has trailing bytes")
    return score


def window_expired(event_ms, now_ms):
    """A step at now_ms must drop event_ms <= now_ms - 24h."""
    return int(event_ms) <= int(now_ms) - WINDOW_HORIZON_MS


# ---------------------------------------------------------------- void subject


def _name_grammar(text):
    if not text or len(text) > 32:
        return False
    if not ("a" <= text[0] <= "z"):
        return False
    return all(("a" <= c <= "z") or ("0" <= c <= "9") or c == "_" for c in text)


def void_subject(text):
    """Parse Key("void", text).

    Returns the object code, or None when the shape is legal but the name is
    not in the closed table (it voids nothing). A bad shape is invalid.
    """
    if text.count(":") != 1:
        _bad("invalid", "void subject")
    name, hexpart = text.split(":")
    if not _name_grammar(name) or len(hexpart) != 64 or any(c not in "0123456789abcdef" for c in hexpart):
        _bad("invalid", "void subject")
    return CODE_BY_NAME.get(name)
