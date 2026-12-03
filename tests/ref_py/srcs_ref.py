# -*- coding: utf-8 -*-
"""srcs_ref.py -- Independent reference for the five-key SRCS section and publish gate.

CE and state hashing reuse cretula_ref. This module does not read Rust outputs.

The SRCS payload is a five-key CE Map in fixed order: version, tree, state, git,
and policy. Only version Int 1 is accepted; as_of_ms, seen, and any extra keys
are rejected.

state_hash = SHA256("cretula/v1/state\\0" || db_root || LEB128(l)
|| l x (level u8 || root)), matching the seal state commitment (not CE).

Publish gate: pack building and pending signing messages share the same check.
Any open Held entry rejects first (pending), then missing formal ticket, then
state/state_hash mismatch against the ticket.
"""

from __future__ import annotations

import cretula_ref as V
from names import DOM_STATE

SRCS_MAX = 12 * 1024
SRCS_COUNT_MAX = 256
NEST_MAX = 64
VARINT_MAX_BYTES = 10

SRCS_KEYS = ("version", "tree", "state", "git", "policy")
ENTRANCES = ("build", "snapshot", "release")


class SrcsError(ValueError):
    """kind 是 limit、tampered、invalid、pending、unsupported 之一。limit 帶 limit_max。"""

    def __init__(self, kind, what, limit_max=None):
        self.kind = kind
        self.what = what
        self.limit_max = limit_max
        super().__init__("%s: %s" % (kind, what))


def state_bytes(db_root, level_roots):
    db = _exact_bytes(db_root, 32, "tampered", "source section")
    out = bytearray(db)
    pairs = _level_pairs(level_roots)
    out += V.leb128(len(pairs))
    for level, root in pairs:
        out.append(level)
        out += root
    return bytes(out)


def state_hash(db_root, level_roots):
    return V.sha256(DOM_STATE + state_bytes(db_root, level_roots))


def encode_srcs(tree, state, git, policy, header_root):
    """寫出規範 SRCS。包頭 root 對不上就拒，不改寫成對的。"""
    payload = _ce(_srcs_value(tree, state, git, policy))
    check_srcs(payload, header_root)
    return payload


def check_srcs(payload, header_root):
    """先卡 12 KiB 與每個清單／Map 的 256 項，再解碼、再對包頭。"""
    if not isinstance(payload, (bytes, bytearray)):
        raise SrcsError("tampered", "source section")
    payload = bytes(payload)
    if len(payload) > SRCS_MAX:
        raise SrcsError("limit", "source section", SRCS_MAX)
    walked = _walk(payload, 0)
    if walked == "over":
        raise SrcsError("limit", "source section", SRCS_COUNT_MAX)
    if walked == "stop":
        raise SrcsError("tampered", "source section")
    try:
        value, pos = V.ce_decode(payload)
    except (V.CretulaError, V.LimitError):
        raise SrcsError("tampered", "source section")
    if pos != len(payload):
        raise SrcsError("tampered", "source section")
    return _structure(value, header_root)


def gate(entry, held, has_ticket, ticket_state_ok, ticket_hash_ok):
    """三個入口同一關。回傳 'cleared' 或丟 SrcsError。"""
    if entry not in ENTRANCES:
        raise SrcsError("invalid", "entrance")
    if held > 0:
        raise SrcsError("pending", str(held))
    if not has_ticket:
        raise SrcsError("invalid", "no ticket")
    if not ticket_state_ok:
        raise SrcsError("tampered", "ticket state")
    if not ticket_hash_ok:
        raise SrcsError("tampered", "ticket state hash")
    return "cleared"


def _structure(value, header_root):
    if not isinstance(value, V.Map):
        raise SrcsError("tampered", "source section")
    pairs = value.entries
    if len(pairs) != 5:
        raise SrcsError("tampered", "source section")
    for (key, _), name in zip(pairs, SRCS_KEYS):
        if key != name:
            raise SrcsError("tampered", "source section")
    version = pairs[0][1]
    if not isinstance(version, V.Int):
        raise SrcsError("tampered", "source section")
    if version.value != 1:
        # A version this reference does not read is unsupported, not a bad section.
        raise SrcsError("unsupported", "source version")
    state = _parse_state(pairs[2][1])
    tree = _parse_tree(pairs[1][1])
    git = _ce_git(pairs[3][1])
    policy = _ce_hash(pairs[4][1])
    _bind(tree, state, header_root)
    return {
        "version": 1,
        "tree": [tree[0]] if tree[0] == "db" else ["level", tree[1]],
        "state": state,
        "git": git,
        "policy": policy,
        "state_hash": state_hash(state["db_root"], state["level_roots"]),
    }


def _bind(tree, state, header_root):
    root = _exact_bytes(header_root, 32, "tampered", "header root")
    if tree[0] == "db":
        if state["db_root"] != root:
            raise SrcsError("tampered", "header root")
        return
    level = tree[1]
    for number, digest in state["level_roots"]:
        if number == level:
            if digest != root:
                raise SrcsError("tampered", "header root")
            return
    raise SrcsError("tampered", "header root")


def _parse_tree(value):
    if not isinstance(value, V.List):
        raise SrcsError("tampered", "source section")
    items = value.items
    if len(items) == 1 and isinstance(items[0], V.Str) and items[0].text == "db":
        return ("db",)
    if (
        len(items) == 2
        and isinstance(items[0], V.Str)
        and items[0].text == "level"
        and isinstance(items[1], V.Int)
        and 0 <= items[1].value <= 255
    ):
        return ("level", items[1].value)
    raise SrcsError("tampered", "source section")


def _parse_state(value):
    if not isinstance(value, V.Map):
        raise SrcsError("tampered", "source section")
    pairs = value.entries
    if len(pairs) != 2 or pairs[0][0] != "db_root" or pairs[1][0] != "level_roots":
        raise SrcsError("tampered", "source section")
    if not isinstance(pairs[0][1], V.Bytes) or len(pairs[0][1].data) != 32:
        raise SrcsError("tampered", "source section")
    if not isinstance(pairs[1][1], V.List):
        raise SrcsError("tampered", "source section")
    levels = []
    previous = -1
    for item in pairs[1][1].items:
        if not isinstance(item, V.List) or len(item.items) != 2:
            raise SrcsError("tampered", "source section")
        number, digest = item.items
        if not isinstance(number, V.Int) or not isinstance(digest, V.Bytes):
            raise SrcsError("tampered", "source section")
        if not 0 <= number.value <= 255 or number.value <= previous or len(digest.data) != 32:
            raise SrcsError("tampered", "source section")
        previous = number.value
        levels.append((number.value, bytes(digest.data)))
    return {"db_root": bytes(pairs[0][1].data), "level_roots": tuple(levels)}


def _srcs_value(tree, state, git, policy):
    return V.Map([
        ("version", V.Int(1)),
        ("tree", _tree_value(tree)),
        ("state", _state_value(state)),
        ("git", V.Bytes(_oid(git))),
        ("policy", V.Bytes(_exact_bytes(policy, 32, "tampered", "source section"))),
    ])


def _tree_value(tree):
    if tree == ("db",) or tree == ["db"]:
        return V.List([V.Str("db")])
    if (
        isinstance(tree, (tuple, list))
        and len(tree) == 2
        and tree[0] == "level"
        and isinstance(tree[1], int)
        and not isinstance(tree[1], bool)
        and 0 <= tree[1] <= 255
    ):
        return V.List([V.Str("level"), V.Int(tree[1])])
    raise SrcsError("tampered", "source section")


def _state_value(state):
    if not isinstance(state, dict) or "db_root" not in state or "level_roots" not in state:
        raise SrcsError("tampered", "source section")
    db = _exact_bytes(state["db_root"], 32, "tampered", "source section")
    pairs = _level_pairs(state["level_roots"])
    return V.Map([
        ("db_root", V.Bytes(db)),
        ("level_roots", V.List([V.List([V.Int(level), V.Bytes(root)]) for level, root in pairs])),
    ])


def _level_pairs(level_roots):
    if isinstance(level_roots, (str, bytes, bytearray)) or not isinstance(level_roots, (list, tuple)):
        raise SrcsError("tampered", "source section")
    if len(level_roots) > SRCS_COUNT_MAX:
        raise SrcsError("limit", "source section", SRCS_COUNT_MAX)
    previous = -1
    out = []
    for item in level_roots:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise SrcsError("tampered", "source section")
        level, root = item
        if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 255 or level <= previous:
            raise SrcsError("tampered", "source section")
        previous = level
        out.append((level, _exact_bytes(root, 32, "tampered", "source section")))
    return tuple(out)


def _ce_git(value):
    if not isinstance(value, V.Bytes) or len(value.data) not in (20, 32):
        raise SrcsError("tampered", "source section")
    return bytes(value.data)


def _ce_hash(value):
    if not isinstance(value, V.Bytes) or len(value.data) != 32:
        raise SrcsError("tampered", "source section")
    return bytes(value.data)


def _oid(value):
    if not isinstance(value, (bytes, bytearray)) or len(value) not in (20, 32):
        raise SrcsError("tampered", "source section")
    return bytes(value)


def _exact_bytes(value, size, kind, what):
    if not isinstance(value, (bytes, bytearray)) or len(value) != size:
        raise SrcsError(kind, what)
    return bytes(value)


def _ce(value):
    try:
        return V.ce_encode(value)
    except V.LimitError:
        raise SrcsError("limit", "source section", SRCS_MAX)
    except V.CretulaError:
        raise SrcsError("tampered", "source section")


def _walk(buf, depth):
    """回傳消費位元組數、'over'（計數超過 256）或 'stop'（其餘失敗）。"""
    if not buf:
        return "stop"
    tag = buf[0]
    if tag <= 0x02:
        return 1
    if tag == 0x03:
        used = _skip_varint(buf[1:])
        return "stop" if used is None else 1 + used
    if tag in (0x04, 0x05, 0x06, 0x09):
        used = _skip_prefixed(buf[1:])
        return "stop" if used is None else 1 + used
    if tag in (0x07, 0x08):
        return _walk_container(buf[1:], tag, depth)
    return "stop"


def _walk_container(rest, tag, depth):
    if depth >= NEST_MAX:
        return "stop"
    parsed = _read_u64(rest)
    if parsed is None:
        return "stop"
    count, offset = parsed
    if count > SRCS_COUNT_MAX:
        return "over"
    for _ in range(count):
        if offset > len(rest):
            return "stop"
        if tag == 0x08:
            used = _skip_prefixed(rest[offset:])
            if used is None:
                return "stop"
            offset += used
        if offset > len(rest):
            return "stop"
        inner = _walk(rest[offset:], depth + 1)
        if not isinstance(inner, int):
            return inner
        offset += inner
    return offset + 1


def _skip_varint(buf):
    parsed = _read_u64(buf)
    if parsed is None:
        return None
    return parsed[1]


def _skip_prefixed(buf):
    parsed = _read_u64(buf)
    if parsed is None:
        return None
    length, used = parsed
    if length > len(buf) - used:
        return None
    return used + length


def _read_u64(buf):
    """無號 LEB128，最多 10 位元組，只收最短編碼（與 Rust varint::decode_u64 同）。"""
    value = 0
    shift = 0
    for index in range(VARINT_MAX_BYTES):
        if index >= len(buf):
            return None
        byte = buf[index]
        if index == VARINT_MAX_BYTES - 1:
            if byte != 1:
                return None
            return value | (1 << 63), VARINT_MAX_BYTES
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            if byte == 0 and index > 0:
                return None
            return value, index + 1
        shift += 7
    return None
