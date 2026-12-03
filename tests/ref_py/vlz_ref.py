# -*- coding: utf-8 -*-
"""VLZ1 block compression and decompression reference.

Standard library. Python 3.9 or newer.
"""

from __future__ import annotations

import names

ADDR_MAX = (1 << 64) - 1
MAX_POS = (1 << 32) - 2
HASH_MUL = 0x9E3779B1

WHAT = {
    "BadMagic": "VLZ magic is not " + names.VLZ_MAGIC.decode("ascii"),
    "Truncated": "truncated VLZ block",
    "BadLength": "VLZ length is inconsistent",
    "BadOffset": "VLZ offset is out of range",
    "OutputLimit": "VLZ output would exceed the limit",
    "Trailing": "trailing bytes after VLZ block",
}


class VlzError(Exception):
    def __init__(self, code: str):
        super().__init__(WHAT[code])
        self.code = code
        self.what = WHAT[code]


def _bad(code: str) -> None:
    raise VlzError(code)


def _read_ext(data: bytes, pos: int, start: int, limit: int) -> tuple[int, int]:
    if start > limit:
        _bad("BadLength")
    total = start
    while True:
        if pos >= len(data):
            _bad("Truncated")
        byte = data[pos]
        pos += 1
        nxt = total + byte
        if nxt > ADDR_MAX or nxt > limit:
            _bad("BadLength")
        total = nxt
        if byte != 255:
            return total, pos


def _copy_match(out: bytearray, offset: int, length: int) -> None:
    src = len(out) - offset
    left = length
    while left > 0:
        n = min(len(out) - src, left)
        out.extend(out[src : src + n])
        left -= n


def decompress(data: bytes, max_output: int) -> bytes:
    """Decompress one VLZ1 block. ``max_output`` is compared as a u64."""
    if len(data) < 4:
        _bad("Truncated")
    if data[:4] != names.VLZ_MAGIC:
        _bad("BadMagic")
    if len(data) < 12:
        _bad("Truncated")
    raw = int.from_bytes(data[4:12], "little")
    if raw > max_output:
        _bad("OutputLimit")
    if raw == 0:
        if len(data) != 12:
            _bad("Trailing")
        return b""
    out = bytearray()
    pos = 12
    while len(out) < raw:
        if pos >= len(data):
            _bad("Truncated")
        token = data[pos]
        pos += 1
        lit_n = token >> 4
        mat_n = token & 0x0F
        room = raw - len(out)
        if lit_n == 15:
            lit_len, pos = _read_ext(data, pos, 15, room)
        else:
            lit_len = lit_n
        if lit_len > room:
            _bad("BadLength")
        lit_end = pos + lit_len
        if lit_end > ADDR_MAX:
            _bad("BadLength")
        if lit_end > len(data):
            _bad("Truncated")
        out.extend(data[pos:lit_end])
        pos = lit_end
        if len(out) == raw:
            if mat_n != 0:
                _bad("BadLength")
            break
        room = raw - len(out)
        if room < 4:
            _bad("BadLength")
        if pos + 2 > len(data):
            _bad("Truncated")
        offset = int.from_bytes(data[pos : pos + 2], "little")
        pos += 2
        if offset == 0 or offset > len(out):
            _bad("BadOffset")
        if mat_n == 15:
            add, pos = _read_ext(data, pos, 15, room - 4)
        else:
            add = mat_n
        mlen = 4 + add
        if mlen > room:
            _bad("BadLength")
        _copy_match(out, offset, mlen)
    if pos != len(data):
        _bad("Trailing")
    if len(out) != raw:
        _bad("BadLength")
    return bytes(out)


def _push_extra(out: bytearray, extra: int) -> None:
    while extra >= 255:
        out.append(255)
        extra -= 255
    out.append(extra)


def _push_sequence(out: bytearray, literals: bytes, match: tuple[int, int] | None) -> None:
    lit_len = len(literals)
    if match is None:
        mat_n = 0
        mat_extra = None
        offset = None
    else:
        offset, mlen = match
        add = mlen - 4
        if add < 15:
            mat_n = add
            mat_extra = None
        else:
            mat_n = 15
            mat_extra = add - 15
    if lit_len < 15:
        lit_n = lit_len
        lit_extra = None
    else:
        lit_n = 15
        lit_extra = lit_len - 15
    out.append((lit_n << 4) | mat_n)
    if lit_extra is not None:
        _push_extra(out, lit_extra)
    out.extend(literals)
    if offset is None:
        return
    out.extend(int(offset).to_bytes(2, "little"))
    if mat_extra is not None:
        _push_extra(out, mat_extra)


def _table_bits(length: int) -> int:
    if length < 4096:
        return 12
    if length < 65536:
        return 14
    return 16


def _load4(data: bytes, i: int) -> int:
    return (
        data[i]
        | (data[i + 1] << 8)
        | (data[i + 2] << 16)
        | (data[i + 3] << 24)
    )


def _hash4(data: bytes, i: int, bits: int) -> int:
    mixed = (_load4(data, i) * HASH_MUL) & 0xFFFFFFFF
    return mixed >> (32 - bits)


def _extend_match(data: bytes, cand: int, pos: int) -> int:
    limit = len(data) - pos
    n = 4
    while n < limit and data[cand + n] == data[pos + n]:
        n += 1
    return n


def _best_match(data: bytes, pos: int, chain: tuple[int, int]) -> tuple[int, int] | None:
    best_len = 0
    best_off = 0
    for stored in chain:
        if stored == 0:
            break
        cand = stored - 1
        if cand >= pos:
            continue
        offset = pos - cand
        if offset > 65535:
            break
        if _load4(data, cand) == _load4(data, pos):
            mlen = _extend_match(data, cand, pos)
            if mlen > best_len:
                best_len = mlen
                best_off = offset
    if best_len >= 4:
        return best_off, best_len
    return None


def _insert(slot: list[int], pos: int) -> tuple[int, int]:
    old = (slot[0], slot[1])
    slot[1] = slot[0]
    slot[0] = pos + 1
    return old


def _encode_matches(data: bytes, out: bytearray) -> None:
    bits = _table_bits(len(data))
    table = [[0, 0] for _ in range(1 << bits)]
    last = len(data) - 4
    anchor = 0
    pos = 0
    misses = 0
    while pos <= last:
        if pos > MAX_POS:
            break
        old = _insert(table[_hash4(data, pos, bits)], pos)
        found = _best_match(data, pos, old)
        if found is not None:
            offset, mlen = found
            _push_sequence(out, data[anchor:pos], (offset, mlen))
            end = pos + mlen
            if end <= last:
                p = pos + 1
                limit = min(end, (1 << 32) - 1)
                while p < limit:
                    _insert(table[_hash4(data, p, bits)], p)
                    p += 1
            pos = end
            anchor = end
            misses = 0
            continue
        if misses < ADDR_MAX:
            misses += 1
        step = misses >> 6
        if step == 0:
            step = 1
        nxt = pos + step
        if nxt <= pos:
            break
        pos = nxt
    if anchor < len(data):
        _push_sequence(out, data[anchor:], None)


def compress(data: bytes) -> bytes:
    """Canonical VLZ1 block for ``data``. The same input always returns the same bytes."""
    out = bytearray(names.VLZ_MAGIC)
    out.extend(len(data).to_bytes(8, "little"))
    if len(data) < 4:
        if data:
            _push_sequence(out, data, None)
        return bytes(out)
    _encode_matches(data, out)
    return bytes(out)
