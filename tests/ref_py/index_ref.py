"""Independent index codec from spec section 9.2, 9.3, 9.4 and 9.6 only.

Byte layouts, check order, and the fixed ``what`` strings follow that text.
VLZ is not in the chapter (it points at ``src/vlz.rs``), so text frames are
stored with flag 0. ``consistent`` failures of the 0x00 / 0xFF rules use
``dict key``, the ``what`` the same paragraph gives for the other tail failures.
"""

from __future__ import annotations

import hashlib

import names


MAX_SEGMENT_ROWS = 1 << 24
DICT_INLINE_MAX = 512
MAX_DICT_KEY = 1024
BLOCK_ROWS = 1024
BLOCK_RAW_BYTES = 4 * 1024 * 1024
MAX_ID_LEN = 1024
MAX_TEXT_BYTES = 16 * 1024 * 1024
RESTART = 16

COOKIE_ARRAY = 12346
COOKIE_RUN = 12347


class SpecError(Exception):
    def __init__(self, kind: str, what: str):
        super().__init__(kind + ": " + what)
        self.kind = kind
        self.what = what


def _corrupt(what: str) -> SpecError:
    return SpecError("Corrupt", what)


def _invalid(what: str) -> SpecError:
    return SpecError("Invalid", what)


def _limit(what: str) -> SpecError:
    return SpecError("Limit", what)


def _u16(n: int) -> bytes:
    return int(n).to_bytes(2, "little")


def _u32(n: int) -> bytes:
    return int(n).to_bytes(4, "little")


def _i64_le(n: int) -> bytes:
    return int(n).to_bytes(8, "little", signed=True)


def _read_u16(buf: bytes, pos: int, what: str = "roaring truncated") -> tuple[int, int]:
    if pos + 2 > len(buf):
        raise _corrupt(what)
    return int.from_bytes(buf[pos:pos + 2], "little"), pos + 2


def _read_u32(buf: bytes, pos: int, what: str = "roaring truncated") -> tuple[int, int]:
    if pos + 4 > len(buf):
        raise _corrupt(what)
    return int.from_bytes(buf[pos:pos + 4], "little"), pos + 4


def _merge(runs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not runs:
        return []
    ordered = sorted(runs)
    out = [ordered[0]]
    for start, end in ordered[1:]:
        ps, pe = out[-1]
        if start <= pe + 1:
            out[-1] = (ps, max(pe, end))
        else:
            out.append((start, end))
    return out


def _runs_from_sorted_unique(values: list[int]) -> list[tuple[int, int]]:
    if not values:
        return []
    start = prev = values[0]
    runs: list[tuple[int, int]] = []
    for value in values[1:]:
        if value == prev + 1:
            prev = value
        else:
            runs.append((start, prev))
            start = prev = value
    runs.append((start, prev))
    return runs


class Bitmap:
    def __init__(self, runs: list[tuple[int, int]] | None = None):
        clean = [(s, e) for s, e in (runs or []) if e >= s]
        self.runs = _merge(clean)

    @staticmethod
    def new() -> "Bitmap":
        return Bitmap([])

    def cardinality(self) -> int:
        return sum(end - start + 1 for start, end in self.runs)

    def contains(self, value: int) -> bool:
        lo, hi = 0, len(self.runs)
        while lo < hi:
            mid = (lo + hi) // 2
            start, end = self.runs[mid]
            if value < start:
                hi = mid
            elif value > end:
                lo = mid + 1
            else:
                return True
        return False

    def select(self, rank: int):
        if rank < 0:
            return None
        left = rank
        for start, end in self.runs:
            width = end - start + 1
            if left < width:
                return start + left
            left -= width
        return None

    def iter_from(self, start: int):
        for run_start, run_end in self.runs:
            if run_end < start:
                continue
            value = run_start if run_start >= start else start
            while value <= run_end:
                yield value
                value += 1

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Bitmap) and self.runs == other.runs

    def __repr__(self) -> str:
        return "Bitmap(" + repr(self.runs) + ")"

    def and_bm(self, other: "Bitmap") -> "Bitmap":
        out: list[tuple[int, int]] = []
        i = j = 0
        a, b = self.runs, other.runs
        while i < len(a) and j < len(b):
            start = a[i][0] if a[i][0] > b[j][0] else b[j][0]
            end = a[i][1] if a[i][1] < b[j][1] else b[j][1]
            if start <= end:
                out.append((start, end))
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return Bitmap(out)

    def or_bm(self, other: "Bitmap") -> "Bitmap":
        return Bitmap(self.runs + other.runs)

    def andnot(self, other: "Bitmap") -> "Bitmap":
        out: list[tuple[int, int]] = []
        j = 0
        b = other.runs
        for start, end in self.runs:
            cur = start
            while j < len(b) and b[j][1] < cur:
                j += 1
            k = j
            while k < len(b) and b[k][0] <= end:
                bs, be = b[k]
                if bs > cur:
                    right = end if end < bs - 1 else bs - 1
                    out.append((cur, right))
                nxt = be + 1
                if nxt > cur:
                    cur = nxt
                if cur > end:
                    break
                k += 1
            if cur <= end:
                out.append((cur, end))
        return Bitmap(out)

    def containers(self) -> list[dict]:
        info = []
        for key, local in _containers_of(self.runs):
            kind, _payload = _encode_container(local)
            card = sum(e - s + 1 for s, e in local)
            info.append({"key": key, "kind": kind, "card": card})
        return info

    def kind_of(self, key: int):
        for item in self.containers():
            if item["key"] == key:
                return item["kind"]
        return None

    def encode(self) -> bytes:
        encoded = []
        any_run = False
        for key, local in _containers_of(self.runs):
            kind, payload = _encode_container(local)
            card = sum(e - s + 1 for s, e in local)
            encoded.append((key, card, kind, payload))
            if kind == "run":
                any_run = True
        n = len(encoded)
        if n == 0:
            return _u32(COOKIE_ARRAY) + _u32(0)
        parts: list[bytes] = []
        if any_run:
            parts.append(_u32(COOKIE_RUN | ((n - 1) << 16)))
            flags = bytearray((n + 7) // 8)
            for i, (_key, _card, kind, _payload) in enumerate(encoded):
                if kind == "run":
                    flags[i // 8] |= 1 << (i % 8)
            parts.append(bytes(flags))
        else:
            parts.append(_u32(COOKIE_ARRAY))
            parts.append(_u32(n))
        for key, card, _kind, _payload in encoded:
            parts.append(_u16(key))
            parts.append(_u16(card - 1))
        body = b"".join(parts)
        need_off = (not any_run and n > 0) or (any_run and n >= 4)
        payloads = [payload for _key, _card, _kind, payload in encoded]
        if need_off:
            off = len(body) + 4 * n
            offsets = []
            for payload in payloads:
                offsets.append(off)
                off += len(payload)
            body += b"".join(_u32(item) for item in offsets)
        return body + b"".join(payloads)

    @staticmethod
    def decode(buf: bytes) -> "Bitmap":
        if len(buf) < 4:
            raise _corrupt("roaring truncated")
        cookie = int.from_bytes(buf[0:4], "little")
        pos = 4
        run_format = False
        if cookie == COOKIE_ARRAY:
            if pos + 4 > len(buf):
                raise _corrupt("roaring truncated")
            n = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
            if n > 65536:
                raise _corrupt("roaring container count")
        elif (cookie & 0xFFFF) == COOKIE_RUN:
            run_format = True
            n = (cookie >> 16) + 1
            flag_len = (n + 7) // 8
            if pos + flag_len > len(buf):
                raise _corrupt("roaring truncated")
            flags = buf[pos:pos + flag_len]
            pos += flag_len
            used = n % 8
            if used and (flags[-1] >> used) != 0:
                raise _corrupt("roaring run flags")
        else:
            raise _corrupt("roaring cookie")
        if n == 0:
            if pos != len(buf):
                raise _corrupt("roaring trailing")
            return Bitmap([])
        keys = []
        cards = []
        prev_key = None
        for _i in range(n):
            if pos + 4 > len(buf):
                raise _corrupt("roaring truncated")
            key = int.from_bytes(buf[pos:pos + 2], "little")
            card_m1 = int.from_bytes(buf[pos + 2:pos + 4], "little")
            pos += 4
            if prev_key is not None and key <= prev_key:
                raise _corrupt("roaring key order")
            prev_key = key
            keys.append(key)
            cards.append(card_m1 + 1)
        need_off = (not run_format) or n >= 4
        offsets = None
        if need_off:
            if pos + 4 * n > len(buf):
                raise _corrupt("roaring truncated")
            offsets = []
            for _i in range(n):
                offsets.append(int.from_bytes(buf[pos:pos + 4], "little"))
                pos += 4
        global_runs: list[tuple[int, int]] = []
        for i in range(n):
            if offsets is not None and pos != offsets[i]:
                raise _corrupt("roaring offset")
            is_run = run_format and ((flags[i // 8] >> (i % 8)) & 1) != 0
            if is_run:
                local, pos = _decode_run(buf, pos, cards[i])
            elif cards[i] <= 4096:
                local, pos = _decode_array(buf, pos, cards[i])
            else:
                local, pos = _decode_bitmap(buf, pos, cards[i])
            base = keys[i] << 16
            for start, end in local:
                global_runs.append((base + start, base + end))
        if pos != len(buf):
            raise _corrupt("roaring trailing")
        return Bitmap(global_runs)

    @staticmethod
    def from_values(values) -> "Bitmap":
        return Bitmap(_runs_from_sorted_unique(sorted(set(int(v) for v in values))))

    @staticmethod
    def try_from_sorted(values) -> "Bitmap":
        prev = None
        for value in values:
            value = int(value)
            if prev is not None and value <= prev:
                raise _invalid("bitmap values are not strictly sorted")
            prev = value
        return Bitmap.from_values(values)

    @staticmethod
    def from_range(start: int, end: int) -> "Bitmap":
        if start > end:
            raise _invalid("range start is after its end")
        if start == end:
            return Bitmap([])
        return Bitmap([(start, end - 1)])

    @staticmethod
    def try_from_rows(rows) -> "Bitmap":
        vals = []
        for row in rows:
            row = int(row)
            if row >= MAX_SEGMENT_ROWS:
                raise _limit("segment rows")
            vals.append(row)
        return Bitmap.from_values(vals)


def live_rows(count: int, dead: Bitmap) -> Bitmap:
    if count > MAX_SEGMENT_ROWS:
        raise _limit("segment rows")
    if dead.runs and dead.runs[-1][1] >= count:
        raise _corrupt("dead row")
    if count == 0:
        return Bitmap([])
    return Bitmap([(0, count - 1)]).andnot(dead)


def _containers_of(runs: list[tuple[int, int]]) -> list[tuple[int, list[tuple[int, int]]]]:
    buckets: dict[int, list[tuple[int, int]]] = {}
    for start, end in runs:
        value = start
        while value <= end:
            key = value >> 16
            cend = end if end <= ((key << 16) + 65535) else (key << 16) + 65535
            buckets.setdefault(key, []).append((value & 65535, cend & 65535))
            if cend == end:
                break
            value = cend + 1
    out = []
    for key in sorted(buckets):
        out.append((key, _merge(buckets[key])))
    return out


def _encode_container(local: list[tuple[int, int]]) -> tuple[str, bytes]:
    card = sum(end - start + 1 for start, end in local)
    nruns = len(local)
    run_len = 2 + 4 * nruns
    if card <= 4096:
        kind = "run" if run_len < 2 * card else "array"
    else:
        kind = "run" if run_len < 8192 else "bitmap"
    if kind == "array":
        raw = bytearray()
        for start, end in local:
            for value in range(start, end + 1):
                raw += _u16(value)
        return kind, bytes(raw)
    if kind == "bitmap":
        raw = bytearray(8192)
        for start, end in local:
            for value in range(start, end + 1):
                raw[value // 8] |= 1 << (value % 8)
        return kind, bytes(raw)
    raw = bytearray(_u16(nruns))
    for start, end in local:
        raw += _u16(start)
        raw += _u16(end - start)
    return kind, bytes(raw)


def _decode_array(buf: bytes, pos: int, card: int) -> tuple[list[tuple[int, int]], int]:
    need = card * 2
    if pos + need > len(buf):
        raise _corrupt("roaring truncated")
    values = []
    prev = None
    for _i in range(card):
        value = int.from_bytes(buf[pos:pos + 2], "little")
        pos += 2
        if prev is not None and value <= prev:
            raise _corrupt("roaring array order")
        prev = value
        values.append(value)
    return _runs_from_sorted_unique(values), pos


def _decode_bitmap(buf: bytes, pos: int, card: int) -> tuple[list[tuple[int, int]], int]:
    if pos + 8192 > len(buf):
        raise _corrupt("roaring truncated")
    raw = buf[pos:pos + 8192]
    pos += 8192
    if bin(int.from_bytes(raw, "little")).count("1") != card:
        raise _corrupt("roaring bitmap cardinality")
    runs: list[tuple[int, int]] = []
    start = None
    prev = None
    for index, byte in enumerate(raw):
        if byte == 0:
            if start is not None:
                runs.append((start, prev))
                start = None
            continue
        for bit in range(8):
            if byte & (1 << bit):
                value = index * 8 + bit
                if start is None:
                    start = prev = value
                elif value == prev + 1:
                    prev = value
                else:
                    runs.append((start, prev))
                    start = prev = value
    if start is not None:
        runs.append((start, prev))
    return runs, pos


def _decode_run(buf: bytes, pos: int, card: int) -> tuple[list[tuple[int, int]], int]:
    if pos + 2 > len(buf):
        raise _corrupt("roaring truncated")
    nruns = int.from_bytes(buf[pos:pos + 2], "little")
    pos += 2
    if nruns == 0:
        raise _corrupt("roaring run count")
    runs: list[tuple[int, int]] = []
    prev_end = None
    total = 0
    for _i in range(nruns):
        if pos + 4 > len(buf):
            raise _corrupt("roaring truncated")
        start = int.from_bytes(buf[pos:pos + 2], "little")
        length_m1 = int.from_bytes(buf[pos + 2:pos + 4], "little")
        pos += 4
        if start + length_m1 > 65535:
            raise _corrupt("roaring run length")
        if prev_end is not None and start <= prev_end:
            raise _corrupt("roaring run overlap")
        end = start + length_m1
        total += length_m1 + 1
        prev_end = end
        runs.append((start, end))
    if total != card:
        raise _corrupt("roaring cardinality")
    return runs, pos


def order_i64(n: int) -> bytes:
    raw = int.from_bytes(int(n).to_bytes(8, "big", signed=True), "big") ^ (1 << 63)
    return raw.to_bytes(8, "big")


def unorder_i64(buf: bytes):
    if len(buf) != 8:
        return None
    raw = int.from_bytes(buf, "big") ^ (1 << 63)
    if raw >= (1 << 63):
        raw -= 1 << 64
    return raw


class TypeTag:
    Str = 1
    Ref = 2
    Int = 3
    Bool = 4
    Date = 5

    @staticmethod
    def from_u8(value: int):
        if 1 <= value <= 5:
            return value
        return None


class FacetValue:
    def __init__(self, tag: int, data):
        self.tag = tag
        self.data = data

    @staticmethod
    def Str(text: str) -> "FacetValue":
        return FacetValue(TypeTag.Str, text)

    @staticmethod
    def Ref(text: str) -> "FacetValue":
        return FacetValue(TypeTag.Ref, text)

    @staticmethod
    def Int(n: int) -> "FacetValue":
        return FacetValue(TypeTag.Int, int(n))

    @staticmethod
    def Bool(flag: bool) -> "FacetValue":
        return FacetValue(TypeTag.Bool, bool(flag))

    @staticmethod
    def Date(n: int) -> "FacetValue":
        return FacetValue(TypeTag.Date, int(n))

    def canonical(self) -> tuple[int, bytes]:
        if self.tag in (TypeTag.Str, TypeTag.Ref):
            return self.tag, self.data.encode("utf-8")
        if self.tag in (TypeTag.Int, TypeTag.Date):
            return self.tag, order_i64(self.data)
        if self.data:
            return self.tag, b"\x01"
        return self.tag, b"\x00"


def _name_bytes(name: str, what: str) -> bytes:
    raw = name.encode("utf-8")
    if len(raw) == 0 or b"\x00" in raw:
        raise _invalid(what)
    return raw


def encode_key(table: str, segment: int, facet: str, tag: int, canonical: bytes) -> bytes:
    table_b = _name_bytes(table, "table name")
    facet_b = _name_bytes(facet, "facet name")
    if len(canonical) <= DICT_INLINE_MAX:
        tail = b"\x00" + canonical
    else:
        tail = b"\xff" + hashlib.sha256(canonical).digest()
    key = table_b + b"\x00" + int(segment).to_bytes(4, "big") + facet_b + b"\x00" + bytes([tag]) + tail
    if len(key) > MAX_DICT_KEY:
        raise _limit("dict key")
    return key


class DecodedKey:
    def __init__(self, table: str, segment: int, facet: str, tag: int, tail: bytes):
        self.table = table
        self.segment = segment
        self.facet = facet
        self.tag = tag
        self.tail = tail


def decode_key(buf: bytes) -> DecodedKey:
    nul = buf.find(0)
    if nul < 0:
        raise _corrupt("dict key")
    if nul == 0:
        raise _corrupt("dict key")
    table_b = buf[:nul]
    rest = buf[nul + 1:]
    if len(rest) <= 4:
        raise _corrupt("dict key")
    try:
        table = table_b.decode("utf-8")
    except UnicodeDecodeError:
        raise _corrupt("dict key")
    segment = int.from_bytes(rest[:4], "big")
    after = rest[4:]
    nul2 = after.find(0)
    if nul2 < 0:
        raise _corrupt("dict key")
    if nul2 == 0:
        raise _corrupt("dict key")
    facet_b = after[:nul2]
    tagged = after[nul2 + 1:]
    if not tagged:
        raise _corrupt("dict key")
    try:
        facet = facet_b.decode("utf-8")
    except UnicodeDecodeError:
        raise _corrupt("dict key")
    tag = tagged[0]
    tail = tagged[1:]
    if not 1 <= tag <= 5:
        raise _corrupt("dict tag")
    return DecodedKey(table, segment, facet, tag, tail)


class Posting:
    def __init__(self, bitmap: Bitmap, value):
        self.bitmap = bitmap
        self.value = value


def encode_posting(bitmap: Bitmap, canonical: bytes) -> bytes:
    flags = 1 if len(canonical) > DICT_INLINE_MAX else 0
    out = b"DP\x01" + bytes([flags]) + bitmap.cardinality().to_bytes(8, "little")
    if flags == 1:
        out += len(canonical).to_bytes(4, "little") + canonical
    return out + bitmap.encode()


def decode_posting(buf: bytes) -> Posting:
    if len(buf) < 12:
        raise _corrupt("dict value")
    if buf[:3] != b"DP\x01":
        raise _corrupt("dict value")
    flags = buf[3]
    if flags > 1:
        raise _corrupt("dict value")
    card = int.from_bytes(buf[4:12], "little")
    pos = 12
    value = None
    if flags == 1:
        if pos + 4 > len(buf):
            raise _corrupt("dict value")
        vlen = int.from_bytes(buf[pos:pos + 4], "little")
        pos += 4
        if pos + vlen > len(buf):
            raise _corrupt("dict value")
        if vlen <= DICT_INLINE_MAX:
            raise _corrupt("dict value")
        value = buf[pos:pos + vlen]
        pos += vlen
    bitmap = Bitmap.decode(buf[pos:])
    if bitmap.cardinality() != card:
        raise _corrupt("dict cardinality")
    return Posting(bitmap, value)


def consistent(tail: bytes, post: Posting) -> None:
    if len(tail) == 0:
        raise _corrupt("dict key")
    form = tail[0]
    rest = tail[1:]
    if form == 0x00:
        if post.value is not None or len(rest) > DICT_INLINE_MAX:
            raise _corrupt("dict key")
        return
    if form == 0xFF:
        if post.value is None or len(post.value) <= DICT_INLINE_MAX or len(rest) != 32:
            raise _corrupt("dict key")
        if rest != hashlib.sha256(post.value).digest():
            raise _corrupt("dict key")
        return
    raise _corrupt("dict key")


def prefix_end(prefix: bytes):
    if not prefix:
        return None
    index = len(prefix) - 1
    while index >= 0 and prefix[index] == 0xFF:
        index -= 1
    if index < 0:
        return None
    return prefix[:index] + bytes([prefix[index] + 1])


class PrefixHit:
    def __init__(self, by_value, union: Bitmap, overflow_scan: bool):
        self.by_value = by_value
        self.union = union
        self.overflow_scan = overflow_scan


class Dict:
    def __init__(self):
        self.items: dict[tuple[str, int, bytes], Bitmap] = {}

    def __len__(self) -> int:
        return len(self.items)

    def len(self) -> int:
        return len(self.items)

    def add(self, facet: str, value: FacetValue, rows) -> None:
        _name_bytes(facet, "facet name")
        for row in rows:
            if int(row) >= MAX_SEGMENT_ROWS:
                raise _limit("segment rows")
        tag, canon = value.canonical()
        extra = Bitmap.from_values(int(r) for r in rows)
        key = (facet, tag, canon)
        if key in self.items:
            self.items[key] = self.items[key].or_bm(extra)
        else:
            self.items[key] = extra

    def get(self, facet: str, value: FacetValue):
        _name_bytes(facet, "facet name")
        tag, canon = value.canonical()
        return self.items.get((facet, tag, canon))

    def str_overflow(self, facet: str) -> bool:
        for (name, tag, canon) in self.items:
            if name == facet and tag == TypeTag.Str and len(canon) > DICT_INLINE_MAX:
                return True
        return False

    def prefix(self, facet: str, text: str) -> PrefixHit:
        _name_bytes(facet, "facet name")
        pre = text.encode("utf-8")
        overflow = False
        hits = []
        for (name, tag, canon), bitmap in self.items.items():
            if name != facet:
                continue
            if tag == TypeTag.Str and len(canon) > DICT_INLINE_MAX:
                overflow = True
            if tag != TypeTag.Str:
                continue
            if canon.startswith(pre):
                hits.append((canon, bitmap))
        hits.sort(key=lambda item: item[0])
        union = Bitmap([])
        by_value = []
        for canon, bitmap in hits:
            by_value.append((canon, bitmap.cardinality()))
            union = union.or_bm(bitmap)
        return PrefixHit(by_value, union, overflow)

    def storage_pairs(self, table: str, segment: int) -> list[tuple[bytes, bytes]]:
        _name_bytes(table, "table name")
        pairs = []
        for facet, tag, canon in sorted(self.items, key=lambda item: (item[0].encode("utf-8"), item[1], item[2])):
            key = encode_key(table, segment, facet, tag, canon)
            pairs.append((key, encode_posting(self.items[(facet, tag, canon)], canon)))
        return pairs


def _presence(n: int, indexes) -> bytes:
    raw = bytearray((n + 7) // 8)
    for index in indexes:
        raw[index // 8] |= 1 << (index % 8)
    return bytes(raw)


def _narrow_width(values: list[int]) -> tuple[int, int | None]:
    if not values:
        return 0, None
    low = min(values)
    diff = max(values) - low
    if diff <= 255:
        return 1, low
    if diff <= 65535:
        return 2, low
    if diff <= (1 << 32) - 1:
        return 4, low
    return 8, low


def _common_prefix(left: bytes, right: bytes) -> int:
    limit = len(left) if len(left) < len(right) else len(right)
    index = 0
    while index < limit and left[index] == right[index]:
        index += 1
    return index


class ProjRow:
    def __init__(self, ident, scans, texts, simhash):
        self.id = bytes(ident)
        self.scans = list(scans)
        self.texts = [bytes(text) for text in texts]
        self.simhash = simhash


class EncodedSegment:
    def __init__(self, manifest: bytes, blobs: list[bytes]):
        self.manifest = bytes(manifest)
        self.blobs = [bytes(blob) for blob in blobs]

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, EncodedSegment)
            and self.manifest == other.manifest
            and self.blobs == other.blobs
        )


class Loc:
    def __init__(self, segment: int, row: int):
        self.segment = segment
        self.row = row

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Loc) and self.segment == other.segment and self.row == other.row

    def __repr__(self) -> str:
        return "Loc(" + str(self.segment) + ", " + str(self.row) + ")"


def _row_weight(row: ProjRow) -> int:
    weight = len(row.id)
    weight += 8 * sum(1 for value in row.scans if value is not None)
    weight += sum(len(text) for text in row.texts)
    if row.simhash is not None:
        weight += 8
    return weight


def _blob(kind: int, col: int, start: int, payload: bytes) -> bytes:
    return bytes([kind]) + _u16(col) + _u32(start) + payload


def _encode_ids(ids: list[bytes]) -> bytes:
    out = bytearray(names.MAGIC_IDC1 + _u32(len(ids)) + _u16(RESTART))
    prev = b""
    for index, ident in enumerate(ids):
        if index % RESTART == 0:
            shared = 0
        else:
            shared = _common_prefix(prev, ident)
        suffix = ident[shared:]
        out += _u16(shared)
        out += _u32(len(suffix))
        out += suffix
        prev = ident
    return bytes(out)


def _encode_scan(values: list) -> bytes:
    present = [int(value) for value in values if value is not None]
    width, low = _narrow_width(present)
    out = bytearray(names.MAGIC_SCN1 + _u32(len(values)) + bytes([width]))
    if width != 0:
        out += _i64_le(low)
    indexes = [i for i, value in enumerate(values) if value is not None]
    out += _presence(len(values), indexes)
    if width != 0:
        for value in present:
            out += (value - low).to_bytes(width, "little")
    return bytes(out)


def _encode_text(texts: list[bytes]) -> bytes:
    frame = bytearray()
    for text in texts:
        frame += _u32(len(text))
        frame += text
    # Chapter 9 does not define VLZ bytes, so the frame is stored uncompressed.
    return names.MAGIC_TXT1 + _u32(len(texts)) + b"\x00" + bytes(frame)


def _encode_sim(values: list) -> bytes:
    indexes = [i for i, value in enumerate(values) if value is not None]
    out = bytearray(names.MAGIC_SMH1 + _u32(len(values)) + _presence(len(values), indexes))
    for value in values:
        if value is not None:
            out += int(value).to_bytes(8, "little")
    return bytes(out)


class Segment:
    def __init__(self, n_scan: int, n_text: int, blocks: list[list[ProjRow]]):
        self.n_scan = n_scan
        self.n_text = n_text
        self.blocks = blocks
        self.rows: list[ProjRow] = []
        self.block_starts: list[int] = []
        cursor = 0
        for block in blocks:
            self.block_starts.append(cursor)
            self.rows.extend(block)
            cursor += len(block)

    def row_count(self) -> int:
        return len(self.rows)

    def scan_width(self) -> int:
        return self.n_scan

    def text_width(self) -> int:
        return self.n_text

    def block_count(self) -> int:
        return len(self.blocks)

    def block_start(self, index: int):
        if 0 <= index < len(self.block_starts):
            return self.block_starts[index]
        return None

    def id(self, row: int) -> bytes:
        if row < 0 or row >= len(self.rows):
            raise _invalid("row")
        return self.rows[row].id

    def scan(self, col: int, row: int):
        if col < 0 or col >= self.n_scan:
            raise _invalid("scan column")
        if row < 0 or row >= len(self.rows):
            raise _invalid("row")
        return self.rows[row].scans[col]

    def text(self, col: int, row: int) -> bytes:
        if col < 0 or col >= self.n_text:
            raise _invalid("text column")
        if row < 0 or row >= len(self.rows):
            raise _invalid("row")
        return self.rows[row].texts[col]

    def simhash(self, row: int):
        if row < 0 or row >= len(self.rows):
            raise _invalid("row")
        return self.rows[row].simhash

    def seek_id_at_least(self, target: bytes):
        # 9.6 says to search the previous block and, if it is not found there,
        # use block b's start. The「否則」is attached to「前面還有塊」; the
        # not-found fall-through is the reading that makes the lower bound work.
        if not self.blocks:
            return None
        b = 0
        while b < len(self.blocks) and self.blocks[b][0].id < target:
            b += 1
        if b > 0:
            base = self.block_starts[b - 1]
            for offset, row in enumerate(self.blocks[b - 1]):
                if row.id >= target:
                    return base + offset
        if b < len(self.blocks):
            return self.block_starts[b]
        return None

    def seek_id(self, target: bytes):
        row = self.seek_id_at_least(target)
        if row is None:
            return None
        if self.rows[row].id == target:
            return row
        return None

    def encode(self) -> EncodedSegment:
        manifest = bytearray(
            names.MAGIC_SEG1
            + _u32(len(self.rows))
            + self.n_scan.to_bytes(2, "little")
            + self.n_text.to_bytes(2, "little")
            + _u32(len(self.blocks))
        )
        blobs = []
        for start, block in zip(self.block_starts, self.blocks):
            first = block[0].id
            manifest += _u32(start) + _u32(len(block)) + _u16(len(first)) + first
            ids = [row.id for row in block]
            blobs.append(_blob(1, 0, start, _encode_ids(ids)))
            for col in range(self.n_scan):
                blobs.append(_blob(2, col, start, _encode_scan([row.scans[col] for row in block])))
            for col in range(self.n_text):
                blobs.append(_blob(3, col, start, _encode_text([row.texts[col] for row in block])))
            blobs.append(_blob(4, 0, start, _encode_sim([row.simhash for row in block])))
        return EncodedSegment(bytes(manifest), blobs)

    @staticmethod
    def build(rows, n_scan: int, n_text: int) -> "Segment":
        rows = list(rows)
        if len(rows) > MAX_SEGMENT_ROWS:
            raise _limit("segment rows")
        prev = None
        for row in rows:
            if len(row.scans) != n_scan or len(row.texts) != n_text:
                raise _invalid("segment row width")
            if len(row.id) > MAX_ID_LEN:
                raise _limit("id length")
            for text in row.texts:
                if len(text) > MAX_TEXT_BYTES:
                    raise _limit("text bytes")
            if prev is not None and not row.id > prev:
                raise _invalid("segment ids are not strictly sorted")
            prev = row.id
        blocks: list[list[ProjRow]] = []
        cur: list[ProjRow] = []
        weight = 0
        for row in rows:
            row_weight = _row_weight(row)
            if cur and (len(cur) >= BLOCK_ROWS or weight + row_weight > BLOCK_RAW_BYTES):
                blocks.append(cur)
                cur = []
                weight = 0
            cur.append(row)
            weight += row_weight
        if cur:
            blocks.append(cur)
        return Segment(n_scan, n_text, blocks)

    @staticmethod
    def decode(encoded: EncodedSegment) -> "Segment":
        manifest = encoded.manifest
        blobs = encoded.blobs
        if len(manifest) < 16 or manifest[:4] != names.MAGIC_SEG1:
            raise _corrupt("column magic")
        declared = int.from_bytes(manifest[4:8], "little")
        if declared > MAX_SEGMENT_ROWS:
            raise _limit("segment rows")
        n_scan = int.from_bytes(manifest[8:10], "little")
        n_text = int.from_bytes(manifest[10:12], "little")
        n_blocks = int.from_bytes(manifest[12:16], "little")
        pos = 16
        entries = []
        for _i in range(n_blocks):
            if pos + 10 > len(manifest):
                raise _corrupt("column truncated")
            start = int.from_bytes(manifest[pos:pos + 4], "little")
            count = int.from_bytes(manifest[pos + 4:pos + 8], "little")
            id_len = int.from_bytes(manifest[pos + 8:pos + 10], "little")
            pos += 10
            if count == 0 or count > BLOCK_ROWS or pos + id_len > len(manifest):
                raise _corrupt("column row count")
            first = manifest[pos:pos + id_len]
            pos += id_len
            entries.append((start, count, first))
        if pos != len(manifest):
            raise _corrupt("column trailing")
        expect = n_blocks * (1 + n_scan + n_text + 1)
        if len(blobs) != expect:
            raise _corrupt("column row count")
        blocks: list[list[ProjRow]] = []
        blob_i = 0
        prev_last = None
        running = 0
        for start, count, first in entries:
            if start != running:
                raise _corrupt("column row count")
            ids = _take_id(blobs, blob_i, start, count, first, prev_last)
            blob_i += 1
            prev_last = ids[-1]
            scans = []
            for col in range(n_scan):
                values = _take_scan(blobs, blob_i, col, start, count)
                blob_i += 1
                scans.append(values)
            texts = []
            for col in range(n_text):
                values = _take_text(blobs, blob_i, col, start, count)
                blob_i += 1
                texts.append(values)
            sims = _take_sim(blobs, blob_i, start, count)
            blob_i += 1
            block = []
            for row in range(count):
                block.append(
                    ProjRow(
                        ids[row],
                        [scans[col][row] for col in range(n_scan)],
                        [texts[col][row] for col in range(n_text)],
                        sims[row],
                    )
                )
            blocks.append(block)
            running += count
            if running > MAX_SEGMENT_ROWS:
                raise _limit("segment rows")
        if running != declared:
            raise _corrupt("column row count")
        return Segment(n_scan, n_text, blocks)


def _header(blob: bytes, kind: int, col: int, start: int) -> bytes:
    if len(blob) < 7:
        raise _corrupt("column truncated")
    if blob[0] != kind:
        raise _corrupt("column magic")
    got_col = int.from_bytes(blob[1:3], "little")
    got_start = int.from_bytes(blob[3:7], "little")
    if got_col != col or got_start != start:
        raise _corrupt("column row count")
    return blob[7:]


def _take_id(blobs, index, start, count, first, prev_last) -> list[bytes]:
    payload = _header(blobs[index], 1, 0, start)
    ids = _decode_ids(payload)
    if len(ids) != count or ids[0] != first:
        raise _corrupt("column id order")
    if prev_last is not None and prev_last >= ids[0]:
        raise _corrupt("column id order")
    return ids


def _decode_ids(payload: bytes) -> list[bytes]:
    if len(payload) < 10 or payload[:4] != names.MAGIC_IDC1:
        raise _corrupt("column magic")
    count = int.from_bytes(payload[4:8], "little")
    restart = int.from_bytes(payload[8:10], "little")
    if restart != RESTART or count == 0 or count > BLOCK_ROWS:
        raise _corrupt("column row count")
    pos = 10
    ids = []
    prev = b""
    for index in range(count):
        if pos + 2 > len(payload):
            raise _corrupt("column truncated")
        shared = int.from_bytes(payload[pos:pos + 2], "little")
        pos += 2
        if index % RESTART == 0 and shared != 0:
            raise _corrupt("column id order")
        if index > 0 and shared > len(prev):
            raise _corrupt("column truncated")
        if pos + 4 > len(payload):
            raise _corrupt("column truncated")
        suffix_len = int.from_bytes(payload[pos:pos + 4], "little")
        pos += 4
        if suffix_len > MAX_ID_LEN or pos + suffix_len > len(payload):
            raise _corrupt("column truncated")
        suffix = payload[pos:pos + suffix_len]
        pos += suffix_len
        ident = (prev[:shared] if index else b"") + suffix
        if len(ident) > MAX_ID_LEN or (index and not ident > prev):
            raise _corrupt("column id order")
        ids.append(ident)
        prev = ident
    if pos != len(payload):
        raise _corrupt("column trailing")
    return ids


def _take_scan(blobs, index, col, start, count):
    payload = _header(blobs[index], 2, col, start)
    values = _decode_scan(payload)
    if len(values) != count:
        raise _corrupt("column row count")
    return values


def _decode_scan(payload: bytes):
    if len(payload) < 9 or payload[:4] != names.MAGIC_SCN1:
        raise _corrupt("column magic")
    count = int.from_bytes(payload[4:8], "little")
    width = payload[8]
    if count == 0 or count > BLOCK_ROWS:
        raise _corrupt("column row count")
    if width not in (0, 1, 2, 4, 8):
        raise _corrupt("column width")
    pos = 9
    low = None
    if width != 0:
        if pos + 8 > len(payload):
            raise _corrupt("column truncated")
        low = int.from_bytes(payload[pos:pos + 8], "little", signed=True)
        pos += 8
    pres_len = (count + 7) // 8
    if pos + pres_len > len(payload):
        raise _corrupt("column truncated")
    presence = payload[pos:pos + pres_len]
    pos += pres_len
    if count % 8 and (presence[-1] >> (count % 8)) != 0:
        raise _corrupt("column bitset")
    present = []
    for row in range(count):
        if presence[row // 8] & (1 << (row % 8)):
            present.append(row)
    if width == 0:
        if present or pos != len(payload):
            raise _corrupt("column width")
        return [None] * count
    need = len(present) * width
    if pos + need != len(payload):
        raise _corrupt("column truncated")
    values: list = [None] * count
    got = []
    for slot, row in enumerate(present):
        delta = int.from_bytes(payload[pos:pos + width], "little")
        pos += width
        total = low + delta
        if total > 9223372036854775807:
            raise _corrupt("column width")
        values[row] = total
        got.append(total)
    width2, low2 = _narrow_width(got)
    if not got or low2 != low or width2 != width:
        raise _corrupt("column width")
    return values


def _take_text(blobs, index, col, start, count):
    payload = _header(blobs[index], 3, col, start)
    values = _decode_text(payload)
    if len(values) != count:
        raise _corrupt("column row count")
    return values


def _decode_text(payload: bytes):
    if len(payload) < 9 or payload[:4] != names.MAGIC_TXT1:
        raise _corrupt("column magic")
    count = int.from_bytes(payload[4:8], "little")
    if count == 0 or count > BLOCK_ROWS:
        raise _corrupt("column row count")
    flag = payload[8]
    if flag not in (0, 1):
        raise _corrupt("column magic")
    frame = payload[9:]
    if flag == 1:
        raise _corrupt("column text")
    if len(frame) > MAX_TEXT_BYTES + 4 * count:
        raise _limit("text bytes")
    pos = 0
    texts = []
    for _i in range(count):
        if pos + 4 > len(frame):
            raise _corrupt("column truncated")
        size = int.from_bytes(frame[pos:pos + 4], "little")
        pos += 4
        if pos + size > len(frame):
            raise _corrupt("column truncated")
        if size > MAX_TEXT_BYTES:
            raise _corrupt("column truncated")
        texts.append(frame[pos:pos + size])
        pos += size
    if pos != len(frame):
        raise _corrupt("column trailing")
    return texts


def _take_sim(blobs, index, start, count):
    payload = _header(blobs[index], 4, 0, start)
    values = _decode_sim(payload)
    if len(values) != count:
        raise _corrupt("column row count")
    return values


def _decode_sim(payload: bytes):
    if len(payload) < 8 or payload[:4] != names.MAGIC_SMH1:
        raise _corrupt("column magic")
    count = int.from_bytes(payload[4:8], "little")
    if count == 0 or count > BLOCK_ROWS:
        raise _corrupt("column row count")
    pres_len = (count + 7) // 8
    if 8 + pres_len > len(payload):
        raise _corrupt("column truncated")
    presence = payload[8:8 + pres_len]
    present = []
    for row in range(count):
        if presence[row // 8] & (1 << (row % 8)):
            present.append(row)
    rest = payload[8 + pres_len:]
    if len(rest) != len(present) * 8:
        raise _corrupt("column truncated")
    if count % 8 and (presence[-1] >> (count % 8)) != 0:
        raise _corrupt("column bitset")
    values: list = [None] * count
    for slot, row in enumerate(present):
        values[row] = int.from_bytes(rest[slot * 8:(slot + 1) * 8], "little")
    return values


class Locator:
    def __init__(self, items: list[tuple[bytes, int, int]]):
        self.items = items

    def __len__(self) -> int:
        return len(self.items)

    def len(self) -> int:
        return len(self.items)

    def seek(self, ident: bytes):
        ident = bytes(ident)
        for key, segment, row in self.items:
            if key == ident:
                return Loc(segment, row)
        return None

    @staticmethod
    def from_live(segment: int, ids, dead: Bitmap) -> "Locator":
        ids = [bytes(item) for item in ids]
        if dead.runs and dead.runs[-1][1] >= len(ids):
            raise _corrupt("dead row")
        live = []
        for index, ident in enumerate(ids):
            if not dead.contains(index):
                live.append((ident, segment, index))
        return Locator(live)

    @staticmethod
    def merge(left: "Locator", right: "Locator") -> "Locator":
        seen = {ident: (segment, row) for ident, segment, row in left.items}
        items = list(left.items)
        for ident, segment, row in right.items:
            if ident in seen:
                raise _invalid("locator id")
            seen[ident] = (segment, row)
            items.append((ident, segment, row))
        return Locator(items)
