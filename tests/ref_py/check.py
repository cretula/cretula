"""Compare index_spec_ref against vector fixtures and the fixed Rust checks.

Vectors and the three e3_index_*.rs files are expected values only.
Column vectors are also scored against the byte order written in section 9.6.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import index_ref as R
import names

HERE = Path(__file__).resolve().parent
VEC_PATH = HERE / "index_vectors.json"
RS = {
    "roaring": HERE.parent / "e3_index_roaring.rs",
    "dict": HERE.parent / "e3_index_dict.rs",
    "col": HERE.parent / "e3_index_col.rs",
}


class Rec:
    def __init__(self):
        self.same = []
        self.diff = []

    def ok(self, name: str):
        self.same.append(name)

    def bad(self, name: str, detail: str):
        self.diff.append((name, detail))


def _hex(buf: bytes) -> str:
    return buf.hex()


def _first_diff(got: bytes, expect: bytes) -> str:
    n = min(len(got), len(expect))
    for i in range(n):
        if got[i] != expect[i]:
            return "len got %d exp %d first %d got %02x exp %02x" % (len(got), len(expect), i, got[i], expect[i])
    return "len got %d exp %d prefix equal" % (len(got), len(expect))


def _expand(case) -> list[int]:
    if "values" in case:
        return [int(v) for v in case["values"]]
    vals = []
    for item in case.get("ranges", []):
        if len(item) == 2:
            vals.extend(range(item[0], item[1]))
        else:
            vals.extend(range(item[0], item[1], item[2]))
    return vals


def _canon(tag: int, value) -> bytes:
    if tag in (1, 2):
        return value.encode("utf-8")
    if tag in (3, 5):
        return R.order_i64(int(value))
    return b"\x01" if value else b"\x00"


def _what(err: BaseException) -> str:
    if isinstance(err, R.SpecError):
        return err.kind + ":" + err.what
    return type(err).__name__ + ":" + str(err)


def _must(rec: Rec, name: str, fn):
    try:
        fn()
    except Exception as exc:
        rec.bad(name, _what(exc))
    else:
        rec.ok(name)


def _eq(rec: Rec, name: str, got, exp):
    if got == exp:
        rec.ok(name)
    else:
        rec.bad(name, "got %r exp %r" % (got, exp))


def check_vectors(rec: Rec) -> dict:
    data = json.loads(VEC_PATH.read_text(encoding="utf-8"))
    diag = {"column_vector_style": []}
    for case in data["roaring"]:
        name = "roaring:" + case["name"]
        vals = _expand(case)
        try:
            bm = R.Bitmap.from_values(vals) if "values" in case else R.Bitmap.from_values(vals)
            if "ranges" in case and len(case["ranges"]) == 1 and len(case["ranges"][0]) == 2:
                bm = R.Bitmap.from_range(case["ranges"][0][0], case["ranges"][0][1])
            got = bm.encode()
            exp = bytes.fromhex(case["hex"])
            back = R.Bitmap.decode(exp)
            back_vals = []
            for start, end in back.runs:
                back_vals.extend(range(start, end + 1))
            problems = []
            if got != exp:
                problems.append("encode " + _first_diff(got, exp))
            if bm.cardinality() != case["cardinality"]:
                problems.append("card %s" % bm.cardinality())
            if back_vals != sorted(set(vals)):
                problems.append("decode values")
            if back.encode() != exp:
                problems.append("reencode")
            if problems:
                rec.bad(name, "; ".join(problems))
            else:
                rec.ok(name)
        except Exception as exc:
            rec.bad(name, _what(exc))
    for case in data["dict_keys"]:
        name = "dict:" + case["name"]
        try:
            canon = _canon(case["tag"], case["value"])
            if canon.hex() != case["canonical_hex"]:
                rec.bad(name, "canonical " + canon.hex() + " exp " + case["canonical_hex"])
                continue
            if "reject" in case:
                try:
                    R.encode_key(case["table"], case["segment"], case["facet"], case["tag"], canon)
                except R.SpecError as exc:
                    got = exc.kind + ":" + exc.what
                    if got == case["reject"]:
                        rec.ok(name)
                    else:
                        rec.bad(name, "reject got %s exp %s" % (got, case["reject"]))
                else:
                    rec.bad(name, "encoded a key the spec rejects")
                continue
            key = R.encode_key(case["table"], case["segment"], case["facet"], case["tag"], canon)
            exp = bytes.fromhex(case["hex"])
            if key != exp:
                rec.bad(name, "key " + _first_diff(key, exp))
            else:
                rec.ok(name)
        except Exception as exc:
            rec.bad(name, _what(exc))
    for case in data["columns"]:
        name = "column:" + case["name"]
        values = _column_values(case)
        try:
            spec = _spec_scan_blob(values)
            exp = bytes.fromhex(case["hex"])
            style = _vector_style(values)
            diag["column_vector_style"].append((case["name"], style == exp, len(spec), len(exp)))
            if spec == exp:
                rec.ok(name)
            else:
                rec.bad(
                    name,
                    "9.6 payload " + _first_diff(spec, exp) + "; min-then-width match=%s" % (style == exp),
                )
        except Exception as exc:
            rec.bad(name, _what(exc))
    return diag


def _column_values(case) -> list:
    if "values" in case:
        return [None if v is None else int(v) for v in case["values"]]
    vals = []
    for item in case.get("ranges", []):
        vals.extend(range(item[0], item[1]))
    return vals


def _spec_scan_blob(values: list) -> bytes:
    if not values:
        empty = R.Segment.build([], 1, 0)
        return empty.encode().manifest
    rows = [R.ProjRow(("%08d" % i).encode("ascii"), [value], [], None) for i, value in enumerate(values)]
    seg = R.Segment.build(rows, 1, 0)
    blob = seg.encode().blobs[1]
    return blob[7:]


def _vector_style(values: list) -> bytes:
    present = [v for v in values if v is not None]
    if not present:
        low, width = 0, 1
        deltas = b""
    else:
        low = min(present)
        diff = max(present) - low
        if diff <= 255:
            width = 1
        elif diff <= 65535:
            width = 2
        elif diff <= (1 << 32) - 1:
            width = 4
        else:
            width = 8
        deltas = b"".join(int(v - low).to_bytes(width, "little") for v in present)
    raw = bytearray((len(values) + 7) // 8)
    for i, value in enumerate(values):
        if value is not None:
            raw[i // 8] |= 1 << (i % 8)
    return low.to_bytes(8, "little", signed=True) + bytes([width]) + bytes(raw) + deltas


def _rust_bytes(text: str, const_name: str) -> bytes:
    match = re.search(r"const %s: &\[u8\] = &\[(.*?)\];" % const_name, text, re.S)
    if not match:
        raise SystemExit("missing " + const_name)
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", match.group(1)))


def _evens(n: int) -> R.Bitmap:
    return R.Bitmap.from_values(v for v in range(n) if v % 2 == 0)


def _kind(bm: R.Bitmap, key: int) -> str:
    return bm.kind_of(key)


def _values(bm: R.Bitmap) -> list[int]:
    out = []
    for start, end in bm.runs:
        out.extend(range(start, end + 1))
    return out


def check_roaring_rs(rec: Rec, text: str):
    spec = _rust_bytes(text, "SPEC")
    small = _rust_bytes(text, "ONE_TWO_THREE")

    def portable():
        bm = R.Bitmap.decode(spec)
        expect = {5, 10, 1000}
        expect.update(range(131072, 131172))
        if set(_values(bm)) != expect or bm.cardinality() != len(expect):
            raise AssertionError("spec set")
        if _kind(bm, 0) != "array" or _kind(bm, 2) != "run":
            raise AssertionError("kinds %s %s" % (_kind(bm, 0), _kind(bm, 2)))
        if bm.encode() != R.Bitmap.from_values(expect).encode():
            raise AssertionError("reencode")
        got = R.Bitmap.from_values([1, 2, 3]).encode()
        if got != small:
            raise AssertionError(_first_diff(got, small))
        if _kind(R.Bitmap.from_values([1, 2, 3]), 0) != "array":
            raise AssertionError("small kind")
        empty = R.Bitmap.new().encode()
        if empty != bytes([0x3A, 0x30, 0, 0, 0, 0, 0, 0]):
            raise AssertionError(empty.hex())

    _must(rec, "rs:portable_examples", portable)

    def boundary_4096():
        a = _evens(8192)
        b = _evens(8194)
        run = R.Bitmap.from_range(0, 4096)
        still = R.Bitmap.from_range(0, 4097)
        if not (a.cardinality() == 4096 and _kind(a, 0) == "array"):
            raise AssertionError("4096")
        if not (b.cardinality() == 4097 and _kind(b, 0) == "bitmap"):
            raise AssertionError("4097")
        if not (_kind(run, 0) == "run" and run.cardinality() == 4096 and _kind(still, 0) == "run"):
            raise AssertionError("runs")
        enc = b.encode()
        if len(enc) != 16 + 8192:
            raise AssertionError("bitmap len %d" % len(enc))

    _must(rec, "rs:boundary_4096_4097+len", boundary_4096)

    def boundary_64k():
        bm = R.Bitmap.from_values([65535, 65536])
        info = bm.containers()
        if [c["key"] for c in info] != [0, 1]:
            raise AssertionError(info)
        if not (bm.contains(65535) and bm.contains(65536) and not bm.contains(65534)):
            raise AssertionError("contains")
        full = R.Bitmap.from_range(0, 65536)
        if full.cardinality() != 65536 or _kind(full, 0) != "run":
            raise AssertionError("full")
        across = set(_values(R.Bitmap.from_range(65534, 65538)))
        if across != {65534, 65535, 65536, 65537}:
            raise AssertionError(across)

    _must(rec, "rs:boundary_65535_65536", boundary_64k)

    def boundary_1k():
        for n in (1023, 1024, 1025):
            bm = _evens(n * 2)
            if bm.cardinality() != n or _kind(bm, 0) != "array":
                raise AssertionError(n)
            if R.Bitmap.decode(bm.encode()).cardinality() != n:
                raise AssertionError("back " + str(n))

    _must(rec, "rs:boundary_1023_1024_1025", boundary_1k)

    def select_rank():
        bm = R.Bitmap.from_values([4, 9, 9, 70000])
        if [bm.select(i) for i in range(4)] != [4, 9, 70000, None]:
            raise AssertionError("select")
        rng = R.Bitmap.from_range(10, 20)
        if [rng.select(0), rng.select(9), rng.select(10)] != [10, 19, None]:
            raise AssertionError("range select")

    _must(rec, "rs:select_rank", select_rank)

    def row_limit():
        if not R.Bitmap.try_from_rows([(1 << 24) - 1]).contains((1 << 24) - 1):
            raise AssertionError("max row")
        err = _catch(lambda: R.Bitmap.try_from_rows([1 << 24]))
        if err != ("Limit", "segment rows"):
            raise AssertionError(err)
        empty = R.Bitmap.new()
        live = R.live_rows(1 << 24, empty)
        if live.cardinality() != (1 << 24) or R.MAX_SEGMENT_ROWS != (1 << 24):
            raise AssertionError("live full")
        err = _catch(lambda: R.live_rows((1 << 24) + 1, empty))
        if err != ("Limit", "segment rows"):
            raise AssertionError(err)
        dead = R.Bitmap.from_values([3, 4])
        rows = R.live_rows(10, dead)
        if rows.cardinality() != 8 or rows.contains(3):
            raise AssertionError("live 10")
        err = _catch(lambda: R.live_rows(4, dead))
        if err != ("Corrupt", "dead row"):
            raise AssertionError(err)
        if R.live_rows(0, empty).cardinality() != 0:
            raise AssertionError("zero")

    _must(rec, "rs:row_limit", row_limit)

    def max_value():
        bm = R.Bitmap.from_values([0, 2**32 - 1])
        if R.Bitmap.decode(bm.encode()) != bm:
            raise AssertionError("roundtrip")
        if bm.select(1) != 2**32 - 1:
            raise AssertionError("select")
        if list(bm.iter_from(2**32 - 1)) != [2**32 - 1]:
            raise AssertionError("iter")

    _must(rec, "rs:max_value_roundtrip", max_value)

    def noncanonical():
        raw = bytearray([0x3A, 0x30, 0, 0, 1, 0, 0, 0])
        raw += (0).to_bytes(2, "little")
        raw += (9).to_bytes(2, "little")
        raw += (16).to_bytes(4, "little")
        for v in range(1, 11):
            raw += v.to_bytes(2, "little")
        bm = R.Bitmap.decode(bytes(raw))
        if _kind(bm, 0) != "run" or _values(bm) != list(range(1, 11)):
            raise AssertionError("became run")
        if bm.encode() != R.Bitmap.from_range(1, 11).encode():
            raise AssertionError("encode")

    _must(rec, "rs:noncanonical_array_becomes_run", noncanonical)

    def adjacent():
        raw = bytearray()
        raw += (12347).to_bytes(4, "little")
        raw.append(0x01)
        raw += (0).to_bytes(2, "little")
        raw += (3).to_bytes(2, "little")
        raw += (2).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        raw += (1).to_bytes(2, "little")
        raw += (2).to_bytes(2, "little")
        raw += (1).to_bytes(2, "little")
        bm = R.Bitmap.decode(bytes(raw))
        if set(_values(bm)) != {0, 1, 2, 3}:
            raise AssertionError("set")
        if bm.containers()[0]["kind"] != "run":
            raise AssertionError("kind")
        if bm.encode() != R.Bitmap.from_range(0, 4).encode():
            raise AssertionError("encode")

    _must(rec, "rs:adjacent_runs_coalesce", adjacent)

    def truncated():
        for n in range(len(spec)):
            if _catch(lambda n=n: R.Bitmap.decode(spec[:n]))[0] != "Corrupt":
                raise AssertionError("spec prefix %d" % n)
        for n in range(len(small)):
            if _catch(lambda n=n: R.Bitmap.decode(small[:n]))[0] != "Corrupt":
                raise AssertionError("small prefix %d" % n)
        bits = _evens(8194)
        encoded = bits.encode()
        for n in range(len(encoded)):
            if _catch(lambda n=n: R.Bitmap.decode(encoded[:n]))[0] != "Corrupt":
                raise AssertionError("bitmap prefix %d" % n)
        flipped = bytearray(encoded)
        flipped[-1] ^= 0xFF
        err = _catch(lambda: R.Bitmap.decode(bytes(flipped)))
        if err != ("Corrupt", "roaring bitmap cardinality"):
            raise AssertionError(err)
        extra = bytearray(R.Bitmap.new().encode())
        extra.append(0)
        err = _catch(lambda: R.Bitmap.decode(bytes(extra)))
        if err != ("Corrupt", "roaring trailing"):
            raise AssertionError(err)
        err = _catch(lambda: R.Bitmap.decode(bytes([0, 1, 2, 3])))
        if err != ("Corrupt", "roaring cookie"):
            raise AssertionError(err)

    _must(rec, "rs:rejects_truncated_and_trailing", truncated)

    def bad_offset():
        bumped = bytearray(small)
        bumped[12] = 0x11
        err = _catch(lambda: R.Bitmap.decode(bytes(bumped)))
        if err != ("Corrupt", "roaring offset"):
            raise AssertionError(err)
        same = bytes([
            0x3A, 0x30, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
        err = _catch(lambda: R.Bitmap.decode(same))
        if err != ("Corrupt", "roaring key order"):
            raise AssertionError(err)
        desc = bytearray(small)
        desc[16], desc[18], desc[20] = 3, 2, 1
        err = _catch(lambda: R.Bitmap.decode(bytes(desc)))
        if err != ("Corrupt", "roaring array order"):
            raise AssertionError(err)

    _must(rec, "rs:rejects_bad_offset_keys_and_order", bad_offset)

    def overlap():
        raw = bytearray()
        raw += (12347).to_bytes(4, "little")
        raw.append(0x01)
        raw += (0).to_bytes(2, "little")
        raw += (1).to_bytes(2, "little")
        raw += (2).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        err = _catch(lambda: R.Bitmap.decode(bytes(raw)))
        if err != ("Corrupt", "roaring run overlap"):
            raise AssertionError(err)
        long = bytearray()
        long += (12347).to_bytes(4, "little")
        long.append(0x01)
        long += (0).to_bytes(2, "little")
        long += (1).to_bytes(2, "little")
        long += (1).to_bytes(2, "little")
        long += (65535).to_bytes(2, "little")
        long += (1).to_bytes(2, "little")
        err = _catch(lambda: R.Bitmap.decode(bytes(long)))
        if err != ("Corrupt", "roaring run length"):
            raise AssertionError(err)

    _must(rec, "rs:rejects_overlapping_runs", overlap)

    def unsorted():
        if _catch(lambda: R.Bitmap.try_from_sorted([1, 1])) != ("Invalid", "bitmap values are not strictly sorted"):
            raise AssertionError("dup")
        if _catch(lambda: R.Bitmap.try_from_sorted([2, 1])) != ("Invalid", "bitmap values are not strictly sorted"):
            raise AssertionError("desc")
        if _catch(lambda: R.Bitmap.from_range(3, 2)) != ("Invalid", "range start is after its end"):
            raise AssertionError("range")
        if R.Bitmap.from_range(4, 4).cardinality() != 0:
            raise AssertionError("empty range")

    _must(rec, "rs:rejects_unsorted_input", unsorted)

    def three():
        values = [1, 3, 5]
        values.extend(range(65536, 65536 + 80))
        base = 2 << 16
        for i in range(4097):
            values.append(base + i * 2)
        bm = R.Bitmap.from_values(values)
        if (_kind(bm, 0), _kind(bm, 1), _kind(bm, 2)) != ("array", "run", "bitmap"):
            raise AssertionError((_kind(bm, 0), _kind(bm, 1), _kind(bm, 2)))
        if R.Bitmap.decode(bm.encode()) != bm:
            raise AssertionError("roundtrip")

    _must(rec, "rs:three_container_kinds", three)

    def bench():
        for n in (10000, 100000):
            runs = R.Bitmap.from_range(0, n)
            bits = _evens(n)
            odds = R.Bitmap.from_values(v for v in range(n) if v % 2 == 1)
            if runs.and_bm(bits).cardinality() != n // 2:
                raise AssertionError("and")
            if runs.or_bm(bits).cardinality() != n:
                raise AssertionError("or")
            if runs.cardinality() != n:
                raise AssertionError("card")
            if bits.and_bm(odds).cardinality() != 0:
                raise AssertionError("and0")
            if bits.or_bm(odds).cardinality() != n:
                raise AssertionError("or n")

    _must(rec, "rs:bench_cardinality", bench)

    def spec_only():
        err = _catch(lambda: R.Bitmap.decode(b""))
        if err != ("Corrupt", "roaring truncated"):
            raise AssertionError(err)
        raw = (12346).to_bytes(4, "little") + (65537).to_bytes(4, "little")
        err = _catch(lambda: R.Bitmap.decode(raw))
        if err != ("Corrupt", "roaring container count"):
            raise AssertionError(err)
        raw = bytearray((12347).to_bytes(4, "little"))
        raw.append(0x80)
        err = _catch(lambda: R.Bitmap.decode(bytes(raw)))
        if err != ("Corrupt", "roaring run flags"):
            raise AssertionError(err)
        raw = bytearray((12347).to_bytes(4, "little"))
        raw.append(0x01)
        raw += (0).to_bytes(2, "little") + (0).to_bytes(2, "little")
        raw += (0).to_bytes(2, "little")
        err = _catch(lambda: R.Bitmap.decode(bytes(raw)))
        if err != ("Corrupt", "roaring run count"):
            raise AssertionError(err)
        raw = bytearray((12347).to_bytes(4, "little"))
        raw.append(0x01)
        raw += (0).to_bytes(2, "little") + (0).to_bytes(2, "little")
        raw += (1).to_bytes(2, "little") + (0).to_bytes(2, "little") + (1).to_bytes(2, "little")
        err = _catch(lambda: R.Bitmap.decode(bytes(raw)))
        if err != ("Corrupt", "roaring cardinality"):
            raise AssertionError(err)

    _must(rec, "spec:roaring_extra_whats", spec_only)
    for token in (
        "roaring cookie",
        "roaring trailing",
        "roaring bitmap cardinality",
        "roaring offset",
        "roaring key order",
        "roaring array order",
        "roaring run overlap",
        "roaring run length",
        "segment rows",
        "dead row",
    ):
        if token not in text:
            rec.bad("rs-file:roaring:" + token, "missing from e3_index_roaring.rs")
        else:
            rec.ok("rs-file:roaring:" + token)


def _catch(fn):
    try:
        fn()
    except R.SpecError as exc:
        return (exc.kind, exc.what)
    return ("ok", "")


def _names(hit) -> list[str]:
    return [item[0].decode("utf-8") for item in hit.by_value]


def check_dict_rs(rec: Rec, text: str):
    def tags():
        if [R.TypeTag.Str, R.TypeTag.Ref, R.TypeTag.Int, R.TypeTag.Bool, R.TypeTag.Date] != [1, 2, 3, 4, 5]:
            raise AssertionError("tags")
        if R.TypeTag.from_u8(6) is not None:
            raise AssertionError("6")
        samples = [-9223372036854775808, -1, 0, 1, 9223372036854775807]
        ordered = [R.order_i64(n) for n in samples]
        if ordered != sorted(ordered):
            raise AssertionError("order")
        for n in samples:
            if R.unorder_i64(R.order_i64(n)) != n:
                raise AssertionError(n)
        if R.FacetValue.Bool(True).canonical() != (4, b"\x01"):
            raise AssertionError("true")
        if R.FacetValue.Bool(False).canonical() != (4, b"\x00"):
            raise AssertionError("false")

    _must(rec, "rs:tags_and_integer_order", tags)

    def utf8():
        d = R.Dict()
        d.add("region", R.FacetValue.Str("écho"), [1])
        d.add("region", R.FacetValue.Str("é"), [2])
        d.add("region", R.FacetValue.Str("echo"), [3])
        d.add("region", R.FacetValue.Str("éd"), [4])
        d.add("other", R.FacetValue.Str("écho"), [9])
        d.add("region", R.FacetValue.Int(7), [8])
        hit = d.prefix("region", "é")
        if _names(hit) != ["é", "écho", "éd"] or hit.union.cardinality() != 3 or hit.overflow_scan:
            raise AssertionError((_names(hit), hit.union.cardinality(), hit.overflow_scan))
        if len(d.prefix("region", "echo").by_value) != 1:
            raise AssertionError("echo")
        if len(d.prefix("region", "").by_value) != 4:
            raise AssertionError("all")
        if R.prefix_end(b"") is not None or R.prefix_end(b"\xff\xff") is not None:
            raise AssertionError("prefix end none")
        if R.prefix_end(b"\x00") != b"\x01" or R.prefix_end("é".encode("utf-8")) != bytes([0xC3, 0xAA]):
            raise AssertionError("prefix end")
        got = d.get("region", R.FacetValue.Int(7))
        if got is None or not got.contains(8):
            raise AssertionError("get")
        if _catch(lambda: d.prefix("", "é")) != ("Invalid", "facet name"):
            raise AssertionError("empty facet")
        if _catch(lambda: d.add("bad\0name", R.FacetValue.Str("a"), [0])) != ("Invalid", "facet name"):
            raise AssertionError("nul")

    _must(rec, "rs:utf8_prefix", utf8)

    def casefold():
        d = R.Dict()
        d.add("region", R.FacetValue.Str("GB"), [1])
        d.add("region", R.FacetValue.Str("Gb"), [2])
        d.add("region", R.FacetValue.Str("gb"), [3])
        d.add("region", R.FacetValue.Str("Écho"), [4])
        d.add("region", R.FacetValue.Str("écho"), [5])
        if _names(d.prefix("region", "G")) != ["GB", "Gb"]:
            raise AssertionError("G")
        if _names(d.prefix("region", "g")) != ["gb"]:
            raise AssertionError("g")
        if _names(d.prefix("region", "GB")) != ["GB"]:
            raise AssertionError("GB")
        if _names(d.prefix("region", "É")) != ["Écho"]:
            raise AssertionError("É")
        if _names(d.prefix("region", "é")) != ["écho"]:
            raise AssertionError("é")

    _must(rec, "rs:prefix_keeps_case", casefold)

    def inline():
        short = "a" * R.DICT_INLINE_MAX
        long = "b" * (R.DICT_INLINE_MAX + 1)
        d = R.Dict()
        d.add("name", R.FacetValue.Str(short), [1, 1, 4])
        d.add("name", R.FacetValue.Str(long), [2])
        if not d.str_overflow("name") or d.str_overflow("missing"):
            raise AssertionError("overflow flag")
        got = d.get("name", R.FacetValue.Str(long))
        if got is None or not got.contains(2) or got.cardinality() != 1:
            raise AssertionError("long get")
        short_bm = d.get("name", R.FacetValue.Str(short))
        if short_bm is None or short_bm.cardinality() != 2:
            raise AssertionError("short card")
        pairs = d.storage_pairs("people", 7)
        if len(pairs) != 2:
            raise AssertionError("pairs")
        saw_short = saw_long = False
        for key, posting in pairs:
            decoded = R.decode_key(key)
            if (decoded.table, decoded.segment, decoded.facet, decoded.tag) != ("people", 7, "name", 1):
                raise AssertionError("decoded key")
            post = R.decode_posting(posting)
            R.consistent(decoded.tail, post)
            if decoded.tail[:1] == b"\x00":
                if post.value is not None or decoded.tail[1:] != short.encode("ascii"):
                    raise AssertionError("short tail")
                saw_short = True
            else:
                if len(decoded.tail) != 33 or decoded.tail[0] != 0xFF or post.value != long.encode("ascii"):
                    raise AssertionError("long tail")
                saw_long = True
        if not (saw_short and saw_long):
            raise AssertionError("both forms")
        pref = d.prefix("name", "a")
        if not pref.overflow_scan or len(pref.by_value) != 1:
            raise AssertionError("prefix a")
        wide = d.prefix("name", "")
        if len(wide.by_value) != 2 or not wide.overflow_scan:
            raise AssertionError("wide")

    _must(rec, "rs:inline_512_and_overflow_513", inline)

    def hash_shaped():
        long = bytes([0x11]) * (R.DICT_INLINE_MAX + 1)
        hashed = R.encode_key("t", 1, "f", R.TypeTag.Str, long)
        tail = R.decode_key(hashed).tail
        if len(tail) != 33 or tail[0] != 0xFF:
            raise AssertionError("hashed tail")
        inline = R.encode_key("t", 1, "f", R.TypeTag.Str, tail)
        if inline == hashed:
            raise AssertionError("shared key")
        inline_tail = R.decode_key(inline).tail
        if inline_tail[:1] != b"\x00" or inline_tail[1:] != tail:
            raise AssertionError("inline tail")
        other = bytes([0x22]) * (R.DICT_INLINE_MAX + 1)
        if R.encode_key("t", 1, "f", R.TypeTag.Str, other) == hashed:
            raise AssertionError("other")

    _must(rec, "rs:hash_shaped_inline", hash_shaped)

    def two_seg():
        value = R.FacetValue.Str("gb")
        left, right = R.Dict(), R.Dict()
        left.add("region", value, [0])
        right.add("region", value, [0])
        a = left.storage_pairs("t", 1)
        b = right.storage_pairs("t", 2)
        if a[0][0] == b[0][0]:
            raise AssertionError("same key")
        if R.decode_key(a[0][0]).segment != 1 or R.decode_key(b[0][0]).segment != 2:
            raise AssertionError("segment")

    _must(rec, "rs:two_segments", two_seg)

    def row_limit():
        d = R.Dict()
        if R.MAX_SEGMENT_ROWS != (1 << 24):
            raise AssertionError("const")
        d.add("n", R.FacetValue.Int(1), [(1 << 24) - 1])
        err = _catch(lambda: d.add("n", R.FacetValue.Int(1), [1 << 24]))
        if err != ("Limit", "segment rows"):
            raise AssertionError(err)
        table = "t" * 400
        facet = "f" * 700
        wide = R.Dict()
        wide.add(facet, R.FacetValue.Bool(False), [0])
        if wide.len() != 1:
            raise AssertionError("len")
        err = _catch(lambda: wide.storage_pairs(table, 0))
        if err != ("Limit", "dict key"):
            raise AssertionError(err)
        key = R.encode_key("t", 0, "f", R.TypeTag.Bool, b"\x00")
        if len(key) > R.MAX_DICT_KEY:
            raise AssertionError(len(key))
        huge = bytes([1]) * R.DICT_INLINE_MAX
        err = _catch(lambda: R.encode_key(table, 0, facet, R.TypeTag.Str, huge))
        if err != ("Limit", "dict key"):
            raise AssertionError(err)

    _must(rec, "rs:dict_row_limit", row_limit)

    def posting():
        bm = R.Bitmap.from_values([1, 2, 9])
        raw = R.encode_posting(bm, b"ab")
        post = R.decode_posting(raw)
        if post.bitmap != bm or post.value is not None:
            raise AssertionError("post")
        bad = bytearray(raw)
        bad[4] = (bad[4] + 1) & 0xFF
        err = _catch(lambda: R.decode_posting(bytes(bad)))
        if err != ("Corrupt", "dict cardinality"):
            raise AssertionError(err)
        if _catch(lambda: R.decode_posting(raw[:8]))[0] != "Corrupt":
            raise AssertionError("short")
        err = _catch(lambda: R.decode_key(b"noseparator"))
        if err != ("Corrupt", "dict key"):
            raise AssertionError(err)
        err = _catch(lambda: R.decode_posting(b"XXXX"))
        if err != ("Corrupt", "dict value"):
            raise AssertionError(err)

    _must(rec, "rs:posting_cardinality_and_truncated", posting)
    for token in ("dict cardinality", "dict key", "dict value", "segment rows"):
        if token not in text:
            rec.bad("rs-file:dict:" + token, "missing")
        else:
            rec.ok("rs-file:dict:" + token)


def _row(ident, scans, texts, simhash=None):
    return R.ProjRow(ident, scans, texts, simhash)


def _ids(n: int):
    return [_row(("%08d" % i).encode("ascii"), [i], [b"t"], None) for i in range(n)]


def _roundtrip(rows, n_scan, n_text):
    built = R.Segment.build(rows, n_scan, n_text)
    encoded = built.encode()
    back = R.Segment.decode(encoded)
    if back.row_count() != len(rows) or back.scan_width() != n_scan or back.text_width() != n_text:
        raise AssertionError("shape")
    if back.encode() != encoded:
        raise AssertionError("encode stable")
    for i, src in enumerate(rows):
        if back.id(i) != src.id:
            raise AssertionError("id")
        for col in range(n_scan):
            if back.scan(col, i) != src.scans[col]:
                raise AssertionError("scan")
        for col in range(n_text):
            if back.text(col, i) != src.texts[col]:
                raise AssertionError("text")
        if back.simhash(i) != src.simhash:
            raise AssertionError("sim")
    return back


def _scan_width(encoded: R.EncodedSegment) -> int:
    return encoded.blobs[1][15]


def check_col_rs(rec: Rec, text: str):
    def blocks():
        for n in (1023, 1024, 1025):
            seg = _roundtrip(_ids(n), 1, 1)
            expect = 1 if n <= R.BLOCK_ROWS else 2
            if seg.block_count() != expect or seg.block_start(0) != 0:
                raise AssertionError(n)
            if n == 1025:
                if seg.block_start(1) != 1024:
                    raise AssertionError("start")
                if seg.seek_id(b"00001024") != 1024:
                    raise AssertionError("seek id")
                if seg.seek_id_at_least(b"00001023") != 1023:
                    raise AssertionError("at least 1023")
                if seg.seek_id_at_least(b"00001024") != 1024:
                    raise AssertionError("at least 1024")
                if seg.seek_id(b"nope") is not None or seg.seek_id_at_least(b"99999999") is not None:
                    raise AssertionError("missing")
        if R.BLOCK_ROWS != 1024:
            raise AssertionError("const")

    _must(rec, "rs:boundary_1023_1024_1025", blocks)

    def heavy():
        exact = bytes([ord("x")]) * (R.BLOCK_RAW_BYTES - 1)
        one = [_row(b"a", [], [exact], None)]
        if R.Segment.build(one, 0, 1).block_count() != 1:
            raise AssertionError("exact")
        two = one + [_row(b"b", [], [b"z"], None)]
        seg = R.Segment.build(two, 0, 1)
        if seg.block_count() != 2 or seg.block_start(1) != 1:
            raise AssertionError("split")
        heavy_text = bytes([ord("y")]) * R.BLOCK_RAW_BYTES
        seg = R.Segment.build([_row(b"a", [], [heavy_text], None)], 0, 1)
        if seg.block_count() != 1 or len(seg.text(0, 0)) != R.BLOCK_RAW_BYTES:
            raise AssertionError("heavy")

    _must(rec, "rs:four_mib_split_and_heavy_row", heavy)

    def widths():
        cases = [
            ([0, 255], 1),
            ([0, 256], 2),
            ([0, 65535], 2),
            ([0, 65536], 4),
            ([0, (1 << 32) - 1], 4),
            ([0, 1 << 32], 8),
            ([-10, -10], 1),
            ([-10, 5], 1),
            ([-9223372036854775808, 9223372036854775807], 8),
            ([7, None, 7], 1),
        ]
        for scans, width in cases:
            rows = [_row(bytes([ord("a") + i]), [value], [], 0) for i, value in enumerate(scans)]
            seg = _roundtrip(rows, 1, 0)
            got = _scan_width(seg.encode())
            if got != width or seg.simhash(0) != 0:
                raise AssertionError((scans, got, width))
        absent = [_row(b"a", [None], [], None), _row(b"b", [None], [], None)]
        seg = _roundtrip(absent, 1, 0)
        if _scan_width(seg.encode()) != 0:
            raise AssertionError("absent width")

    _must(rec, "rs:scan_widths_and_holes", widths)

    def empty_text():
        seg = _roundtrip([], 2, 3)
        if seg.block_count() != 0 or seg.seek_id(b"a") is not None:
            raise AssertionError("empty")
        if _catch(lambda: seg.id(0)) != ("Invalid", "row"):
            raise AssertionError("id 0")
        rows = [
            _row(b"aa", [], [b"", b"aaaa"], None),
            _row(b"ab", [], ["é".encode("utf-8"), b"q" * 64], 2**64 - 1),
        ]
        seg = _roundtrip(rows, 0, 2)
        if seg.text(0, 0) != b"" or seg.text(0, 1) != "é".encode("utf-8"):
            raise AssertionError("text")
        if R.MAX_SEGMENT_ROWS != (1 << 24):
            raise AssertionError("max")
        enc = R.Segment.build([], 2, 3).encode()
        expect = names.MAGIC_SEG1 + (0).to_bytes(4, "little") + (2).to_bytes(2, "little") + (3).to_bytes(2, "little") + (0).to_bytes(4, "little")
        if enc.manifest != expect or enc.blobs:
            raise AssertionError(enc.manifest.hex())

    _must(rec, "rs:empty_segment_and_text", empty_text)

    def rejects():
        bad = [_row(b"b", [], [], None), _row(b"a", [], [], None)]
        if _catch(lambda: R.Segment.build(bad, 0, 0))[0] != "Invalid":
            raise AssertionError("unsorted kind")
        if _catch(lambda: R.Segment.build(bad, 0, 0)) != ("Invalid", "segment ids are not strictly sorted"):
            raise AssertionError("unsorted what")
        rows = [
            _row(b"aa", [1, 2], [b"t"], None),
            _row(b"ab", [1, 9], [b"u"], None),
        ]
        seg = R.Segment.build(rows, 2, 1)
        enc = seg.encode()
        enc.manifest += b"\x00"
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column trailing"):
            raise AssertionError(err)
        enc = seg.encode()
        manifest = bytearray(enc.manifest)
        manifest[0] = ord("X")
        enc.manifest = bytes(manifest)
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column magic"):
            raise AssertionError(err)
        enc = seg.encode()
        enc.blobs[0] += b"\x00"
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column trailing"):
            raise AssertionError(err)
        enc = seg.encode()
        blob = bytearray(enc.blobs[0])
        at = _rfind(blob, ord("b"))
        blob[at] = ord("a")
        enc.blobs[0] = bytes(blob)
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column id order"):
            raise AssertionError(err)
        enc = seg.encode()
        blob = bytearray(enc.blobs[1])
        blob[15] = 2
        blob += b"\x00\x00"
        enc.blobs[1] = bytes(blob)
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column width"):
            raise AssertionError(err)
        lone = [_row(b"a", [3], [], None)]
        enc = R.Segment.build(lone, 1, 0).encode()
        blob = bytearray(enc.blobs[1])
        blob[24] = 0x81
        enc.blobs[1] = bytes(blob)
        err = _catch(lambda: R.Segment.decode(enc))
        if err != ("Corrupt", "column bitset"):
            raise AssertionError(err)
        enc = R.Segment.build(lone, 1, 0).encode()
        enc.blobs[1] = enc.blobs[1][:-1]
        if _catch(lambda: R.Segment.decode(enc))[0] != "Corrupt":
            raise AssertionError("pop")

    _must(rec, "rs:rejects_unsorted_truncated_width_and_bitset", rejects)

    def cross():
        pad = bytes([ord("x")]) * (R.BLOCK_RAW_BYTES - 1)
        rows = [_row(b"a", [], [pad], None), _row(b"z", [], [b"q"], None)]
        seg = R.Segment.build(rows, 0, 1)
        if seg.block_count() != 2:
            raise AssertionError("blocks")
        enc = seg.encode()
        back = R.Segment.decode(enc)
        if back.seek_id(b"a") != 0 or back.seek_id(b"z") != 1:
            raise AssertionError("seek")
        swapped = _swap_first_ids(enc)
        err = _catch(lambda: R.Segment.decode(swapped))
        if err != ("Corrupt", "column id order"):
            raise AssertionError(err)
        over = R.EncodedSegment(enc.manifest, enc.blobs)
        manifest = bytearray(over.manifest)
        manifest[4:8] = ((R.MAX_SEGMENT_ROWS + 1) & 0xFFFFFFFF).to_bytes(4, "little")
        over.manifest = bytes(manifest)
        err = _catch(lambda: R.Segment.decode(over))
        if err != ("Limit", "segment rows"):
            raise AssertionError(err)

    _must(rec, "rs:cross_block_ids", cross)

    def locator():
        dead = R.Bitmap.from_values([1])
        seg1 = R.Locator.from_live(1, [b"a", b"b"], dead)
        seg2 = R.Locator.from_live(2, [b"b"], R.Bitmap.new())
        if seg1.len() != 1:
            raise AssertionError("len")
        merged = R.Locator.merge(seg1, seg2)
        if merged.seek(b"a") != R.Loc(1, 0) or merged.seek(b"b") != R.Loc(2, 0) or merged.seek(b"c") is not None:
            raise AssertionError("seek")
        again = R.Locator.from_live(3, [b"a"], R.Bitmap.new())
        err = _catch(lambda: R.Locator.merge(merged, again))
        if err != ("Invalid", "locator id"):
            raise AssertionError(err)
        err = _catch(lambda: R.Locator.from_live(1, [b"a"], R.Bitmap.from_values([1])))
        if err != ("Corrupt", "dead row"):
            raise AssertionError(err)

    _must(rec, "rs:locator", locator)
    for token in (
        "column trailing",
        "column magic",
        "column id order",
        "column width",
        "column bitset",
        "segment rows",
        "dead row",
    ):
        if token not in text:
            rec.bad("rs-file:col:" + token, "missing")
        else:
            rec.ok("rs-file:col:" + token)


def _rfind(buf: bytes, byte: int) -> int:
    for i in range(len(buf) - 1, -1, -1):
        if buf[i] == byte:
            return i
    raise AssertionError("missing byte")


def _swap_first_ids(enc: R.EncodedSegment) -> R.EncodedSegment:
    m = bytearray(enc.manifest)
    i = 16
    at = []
    for _slot in range(2):
        i += 8
        length = int.from_bytes(m[i:i + 2], "little")
        i += 2
        if length != 1:
            raise AssertionError(length)
        at.append(i)
        i += length
    m[at[0]], m[at[1]] = m[at[1]], m[at[0]]
    blobs = [bytearray(b) for b in enc.blobs]
    id_blobs = [idx for idx, blob in enumerate(blobs) if blob[0] == 1]
    if len(id_blobs) != 2:
        raise AssertionError(id_blobs)
    left = len(blobs[id_blobs[0]]) - 1
    right = len(blobs[id_blobs[1]]) - 1
    blobs[id_blobs[0]][left], blobs[id_blobs[1]][right] = blobs[id_blobs[1]][right], blobs[id_blobs[0]][left]
    return R.EncodedSegment(bytes(m), [bytes(b) for b in blobs])


def _bucket(name: str) -> str:
    if name.startswith("roaring:"):
        return "vector-roaring"
    if name.startswith("dict:"):
        return "vector-dict"
    if name.startswith("column:"):
        return "vector-column"
    if name.startswith("rs-file:"):
        return "rust-file-what"
    if name.startswith("spec:"):
        return "spec-sentence"
    if name.startswith("rs:"):
        head = name.split(":", 1)[1]
        if "dict" in head or head.startswith("tags") or head.startswith("utf8") or head.startswith("prefix") or head.startswith("inline") or head.startswith("hash") or head.startswith("two_seg") or head.startswith("posting"):
            return "rust-dict"
        if head.startswith("boundary_1023") or "mib" in head or "scan_width" in head or "empty_segment" in head or "rejects_unsorted" in head or "cross_block" in head or "locator" in head:
            return "rust-column"
        return "rust-roaring"
    return "other"


def main() -> int:
    rec = Rec()
    diag = check_vectors(rec)
    missing = [name for name, path in RS.items() if not path.is_file()]
    if missing:
        print("SKIP rust files " + ",".join(missing))
    else:
        texts = {name: path.read_text(encoding="utf-8") for name, path in RS.items()}
        check_roaring_rs(rec, texts["roaring"])
        check_dict_rs(rec, texts["dict"])
        check_col_rs(rec, texts["col"])
    buckets = {}
    for name in rec.same:
        buckets.setdefault(_bucket(name), [0, 0])[0] += 1
    for name, _detail in rec.diff:
        buckets.setdefault(_bucket(name), [0, 0])[1] += 1
    print("TOTAL %d" % (len(rec.same) + len(rec.diff)))
    print("SAME %d" % len(rec.same))
    print("DIFF %d" % len(rec.diff))
    for key in sorted(buckets):
        same_n, diff_n = buckets[key]
        print("BUCKET %s same=%d diff=%d" % (key, same_n, diff_n))
    for name, detail in rec.diff:
        print("DIFF\t%s\t%s" % (name, detail))
    style_ok = sum(1 for _n, ok, _a, _b in diag["column_vector_style"] if ok)
    print("COLUMN_VECTOR_STYLE %d/%d" % (style_ok, len(diag["column_vector_style"])))
    for name, ok, slen, elen in diag["column_vector_style"]:
        print("COLSTYLE\t%s\t%s\tspec_len=%d\tvec_len=%d" % (name, ok, slen, elen))
    return 0 if not rec.diff else 1


if __name__ == "__main__":
    sys.exit(main())
