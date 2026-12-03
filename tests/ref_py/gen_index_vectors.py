# -*- coding: utf-8 -*-
"""Regenerate index_vectors.json from index_ref (index wire format).

Run from this directory:

    python3 gen_index_vectors.py

Roaring bytes and dictionary keys that the spec accepts are rewritten from
the same inputs as before. An empty facet is recorded as a rejection.
Column bytes use the section 9.6 scan payload (SCN1), except rows_0, which
is the empty SEG1 segment manifest.
"""

from __future__ import annotations

import json
import os

import index_ref as ref
import names


def expand(case):
    if "values" in case:
        return list(case["values"])
    out = []
    for spec in case.get("ranges", []):
        if len(spec) == 2:
            out.extend(range(spec[0], spec[1]))
        else:
            out.extend(range(spec[0], spec[1], spec[2]))
    return out


def bitmap_of(case):
    ranges = case.get("ranges")
    if ranges is not None and len(ranges) == 1 and len(ranges[0]) == 2:
        return ref.Bitmap.from_range(ranges[0][0], ranges[0][1])
    return ref.Bitmap.from_values(expand(case))


def canonical(tag, value):
    if tag in (ref.TypeTag.Str, ref.TypeTag.Ref):
        return value.encode("utf-8")
    if tag in (ref.TypeTag.Int, ref.TypeTag.Date):
        return ref.order_i64(int(value))
    return b"\x01" if value else b"\x00"


def column_bytes(values):
    if len(values) == 0:
        return ref.Segment.build([], 1, 0).encode().manifest
    rows = [
        ref.ProjRow(("%08d" % i).encode("ascii"), [value], [], None)
        for i, value in enumerate(values)
    ]
    return ref.Segment.build(rows, 1, 0).encode().blobs[1][7:]


def roaring_cases():
    return [
        {"name": "empty", "values": []},
        {"name": "single_zero", "values": [0]},
        {"name": "single_high", "values": [1000]},
        {"name": "array_small", "values": [1, 2, 3]},
        {"name": "run_small", "values": [1, 2, 3, 4]},
        {"name": "scattered", "values": [0, 2, 4, 6, 8, 10]},
        {"name": "two_containers", "values": [1, 65537]},
        {"name": "key_65535", "values": [(65535 << 16) + 7]},
        {"name": "max_value", "values": [0xFFFFFFFF]},
        {"name": "boundary_65535_65536", "values": [65535, 65536]},
        {"name": "card_4096_run", "ranges": [[0, 4096]]},
        {"name": "card_4096_array", "ranges": [[0, 8192, 2]]},
        {"name": "card_4097_run", "ranges": [[0, 4097]]},
        {"name": "card_4097_bitmap", "ranges": [[0, 8194, 2]]},
        {"name": "card_65535", "ranges": [[0, 65535]]},
        {"name": "full_container", "ranges": [[0, 65536]]},
        {"name": "four_run_containers",
         "ranges": [[0, 4], [65536, 65540],
                    [131072, 131076], [196608, 196612]]},
        {"name": "adjacent_runs_merge",
         "values": [0, 1, 2, 100, 101, 102]},
        {"name": "mixed_containers",
         "ranges": [[0, 3], [65536, 65540], [131072, 139264]]},
    ]


def dict_cases():
    s = ref.TypeTag.Str
    i = ref.TypeTag.Int
    b = ref.TypeTag.Bool
    r = ref.TypeTag.Ref
    d = ref.TypeTag.Date
    return [
        {"name": "str_gb", "table": "posts", "segment": 0,
         "facet": "region", "tag": s, "value": "gb"},
        {"name": "str_empty", "table": "posts", "segment": 0,
         "facet": "region", "tag": s, "value": ""},
        {"name": "str_utf8", "table": "文章", "segment": 7,
         "facet": "標題", "tag": s, "value": "臺灣"},
        {"name": "str_len_512", "table": "posts", "segment": 0,
         "facet": "body", "tag": s, "value": "a" * 512},
        {"name": "str_len_513", "table": "posts", "segment": 0,
         "facet": "body", "tag": s, "value": "a" * 513},
        {"name": "int_zero", "table": "t", "segment": 0,
         "facet": "n", "tag": i, "value": 0},
        {"name": "int_minus1", "table": "t", "segment": 0,
         "facet": "n", "tag": i, "value": -1},
        {"name": "int_42", "table": "t", "segment": 0,
         "facet": "n", "tag": i, "value": 42},
        {"name": "int_max", "table": "t", "segment": 0,
         "facet": "n", "tag": i, "value": (1 << 63) - 1},
        {"name": "int_min", "table": "t", "segment": 0,
         "facet": "n", "tag": i, "value": -(1 << 63)},
        {"name": "bool_false", "table": "t", "segment": 2,
         "facet": "flag", "tag": b, "value": False},
        {"name": "bool_true", "table": "t", "segment": 2,
         "facet": "flag", "tag": b, "value": True},
        {"name": "ref", "table": "edges", "segment": 1,
         "facet": "to", "tag": r, "value": "posts/1"},
        {"name": "date_zero", "table": "events", "segment": 3,
         "facet": "day", "tag": d, "value": 0},
        {"name": "date_minus1", "table": "events", "segment": 3,
         "facet": "day", "tag": d, "value": -1},
        {"name": "segment_max", "table": "t", "segment": 0xFFFFFFFF,
         "facet": "x", "tag": s, "value": "v"},
        {"name": "facet_empty", "table": "t", "segment": 0,
         "facet": "", "tag": s, "value": "v"},
    ]


def column_cases():
    return [
        {"name": "rows_0", "values": []},
        {"name": "single_zero", "values": [0]},
        {"name": "mixed_none", "values": [1, None, 3, 4]},
        {"name": "all_none", "values": [None, None, None]},
        {"name": "width1_max", "values": [0, 255]},
        {"name": "width2_min", "values": [0, 256]},
        {"name": "width2_max", "values": [0, 65535]},
        {"name": "width4_min", "values": [0, 65536]},
        {"name": "width4_max", "values": [0, 0xFFFFFFFF]},
        {"name": "width8_min", "values": [0, 0x100000000]},
        {"name": "i64_extremes", "values": [-(1 << 63), (1 << 63) - 1]},
        {"name": "dates", "values": [-1, 0, 1]},
        {"name": "dense_1024", "ranges": [[0, 1024]]},
    ]


def build():
    doc = {
        "format": names.INDEX_FORMAT,
        "source": "index wire format (roaring, dict keys, column scan)",
        "generated_by": "gen_index_vectors.py (import index_ref)",
        "notes": [
            "Roaring: values or half-open ranges in, hex out. Cookie 12346 or 12347, little-endian.",
            "Dictionary keys: canonical_hex is the value tail. hex is encode_key. reject means the spec refuses the key.",
            "Empty facet (facet_empty) is Invalid facet name. The old hex 74000000000000010076 is not a key.",
            "Columns other than rows_0 are the section 9.6 scan payload: SCN1, u32 row count, u8 width, i64 min only when width is not 0, presence bits, then deltas.",
            "An all-absent column has width 0 and no min or deltas. rows_0 is the 16-byte SEG1 manifest of an empty segment, not a scan payload.",
            "The previous file used min-then-width with no SCN1, and width 1 for an all-absent column. Those 13 column hexes plus facet_empty disagreed with section 9.",
        ],
        "roaring": [],
        "dict_keys": [],
        "columns": [],
    }
    for case in roaring_cases():
        bm = bitmap_of(case)
        entry = {"name": case["name"]}
        if "values" in case:
            entry["values"] = case["values"]
        else:
            entry["ranges"] = case["ranges"]
        entry["cardinality"] = bm.cardinality()
        entry["hex"] = bm.encode().hex()
        doc["roaring"].append(entry)
    for case in dict_cases():
        canon = canonical(case["tag"], case["value"])
        entry = {
            "name": case["name"],
            "table": case["table"],
            "segment": case["segment"],
            "facet": case["facet"],
            "tag": case["tag"],
            "value": case["value"],
            "canonical_hex": canon.hex(),
        }
        try:
            key = ref.encode_key(
                case["table"], case["segment"], case["facet"], case["tag"], canon
            )
        except ref.SpecError as exc:
            entry["reject"] = exc.kind + ":" + exc.what
        else:
            entry["hex"] = key.hex()
        doc["dict_keys"].append(entry)
    for case in column_cases():
        vals = expand(case)
        entry = {"name": case["name"], "rows": len(vals)}
        if "values" in case:
            entry["values"] = list(vals)
        else:
            entry["ranges"] = case["ranges"]
        entry["hex"] = column_bytes(vals).hex()
        doc["columns"].append(entry)
    return doc


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "index_vectors.json")
    text = json.dumps(build(), ensure_ascii=False, indent=1) + "\n"
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print("wrote %s (%d bytes)" % (path, len(text.encode("utf-8"))))


if __name__ == "__main__":
    main()
