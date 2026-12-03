#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 37 個合併測試案例跑過 `merge_ref`，輸出 results.tsv。

每個案例都跑「ours/theirs」與「theirs/ours」兩次；結果位元組或衝突原因不同
就標成不對稱（規格要求合併可交換）。

用法：
    python run_v11.py [--case 07] [--verbose]

輸出：
    results.tsv   case <TAB> clean|conflict <TAB> 原因或結果檔 SHA-256
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

import merge_ref as mr

HERE = Path(__file__).resolve().parent
V11 = HERE.parent.parent / "testdata" / "v11"
SIDES = ("base", "ours", "theirs")


def read_side(root: Path):
    files = {}
    if not root.is_dir():
        return files
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            if rel.endswith(".vtx"):
                files[rel] = path.read_bytes()
    return files


def digest(result) -> str:
    if len(result) == 1:
        return hashlib.sha256(next(iter(result.values()))).hexdigest()
    parts = []
    for name in sorted(result):
        parts.append("%s:%s" % (name, hashlib.sha256(result[name]).hexdigest()))
    return ";".join(parts)


def run_case(case: Path):
    files = {}
    for side in SIDES:
        files[side] = read_side(case / side)

    status, payload = mr.merge_tree(files["base"], files["ours"], files["theirs"])
    status2, payload2 = mr.merge_tree(files["base"], files["theirs"], files["ours"])

    swapped_same = True
    if status != status2:
        swapped_same = False
    elif status == "clean":
        swapped_same = payload == payload2
    else:
        swapped_same = [str(r) for r in payload] == [str(r) for r in payload2]

    if status == "clean":
        column = digest(payload)
        detail = "clean %d file(s)" % len(payload)
    else:
        column = "; ".join(str(r) for r in payload)
        detail = "conflict: " + column
    return status, column, swapped_same, detail, payload


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default=None, help="只跑名稱含這個字串的案例")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--out", default=str(HERE / "results.tsv"))
    args = ap.parse_args(argv)

    cases = sorted(p for p in V11.iterdir() if p.is_dir())
    if args.case:
        cases = [c for c in cases if args.case in c.name]

    rows = []
    stats = {}
    codes = {}
    asymmetric = []
    for case in cases:
        status, column, same, detail, _payload = run_case(case)
        rows.append((case.name, status, column))
        stats[status] = stats.get(status, 0) + 1
        if not same:
            asymmetric.append(case.name)
        if status == "conflict":
            for r in column.split("; "):
                code = r.split(" ", 1)[0]
                codes[code] = codes.get(code, 0) + 1
        if args.verbose:
            print("%-34s %-8s %s" % (case.name, status, detail))

    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("case\tresult\treason_or_sha256\n")
        for name, status, column in rows:
            fh.write("%s\t%s\t%s\n" % (name, status, column))

    print("cases: %d  clean: %d  conflict: %d"
          % (len(rows), stats.get("clean", 0), stats.get("conflict", 0)))
    if codes:
        print("conflict codes: " + ", ".join("%s=%d" % kv for kv in sorted(codes.items())))
    if asymmetric:
        print("NOT SYMMETRIC: " + ", ".join(asymmetric), file=sys.stderr)
        return 1
    print("symmetric: all %d cases" % len(rows))
    print("wrote " + args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
