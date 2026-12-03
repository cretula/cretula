# -*- coding: utf-8 -*-
"""Discover and run every test_*.py under this directory.

VTB1 is registered by discovery as test_vtb1_ref.py.

Standard library only. Python 3.9 or newer. The process exit code is 0 when
every file passes, and 1 when any file is missing, crashes, or fails.
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RAN = re.compile(r"^Ran (\d+) test")


def discover():
    found = []
    for dirpath, dirnames, filenames in os.walk(HERE):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for name in sorted(filenames):
            if name.startswith("test_") and name.endswith(".py"):
                found.append(os.path.join(dirpath, name))
    found.sort()
    return found


def _items(text):
    count = None
    for line in text.splitlines():
        match = RAN.match(line.strip())
        if match:
            count = int(match.group(1))
    return count


def main():
    files = discover()
    if not files:
        print("no test_*.py found")
        return 1
    failed = 0
    total_items = 0
    print("%-32s %8s  %s" % ("file", "items", "result"))
    for path in files:
        rel = os.path.relpath(path, HERE).replace(os.sep, "/")
        proc = subprocess.run(
            [sys.executable, path],
            cwd=os.path.dirname(path),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        text = proc.stdout or ""
        items = _items(text)
        if items is None:
            shown = "-"
        else:
            shown = str(items)
            total_items += items
        if proc.returncode == 0:
            result = "OK"
        else:
            result = "FAIL exit %d" % proc.returncode
            failed += 1
        print("%-32s %8s  %s" % (rel, shown, result))
        if proc.returncode != 0:
            tail = text.splitlines()[-40:]
            sys.stdout.write("\n".join(tail))
            sys.stdout.write("\n---\n")
    print("files=%d items=%d failed=%d" % (len(files), total_items, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
