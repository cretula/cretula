#!/bin/sh
set -u
cd "$(dirname "$0")/.." || exit 1
expected=docs/spec/package_files.txt
actual=$(mktemp) || exit 1
trap 'rm -f "$actual"' EXIT
cargo package --list --allow-dirty 2>/dev/null | LC_ALL=C sort > "$actual" || { echo "cargo package --list failed"; exit 1; }
if diff -u "$expected" "$actual"; then
    echo "package list ok"
else
    echo "package list differs from $expected"
    exit 1
fi
