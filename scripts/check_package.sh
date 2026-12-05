#!/bin/sh
set -u
cd "$(dirname "$0")/.." || exit 1
expected=docs/spec/package_files.txt
actual=$(mktemp) || exit 1
trap 'rm -f "$actual"' EXIT
listing=$(cargo package --list --allow-dirty 2>/dev/null) || { echo "cargo package --list failed"; exit 1; }
# .cargo_vcs_info.json is generated only inside a git checkout; it is not a source file.
printf '%s\n' "$listing" | grep -v '^\.cargo_vcs_info\.json$' | LC_ALL=C sort > "$actual"
if diff -u "$expected" "$actual"; then
    echo "package list ok"
else
    echo "package list differs from $expected"
    exit 1
fi
