#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Recomputes a release manifest from the commit it names, independently of
# Actions, before anyone signs it:
#
#   recompute_manifest.sh <commit> <manifest>
#
# Run it inside a clone that has <commit>. It checks the commit out in a
# fresh clone, packages it with `cargo package --no-verify` (no build),
# checks that the .crate holds exactly what `cargo package --list` names,
# hashes the .crate, the SBOM (release_manifest.sh sbom) and every file in
# the .crate with SHA-256, and compares entry by entry. Prints
# "manifest match N/N"; any difference fails, and the manifest must not be
# signed.

set -eu

prog=recompute_manifest
die() { echo "$prog: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

[ $# -eq 2 ] || die "usage: recompute_manifest.sh <commit> <manifest>"
commit=$1
manifest=$2
printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "not a full commit SHA: $commit"
[ -f "$manifest" ] || die "no such file: $manifest"
sh "$here/release_manifest.sh" check "$manifest" || die "manifest rejected"
grep -qx "commit: $commit" "$manifest" || die "the manifest is for another commit"
run=$(sed -n 's/^ci-run: //p' "$manifest")

top=$(git rev-parse --show-toplevel) || die "run this inside a git clone that has $commit"
git -C "$top" cat-file -e "$commit^{commit}" 2>/dev/null || die "commit $commit is not in $top; fetch it first"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

git clone --quiet --no-checkout "$top" "$tmp/src"
git -C "$tmp/src" -c advice.detachedHead=false checkout --quiet --detach "$commit"
(cd "$tmp/src" && CARGO_TARGET_DIR="$tmp/target" cargo package --no-verify --quiet) \
    || die "cargo package failed"
(cd "$tmp/src" && CARGO_TARGET_DIR="$tmp/target" cargo package --list --quiet) | LC_ALL=C sort > "$tmp/list"
set -- "$tmp/target/package/"*.crate
[ $# -eq 1 ] && [ -f "$1" ] || die "expected one .crate in $tmp/target/package"
crate=$1

mkdir "$tmp/out"
sbom=$(cd "$tmp/src" && sh "$here/release_manifest.sh" sbom "$crate" "$tmp/out") || die "no SBOM"
sh "$here/release_manifest.sh" build "$crate" "$commit" "$run" "$sbom" > "$tmp/actual"
sed -n 's/^file: [0-9a-f]* //p' "$tmp/actual" > "$tmp/files"
cmp -s "$tmp/list" "$tmp/files" || die "cargo package --list and the .crate disagree"
sh "$here/release_manifest.sh" compare "$manifest" "$tmp/actual"
echo "ci-run in the manifest: $run (it must be the ci run whose release-candidate run you took the list from)"
