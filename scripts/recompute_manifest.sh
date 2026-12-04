#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Recomputes a release manifest from the commit it names, independently of
# Actions, before anyone signs it:
#
#   recompute_manifest.sh <commit> <manifest>
#
# Run it inside a clone that has <commit>, with this script from a commit
# you already trust: it and the scripts next to it run, the commit's do not.
# It checks the commit out in a fresh clone, refuses one that could make
# cargo run its own programs (.cargo folder, build script, toolchain by
# path), packages it with `cargo package --no-verify` (no build),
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

# cargo runs programs that the commit itself can name: those in a .cargo
# configuration (wrappers, credential providers), a build script when it
# compiles, a toolchain given by path in rust-toolchain.toml. The packaging
# below compiles nothing (--no-verify); none of these may be present, and
# the toolchain is fixed to the commit's plain X.Y.Z channel.
s=$tmp/src
[ ! -e "$s/.cargo" ] || die "the commit has a .cargo folder; not running cargo on it"
[ ! -e "$s/build.rs" ] || die "the commit has a build script (build.rs); not running cargo on it"
if awk '/^\[/ { t = $0 } t == "[package]" && /^[[:space:]]*build[[:space:]]*=/ { f = 1 } END { exit !f }' "$s/Cargo.toml"; then
    die "the commit's Cargo.toml names a build script; not running cargo on it"
fi
[ ! -e "$s/rust-toolchain" ] || die "the commit has a rust-toolchain file; only rust-toolchain.toml with a plain channel is accepted"
if [ -e "$s/rust-toolchain.toml" ]; then
    ! grep -Eq '^[[:space:]]*path[[:space:]]*=' "$s/rust-toolchain.toml" || die "rust-toolchain.toml names a toolchain by path"
    channel=$(sed -n 's/^channel = "\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)"$/\1/p' "$s/rust-toolchain.toml")
    [ -n "$channel" ] || die "rust-toolchain.toml does not name a plain X.Y.Z channel"
    RUSTUP_TOOLCHAIN=$channel
    export RUSTUP_TOOLCHAIN
fi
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
