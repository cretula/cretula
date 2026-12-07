#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# The list to sign for a release, release-v<version>.txt:
#
#   cretula release manifest v1
#   version: <version>
#   commit: <40 hex>
#   ci-run: <id of the ci run that passed on the commit>
#   artifact: <sha256> <name>-<version>.crate
#   artifact: <sha256> <the SBOM: sbom.cdx.json or sbom.md>
#   file: <sha256> <path inside the .crate>
#   ...
#
# LF line endings, one trailing newline, nothing else. The .crate is the
# first artifact; `file:` lines cover every file in the .crate, sorted
# bytewise by path. `cargo package` writes the same .crate for the same
# commit and toolchain, so its hash is listed as well.
#
#   release_manifest.sh build <.crate> <commit> <ci-run> [artifact...]
#       Prints the manifest for a .crate built from <commit>. Refuses a
#       .crate whose Cargo.toml names any dependency or whose Cargo.lock
#       lists any package but its own: `cargo publish` packs the commit
#       again, and a dependency could resolve to another version by then.
#   release_manifest.sh check <manifest> [<version> <commit>]
#       Checks the format, and the version and commit when given.
#   release_manifest.sh compare <expected> <actual>
#       Checks that both list the same version, commit, artifacts and
#       files with the same hashes; prints "manifest match N/N".
#   release_manifest.sh sbom <.crate> <out-dir>
#       Run at the top of a checkout of the release commit. Writes the SBOM
#       to attach into <out-dir> and prints its path, and nothing else, on
#       standard output: sbom.cdx.json once the checkout's
#       docs/security/SBOM_VALIDATION.md records the schema check as passed
#       ("| Result | pass"), otherwise a copy of the checkout's
#       docs/security/sbom.md. The JSON comes from sbom.sh and is checked by
#       check_sbom.sh next to this script, never from the checkout, so
#       checking a commit runs no program from that commit. sbom.sh must
#       print the same bytes for the same .crate, or the rebuild
#       comparisons fail.

set -eu

prog=release_manifest
die() { echo "$prog: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

HEADER='cretula release manifest v1'
VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        h=$(sha256sum "$1")
    else
        h=$(shasum -a 256 "$1")
    fi
    h=${h%% *}
    printf '%s\n' "$h" | grep -Eq '^[0-9a-f]{64}$' || die "cannot hash $1"
    printf '%s\n' "$h"
}

is() { printf '%s\n' "$2" | grep -Eq "$1"; }

# no_dependencies <unpacked dir> <.crate name> <package name> <version>:
# a release takes nothing from a registry. `cargo publish` packs the commit
# again, and a dependency could resolve to another version then; so a
# Cargo.toml that names any dependency table or key, and a Cargo.lock that
# lists anything but the package itself, are refused. Only table names and
# keys count: a string value (a description that says "dependencies.") is
# not read, and a quoted key or table name with a backslash escape, which
# could spell "dependencies" another way, is refused.
no_dependencies() {
    LC_ALL=C awk -v q="'" '
# mlend(s, i, c): where the multi-line string quoted with c c c that goes
# on at s[i] ends: the index just past its closing quotes, or 0 when it
# runs on past this line. In a basic one (c is ") a backslash escapes the
# next character; a run of three to five quotes closes it, the first one
# or two being part of the string.
function mlend(s, i, c,   n) {
    while (i <= length(s)) {
        if (c == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 1) == c) {
            n = 0
            while (substr(s, i + n, 1) == c) n++
            if (n >= 3) return i + n
            i += n; continue
        }
        i++
    }
    return 0
}
# scan(line, header): the line with every string value replaced by "" and
# every quoted key (every string in a table name) unquoted; a comment ends
# it. Sets esc for a key with a backslash. ml holds the quote character of
# a multi-line string that runs on past this line.
function scan(s, header,   out, i, c, j, k, str, rest) {
    out = ""
    if (ml != "") {
        j = mlend(s, 1, ml)
        if (!j) return ""
        s = substr(s, j); ml = ""; out = "\"\""
    }
    i = 1
    while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "#") break
        if (c == "\"" || c == q) {
            if (substr(s, i, 3) == c c c) {
                j = mlend(s, i + 3, c)
                if (!j) { ml = c; return out "\"\"" }
                out = out "\"\""; i = j; continue
            }
            str = ""; j = i + 1
            while (j <= length(s)) {
                k = substr(s, j, 1)
                if (c == "\"" && k == "\\") { str = str k substr(s, j + 1, 1); j += 2; continue }
                if (k == c) break
                str = str k; j++
            }
            rest = substr(s, j + 1); sub(/^[ \t]*/, "", rest)
            if (header || rest ~ /^[=.]/) {
                if (index(str, "\\")) esc = 1
                out = out str
            } else out = out "\"\""
            i = j + 1; continue
        }
        out = out c; i++
    }
    return out
}
{ sub(/\r$/, "") }
ml == "" && /^[[:space:]]*\[/ {
    h = scan($0, 1); gsub(/[[:space:]]/, "", h)
    if (esc) { print "escaped table name: " $0; exit 1 }
    if (h ~ /(^|\.|\[)(dev[-_]|build[-_])?dependencies(\.|\]|$)/) { print; exit 1 }
    next
}
{
    t = scan($0, 0)
    if (esc) { print "escaped key: " $0; exit 1 }
    if (t ~ /(^|[^A-Za-z0-9_-])(dev[-_]|build[-_])?dependencies[[:space:]]*[=.]/) { print; exit 1 }
}' "$1/Cargo.toml" > "$tmp/deps" ||
        die "$2: Cargo.toml names a dependency: $(head -n 1 "$tmp/deps")"
    [ -f "$1/Cargo.lock" ] || return 0
    LC_ALL=C awk -v name="$3" -v version="$4" '
{ sub(/\r$/, "") }
/^#/ || /^$/ { next }
!pkg && /^version = [0-9]+$/ { next }
!pkg && $0 == "[[package]]" { pkg = 1; next }
pkg && !n && $0 == "name = \"" name "\"" { n = 1; next }
pkg && !v && $0 == "version = \"" version "\"" { v = 1; next }
{ print; bad = 1; exit 1 }
END { if (!bad && !(pkg && n && v)) { print "(no [[package]] " name " " version ")"; exit 1 } }' "$1/Cargo.lock" > "$tmp/deps" ||
        die "$2: Cargo.lock lists more than $3 $4: $(head -n 1 "$tmp/deps")"
}

build() {
    crate=$1 commit=$2 run=$3
    shift 3
    [ -f "$crate" ] || die "no such file: $crate"
    is '^[0-9a-f]{40}$' "$commit" || die "not a full commit SHA: $commit"
    is '^[1-9][0-9]*$' "$run" || die "not a run id: $run"
    base=$(basename "$crate")
    stem=${base%.crate}
    [ "$stem.crate" = "$base" ] || die "not a .crate file name: $base"
    mkdir "$tmp/x"
    tar -xzf "$crate" -C "$tmp/x" || die "cannot unpack $crate"
    [ "$(ls -A "$tmp/x")" = "$stem" ] || die "$base does not hold exactly one directory $stem"
    d=$tmp/x/$stem
    [ -z "$(find "$d" ! -type f ! -type d)" ] || die "$base holds something that is not a regular file"
    name=$(awk '/^\[/ { s = $0 } s == "[package]" && /^name = "/ { sub(/^name = "/, ""); sub(/"$/, ""); print; exit }' "$d/Cargo.toml")
    version=$(awk '/^\[/ { s = $0 } s == "[package]" && /^version = "/ { sub(/^version = "/, ""); sub(/"$/, ""); print; exit }' "$d/Cargo.toml")
    is "$VERSION_RE" "$version" || die "$base: no usable version in Cargo.toml"
    [ "$name-$version" = "$stem" ] || die "$base: Cargo.toml says $name $version"
    [ -f "$d/.cargo_vcs_info.json" ] || die "$base was not packaged from a git checkout (.cargo_vcs_info.json missing)"
    vcs=$(sed -n 's/^ *"sha1": *"\([0-9a-f]*\)",*$/\1/p' "$d/.cargo_vcs_info.json")
    [ "$vcs" = "$commit" ] || die "$base was packaged from commit ${vcs:-?}, not $commit"
    ! grep -q '"dirty"' "$d/.cargo_vcs_info.json" || die "$base was packaged from a checkout with uncommitted changes"
    no_dependencies "$d" "$base" "$name" "$version"
    (cd "$d" && find . -type f) | sed 's|^\./||' | LC_ALL=C sort > "$tmp/files"
    bad=$(LC_ALL=C grep -Ev '^[A-Za-z0-9._+-][A-Za-z0-9._+/-]*$' "$tmp/files" | head -n 1) || true
    [ -z "$bad" ] || die "$base: path not allowed in a manifest: $bad"
    ! LC_ALL=C grep -Eq '(^|/)\.\.?(/|$)|//' "$tmp/files" || die "$base: path with . or .. segments"
    printf '%s\nversion: %s\ncommit: %s\nci-run: %s\n' "$HEADER" "$version" "$commit" "$run"
    printf 'artifact: %s %s\n' "$(sha256 "$crate")" "$base"
    for a in "$@"; do
        [ -f "$a" ] || die "no such file: $a"
        an=$(basename "$a")
        is '^[A-Za-z0-9][A-Za-z0-9._+-]*$' "$an" || die "artifact name not allowed: $an"
        [ "$an" != "$base" ] || die "artifact listed twice: $an"
        printf 'artifact: %s %s\n' "$(sha256 "$a")" "$an"
    done
    while IFS= read -r p; do
        printf 'file: %s %s\n' "$(sha256 "$d/$p")" "$p"
    done < "$tmp/files"
}

check() {
    m=$1
    [ -f "$m" ] || die "no such file: $m"
    [ -s "$m" ] || die "$m is empty"
    [ "$(tail -c 1 "$m" | od -An -tx1 | tr -d ' \n')" = 0a ] || die "$m does not end with a newline"
    LC_ALL=C awk -v header="$HEADER" -v vre="$VERSION_RE" -v want_v="${2-}" -v want_c="${3-}" -v src="$m" '
function fail(m) { printf "release_manifest: %s line %d: %s\n", src, NR, m > "/dev/stderr"; bad = 1; exit 1 }
NR == 1 { if ($0 != header) fail("first line is not \"" header "\""); next }
NR == 2 {
    if (substr($0, 1, 9) != "version: " || substr($0, 10) !~ vre) fail("expected \"version: <version>\"")
    v = substr($0, 10)
    if (want_v != "" && v != want_v) fail("version is " v ", expected " want_v)
    next
}
NR == 3 {
    if ($0 !~ /^commit: [0-9a-f]+$/ || length($0) != 48) fail("expected \"commit: <40 hex>\"")
    if (want_c != "" && substr($0, 9) != want_c) fail("commit is " substr($0, 9) ", expected " want_c)
    next
}
NR == 4 { if ($0 !~ /^ci-run: [1-9][0-9]*$/) fail("expected \"ci-run: <run id>\""); next }
/\t|  | $/ { fail("fields not separated by exactly one space") }
/^artifact: / {
    if (files) fail("artifact line after file lines")
    if (NF != 3 || $2 !~ /^[0-9a-f]+$/ || length($2) != 64 || $3 !~ /^[A-Za-z0-9][A-Za-z0-9._+-]*$/) fail("bad artifact line")
    if (seen["a " $3]++) fail("artifact listed twice: " $3)
    if (++arts == 1 && $3 !~ /\.crate$/) fail("the first artifact is not the .crate")
    if (arts == 1 && substr($3, length($3) - length(v) - 6) != "-" v ".crate") fail("the .crate is not for version " v)
    next
}
/^file: / {
    if (!arts) fail("file line before any artifact line")
    if (NF != 3 || $2 !~ /^[0-9a-f]+$/ || length($2) != 64 || $3 !~ /^[A-Za-z0-9._+-][A-Za-z0-9._+\/-]*$/) fail("bad file line")
    if ($3 ~ /(^|\/)\.\.?(\/|$)/ || $3 ~ /\/\//) fail("path with . or .. segments")
    if (files++ && !(($3 "") > (last ""))) fail("file paths not sorted or listed twice: " $3)
    last = $3
    next
}
{ fail("unexpected line") }
END {
    if (bad) exit 1
    if (NR < 4) { printf "release_manifest: %s ends early\n", src > "/dev/stderr"; exit 1 }
    if (!arts) fail("no artifact lines")
    if (!files) fail("no file lines")
}' "$m"
}

compare() {
    check "$1"
    check "$2"
    LC_ALL=C awk '
FNR == 2 || FNR == 3 { if (FILENAME == ARGV[1]) head[FNR] = $0; else if (head[FNR] != $0) { printf "release_manifest: %s differs: %s vs %s\n", (FNR == 2 ? "version" : "commit"), head[FNR], $0 > "/dev/stderr"; bad = 1 } }
FNR > 4 {
    k = $1 " " $3
    if (FILENAME == ARGV[1]) { want[k] = $2; n++ }
    else {
        got[k] = 1
        if (!(k in want)) { printf "release_manifest: %s is built but not in the expected manifest\n", k > "/dev/stderr"; bad = 1 }
        else if ((want[k] "") != ($2 "")) { printf "release_manifest: %s has hash %s, expected %s\n", k, $2, want[k] > "/dev/stderr"; bad = 1 }
        else ok++
    }
}
END {
    for (k in want) if (!(k in got)) { printf "release_manifest: %s is in the expected manifest but was not built\n", k > "/dev/stderr"; bad = 1 }
    if (bad) { printf "release_manifest: manifest mismatch (%d of %d entries match)\n", ok, n > "/dev/stderr"; exit 1 }
    printf "manifest match %d/%d\n", ok, n
}' "$1" "$2"
}

sbom() {
    crate=$1 out=$2
    [ -f "$crate" ] || die "no such file: $crate"
    [ -d "$out" ] || die "no such directory: $out"
    # The JSON SBOM ships only when the validation record says exactly
    # "| Result | pass |" once and no row is still pending or failed.
    if [ -f docs/security/SBOM_VALIDATION.md ] &&
        [ "$(grep -Ec '^\| Result \| pass \|[[:space:]]*$' docs/security/SBOM_VALIDATION.md)" = 1 ] &&
        ! grep -Eiq '\|[[:space:]]*(pending|fail|failed)[[:space:]]*\|' docs/security/SBOM_VALIDATION.md; then
        sh "$here/sbom.sh" "$crate" > "$out/sbom.cdx.json" || die "sbom.sh failed"
        # Its "sbom fields ok" goes to standard error: standard output is
        # the path the caller reads.
        sh "$here/check_sbom.sh" "$out/sbom.cdx.json" >&2 || die "check_sbom.sh rejected the SBOM"
        printf '%s\n' "$out/sbom.cdx.json"
    elif [ -f docs/security/sbom.md ]; then
        cp docs/security/sbom.md "$out/sbom.md"
        printf '%s\n' "$out/sbom.md"
    else
        die "no SBOM: run this at the top of the checkout; docs/security/sbom.md is missing"
    fi
}

[ $# -ge 1 ] || die "usage: release_manifest.sh build|check|compare|sbom ..."
cmd=$1
shift
case "$cmd" in
build)
    [ $# -ge 3 ] || die "usage: release_manifest.sh build <.crate> <commit> <ci-run> [artifact...]"
    build "$@"
    ;;
check)
    [ $# -eq 1 ] || [ $# -eq 3 ] || die "usage: release_manifest.sh check <manifest> [<version> <commit>]"
    check "$@"
    ;;
compare)
    [ $# -eq 2 ] || die "usage: release_manifest.sh compare <expected> <actual>"
    compare "$1" "$2"
    ;;
sbom)
    [ $# -eq 2 ] || die "usage: release_manifest.sh sbom <.crate> <out-dir>"
    sbom "$1" "$2"
    ;;
*)
    die "unknown command: $cmd"
    ;;
esac
