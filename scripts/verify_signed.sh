#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Checks the maintainer's signature on a release manifest with key
# continuity: the keys come from the allowed_signers of the previous
# release. If this release changes allowed_signers, the new file must be
# signed (allowed_signers.sig, namespace cretula-release-signers) by a key
# from the previous one. The first signed release has no previous one: its
# allowed_signers is used only if it lists exactly the keys whose SHA-256
# fingerprints the caller pins (first use).
#
#   verify_signed.sh verify <prev-allowed_signers | first-use:<fingerprints>> \
#       <allowed_signers> <allowed_signers.sig|-> <manifest> <manifest.sig> \
#       <version> <commit>
#       Checks the signatures as above, then the manifest's format,
#       version and commit. <fingerprints> is a file with one
#       SHA256:<base64> fingerprint per line.
#   verify_signed.sh previous <version> <index-file>
#       Reads a crates.io sparse-index file (one JSON object per line).
#       Prints "first-use" when no version at or above the first signed
#       release (FIRST_SIGNED) is listed, <version> itself not counted (a
#       release that was published and is being finished). Otherwise
#       prints "<version> <sha256>" of the highest version below <version>
#       by SemVer precedence, which must itself be a signed release; fails
#       if there is none, so key continuity never falls back to first use
#       once a signed release exists.
#   verify_signed.sh fingerprints <allowed_signers>
#       Prints the SHA-256 fingerprint of every key, one per line, sorted;
#       fails on a line that is not "<principal> <key type> <base64>".
#
# Needs ssh-keygen with -Y (OpenSSH 8.2 or later).

set -euf

prog=verify_signed
die() { echo "$prog: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

NS_RELEASE=cretula-release
NS_SIGNERS=cretula-release-signers
# The first release signed this way. 0.2.0-0 is below every 0.2.0
# pre-release, so those count as signed too.
FIRST_SIGNED=0.2.0-0

has_keys() {
    grep -Eq '^[[:space:]]*[^#[:space:]]' "$1"
}

# sshsig_verify <allowed_signers> <namespace> <sig> <message>
sshsig_verify() {
    principals=$(ssh-keygen -Y find-principals -s "$3" -f "$1" 2>/dev/null) || {
        echo "$prog: $3 is not signed by a key in $1" >&2
        return 1
    }
    for p in $principals; do
        if ssh-keygen -Y verify -f "$1" -I "$p" -n "$2" -s "$3" < "$4"; then
            return 0
        fi
    done
    echo "$prog: $3 is not a valid \"$2\" signature over $4" >&2
    return 1
}

# fingerprints <allowed_signers>: one SHA256 fingerprint per key line, sorted.
fingerprints() {
    [ -f "$1" ] || die "no such file: $1"
    fp_tmp=$(mktemp -d)
    n=0
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in '' | '#'*) continue ;; esac
        printf '%s\n' "$line" | grep -Eq '^[^[:space:]]+ (ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+=*$' \
            || { rm -rf "$fp_tmp"; die "$1: not \"<principal> <key type> <base64>\": $line"; }
        n=$((n + 1))
        printf '%s\n' "${line#* }" > "$fp_tmp/key.pub"
        fp=$(ssh-keygen -l -E sha256 -f "$fp_tmp/key.pub" 2>/dev/null | awk 'NR == 1 { print $2 }')
        printf '%s\n' "$fp" | grep -Eq '^SHA256:[A-Za-z0-9+/]{43}$' \
            || { rm -rf "$fp_tmp"; die "$1: cannot read key $n"; }
        printf '%s\n' "$fp" >> "$fp_tmp/all"
    done < "$1"
    [ "$n" -gt 0 ] || { rm -rf "$fp_tmp"; die "$1 lists no keys"; }
    LC_ALL=C sort "$fp_tmp/all"
    rm -rf "$fp_tmp"
}

verify() {
    prev=$1 signers=$2 signers_sig=$3 manifest=$4 sig=$5 version=$6 commit=$7
    printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "not a full commit SHA: $commit"
    for f in "$signers" "$manifest" "$sig"; do
        [ -f "$f" ] || die "no such file: $f"
    done
    has_keys "$signers" || die "$signers lists no keys"
    case $prev in
    -) die "first use needs the pinned fingerprints: first-use:<file>" ;;
    first-use:*)
        pins=${prev#first-use:}
        [ -f "$pins" ] || die "no such file: $pins"
        v_tmp=$(mktemp -d)
        grep -v '^[[:space:]]*$' "$pins" | LC_ALL=C sort > "$v_tmp/pinned" || true
        fingerprints "$signers" > "$v_tmp/listed" || { rm -rf "$v_tmp"; exit 1; }
        if [ ! -s "$v_tmp/pinned" ] || ! cmp -s "$v_tmp/pinned" "$v_tmp/listed" ||
            [ -n "$(uniq -d "$v_tmp/listed")" ]; then
            echo "$prog: pinned:" >&2
            sed 's/^/    /' "$v_tmp/pinned" >&2
            echo "$prog: in $signers:" >&2
            sed 's/^/    /' "$v_tmp/listed" >&2
            rm -rf "$v_tmp"
            die "first use: allowed_signers does not list exactly the pinned release keys"
        fi
        rm -rf "$v_tmp"
        echo "$prog: first use: no earlier signed release; allowed_signers lists exactly the pinned release keys"
        trust=$signers
        ;;
    *)
        [ -f "$prev" ] || die "no such file: $prev"
        has_keys "$prev" || die "$prev lists no keys"
        if cmp -s "$prev" "$signers"; then
            echo "$prog: allowed_signers is the same as in the previous release"
            trust=$prev
        else
            if [ "$signers_sig" = - ] || [ ! -f "$signers_sig" ]; then
                die "allowed_signers changed since the previous release, and there is no allowed_signers.sig signed with a key from the previous release"
            fi
            sshsig_verify "$prev" "$NS_SIGNERS" "$signers_sig" "$signers" \
                || die "the changed allowed_signers is not signed with a key from the previous release"
            echo "$prog: allowed_signers changed and is signed with a key from the previous release"
            trust=$signers
        fi
        ;;
    esac
    sshsig_verify "$trust" "$NS_RELEASE" "$sig" "$manifest" || die "manifest signature rejected"
    sh "$here/release_manifest.sh" check "$manifest" "$version" "$commit" || die "manifest rejected"
    echo "$prog: ok: $manifest is signed for version $version at $commit"
}

previous() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || die "not a version: $1"
    [ -f "$2" ] || die "no such file: $2"
    LC_ALL=C awk -v cur="$1" -v floor="$FIRST_SIGNED" '
# SemVer 2.0 precedence: build metadata ignored; numeric identifiers
# compare as numbers, others bytewise; numeric < alphanumeric; a release
# is above its pre-releases; a longer list of equal identifiers is higher.
function ncmp(a, b) {
    a = a ""; b = b ""
    sub(/^0+/, "", a); sub(/^0+/, "", b)
    if (length(a) != length(b)) return length(a) < length(b) ? -1 : 1
    return a < b ? -1 : (a > b ? 1 : 0)
}
function vcmp(a, b,   i, pa, pb, x, y, na, nb, r) {
    a = a ""; b = b ""
    sub(/\+.*/, "", a); sub(/\+.*/, "", b)
    pa = ""; pb = ""
    i = index(a, "-"); if (i) { pa = substr(a, i + 1); a = substr(a, 1, i - 1) }
    i = index(b, "-"); if (i) { pb = substr(b, i + 1); b = substr(b, 1, i - 1) }
    split(a, x, "."); split(b, y, ".")
    for (i = 1; i <= 3; i++) { r = ncmp(x[i], y[i]); if (r != 0) return r }
    if (pa == "" && pb == "") return 0
    if (pa == "") return 1
    if (pb == "") return -1
    na = split(pa, x, "."); nb = split(pb, y, ".")
    for (i = 1; i <= na && i <= nb; i++) {
        if (x[i] ~ /^[0-9]+$/ && y[i] ~ /^[0-9]+$/) r = ncmp(x[i], y[i])
        else if (x[i] ~ /^[0-9]+$/) r = -1
        else if (y[i] ~ /^[0-9]+$/) r = 1
        else r = (x[i] "") < (y[i] "") ? -1 : ((x[i] "") > (y[i] "") ? 1 : 0)
        if (r != 0) return r
    }
    return na < nb ? -1 : (na > nb ? 1 : 0)
}
NF == 0 { next }
{
    if (!match($0, /"vers":"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?"/)) { printf "verify_signed: index line %d has no version\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    vers = substr($0, RSTART + 8, RLENGTH - 9)
    if (!match($0, /"cksum":"[0-9a-f]+"/) || RLENGTH != 74) { printf "verify_signed: index line %d has no checksum\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    ck = substr($0, RSTART + 9, 64)
    if (vcmp(vers, floor) >= 0 && vcmp(vers, cur) != 0) signed = 1
    if (vcmp(vers, cur) < 0 && (best == "" || vcmp(vers, best) > 0)) { best = vers; bck = ck }
}
END {
    if (bad) exit 1
    if (vcmp(cur, floor) < 0) {
        printf "verify_signed: %s is below the first signed release %s; this workflow does not publish it\n", cur, floor > "/dev/stderr"
        exit 1
    }
    if (!signed) { print "first-use"; exit 0 }
    if (best == "" || vcmp(best, floor) < 0) {
        printf "verify_signed: crates.io has signed releases, but none below %s; a release below the first signed one is refused\n", cur > "/dev/stderr"
        exit 1
    }
    print best, bck
}' "$2"
}
[ $# -ge 1 ] || die "usage: verify_signed.sh verify ... | previous <version> <index-file> | fingerprints <allowed_signers>"
cmd=$1
shift
case "$cmd" in
verify)
    [ $# -eq 7 ] || die "usage: verify_signed.sh verify <prev-allowed_signers|first-use:<fingerprints>> <allowed_signers> <allowed_signers.sig|-> <manifest> <manifest.sig> <version> <commit>"
    verify "$@"
    ;;
fingerprints)
    [ $# -eq 1 ] || die "usage: verify_signed.sh fingerprints <allowed_signers>"
    fingerprints "$1"
    ;;
previous)
    [ $# -eq 2 ] || die "usage: verify_signed.sh previous <version> <index-file>"
    previous "$1" "$2"
    ;;
*)
    die "unknown command: $cmd"
    ;;
esac
