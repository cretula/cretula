#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Checks the maintainer's signature on a release manifest with key
# continuity: the keys come from the allowed_signers of the previous
# release. If this release changes allowed_signers, the new file must be
# signed (allowed_signers.sig, namespace cretula-release-signers) by a key
# from the previous one. The first signed release has no previous one and
# trusts its own allowed_signers (first use).
#
#   verify_signed.sh verify <prev-allowed_signers|-> <allowed_signers> \
#       <allowed_signers.sig|-> <manifest> <manifest.sig> <version> <commit>
#       Checks the signatures as above, then the manifest's format,
#       version and commit.
#   verify_signed.sh previous <version> <index-file>
#       Prints "<version> <sha256>" of the highest version below <version>
#       in a crates.io sparse-index file (one JSON object per line), or
#       nothing when there is none.
#
# Needs ssh-keygen with -Y (OpenSSH 8.2 or later).

set -euf

prog=verify_signed
die() { echo "$prog: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)

NS_RELEASE=cretula-release
NS_SIGNERS=cretula-release-signers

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

verify() {
    prev=$1 signers=$2 signers_sig=$3 manifest=$4 sig=$5 version=$6 commit=$7
    printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "not a full commit SHA: $commit"
    for f in "$signers" "$manifest" "$sig"; do
        [ -f "$f" ] || die "no such file: $f"
    done
    has_keys "$signers" || die "$signers lists no keys"
    if [ "$prev" = - ]; then
        echo "$prog: first use: no earlier signed release, so this release's allowed_signers is trusted as is"
        trust=$signers
    else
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
    fi
    sshsig_verify "$trust" "$NS_RELEASE" "$sig" "$manifest" || die "manifest signature rejected"
    sh "$here/release_manifest.sh" check "$manifest" "$version" "$commit" || die "manifest rejected"
    echo "$prog: ok: $manifest is signed for version $version at $commit"
}

previous() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || die "not a version: $1"
    [ -f "$2" ] || die "no such file: $2"
    LC_ALL=C awk -v cur="$1" '
function key(v,   a, rel) {
    rel = 1
    if (index(v, "-")) { rel = 0; v = substr(v, 1, index(v, "-") - 1) }
    split(v, a, ".")
    return sprintf("%012d.%012d.%012d.%d", a[1], a[2], a[3], rel)
}
NF == 0 { next }
{
    if (!match($0, /"vers":"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?"/)) { printf "verify_signed: index line %d has no version\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    vers = substr($0, RSTART + 8, RLENGTH - 9)
    if (!match($0, /"cksum":"[0-9a-f]+"/) || RLENGTH != 74) { printf "verify_signed: index line %d has no checksum\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    ck = substr($0, RSTART + 9, 64)
    if (key(vers) < key(cur) && (best == "" || key(vers) > key(best))) { best = vers; bck = ck }
}
END {
    if (bad) exit 1
    if (best != "") print best, bck
}' "$2"
}

[ $# -ge 1 ] || die "usage: verify_signed.sh verify ... | previous <version> <index-file>"
cmd=$1
shift
case "$cmd" in
verify)
    [ $# -eq 7 ] || die "usage: verify_signed.sh verify <prev-allowed_signers|-> <allowed_signers> <allowed_signers.sig|-> <manifest> <manifest.sig> <version> <commit>"
    verify "$@"
    ;;
previous)
    [ $# -eq 2 ] || die "usage: verify_signed.sh previous <version> <index-file>"
    previous "$1" "$2"
    ;;
*)
    die "unknown command: $cmd"
    ;;
esac
