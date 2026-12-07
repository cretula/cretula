#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Checks the maintainer's signature on a release manifest. The release's
# allowed_signers must list exactly the keys whose SHA-256 fingerprints
# the caller pins (release.yml, RELEASE_KEY_FINGERPRINTS), for every
# release. A signature by a listed key over a new allowed_signers is not
# enough to change the keys: the pins have to change too.
# The newest signed release on crates.io (the highest version at or above
# FIRST_SIGNED, this version not counted) only tells whether the keys
# changed. If they did, the new file must be signed (allowed_signers.sig,
# namespace cretula-release-signers) by a key from that release's file,
# and this version must be higher than every version on crates.io.
#
#   verify_signed.sh verify <fingerprints> <prev-allowed_signers|first-use> \
#       <newest|older> <allowed_signers> <allowed_signers.sig|-> \
#       <manifest> <manifest.sig> <version> <commit>
#       Checks the keys and signatures as above, then the manifest's
#       format, version and commit. <fingerprints> is a file with one
#       SHA256:<base64> fingerprint per line; <prev-allowed_signers> is the
#       file of the newest signed release ("first-use" when there is none);
#       newest means this version is higher than every version on
#       crates.io (as `previous` prints it).
#   verify_signed.sh previous <version> <index-file>
#       Reads a crates.io sparse-index file (one JSON object per line),
#       <version> itself not counted (a release that was published and is
#       being finished). Fails for a version below FIRST_SIGNED, and when
#       crates.io has a higher version with the same major.minor (a
#       version given up after it was signed stays given up once its line
#       moved on). Prints "first-use" when no version at or above
#       FIRST_SIGNED is listed; otherwise "<version> <sha256> <order>" of
#       the highest such version by SemVer precedence, where <order> is
#       "newest" when <version> is higher than every listed version and
#       "older" when not.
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
    pins=$1 prev=$2 order=$3 signers=$4 signers_sig=$5 manifest=$6 sig=$7 version=$8 commit=$9
    printf '%s\n' "$commit" | grep -Eq '^[0-9a-f]{40}$' || die "not a full commit SHA: $commit"
    case $order in newest | older) ;; *) die "not newest or older: $order" ;; esac
    for f in "$pins" "$signers" "$manifest" "$sig"; do
        [ -f "$f" ] || die "no such file: $f"
    done
    has_keys "$signers" || die "$signers lists no keys"
    # Every release: exactly the release keys pinned by the caller.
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
        die "allowed_signers does not list exactly the pinned release keys"
    fi
    rm -rf "$v_tmp"
    echo "$prog: allowed_signers lists exactly the pinned release keys"
    case $prev in
    first-use)
        echo "$prog: first use: no earlier signed release"
        ;;
    *)
        [ -f "$prev" ] || die "no such file: $prev"
        has_keys "$prev" || die "$prev lists no keys"
        if cmp -s "$prev" "$signers"; then
            echo "$prog: allowed_signers is the same as in the newest signed release"
        else
            [ "$order" = newest ] ||
                die "allowed_signers changed since the newest signed release, but $version is not higher than every version on crates.io; keys change only in the newest release"
            if [ "$signers_sig" = - ] || [ ! -f "$signers_sig" ]; then
                die "allowed_signers changed since the newest signed release, and there is no allowed_signers.sig signed with a key from that release"
            fi
            sshsig_verify "$prev" "$NS_SIGNERS" "$signers_sig" "$signers" \
                || die "the changed allowed_signers is not signed with a key from the newest signed release"
            echo "$prog: allowed_signers changed and is signed with a key from the newest signed release"
        fi
        ;;
    esac
    sshsig_verify "$signers" "$NS_RELEASE" "$sig" "$manifest" || die "manifest signature rejected"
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
# "<major>.<minor>" of a version.
function line(v,   x) {
    sub(/[-+].*/, "", v); split(v, x, ".")
    return (x[1] + 0) "." (x[2] + 0)
}
NF == 0 { next }
{
    if (!match($0, /"vers":"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?"/)) { printf "verify_signed: index line %d has no version\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    vers = substr($0, RSTART + 8, RLENGTH - 9)
    if (!match($0, /"cksum":"[0-9a-f]+"/) || RLENGTH != 74) { printf "verify_signed: index line %d has no checksum\n", NR > "/dev/stderr"; bad = 1; exit 1 }
    ck = substr($0, RSTART + 9, 64)
    if (vcmp(vers, cur) == 0) next
    if (vcmp(vers, cur) > 0) {
        higher = 1
        if (line(vers) == line(cur) && (same == "" || vcmp(vers, same) > 0)) same = vers
    }
    if (vcmp(vers, floor) >= 0 && (best == "" || vcmp(vers, best) > 0)) { best = vers; bck = ck }
}
END {
    if (bad) exit 1
    if (vcmp(cur, floor) < 0) {
        printf "verify_signed: %s is below the first signed release %s; this workflow does not publish it\n", cur, floor > "/dev/stderr"
        exit 1
    }
    if (same != "") {
        printf "verify_signed: crates.io has %s, higher than %s in the same %s line; %s is not published\n", same, cur, line(cur), cur > "/dev/stderr"
        exit 1
    }
    if (best == "") { print "first-use"; exit 0 }
    print best, bck, (higher ? "older" : "newest")
}' "$2"
}
[ $# -ge 1 ] || die "usage: verify_signed.sh verify ... | previous <version> <index-file> | fingerprints <allowed_signers>"
cmd=$1
shift
case "$cmd" in
verify)
    [ $# -eq 9 ] || die "usage: verify_signed.sh verify <fingerprints> <prev-allowed_signers|first-use> <newest|older> <allowed_signers> <allowed_signers.sig|-> <manifest> <manifest.sig> <version> <commit>"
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
