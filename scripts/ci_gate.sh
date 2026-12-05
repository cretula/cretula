#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Checks, from GitHub API responses, that the `ci` workflow passed on a
# commit for a push to main: the run is bound to the workflow file
# .github/workflows/ci.yml, the event `push`, the branch `main` and the
# commit SHA, its conclusion is success, and every one of the 13 matrix
# cells, `agent-boundary` and `ref-py` exists in that run and succeeded.
#
#   ci_gate.sh select <sha> <runs.json> [<run-id>]
#       Prints the id of the run that counts: the newest qualifying run, or
#       <run-id> (the ci-run of the signed manifest) if it qualifies.
#       <runs.json> is the answer to
#       GET /repos/{repo}/actions/workflows/ci.yml/runs?head_sha=<sha>&event=push&branch=main
#       (filtered, so pull requests from anyone cannot grow the list past
#       one page; a partial list is refused)
#   ci_gate.sh check <sha> <runs.json> <jobs.json> [<run-id>]
#       Selects the run as above and checks its jobs. <jobs.json> is the
#       answer to GET /repos/{repo}/actions/runs/{id}/jobs?filter=latest&per_page=100
#   ci_gate.sh tag <version> <sha> <http-status> <answer.json>
#       Reads the answer to GET /repos/{repo}/git/ref/tags/v<version>
#       (or to the POST /repos/{repo}/git/refs that created it). Prints
#       "absent" for 404; "present" for 200, or "created" for 201, when the
#       answer is exactly refs/tags/v<version> as a plain tag on <sha>.
#       Anything else fails: a tag elsewhere, an annotated tag, another
#       status. The release workflow never moves or replaces a tag.
#
# POSIX sh and awk only; no jq.

set -eu

prog=ci_gate
die() { echo "$prog: $*" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Flattens JSON into one line per scalar: "<path><TAB><raw JSON value>",
# for example "/workflow_runs/0/event<TAB>"push"". Strings keep their
# quotes and escapes. Fails on anything that is not well-formed JSON.
flat() {
    LC_ALL=C awk '
function fail(m) { printf "ci_gate: %s: bad JSON: %s\n", src, m > "/dev/stderr"; bad = 1; exit 2 }
function ws(   c) {
    c = substr(s, 1, 1)
    if (c == " " || c == "\t" || c == "\r" || c == "\n") {
        if (match(s, /^[ \t\r\n]+/)) s = substr(s, RLENGTH + 1)
    }
}
function value(path,   c, k, ix) {
    ws()
    c = substr(s, 1, 1)
    if (c == "{") {
        s = substr(s, 2); ws()
        if (substr(s, 1, 1) == "}") { s = substr(s, 2); print path "\t{}"; return }
        while (1) {
            ws()
            if (substr(s, 1, 1) != "\"" || !match(s, /^"([^"\\]|\\.)*"/)) fail("expected a key")
            k = substr(s, 2, RLENGTH - 2); s = substr(s, RLENGTH + 1); ws()
            if (substr(s, 1, 1) != ":") fail("expected :")
            s = substr(s, 2)
            value(path "/" k)
            ws(); c = substr(s, 1, 1); s = substr(s, 2)
            if (c == "}") return
            if (c != ",") fail("expected , or }")
        }
    }
    if (c == "[") {
        s = substr(s, 2); ws()
        if (substr(s, 1, 1) == "]") { s = substr(s, 2); print path "\t[]"; return }
        for (ix = 0; 1; ix++) {
            value(path "/" ix)
            ws(); c = substr(s, 1, 1); s = substr(s, 2)
            if (c == "]") return
            if (c != ",") fail("expected , or ]")
        }
    }
    if (c == "\"" && match(s, /^"([^"\\]|\\.)*"/)) {
        print path "\t" substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); return
    }
    if (match(s, /^(true|false|null|-?[0-9][0-9.eE+-]*)/)) {
        print path "\t" substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); return
    }
    fail("unexpected input")
}
{ s = s $0 "\n" }
END {
    if (bad) exit 2
    value("")
    ws()
    if (s != "") fail("data after the end")
}' src="$1" "$1" > "$2" || die "cannot read $1"
}

check_sha() {
    printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{40}$' || die "not a full commit SHA: $1"
}

# Prints the id of the newest run for <sha> that is bound to ci.yml, push,
# main and <sha>, and completed with success; with <run-id>, only that run
# is considered. Explains every run that does not count.
select_run() {
    flat "$2" "$tmp/runs.flat"
    LC_ALL=C awk -F '\t' -v sha="$1" -v want="${3-}" '
$1 == "/total_count" { total = $2 }
$1 ~ /^\/workflow_runs\/[0-9]+\/[a-z_]+$/ {
    split($1, p, "/"); seen[p[3]] = 1; v[p[3], p[4]] = $2
}
function q(x) { return "\"" x "\"" }
END {
    n = 0
    for (i in seen) n++
    if (total == "" || total + 0 != n) {
        printf "ci_gate: the API listed %d of %s runs; refusing to decide on a partial list\n", n, total > "/dev/stderr"
        exit 1
    }
    best = ""
    found = 0
    for (i in seen) {
        if (want != "" && (v[i, "id"] "") != want) continue
        found = 1
        why = ""
        if (v[i, "head_sha"] != q(sha)) why = "commit is " v[i, "head_sha"]
        else if (v[i, "path"] != q(".github/workflows/ci.yml")) why = "workflow file is " v[i, "path"]
        else if (v[i, "event"] != q("push")) why = "event is " v[i, "event"]
        else if (v[i, "head_branch"] != q("main")) why = "branch is " v[i, "head_branch"]
        else if (v[i, "status"] != q("completed")) why = "status is " v[i, "status"]
        else if (v[i, "conclusion"] != q("success")) why = "conclusion is " v[i, "conclusion"]
        else if (v[i, "id"] !~ /^[1-9][0-9]*$/) why = "id is " v[i, "id"]
        if (why != "") {
            printf "ci_gate: run %s does not count: %s\n", v[i, "id"], why > "/dev/stderr"
            continue
        }
        if (best == "" || length(v[i, "id"]) > length(best) || (length(v[i, "id"]) == length(best) && v[i, "id"] > best))
            best = v[i, "id"]
    }
    if (want != "" && !found) {
        printf "ci_gate: run %s is not a ci run on %s\n", want, sha > "/dev/stderr"
        exit 1
    }
    if (best == "") {
        printf "ci_gate: no successful ci run (.github/workflows/ci.yml, push, main) on %s\n", sha > "/dev/stderr"
        exit 1
    }
    print best
}' "$tmp/runs.flat"
}

check_jobs() {
    flat "$3" "$tmp/jobs.flat"
    LC_ALL=C awk -F '\t' -v sha="$1" -v run="$2" '
$1 == "/total_count" { total = $2 }
$1 ~ /^\/jobs\/[0-9]+\/[a-z_]+$/ {
    split($1, p, "/"); seen[p[3]] = 1; v[p[3], p[4]] = $2
}
END {
    n = 0
    for (i in seen) n++
    if (total == "" || total + 0 != n) {
        printf "ci_gate: the API listed %d of %s jobs; refusing to decide on a partial list\n", n, total > "/dev/stderr"
        exit 1
    }
    bad = 0
    for (i in seen) {
        name = v[i, "name"]
        if (v[i, "run_id"] != run) {
            printf "ci_gate: job %s belongs to run %s, not %s\n", name, v[i, "run_id"], run > "/dev/stderr"; bad = 1; continue
        }
        if (v[i, "head_sha"] != "\"" sha "\"") {
            printf "ci_gate: job %s ran on %s, not %s\n", name, v[i, "head_sha"], sha > "/dev/stderr"; bad = 1; continue
        }
        if (v[i, "status"] == "\"completed\"" && v[i, "conclusion"] == "\"success\"") ok[name] = 1
        else notok[name] = v[i, "status"] "/" v[i, "conclusion"]
    }
    # Must match the matrix in .github/workflows/ci.yml: Linux and Windows
    # run every feature set, macOS runs one representative cell.
    nos = split("ubuntu-24.04 windows-latest", os, " ")
    nf = split("default|--features raw|--no-default-features --features raw|--features raw,install|--features raw,accel|--features raw,accel,fault-injection", feat, "|")
    want = 0
    for (a = 1; a <= nos; a++)
        for (b = 1; b <= nf; b++)
            need[++want] = "\"test (" os[a] ", " feat[b] ")\""
    need[++want] = "\"test (macos-15-intel, --features raw)\""
    need[++want] = "\"agent-boundary\""
    need[++want] = "\"ref-py\""
    passed = 0
    for (k = 1; k <= want; k++) {
        name = need[k]
        if (name in notok) printf "ci_gate: job %s did not succeed (%s)\n", name, notok[name] > "/dev/stderr"
        else if (!(name in ok)) printf "ci_gate: job %s is missing from run %s\n", name, run > "/dev/stderr"
        else passed++
    }
    if (bad || passed != want) {
        printf "ci_gate: %d of %d required jobs passed in run %s\n", passed, want, run > "/dev/stderr"
        exit 1
    }
    printf "ci gate ok: run %s on %s passed all %d matrix cells, agent-boundary and ref-py\n", run, sha, want - 2
}' "$tmp/jobs.flat"
}

check_run_id() {
    printf '%s\n' "$1" | grep -Eq '^[1-9][0-9]*$' || die "not a run id: $1"
}

tag_state() {
    version=$1 sha=$2 status=$3 answer=$4
    printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || die "not a version: $version"
    case $status in
    404) echo absent; return 0 ;;
    200) state=present ;;
    201) state=created ;;
    *) die "tag v$version: unexpected HTTP status $status" ;;
    esac
    [ -f "$answer" ] || die "no such file: $answer"
    flat "$answer" "$tmp/ref.flat"
    LC_ALL=C awk -F '\t' -v ref="\"refs/tags/v$version\"" -v sha="$sha" '
$1 == "/ref" { r = $2 } $1 == "/object/type" { t = $2 } $1 == "/object/sha" { s = $2 }
END {
    if (r != ref) { printf "ci_gate: the answer is for %s, not %s\n", r, ref > "/dev/stderr"; exit 1 }
    if (t != "\"commit\"") { printf "ci_gate: %s is a %s object, not a plain tag on a commit\n", ref, t > "/dev/stderr"; exit 1 }
    if (s != "\"" sha "\"") { printf "ci_gate: %s points at %s, not %s\n", ref, s, "\"" sha "\"" > "/dev/stderr"; exit 1 }
}' "$tmp/ref.flat" || die "tag v$version exists and is not on $sha; the release workflow does not move it"
    echo "$state"
}

[ $# -ge 1 ] || die "usage: ci_gate.sh select <sha> <runs.json> [<run-id>] | check <sha> <runs.json> <jobs.json> [<run-id>] | tag <version> <sha> <http-status> <answer.json>"
cmd=$1
shift
case "$cmd" in
select)
    [ $# -eq 2 ] || [ $# -eq 3 ] || die "usage: ci_gate.sh select <sha> <runs.json> [<run-id>]"
    check_sha "$1"
    [ $# -eq 2 ] || check_run_id "$3"
    select_run "$1" "$2" "${3-}"
    ;;
check)
    [ $# -eq 3 ] || [ $# -eq 4 ] || die "usage: ci_gate.sh check <sha> <runs.json> <jobs.json> [<run-id>]"
    check_sha "$1"
    [ $# -eq 3 ] || check_run_id "$4"
    run=$(select_run "$1" "$2" "${4-}") || exit 1
    check_jobs "$1" "$run" "$3"
    ;;
tag)
    [ $# -eq 4 ] || die "usage: ci_gate.sh tag <version> <sha> <http-status> <answer.json>"
    check_sha "$2"
    tag_state "$@"
    ;;
*)
    die "unknown command: $cmd"
    ;;
esac
