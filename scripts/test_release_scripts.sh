#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Runs the release scripts against tests/release_fixtures:
#   ci_gate         recorded GitHub API answers
#   verify_signed   signatures made here with throwaway Ed25519 keys
#   previous        picking the previous release from a crates.io index
#   sbom            which SBOM a release attaches
#   recompute       a small package committed to a throwaway git repository
# Needs git, cargo, tar and ssh-keygen with -Y. Exits non-zero if any
# case does not behave as expected.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
fx=$(cd "$here/../tests/release_fixtures" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

failed=0
n=0
okn=0

# expect_ok <text> <command...>: the command succeeds and prints <text>.
expect_ok() {
    pat=$1
    shift
    if "$@" > "$tmp/out" 2>&1; then
        grep -Fq -- "$pat" "$tmp/out" && return 0
        echo "expected output: $pat" >> "$tmp/out"
    else
        echo "expected success" >> "$tmp/out"
    fi
    return 1
}

# expect_fail <text> <command...>: the command fails and prints <text>.
expect_fail() {
    pat=$1
    shift
    if "$@" > "$tmp/out" 2>&1; then
        echo "expected failure" >> "$tmp/out"
        return 1
    fi
    grep -Fq -- "$pat" "$tmp/out" && return 0
    echo "expected the failure to say: $pat" >> "$tmp/out"
    return 1
}

t() {
    label=$1
    shift
    n=$((n + 1))
    if "$@"; then
        okn=$((okn + 1))
        echo "  ok    $label"
    else
        echo "  FAIL  $label"
        sed 's/^/        /' "$tmp/out"
    fi
}

summary() {
    if [ "$okn" -eq "$n" ]; then
        echo "$1 $okn/$n ok"
    else
        echo "$1 $okn/$n FAILED"
        failed=1
    fi
    n=0
    okn=0
}

# ---- ci_gate

g=$fx/ci_gate
sha=2a64aceb32670b5a2b3094878c136f16d335d20a
gate() { sh "$here/ci_gate.sh" check "$sha" "$g/$1" "$g/$2"; }

t "success: ci.yml, push, main, all 15 jobs passed" \
    expect_ok "ci gate ok: run 47150000002" gate runs_success.json jobs_all.json
t "ci failed" \
    expect_fail 'conclusion is "failure"' gate runs_ci_failed.json jobs_all.json
t "a matrix cell is missing" \
    expect_fail 'job "test (windows-latest, --features raw,accel)" is missing' gate runs_success.json jobs_missing_cell.json
t "agent-boundary is missing" \
    expect_fail 'job "agent-boundary" is missing' gate runs_success.json jobs_missing_agent_boundary.json
t "another workflow file" \
    expect_fail 'workflow file is ".github/workflows/ci-lite.yml"' gate runs_wrong_workflow.json jobs_all.json
t "event is pull_request" \
    expect_fail 'event is "pull_request"' gate runs_pull_request.json jobs_all.json
t "branch is not main" \
    expect_fail 'branch is "release/0.2"' gate runs_not_main.json jobs_all.json
t "the run is for another commit" \
    expect_fail 'commit is "1aa5050a3f804b5c99e379631a5ddbc667fb3943"' gate runs_other_sha.json jobs_all.json
t "the jobs ran on another commit" \
    expect_fail 'ran on "1aa5050a3f804b5c99e379631a5ddbc667fb3943"' gate runs_success.json jobs_other_sha.json
gate_run() { sh "$here/ci_gate.sh" check "$sha" "$g/runs_success.json" "$g/jobs_all.json" "$1"; }
t "the manifest's ci-run is the passing push run" \
    expect_ok "ci gate ok: run 47150000002" gate_run 47150000002
t "the manifest's ci-run is a pull_request run" \
    expect_fail "run 47150000001 does not count: event is" gate_run 47150000001
t "the manifest's ci-run is not a ci run on the commit" \
    expect_fail "run 47150009999 is not a ci run on" gate_run 47150009999
summary ci_gate

# ---- verify_signed

v=$fx/verify_signed
version=0.2.0
commit=$sha
k=$tmp/keys
mkdir "$k"
for who in a b; do
    ssh-keygen -q -t ed25519 -N '' -C "release-$who" -f "$k/$who"
    printf 'release-%s %s\n' "$who" "$(cut -d ' ' -f 1,2 "$k/$who.pub")" > "$k/signers_$who"
done
printf '# allowed_signers for the test\n' > "$k/signers_ab"
cat "$k/signers_a" "$k/signers_b" >> "$k/signers_ab"
cp "$v/release-v$version.txt" "$k/manifest"
# sign <key> <namespace> <file> <out>
sign() { ssh-keygen -Y sign -f "$k/$1" -n "$2" < "$3" > "$4" 2> "$tmp/sign.err" || { cat "$tmp/sign.err"; exit 1; }; }
sign a cretula-release "$k/manifest" "$k/manifest.sig_a"
sign b cretula-release "$k/manifest" "$k/manifest.sig_b"
sign a cretula-release-signers "$k/manifest" "$k/manifest.sig_a_signers_ns"
sign a cretula-release-signers "$k/signers_ab" "$k/signers_ab.sig_a"
sign b cretula-release-signers "$k/signers_ab" "$k/signers_ab.sig_b"
sed 's/^\(file: \)4a7c/\14a7d/' "$k/manifest" > "$k/manifest_changed"
vs() { sh "$here/verify_signed.sh" verify "$@"; }

c_good() {
    expect_ok "same as in the previous release" \
        vs "$k/signers_a" "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit" &&
    expect_ok "first use" \
        vs - "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
}
c_changed_unsigned() {
    expect_fail "there is no allowed_signers.sig" \
        vs "$k/signers_a" "$k/signers_ab" - "$k/manifest" "$k/manifest.sig_b" "$version" "$commit" &&
    expect_fail "not signed with a key from the previous release" \
        vs "$k/signers_a" "$k/signers_ab" "$k/signers_ab.sig_b" "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
}
t "correct (unchanged allowed_signers, and first use)" c_good
t "wrong namespace" \
    expect_fail "manifest signature rejected" \
    vs "$k/signers_a" "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a_signers_ns" "$version" "$commit"
t "manifest changed after signing" \
    expect_fail "manifest signature rejected" \
    vs "$k/signers_a" "$k/signers_a" - "$k/manifest_changed" "$k/manifest.sig_a" "$version" "$commit"
t "commit does not match" \
    expect_fail "expected 1aa5050a3f804b5c99e379631a5ddbc667fb3943" \
    vs "$k/signers_a" "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" 1aa5050a3f804b5c99e379631a5ddbc667fb3943
t "version does not match" \
    expect_fail "version is 0.2.0, expected 0.2.1" \
    vs "$k/signers_a" "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" 0.2.1 "$commit"
t "key not in the previous allowed_signers" \
    expect_fail "is not signed by a key in" \
    vs "$k/signers_a" "$k/signers_a" - "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
t "allowed_signers changed without an old-key signature (none; new key)" c_changed_unsigned
t "allowed_signers changed and signed with the old key" \
    expect_ok "changed and is signed with a key from the previous release" \
    vs "$k/signers_a" "$k/signers_ab" "$k/signers_ab.sig_a" "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
summary verify_signed

# ---- previous release from the crates.io index

prev() { sh "$here/verify_signed.sh" previous "$2" "$v/$1"; }
: > "$tmp/index_empty"
t "0.2.1 follows 0.2.0" expect_ok "0.2.0 2e27b572" prev index 0.2.1
t "0.10.0 follows 0.10.0-rc.2, not rc.1, alpha or 0.9.1" expect_ok "0.10.0-rc.2 6a6bf9a6" prev index 0.10.0
t "1.0.0 follows 1.0.0-rc.11, not rc.2" expect_ok "1.0.0-rc.11 9d9e2cd9" prev index 1.0.0
t "1.0.0-rc.11 follows 1.0.0-rc.2" expect_ok "1.0.0-rc.2 aeaf3de0" prev index 1.0.0-rc.11
t "0.1.1 after a signed 0.2.0 is refused" expect_fail "is below the first signed release" prev index 0.1.1
t "0.1.1 with nothing signed yet is refused, not first use" expect_fail "is below the first signed release" prev index_unsigned 0.1.1
t "0.2.0-rc.9 after a signed 0.2.0 is refused" expect_fail "none below 0.2.0-rc.9" prev index 0.2.0-rc.9
t "0.2.0 after unsigned 0.0.1 and 0.1.0 is first use" expect_ok "first-use" prev index_unsigned 0.2.0
t "0.2.0-rc.2 follows 0.2.0-rc.1, not first use" expect_ok "0.2.0-rc.1 bfb04ef1" prev index_rc 0.2.0-rc.2
t "nothing on crates.io is first use" expect_ok "first-use" sh "$here/verify_signed.sh" previous 0.2.0 "$tmp/index_empty"
summary previous

# ---- sbom

sb=$tmp/sbom
mkdir -p "$sb/pending/docs/security" "$sb/pending/scripts" "$sb/passed/docs/security" "$sb/passed/scripts" "$sb/bad/docs/security" "$sb/bad/scripts" "$sb/out"
printf 'crate bytes\n' > "$sb/x.crate"
for d in pending passed bad; do
    cp "$fx/crate/docs/security/sbom.md" "$sb/$d/docs/security/sbom.md"
done
printf '| Item | Value |\n|---|---|\n| Result | pending |\n' > "$sb/pending/docs/security/SBOM_VALIDATION.md"
printf '| Item | Value |\n|---|---|\n| Result | pass |\n' > "$sb/passed/docs/security/SBOM_VALIDATION.md"
cp "$sb/passed/docs/security/SBOM_VALIDATION.md" "$sb/bad/docs/security/SBOM_VALIDATION.md"
for d in pending passed bad; do
    echo "echo '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}'" > "$sb/$d/scripts/sbom.sh"
done
# shellcheck disable=SC2016 # writes a script; $1 is its argument
echo 'grep -q specVersion "$1"' > "$sb/passed/scripts/check_sbom.sh"
cp "$sb/passed/scripts/check_sbom.sh" "$sb/pending/scripts/check_sbom.sh"
echo 'exit 1' > "$sb/bad/scripts/check_sbom.sh"
pick() { (cd "$sb/$1" && sh "$here/release_manifest.sh" sbom "$sb/x.crate" "$sb/out"); }
t "schema check pending: sbom.md" expect_ok "/out/sbom.md" pick pending
t "schema check passed: sbom.cdx.json" expect_ok "/out/sbom.cdx.json" pick passed
t "schema check passed but check_sbom.sh rejects it" expect_fail "check_sbom.sh rejected the SBOM" pick bad
mkdir -p "$sb/mixed/docs/security" "$sb/mixed/scripts"
cp "$fx/crate/docs/security/sbom.md" "$sb/mixed/docs/security/sbom.md"
cp "$sb/passed/scripts/sbom.sh" "$sb/passed/scripts/check_sbom.sh" "$sb/mixed/scripts/"
printf '| Item | Value |\n|---|---|\n| Result | pass |\n| Schema 1.6 | pending |\n' > "$sb/mixed/docs/security/SBOM_VALIDATION.md"
t "a pass row with another row still pending: sbom.md" expect_ok "/out/sbom.md" pick mixed
mkdir -p "$sb/loose/docs/security" "$sb/loose/scripts"
cp "$fx/crate/docs/security/sbom.md" "$sb/loose/docs/security/sbom.md"
cp "$sb/passed/scripts/sbom.sh" "$sb/passed/scripts/check_sbom.sh" "$sb/loose/scripts/"
printf '| Item | Value |\n|---|---|\n| Result | pass (not yet) |\n' > "$sb/loose/docs/security/SBOM_VALIDATION.md"
t "a Result cell that only starts with pass: sbom.md" expect_ok "/out/sbom.md" pick loose
summary sbom

# ---- recompute

r=$tmp/repo
mkdir "$r"
cp -R "$fx/crate/." "$r/"
printf 'target/\nCargo.lock\n' > "$r/.gitignore"
git -C "$r" -c init.defaultBranch=main init -q
git -C "$r" add .
git -C "$r" -c user.name=release-test -c user.email=release-test@example.invalid -c commit.gpgsign=false \
    commit -q -m "fixture"
rcommit=$(git -C "$r" rev-parse HEAD)
(cd "$r" && CARGO_TARGET_DIR="$tmp/repo-target" cargo package --quiet) > "$tmp/out" 2>&1 || {
    cat "$tmp/out"
    echo "cannot package the fixture"
    exit 1
}
mkdir "$tmp/repo-sbom"
rsbom=$(cd "$r" && sh "$here/release_manifest.sh" sbom "$tmp/repo-target/package/release-fixture-0.2.0.crate" "$tmp/repo-sbom") ||
    echo "setup: no SBOM for the fixture"
sh "$here/release_manifest.sh" build "$tmp/repo-target/package/release-fixture-0.2.0.crate" "$rcommit" 47150000002 \
    "$rsbom" > "$tmp/m_good" || echo "setup: cannot build the manifest"
grep -v ' src/lib.rs$' "$tmp/m_good" > "$tmp/m_short" || true
rc() { (cd "$r" && sh "$here/recompute_manifest.sh" "$rcommit" "$1"); }
t "match, with the SBOM" expect_ok "manifest match" rc "$tmp/m_good"
t "manifest lacks a file" expect_fail "file: src/lib.rs is built but not in the expected manifest" rc "$tmp/m_short"
summary recompute

exit "$failed"
