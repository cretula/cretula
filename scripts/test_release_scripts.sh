#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Runs the release scripts against tests/release_fixtures:
#   ci_gate         recorded GitHub API answers (ci runs, jobs, tags)
#   verify_signed   signatures made here with throwaway Ed25519 keys,
#                   checked against pinned fingerprints for every release,
#                   and changes of keys (Mythos trial F1, atk-4)
#   previous        picking the newest signed release from a crates.io
#                   index, and refusing a version below a higher one of its
#                   major.minor (Mythos trial F2)
#   sbom            which SBOM a release attaches, made by the scripts
#                   next to release_manifest.sh, never by the checkout's
#   recompute       a small package committed to a throwaway git repository,
#                   and commits it must refuse (.cargo, build.rs, toolchain)
#   candidate       the list to sign for this repository's HEAD, built with
#                   the real scripts as release-candidate.yml builds it, then
#                   recomputed
#   manifest-check  release_manifest.sh check on lists that are off by one
#                   space or a TAB or out of bytewise order (digit-only paths
#                   included), compare on hashes that are the same number,
#                   and build on .crate files that take a dependency (atk-5)
#   release.yml     its parsed shape (scripts/check_release_workflow.rb):
#                   trigger, inputs, jobs, permissions of every workflow,
#                   action pins, script pins, cargo only with --no-verify
#                   after the guard, no step or job that carries on after a
#                   failure or is skipped, no unpinned script; gate's first
#                   step, the guard, and the steps that stop the release
#                   (candidate on main, the signed list's ci run, the list
#                   hash, the script pins, publish's comparison before
#                   uploading) run with chosen inputs in throwaway trees and
#                   repositories; every release checked against the pinned
#                   keys; a published release that fails its check deleted;
#                   a draft whose files someone else uploaded, or that
#                   someone else published, deleted
#   release-candidate.yml  list-status writes commit statuses only, after
#                   candidate (ci on a push to main), with no action or
#                   checkout; no other job can write statuses; the signer
#                   pins match ops/signer/ and no workflow runs those
#                   scripts; run.ps1 and sign_release.ps1 load modules only
#                   from $PSHOME\Modules; its step run with a curl that only
#                   records, and changed copies of the workflows and signer
#                   scripts that the checks must refuse
# Needs git, cargo, tar, bash, ruby, sha256sum and ssh-keygen with -Y, and
# must run in a git checkout. Exits non-zero if any case does not behave as
# expected.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
fx=$(cd "$top/tests/release_fixtures" && pwd)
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

tag() { sh "$here/ci_gate.sh" tag 0.2.0 "$sha" "$1" "$g/$2"; }
t "tag: none yet (404)" expect_ok "absent" tag 404 ref_not_found.json
t "tag: a plain tag on the candidate (a run being finished)" expect_ok "present" tag 200 ref_on_candidate.json
t "tag: just created on the candidate (201)" expect_ok "created" tag 201 ref_on_candidate.json
t "tag: on another commit" expect_fail "points at" tag 200 ref_other_sha.json
t "tag: an annotated tag" expect_fail "not a plain tag on a commit" tag 200 ref_annotated.json
t "tag: the answer is for another tag with the same prefix" \
    expect_fail 'the answer is for "refs/tags/v0.2.0-rc.1"' tag 200 ref_other_name.json
t "tag: created, but on another commit" expect_fail "points at" tag 201 ref_other_sha.json
t "tag: the POST found an existing tag (422)" expect_fail "unexpected HTTP status 422" tag 422 ref_exists_422.json
t "tag: no answer (000)" expect_fail "unexpected HTTP status 000" tag 000 ref_not_found.json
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
# vs <pins> <newest signed release's allowed_signers|first-use> <newest|older>
#    <allowed_signers> <allowed_signers.sig|-> <manifest> <sig> <version> <commit>
vs() { sh "$here/verify_signed.sh" verify "$@"; }
fpr() { sh "$here/verify_signed.sh" fingerprints "$1"; }
fpr "$k/signers_a" > "$k/pins_a"
fpr "$k/signers_ab" > "$k/pins_ab"
: > "$k/pins_none"
printf 'release-a namespaces="cretula-release" %s\n' "$(cut -d ' ' -f 1,2 "$k/a.pub")" > "$k/signers_opt"

c_good() {
    expect_ok "same as in the newest signed release" \
        vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit" &&
    expect_ok "same as in the newest signed release" \
        vs "$k/pins_a" "$k/signers_a" older "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit" &&
    expect_ok "first use: no earlier signed release" \
        vs "$k/pins_a" first-use newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
}
c_changed_unsigned() {
    expect_fail "there is no allowed_signers.sig" \
        vs "$k/pins_ab" "$k/signers_a" newest "$k/signers_ab" - "$k/manifest" "$k/manifest.sig_b" "$version" "$commit" &&
    expect_fail "not signed with a key from the newest signed release" \
        vs "$k/pins_ab" "$k/signers_a" newest "$k/signers_ab" "$k/signers_ab.sig_b" "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
}
t "correct (unchanged allowed_signers, newest or older, and first use)" c_good
t "pins: one key more than pinned (first use)" \
    expect_fail "does not list exactly the pinned release keys" \
    vs "$k/pins_a" first-use newest "$k/signers_ab" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "pins: one key more than pinned (unchanged since the newest signed release)" \
    expect_fail "does not list exactly the pinned release keys" \
    vs "$k/pins_a" "$k/signers_ab" newest "$k/signers_ab" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "pins: one pinned key replaced" \
    expect_fail "does not list exactly the pinned release keys" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_b" - "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
t "pins: one pinned key missing" \
    expect_fail "does not list exactly the pinned release keys" \
    vs "$k/pins_ab" "$k/signers_ab" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "pins: nothing pinned" \
    expect_fail "does not list exactly the pinned release keys" \
    vs "$k/pins_none" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "pins: no pins file" \
    expect_fail "no such file: $k/pins_gone" \
    vs "$k/pins_gone" first-use newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "order: neither newest nor older" \
    expect_fail "not newest or older: -" \
    vs "$k/pins_a" "$k/signers_a" - "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" "$commit"
t "fingerprints: a key line with options is refused" \
    expect_fail 'not "<principal> <key type> <base64>"' fpr "$k/signers_opt"
t "wrong namespace" \
    expect_fail "manifest signature rejected" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a_signers_ns" "$version" "$commit"
t "manifest changed after signing" \
    expect_fail "manifest signature rejected" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest_changed" "$k/manifest.sig_a" "$version" "$commit"
t "commit does not match" \
    expect_fail "expected 1aa5050a3f804b5c99e379631a5ddbc667fb3943" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" "$version" 1aa5050a3f804b5c99e379631a5ddbc667fb3943
t "version does not match" \
    expect_fail "version is 0.2.0, expected 0.2.1" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_a" 0.2.1 "$commit"
t "key not in allowed_signers" \
    expect_fail "is not signed by a key in" \
    vs "$k/pins_a" "$k/signers_a" newest "$k/signers_a" - "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"
t "allowed_signers changed without an old-key signature (none; new key)" c_changed_unsigned
t "allowed_signers changed, pinned, and signed with the old key" \
    expect_ok "changed and is signed with a key from the newest signed release" \
    vs "$k/pins_ab" "$k/signers_a" newest "$k/signers_ab" "$k/signers_ab.sig_a" "$k/manifest" "$k/manifest.sig_b" "$version" "$commit"

# Changing the keys (urgent ruling 4, A), with the keys of the Mythos trial
# (F1) and atk-4: `removed` was listed in 0.2.0 and 0.3.0 and taken out in
# 0.4.0, which lists only `kept`; release.yml pins `kept`. `attacker` was
# never listed; `added` comes in with a proper change of keys.
for who in removed kept attacker added; do
    ssh-keygen -q -t ed25519 -N '' -C "$who" -f "$k/$who"
done
sl() { for who in "$@"; do printf 'release-%s %s\n' "$who" "$(cut -d ' ' -f 1,2 "$k/$who.pub")"; done; }
sl removed kept > "$k/s_030"
sl kept > "$k/s_040"
sl attacker > "$k/s_attacker"
sl kept attacker > "$k/s_atk4"
sl kept added > "$k/s_rotated"
fpr "$k/s_040" > "$k/p_040"
fpr "$k/s_rotated" > "$k/p_rotated"
hex() { printf '%064d' "$1"; }
iline() { printf '{"name":"cretula","vers":"%s","deps":[],"cksum":"%s","features":{},"yanked":false}\n' "$1" "$(hex "$2")"; }
{ iline 0.2.0 20; iline 0.3.0 30; iline 0.4.0 40; } > "$k/index"
# mf <version>: a well-formed list for <version> at $commit.
mf() {
    printf 'cretula release manifest v1\nversion: %s\ncommit: %s\nci-run: 7\n' "$1" "$commit"
    printf 'artifact: %s cretula-%s.crate\nartifact: %s sbom.md\nfile: %s Cargo.toml\n' "$(hex 1)" "$1" "$(hex 2)" "$(hex 3)"
}
for mv in 0.3.1 0.4.1 0.5.0; do mf "$mv" > "$k/m_$mv"; done
sign removed cretula-release "$k/m_0.3.1" "$k/m_0.3.1.sig_removed"
sign attacker cretula-release "$k/m_0.3.1" "$k/m_0.3.1.sig_attacker"
sign removed cretula-release-signers "$k/s_attacker" "$k/s_attacker.sig_removed"
sign attacker cretula-release "$k/m_0.4.1" "$k/m_0.4.1.sig_attacker"
sign kept cretula-release-signers "$k/s_atk4" "$k/s_atk4.sig_kept"
sign kept cretula-release-signers "$k/s_rotated" "$k/s_rotated.sig_kept"
sign added cretula-release "$k/m_0.5.0" "$k/m_0.5.0.sig_added"
sign added cretula-release "$k/m_0.3.1" "$k/m_0.3.1.sig_added"
# rel <version> <pins> <allowed_signers> <.sig|-> <manifest sig>: as
# verify-signed runs it, the newest signed release (0.4.0) from the index.
rel() {
    p=$(sh "$here/verify_signed.sh" previous "$1" "$k/index") || return 1
    echo "previous $1: $p"
    o=${p##* }
    vs "$2" "$k/s_040" "$o" "$3" "$4" "$k/m_$1" "$5" "$1" "$commit"
}
t "F1a: the key removed in 0.4.0 signs 0.3.1 with 0.3.0's allowed_signers back" \
    expect_fail "does not list exactly the pinned release keys" \
    rel 0.3.1 "$k/p_040" "$k/s_030" - "$k/m_0.3.1.sig_removed"
t "F1b: the removed key signs an allowed_signers with only a stranger's key for 0.3.1" \
    expect_fail "does not list exactly the pinned release keys" \
    rel 0.3.1 "$k/p_040" "$k/s_attacker" "$k/s_attacker.sig_removed" "$k/m_0.3.1.sig_attacker"
t "atk-4: an allowed_signers that adds a key not pinned, signed by a pinned key" \
    expect_fail "does not list exactly the pinned release keys" \
    rel 0.4.1 "$k/p_040" "$k/s_atk4" "$k/s_atk4.sig_kept" "$k/m_0.4.1.sig_attacker"
t "a change of keys: new allowed_signers, signed by a key of 0.4.0, pinned, in the newest version" \
    expect_ok "changed and is signed with a key from the newest signed release" \
    rel 0.5.0 "$k/p_rotated" "$k/s_rotated" "$k/s_rotated.sig_kept" "$k/m_0.5.0.sig_added"
t "a change of keys in a version below 0.4.0 is refused, even pinned and signed" \
    expect_fail "keys change only in the newest release" \
    rel 0.3.1 "$k/p_rotated" "$k/s_rotated" "$k/s_rotated.sig_kept" "$k/m_0.3.1.sig_added"
summary verify_signed

# ---- release_manifest.sh check: fields separated by exactly one space

ml=$v/release-v$version.txt
sed '5s/^artifact: \([0-9a-f]*\) /artifact: \1  /' "$ml" > "$tmp/ml_two_spaces"
sed '6s/$/ /' "$ml" > "$tmp/ml_trailing"
sed "7s/^\(file: [0-9a-f]*\) /\1$(printf '\t')/" "$ml" > "$tmp/ml_tab"
mc() { sh "$here/release_manifest.sh" check "$1" && echo "format ok"; }
t "the fixture list" expect_ok "format ok" mc "$ml"
t "two spaces before the .crate name" expect_fail "line 5: fields not separated by exactly one space" mc "$tmp/ml_two_spaces"
t "a trailing space on an artifact line" expect_fail "line 6: fields not separated by exactly one space" mc "$tmp/ml_trailing"
t "a TAB between the hash and the path" expect_fail "line 7: fields not separated by exactly one space" mc "$tmp/ml_tab"
# lst <hash> <path...>: the fixture's first five lines, then one file line per path.
lst() {
    lh=$1
    shift
    head -n 5 "$ml"
    for lp in "$@"; do printf 'file: %s %s\n' "$lh" "$lp"; done
}
fh=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
lst "$fh" 10 9 > "$tmp/ml_sorted_digits"
lst "$fh" 9 10 > "$tmp/ml_unsorted_digits"
lst "$fh" 1e5 2e5 > "$tmp/ml_sorted_exp"
lst "$fh" 2e5 1e5 > "$tmp/ml_unsorted_exp"
lst "$fh" src/b src/a > "$tmp/ml_unsorted_words"
lst "$fh" 10 10 > "$tmp/ml_twice_digits"
t "paths 10 then 9 are in bytewise order" expect_ok "format ok" mc "$tmp/ml_sorted_digits"
t "paths 9 then 10 are not in bytewise order" expect_fail "line 7: file paths not sorted or listed twice: 10" mc "$tmp/ml_unsorted_digits"
t "paths 1e5 then 2e5 are in bytewise order" expect_ok "format ok" mc "$tmp/ml_sorted_exp"
t "paths 2e5 then 1e5 are not in bytewise order" expect_fail "line 7: file paths not sorted or listed twice: 1e5" mc "$tmp/ml_unsorted_exp"
t "paths src/b then src/a are not in bytewise order" expect_fail "line 7: file paths not sorted or listed twice: src/a" mc "$tmp/ml_unsorted_words"
t "the same numeric-looking path twice" expect_fail "line 7: file paths not sorted or listed twice: 10" mc "$tmp/ml_twice_digits"
# Two hashes of ten-plus digits that awk reads as the same number.
d1=1234567890123456789012345678901234567890123456789012345678901234
d2=1234567890123456789012345678901234567890123456789012345678909999
lst "$d1" README.md > "$tmp/ml_digits_1"
lst "$d2" README.md > "$tmp/ml_digits_2"
lst "$d1" README.md > "$tmp/ml_digits_1_again"
mcmp() { sh "$here/release_manifest.sh" compare "$1" "$2"; }
t "compare: identical lists with all-digit hashes match" expect_ok "manifest match 2/2" mcmp "$tmp/ml_digits_1" "$tmp/ml_digits_1_again"
t "compare: all-digit hashes that differ only in the last digits" expect_fail "release_manifest: manifest mismatch (1 of 2 entries match)" mcmp "$tmp/ml_digits_1" "$tmp/ml_digits_2"

# build refuses a .crate that takes anything from a registry (atk-5 A1):
# cargo publish packs the commit again, and a dependency, even one under a
# target no CI cell builds, could resolve to another version by then.
fc=$tmp/fakecrate
fcommit=0123456789abcdef0123456789abcdef01234567
lock_self='# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "cretula"
version = "9.9.9"
'
lock_dep='# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "atk5dep"
version = "1.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a46d4efdfddb016070ac70e6c31f65fbb053400d2bd414cd907aa62de733b574"

[[package]]
name = "cretula"
version = "9.9.9"
dependencies = [
 "atk5dep",
]
'
# crate <case> <Cargo.toml tail> <Cargo.lock|->: a .crate laid out as
# `cargo package` writes it; then release_manifest.sh build on it.
crate() {
    rm -rf "$fc"
    s=$fc/tree/cretula-9.9.9
    mkdir -p "$s/src"
    printf '[package]\nname = "cretula"\nversion = "9.9.9"\nedition = "2024"\ndescription = "Dependency-free: no dependencies at all"\nkeywords = ["no-dependencies"]\n%s' "$2" > "$s/Cargo.toml"
    [ "$3" = - ] || printf '%s' "$3" > "$s/Cargo.lock"
    : > "$s/src/lib.rs"
    printf '{\n  "git": {\n    "sha1": "%s"\n  },\n  "path_in_vcs": ""\n}\n' "$fcommit" > "$s/.cargo_vcs_info.json"
    COPYFILE_DISABLE=1 tar -czf "$fc/cretula-9.9.9.crate" -C "$fc/tree" cretula-9.9.9 || return 1
    sh "$here/release_manifest.sh" build "$fc/cretula-9.9.9.crate" "$fcommit" 1 && echo "list built"
}
t "build: no dependency, Cargo.lock of the package alone" expect_ok "list built" crate self "" "$lock_self"
t "build: no dependency and no Cargo.lock" expect_ok "list built" crate nolock "" -
t "build: Cargo.lock from the registry (atk5dep 1.0.1)" expect_fail "Cargo.lock lists more than cretula 9.9.9" crate lockdep "" "$lock_dep"
t "build: a Cargo.lock for another version of the package" expect_fail "Cargo.lock lists more than cretula 9.9.9" \
    crate lockver "" "$(printf '%s' "$lock_self" | sed 's/9.9.9/9.9.8/')"
t "build: a dependency under a target no CI cell builds" expect_fail "Cargo.toml names a dependency" \
    crate target "
[target.'cfg(target_os = \"haiku\")'.dependencies.atk5dep]
version = \"1\"
" "$lock_self"
t "build: [dev-dependencies]" expect_fail "Cargo.toml names a dependency" crate dev "
[dev-dependencies]
atk5dep = \"1\"
" "$lock_self"
t "build: [build-dependencies] with a quoted table name" expect_fail "Cargo.toml names a dependency" crate build "
[\"build-dependencies\"]
atk5dep = \"1\"
" "$lock_self"
t "build: a dotted dependencies key" expect_fail "Cargo.toml names a dependency" crate dotted "
dependencies.atk5dep = \"1\"
" "$lock_self"
t "build: dependencies inside an inline table" expect_fail "Cargo.toml names a dependency" crate inline "
[target]
x = { dependencies = { atk5dep = \"1\" } }
" "$lock_self"
t "build: a string value that says \"dependencies.\" and \"dependencies =\"" expect_ok "list built" crate prose "documentation = \"Storage engine with zero dependencies. Standard library only.\"
homepage = 'dependencies = none'
" "$lock_self"
t "build: a multi-line string with a dependencies line in it" expect_ok "list built" crate multiline "readme-text = \"\"\"
[dependencies]
dependencies.atk5dep = \"1\"
\"\"\"
" "$lock_self"
t "build: an escaped quote in a multi-line string does not end it" expect_ok "list built" crate ml-escape "readme-text = \"\"\"
a\\\"\"\"
dependencies = none
\"\"\"
" "$lock_self"
t "build: a multi-line string that seems to end at an escaped quote hides no table" expect_fail "Cargo.toml names a dependency: [dependencies]" crate ml-escape-hide "readme-text = \"\"\"
a\\\"\"\"
\"\"\"
[dependencies]
atk5dep = \"1\"
" -
t "build: four and five quotes close a multi-line string" expect_fail "Cargo.toml names a dependency: [dependencies]" crate ml-quotes "readme-text = \"\"\"a\"\"\"\"
other = '''b'''''
[dependencies]
atk5dep = \"1\"
" -
t "build: a table name spelled with an escape, no Cargo.lock" expect_fail "escaped table name" crate escaped-table "
[\"\\u0064ependencies\"]
atk5dep = \"1\"
" -
t "build: a key spelled with an escape" expect_fail "escaped key" crate escaped-key "
\"\\u0064ependencies\".atk5dep = \"1\"
" -
summary manifest-check

# ---- previous release from the crates.io index

prev() { sh "$here/verify_signed.sh" previous "$2" "$1"; }
# prev8: the same, with the checksum cut to its first 8 digits.
prev8() { prev "$@" > "$tmp/prev8" || return 1; sed 's/^\([^ ]*\) \([0-9a-f]\{8\}\)[0-9a-f]* /\1 \2 /' "$tmp/prev8"; }
: > "$tmp/index_empty"
cp "$v/index_unsigned" "$tmp/index_020_out"
grep -F '"vers":"0.2.0"' "$v/index" >> "$tmp/index_020_out"
cp "$v/index" "$tmp/index_021_out"
sed 's/"vers":"0.2.0"/"vers":"0.2.1"/' "$tmp/index_020_out" | grep -F '"vers":"0.2.1"' >> "$tmp/index_021_out"
# The newest signed release is the highest version at or above 0.2.0 that
# crates.io has, whatever this version is; and a version below a higher one
# of its major.minor is refused (urgent ruling 4, B).
t "1.0.0: the newest signed release is 1.0.0-rc.11, not rc.2; 1.0.0 is the newest" \
    expect_ok "1.0.0-rc.11 9d9e2cd9 newest" prev8 "$v/index" 1.0.0
t "1.0.0-rc.12 is above rc.11 (numeric order)" expect_ok "1.0.0-rc.11 9d9e2cd9 newest" prev8 "$v/index" 1.0.0-rc.12
t "finishing 1.0.0-rc.11: not counted; the newest signed is rc.2" expect_ok "1.0.0-rc.2 aeaf3de0 newest" prev8 "$v/index" 1.0.0-rc.11
t "0.2.1: keys still from 1.0.0-rc.11, the newest signed release; 0.2.1 is older" \
    expect_ok "1.0.0-rc.11 9d9e2cd9 older" prev8 "$v/index" 0.2.1
t "0.10.1 after 0.10.0: older" expect_ok "1.0.0-rc.11 9d9e2cd9 older" prev8 "$v/index" 0.10.1
t "0.9.0 after 0.9.1 is refused" expect_fail "crates.io has 0.9.1, higher than 0.9.0 in the same 0.9 line" prev "$v/index" 0.9.0
t "0.10.0-beta after 0.10.0 and its rc.2 is refused" \
    expect_fail "crates.io has 0.10.0, higher than 0.10.0-beta in the same 0.10 line" prev "$v/index" 0.10.0-beta
t "1.0.0-rc.3 after 1.0.0-rc.11 is refused" \
    expect_fail "crates.io has 1.0.0-rc.11, higher than 1.0.0-rc.3 in the same 1.0 line" prev "$v/index" 1.0.0-rc.3
t "0.1.1 after a signed 0.2.0 is refused" expect_fail "is below the first signed release" prev "$v/index" 0.1.1
t "0.1.1 with nothing signed yet is refused, not first use" expect_fail "is below the first signed release" prev "$v/index_unsigned" 0.1.1
t "0.2.0-rc.9 after a signed 0.2.0 is refused" \
    expect_fail "crates.io has 0.2.0, higher than 0.2.0-rc.9 in the same 0.2 line" prev "$v/index" 0.2.0-rc.9
t "0.2.0 after unsigned 0.0.1 and 0.1.0 is first use" expect_ok "first-use" prev "$v/index_unsigned" 0.2.0
t "0.2.0-rc.2 follows 0.2.0-rc.1, not first use" expect_ok "0.2.0-rc.1 bfb04ef1 newest" prev8 "$v/index_rc" 0.2.0-rc.2
t "nothing on crates.io is first use" expect_ok "first-use" prev "$tmp/index_empty" 0.2.0
t "finishing 0.2.0 once crates.io has it: still first use" expect_ok "first-use" prev "$tmp/index_020_out" 0.2.0
t "finishing 0.2.1 once crates.io has it: older than 1.0.0-rc.11" expect_ok "1.0.0-rc.11 9d9e2cd9 older" prev8 "$tmp/index_021_out" 0.2.1
# Mythos trial F2: 0.5.0 was signed at C1 and given up; 0.5.1 is out.
# Putting the signature files back on main does not release C1 as 0.5.0.
{ cat "$k/index"; iline 0.5.1 51; } > "$tmp/index_051"
t "F2: a version given up after it was signed, once a higher one of its line is out" \
    expect_fail "crates.io has 0.5.1, higher than 0.5.0 in the same 0.5 line" prev "$tmp/index_051" 0.5.0
summary previous

# ---- sbom

sb=$tmp/sbom
crate=$sb/cretula-0.2.0.crate
mkdir -p "$sb/out"
printf 'crate bytes\n' > "$crate"
# mk <dir> <SBOM_VALIDATION.md rows>: a checkout with docs/security only.
mk() {
    mkdir -p "$sb/$1/docs/security"
    cp "$fx/crate/docs/security/sbom.md" "$sb/$1/docs/security/sbom.md"
    printf '| Item | Value |\n|---|---|\n%b' "$2" > "$sb/$1/docs/security/SBOM_VALIDATION.md"
}
mk pending '| Result | pending |\n'
mk passed '| Result | pass |\n'
mk mixed '| Result | pass |\n| Schema 1.6 | pending |\n'
mk loose '| Result | pass (not yet) |\n'
# The checkout's own scripts/ must not run: these would leave a mark.
mkdir -p "$sb/passed/scripts"
printf 'touch "%s/ran"\necho "{}"\n' "$sb" > "$sb/passed/scripts/sbom.sh"
printf 'touch "%s/ran"\n' "$sb" > "$sb/passed/scripts/check_sbom.sh"
pick() { (cd "$sb/$1" && sh "$here/release_manifest.sh" sbom "$crate" "$sb/out"); }
c_path_only() {
    p=$(pick passed 2> /dev/null) || return 1
    echo "standard output: $p"
    [ "$p" = "$sb/out/sbom.cdx.json" ] && [ -s "$p" ] && echo "the path, and nothing else"
}
c_not_from_checkout() {
    pick passed > /dev/null 2>&1 || return 1
    [ ! -e "$sb/ran" ] && echo "the checkout's scripts did not run"
}
mkdir "$sb/fakebin"
cp "$here/release_manifest.sh" "$here/sbom.sh" "$sb/fakebin/"
printf 'echo "fake check failed" >&2\nexit 1\n' > "$sb/fakebin/check_sbom.sh"
pick_rejected() { (cd "$sb/passed" && sh "$sb/fakebin/release_manifest.sh" sbom "$crate" "$sb/out"); }
t "schema check pending: sbom.md" expect_ok "/out/sbom.md" pick pending
t "schema check passed: sbom.cdx.json from the real sbom.sh and check_sbom.sh" expect_ok "/out/sbom.cdx.json" pick passed
t "only the SBOM path on standard output (check_sbom.sh's message goes to stderr)" \
    expect_ok "the path, and nothing else" c_path_only
t "the checkout's scripts/ is not run" expect_ok "did not run" c_not_from_checkout
t "check_sbom.sh next to release_manifest.sh rejects the SBOM" expect_fail "check_sbom.sh rejected the SBOM" pick_rejected
t "a pass row with another row still pending: sbom.md" expect_ok "/out/sbom.md" pick mixed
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
# bad <case>: a commit on top of the fixture with the change for <case>,
# and a manifest naming it; recompute must refuse before running cargo.
bad() {
    git -C "$r" checkout -q --detach "$rcommit"
    case $1 in
    cargo-dir) mkdir -p "$r/.cargo" && printf '[build]\nrustc-wrapper = "./w"\n' > "$r/.cargo/config.toml" ;;
    build-rs) printf 'fn main() {}\n' > "$r/build.rs" ;;
    toolchain-path) printf '[toolchain]\npath = "/tmp/evil"\n' > "$r/rust-toolchain.toml" ;;
    toolchain-name) printf '[toolchain]\nchannel = "stable"\n' > "$r/rust-toolchain.toml" ;;
    esac
    git -C "$r" add -A
    git -C "$r" -c user.name=release-test -c user.email=release-test@example.invalid -c commit.gpgsign=false \
        commit -q -m "$1"
    bc=$(git -C "$r" rev-parse HEAD)
    sed "s/^commit: .*/commit: $bc/" "$tmp/m_good" > "$tmp/m_$1"
    (cd "$r" && sh "$here/recompute_manifest.sh" "$bc" "$tmp/m_$1")
}
t "refuses a commit with .cargo/config.toml" expect_fail "has a .cargo folder" bad cargo-dir
t "refuses a commit with build.rs" expect_fail "has a build script" bad build-rs
t "refuses a toolchain given by path" expect_fail "names a toolchain by path" bad toolchain-path
t "refuses a toolchain that is not X.Y.Z" expect_fail "does not name a plain X.Y.Z channel" bad toolchain-name
git -C "$r" checkout -q --detach "$rcommit"
summary recompute

# ---- candidate: the list to sign for HEAD, with the real scripts

c=$tmp/cand
mkdir "$c" "$tmp/cand-out"
# HEAD's tree in a throwaway repository (a shallow CI checkout cannot be
# cloned), committed so that cargo records a commit.
git -C "$top" archive HEAD | tar -x -C "$c"
git -C "$c" -c init.defaultBranch=main init -q
git -C "$c" add -A
git -C "$c" -c user.name=release-test -c user.email=release-test@example.invalid -c commit.gpgsign=false \
    commit -q -m "candidate"
ccommit=$(git -C "$c" rev-parse HEAD)
cver=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$c/Cargo.toml" | head -n 1)
# As release-candidate.yml: package, the SBOM path from standard output,
# the list, its check; then recompute_manifest.sh on it.
c_candidate() {
    (cd "$c" && CARGO_TARGET_DIR="$tmp/cand-target" cargo package --no-verify --quiet) || return 1
    cc=$tmp/cand-target/package/cretula-$cver.crate
    cs=$(cd "$c" && sh "$here/release_manifest.sh" sbom "$cc" "$tmp/cand-out") || return 1
    [ "$(printf '%s\n' "$cs" | wc -l | tr -d ' ')" = 1 ] && [ -s "$cs" ] || { echo "the SBOM step printed: $cs"; return 1; }
    echo "SBOM: $(basename "$cs")"
    sh "$here/release_manifest.sh" build "$cc" "$ccommit" 47150000002 "$cs" > "$tmp/cand.txt" || return 1
    sh "$here/release_manifest.sh" check "$tmp/cand.txt" "$cver" "$ccommit" || return 1
    (cd "$c" && sh "$here/recompute_manifest.sh" "$ccommit" "$tmp/cand.txt")
}
t "the list to sign for HEAD, built and recomputed with the real scripts" expect_ok "manifest match" c_candidate
summary candidate

# ---- release.yml

wf() { ruby "$here/check_release_workflow.rb" "$top" "$@"; }
t "no tag or push trigger" expect_ok "ok: the only trigger" wf trigger
t "inputs; mode defaults to rehearsal" expect_ok "ok: inputs" wf inputs
t "jobs, needs, conditions, environments, permissions" expect_ok "ok: jobs" wf jobs
t "gate's first step and how its inputs are bound" expect_ok "ok: gate's first step" wf first-step
t "only github-release can write (every workflow, any notation)" expect_ok "ok: only release.yml/github-release" wf writers
t "every action pinned to a commit" expect_ok "ok: every action" wf pinned-actions
t "release scripts only from the trusted checkout, after the pin check" expect_ok "ok: release scripts come only" wf trusted-scripts
t "the pinned script hashes match scripts/" expect_ok "ok: the pinned hashes match" wf pins
t "tag and GitHub release steps" expect_ok "ok: gate checks the tag" wf tag-and-release
t "ci runs query limited to push runs on main" expect_ok "ok: the ci runs query" wf ci-query
t "a run can be repeated" expect_ok "ok: a run can be repeated" wf resume
t "the later jobs check the list against verify-signed's hash" expect_ok "ok: github-release and publish check" wf list-hash
t "no job or step continues after a failure or is skipped" expect_ok "ok: no job or step" wf no-soft-fail
t "every trusted script that runs is pinned" expect_ok "ok: every trusted script" wf pinned-only
t "no program from the candidate: cargo --no-verify after the guard, toolchain fixed" \
    expect_ok "ok: cargo only packages and publishes" wf no-candidate-code
# Every release must list exactly the pinned keys, so main's
# allowed_signers and RELEASE_KEY_FINGERPRINTS change together.
c_release_keys() {
    wf release-key-pins > "$tmp/pinned" || return 1
    [ -s "$tmp/pinned" ] || { echo "nothing pinned"; return 1; }
    fpr "$top/release-signatures/allowed_signers" > "$tmp/listed" || return 1
    cmp -s "$tmp/pinned" "$tmp/listed" || { cat "$tmp/pinned" "$tmp/listed"; return 1; }
    echo "pinned = allowed_signers"
}
t "RELEASE_KEY_FINGERPRINTS are exactly the keys in allowed_signers" expect_ok "pinned = allowed_signers" c_release_keys
t "every release is checked against the pinned keys" expect_ok "ok: every release is checked" wf release-keys
t "publish compares the crate with the list before uploading" expect_ok "ok: publish compares" wf publish-precheck
t "the signer scripts load modules only from \$PSHOME\\Modules" expect_ok "ok: run.ps1 and sign_release.ps1" wf signer-lockdown
t "release-candidate: list-status writes only statuses, after candidate (ci, push, main)" \
    expect_ok "ok: release-candidate: list-status" wf candidate-status
t "only release-candidate/list-status can write commit statuses (every workflow)" \
    expect_ok "ok: only release-candidate.yml/list-status" wf status-writers
t "the signer pins in release-candidate.yml match ops/signer/" expect_ok "ok: the signer pins" wf signer-pins
t "no workflow step names ops/signer" expect_ok "ok: no workflow step names ops/signer" wf signer-not-run
t "the one-time setup command checks install_signer.ps1 against its pin; RELEASING.md quotes it" \
    expect_ok "ok: the install command" wf install-command

wf first-step-run > "$tmp/start.sh"
start() {
    : > "$tmp/gh_output"
    EVENT=$1 REF=$2 IN_MODE=$3 IN_VERSION=$4 IN_COMMIT=$5 GITHUB_OUTPUT="$tmp/gh_output" bash "$tmp/start.sh" &&
        cat "$tmp/gh_output"
}
t "rehearsal from main" expect_ok "mode=rehearsal" start workflow_dispatch refs/heads/main rehearsal 0.2.0 "$sha"
t "release from main" expect_ok "commit=$sha" start workflow_dispatch refs/heads/main release 0.2.0 "$sha"
t "started from another branch" \
    expect_fail "not started from refs/heads/main" start workflow_dispatch refs/heads/feature release 0.2.0 "$sha"
t "started from a branch whose name begins with main" \
    expect_fail "not started from refs/heads/main" start workflow_dispatch refs/heads/main2 release 0.2.0 "$sha"
t "started from a tag" \
    expect_fail "not started from refs/heads/main" start workflow_dispatch refs/tags/v0.2.0 release 0.2.0 "$sha"
t "started by a tag push" expect_fail "not started by hand" start push refs/tags/v0.2.0 release 0.2.0 "$sha"
t "unknown mode" expect_fail "mode must be rehearsal or release" start workflow_dispatch refs/heads/main publish 0.2.0 "$sha"
t "empty mode" expect_fail "mode must be rehearsal or release" start workflow_dispatch refs/heads/main "" 0.2.0 "$sha"
t "short commit" expect_fail "commit must be a full SHA" start workflow_dispatch refs/heads/main release 0.2.0 2a64ace
t "not a version" expect_fail "not a version such as 0.2.0" start workflow_dispatch refs/heads/main release 0.2 "$sha"
c_no_echo() {
    if start workflow_dispatch refs/heads/main release "0.2.0
::warning::injected" "$sha" > "$tmp/inj" 2>&1; then return 1; fi
    cat "$tmp/inj"
    ! grep -Fq "injected" "$tmp/inj" && echo "the refused input is not echoed"
}
t "a refused input is not echoed into the log" expect_ok "not echoed" c_no_echo

# The guard before cargo, run in throwaway trees: <ws>/candidate as in the
# workflow, so ".." is the workspace.
wf guard-run > "$tmp/guard.sh"
gd=$tmp/guard
# guard <case>: a fresh workspace, the change for <case>, then the guard.
guard() {
    rm -rf "$gd"
    mkdir -p "$gd/ws/candidate"
    printf '[package]\nname = "cretula"\nversion = "0.2.0"\n\n[features]\nbuild = ["frozen"]\n' > "$gd/ws/candidate/Cargo.toml"
    case $1 in
    clean) ;;
    cargo-dir) mkdir "$gd/ws/candidate/.cargo" && printf '[build]\nrustc-wrapper = "./w"\n' > "$gd/ws/candidate/.cargo/config.toml" ;;
    cargo-parent) mkdir "$gd/ws/.cargo" ;;
    build-rs) : > "$gd/ws/candidate/build.rs" ;;
    build-key) printf '[package]\nname = "cretula"\nbuild = "tools/b.rs"\n' > "$gd/ws/candidate/Cargo.toml" ;;
    esac
    (cd "$gd/ws/candidate" && bash -e "$tmp/guard.sh")
}
t "guard: a clean candidate (a feature named build is fine)" expect_ok "no .cargo folder and no build script" guard clean
t "guard: the candidate has .cargo/config.toml" expect_fail "refusing: ./.cargo exists" guard cargo-dir
t "guard: a .cargo folder in the parent" expect_fail "refusing: ../.cargo exists" guard cargo-parent
t "guard: the candidate has build.rs" expect_fail "refusing: the candidate has build.rs" guard build-rs
t "guard: Cargo.toml names a build script" expect_fail "names a build script" guard build-key

# The other stop steps, run as GitHub runs a bash step, against a throwaway
# origin: main has A, then C, which adds the signed list for 0.2.0 naming
# ci run 47150000002; branch side has B, which is not on main.
# <ws>/candidate is a clone of it, as in the workflow.
gs() { bash --noprofile --norc -eo pipefail "$@"; }
wx=$tmp/wfrun
gc() { git -c user.name=release-test -c user.email=release-test@example.invalid -c commit.gpgsign=false "$@"; }
git -c init.defaultBranch=main init -q --bare "$wx/origin.git"
git -c init.defaultBranch=main init -q "$wx/seed"
echo a > "$wx/seed/a"
git -C "$wx/seed" add a
gc -C "$wx/seed" commit -q -m A
wa=$(git -C "$wx/seed" rev-parse HEAD)
git -C "$wx/seed" checkout -q -b side
echo b > "$wx/seed/b"
git -C "$wx/seed" add b
gc -C "$wx/seed" commit -q -m B
wb=$(git -C "$wx/seed" rev-parse HEAD)
git -C "$wx/seed" checkout -q main
mkdir -p "$wx/seed/release-signatures/v0.2.0"
printf 'cretula release manifest v1\nversion: 0.2.0\ncommit: %s\nci-run: 47150000002\n' "$wa" \
    > "$wx/seed/release-signatures/v0.2.0/release-v0.2.0.txt"
echo sig > "$wx/seed/release-signatures/v0.2.0/release-v0.2.0.txt.sig"
git -C "$wx/seed" add -A
gc -C "$wx/seed" commit -q -m C
git -C "$wx/seed" push -q "$wx/origin.git" main side
git clone -q "$wx/origin.git" "$wx/ws/candidate"
mkdir -p "$wx/rt"

# gate: the candidate commit is on main.
wf step-run gate 'The candidate commit is on main' > "$wx/onmain.sh"
onmain() {
    git -C "$wx/ws/candidate" checkout -q --detach "$1"
    : > "$tmp/gh_output"
    (cd "$wx/ws/candidate" && IN_COMMIT=$2 GITHUB_OUTPUT="$tmp/gh_output" gs "$wx/onmain.sh") &&
        cat "$tmp/gh_output"
}
t "on main: a commit on main" expect_ok "commit=$wa" onmain "$wa" "$wa"
t "on main: a commit only on another branch" expect_fail "is not on main" onmain "$wb" "$wb"
t "on main: the checked out commit is not the input" expect_fail "checked out $wa, not $wb" onmain "$wa" "$wb"

# verify-signed: the signed list on main names the ci run gate checked.
wf step-run verify-signed 'Signature files from main' > "$wx/sigfiles.sh"
sigfiles() {
    git -C "$wx/ws/candidate" checkout -q --detach "$wa"
    (cd "$wx/ws/candidate" && RUNNER_TEMP="$wx/rt" VERSION=0.2.0 CI_RUN=$1 gs "$wx/sigfiles.sh") &&
        echo "the list names the same run"
}
t "ci-run: the run gate checked" expect_ok "the same run" sigfiles 47150000002
t "ci-run: another run" expect_fail "does not name ci run 47150000003" sigfiles 47150000003
t "ci-run: a prefix of the run id" expect_fail "does not name ci run 4715000000," sigfiles 4715000000

# github-release and publish: the downloaded list is the one verify-signed
# hashed. The step's exit status is what counts, not its output.
mkdir -p "$wx/rt/release"
printf 'the list\n' > "$wx/rt/release/release-v0.2.0.txt"
lgood=$(sha256sum "$wx/rt/release/release-v0.2.0.txt" | cut -d ' ' -f 1)
lother=$(printf 'another list\n' | sha256sum | cut -d ' ' -f 1)
lupper=$(printf '%s' "$lgood" | tr a-f A-F)
listcheck() {
    wf step-run "$1" "The downloaded list is the one verify-signed checked" > "$wx/list.sh" || return 1
    RUNNER_TEMP="$wx/rt" VERSION=0.2.0 LIST_SHA256=$2 gs "$wx/list.sh"
}
for j in github-release publish; do
    t "$j: the list verify-signed hashed" expect_ok "release-v0.2.0.txt: OK" listcheck "$j" "$lgood"
    t "$j: another list" expect_fail "release-v0.2.0.txt: FAILED" listcheck "$j" "$lother"
    t "$j: no hash from verify-signed" expect_fail "verify-signed gave no list hash" listcheck "$j" ""
    t "$j: the hash in upper case" expect_fail "verify-signed gave no list hash" listcheck "$j" "$lupper"
done

# publish: before the token exchange, the candidate packed again (as cargo
# publish packs it) must match the signed list. Run as GitHub runs the
# step, on HEAD's tree from the candidate section, with the list built there.
wf step-run publish 'The crate to upload matches the signed list' > "$wx/precheck.sh"
pw=$wx/pubws
mkdir -p "$pw/trusted" "$pw/rt/release"
cp -R "$here" "$pw/trusted/scripts"
precheck() {
    [ -f "$tmp/cand.txt" ] || { echo "no list from the candidate section"; return 1; }
    rm -rf "$pw/rt/upload" "$c/target"
    cp "$1" "$pw/rt/release/release-v$cver.txt"
    (unset CARGO_TARGET_DIR; cd "$c" && GITHUB_WORKSPACE=$pw RUNNER_TEMP=$pw/rt VERSION=$cver COMMIT=$ccommit gs "$wx/precheck.sh")
}
awk -v h="$(printf '%064d' 9)" 'f == 0 && /^file: / { $2 = h; f = 1 } { print }' "$tmp/cand.txt" > "$tmp/cand_other.txt" 2> /dev/null || true
t "publish: the crate it would upload matches the signed list" expect_ok "manifest match" precheck "$tmp/cand.txt"
t "publish: a list that differs from the crate stops it before uploading" expect_fail "manifest mismatch" precheck "$tmp/cand_other.txt"
rm -rf "$c/target"
# As tests/attack_atk_5.rs (attack/atk-5) reads release.yml: in the text of
# the publish job, comments included, a comparison with the signed list
# comes before the first "cargo publish".
c_atk5_order() {
    awk '/^  publish:/ { p = 1 } p && /cargo publish/ && !u { u = NR } p && /release_manifest.sh" compare/ && !c { c = NR }
        END { printf "first compare at line %d, first cargo publish at line %d\n", c, u; exit !(c && u && c < u) }' \
        "$top/.github/workflows/release.yml"
}
t "publish: the text compares before it names cargo publish (atk-5's check)" expect_ok "first compare" c_atk5_order

# github-release, the step that creates, checks and publishes the GitHub
# release, run with a fake gh and curl (nothing is sent) on a list of two
# small files. After the release is made public, GitHub may fail to answer
# (kept: the run stops and a re-run checks it again) or answer with other
# files (deleted at once). While it is a draft, someone else with write
# access may change its files or publish it (a test on a throwaway
# repository did both within seconds): the run stops and deletes the
# draft, or the release that was made public.
wf step-run github-release 'Create, check and publish the GitHub release' > "$wx/grstep.sh"
gr=$wx/gr
mkdir -p "$gr/trusted" "$gr/rt/release" "$gr/bin"
cp -R "$here" "$gr/trusted/scripts"
printf 'crate bytes\n' > "$gr/rt/release/cretula-0.2.0.crate"
printf '# SBOM\n' > "$gr/rt/release/sbom.md"
printf 'SHA256:not-a-key\n' > "$gr/rt/release/fingerprints.txt"
{
    printf 'cretula release manifest v1\nversion: 0.2.0\ncommit: %s\nci-run: 47150000002\n' "$sha"
    for a in cretula-0.2.0.crate sbom.md; do
        printf 'artifact: %s %s\n' "$(sha256sum "$gr/rt/release/$a" | cut -d ' ' -f 1)" "$a"
    done
} > "$gr/rt/release/release-v0.2.0.txt"
cat > "$gr/bin/gh" << 'EOF'
#!/bin/sh
# A fake gh api: one release, id 999, kept in $GHF (draft: true or false,
# notes, asset_<name>, by_<name>: who uploaded it). $GH_FAULT says what goes
# wrong once the release is public.
st=$GHF
shift
method=GET path= input=
while [ $# -gt 0 ]; do
    case $1 in
    -X) method=$2; shift 2 ;;
    --input) input=$2; shift 2 ;;
    -H | -F | --jq) shift 2 ;;
    --paginate) shift ;;
    *) path=$1; shift ;;
    esac
done
size() { wc -c < "$st/asset_$1" | tr -d ' '; }
case "$method $path" in
*'releases?per_page=100')
    # list502: the second list (the first after the draft) gets a 502.
    c=$(($(cat "$st/lists" 2> /dev/null || echo 0) + 1))
    echo "$c" > "$st/lists"
    if [ "$GH_FAULT" = list502 ] && [ "$c" = 2 ]; then echo "HTTP 502: Bad Gateway" >&2; exit 1; fi
    [ ! -f "$st/draft" ] || printf '999 %s\n' "$(cat "$st/draft")"
    [ ! -f "$st/other" ] || echo '777 false'
    exit 0 ;;
'GET '*/releases/777)
    # Another release for the tag, made and published by someone else.
    [ -f "$st/other" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
    echo '{"id": 777, "tag_name": "v0.2.0", "draft": false, "body": "looks official", "assets": [{"id": 3, "size": 5, "name": "cretula-0.2.0.crate", "uploader": {"login": "someone-else"}}]}'
    exit 0 ;;
'DELETE '*/releases/777) echo deleted > "$st/other_deleted"; rm -f "$st/other"; exit 0 ;;
'POST '*/releases)
    # taken, list502: someone published another release for the tag just
    # before, so GitHub refuses this one.
    case "$GH_FAULT" in taken | list502) echo false > "$st/other"; echo "HTTP 422: Validation Failed" >&2; exit 1 ;; esac
    [ "$(jq -r '.draft, .tag_name' "$input" | tr '\n' ' ')" = 'true v0.2.0 ' ] || { echo "fake gh: not a draft for v0.2.0" >&2; exit 1; }
    jq -j .body "$input" > "$st/notes"
    echo true > "$st/draft"
    echo '{"id": 999, "upload_url": "https://uploads.github.com/repos/cretula/cretula/releases/999/assets{?name,label}"}'
    exit 0 ;;
'PATCH '*/releases/999)
    # Another published release holds the tag: GitHub refuses a second one.
    [ ! -f "$st/other" ] || { echo "HTTP 422: Validation Failed" >&2; exit 1; }
    echo false > "$st/draft"
    # Changed while it was a draft, right before it became public.
    [ "$GH_FAULT" != swap ] || printf 'other bytes, longer\n' > "$st/asset_cretula-0.2.0.crate"
    echo '{}'
    exit 0 ;;
'DELETE '*/releases/999) echo deleted > "$st/deleted"; rm -f "$st/draft"; exit 0 ;;
esac
[ -f "$st/draft" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
if [ "$(cat "$st/draft")" = false ]; then
    case "$GH_FAULT $path" in
    'read502 '*/releases/999 | 'asset502 '*/assets/* | 'grab502 '*/releases/999) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;;
    'asset502once '*/assets/1)
        if [ ! -f "$st/failed" ]; then : > "$st/failed"; echo "HTTP 502: Bad Gateway" >&2; exit 1; fi ;;
    'short '*/assets/1) head -c 3 "$st/asset_cretula-0.2.0.crate"; exit 0 ;;
    esac
fi
case "$path" in
*/releases/999)
    a='[]'
    for k in 1:cretula-0.2.0.crate 2:sbom.md; do
        f=${k#*:}
        [ -f "$st/asset_$f" ] || continue
        a=$(printf '%s' "$a" | jq --argjson i "${k%%:*}" --arg f "$f" --argjson s "$(size "$f")" --arg u "$(cat "$st/by_$f")" \
            '. + [{id: $i, size: $s, name: $f, uploader: {login: $u}}]')
    done
    jq -n --rawfile b "$st/notes" --arg d "$(cat "$st/draft")" --argjson a "$a" \
        '{id: 999, tag_name: "v0.2.0", draft: ($d == "true"), body: $b, immutable: true, assets: $a}'
    exit 0 ;;
*/assets/1) cat "$st/asset_cretula-0.2.0.crate"; exit 0 ;;
*/assets/2) cat "$st/asset_sbom.md"; exit 0 ;;
esac
echo "fake gh: unexpected $method $path" >&2
exit 1
EOF
cat > "$gr/bin/curl" << 'EOF'
#!/bin/sh
# A fake curl. Uploads to release 999 are kept in $GHF, uploaded by
# github-actions[bot]. Once both files are there, someone else with write
# access may act ($GH_FAULT): grab and grab502 put another .crate there
# and publish the draft, early publishes it unchanged, reupload puts the
# same bytes there again, other publishes another release (id 777) for the
# tag; upload500 refuses the first upload.
# For the tag: a plain tag on the candidate; once the release is public,
# tag502 answers HTTP 502, tagjunk a 200 that is not JSON, tagnoobject a
# 200 without the object.
out= data= url=
while [ $# -gt 0 ]; do
    case $1 in
    -o) out=$2; shift 2 ;;
    --data-binary) data=${2#@}; shift 2 ;;
    -w | -H | -X | --retry) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
    esac
done
case "$url" in
https://uploads.github.com/repos/cretula/cretula/releases/999/assets?name=*)
    name=${url##*name=}
    printf '{}' > "$out"
    if [ "$GH_FAULT" = upload500 ]; then printf 500; exit 0; fi
    cp "$data" "$GHF/asset_$name"
    echo 'github-actions[bot]' > "$GHF/by_$name"
    if [ "$name" = sbom.md ]; then
        case "$GH_FAULT" in
        grab | grab502)
            printf 'not the signed crate\n' > "$GHF/asset_cretula-0.2.0.crate"
            echo someone-else > "$GHF/by_cretula-0.2.0.crate"
            echo false > "$GHF/draft" ;;
        early) echo false > "$GHF/draft" ;;
        reupload) echo someone-else > "$GHF/by_cretula-0.2.0.crate" ;;
        other) echo false > "$GHF/other" ;;
        esac
    fi
    printf 201
    exit 0 ;;
esac
if [ "$(cat "$GHF/draft" 2> /dev/null)" = false ]; then
    case "$GH_FAULT" in
    tag502) printf '{}' > "$out"; printf 502; exit 0 ;;
    tagjunk) printf '<html>Bad Gateway</html>' > "$out"; printf 200; exit 0 ;;
    tagnoobject) printf '{"ref":"refs/tags/v0.2.0"}' > "$out"; printf 200; exit 0 ;;
    esac
fi
cp "$FIXTURE_TAG" "$out"
printf 200
EOF
printf '#!/bin/sh\n' > "$gr/bin/sleep"
chmod +x "$gr/bin/gh" "$gr/bin/curl" "$gr/bin/sleep"
# grstep <fault>: the step from a fresh state; the release is never deleted
# unless $gr/gh/deleted exists afterwards.
grrun() {
    rm -rf "$gr/rt/gh"
    (cd "$gr" && PATH="$gr/bin:$PATH" GHF="$gr/gh" GH_FAULT=$1 FIXTURE_TAG="$g/ref_on_candidate.json" GH_TOKEN=not-a-token \
        VERSION=0.2.0 COMMIT=$sha GITHUB_WORKSPACE=$gr GITHUB_REPOSITORY=cretula/cretula GITHUB_SERVER_URL=https://github.com \
        GITHUB_API_URL=https://api.github.com RUNNER_TEMP=$gr/rt gs "$wx/grstep.sh")
}
grstep() {
    rm -rf "$gr/gh"
    mkdir "$gr/gh"
    grrun "$1"
}
# grrerun <fault|changed>: a first run publishes the release, then the step
# runs again (Re-run failed jobs); changed: its .crate was changed between.
grrerun() {
    grstep none > /dev/null 2>&1 || { echo "the first run failed"; return 1; }
    f=$1
    if [ "$f" = changed ]; then printf 'other bytes, longer\n' > "$gr/gh/asset_cretula-0.2.0.crate"; f=none; fi
    grrun "$f"
}
gr_rerun_stops() {
    if grrerun "$1"; then echo "expected the re-run to stop"; return 1; fi
    [ ! -f "$gr/gh/deleted" ] && [ "$(cat "$gr/gh/draft")" = false ] && echo "the re-run stopped; nothing deleted"
}
gr_published() { grstep "$1" || return 1; [ ! -f "$gr/gh/deleted" ] && [ "$(cat "$gr/gh/draft")" = false ] && echo "published and kept"; }
gr_kept() {
    if grstep "$1"; then echo "expected the step to stop"; return 1; fi
    [ ! -f "$gr/gh/deleted" ] && [ "$(cat "$gr/gh/draft")" = false ] && echo "stopped; the published release is kept"
}
gr_deleted() {
    if grstep "$1"; then echo "expected the step to stop"; return 1; fi
    [ -f "$gr/gh/deleted" ] && echo "stopped; the published release is deleted"
}
t "github-release: published and checked" expect_ok "published and kept" gr_published none
t "github-release: one 502 on a download, then an answer" expect_ok "published and kept" gr_published asset502once
t "github-release: the release cannot be read once public (502): kept for a re-run" expect_ok "the published release is kept" gr_kept read502
t "github-release: the files cannot be downloaded once public (502): kept" expect_ok "the published release is kept" gr_kept asset502
t "github-release: a download shorter than GitHub says: kept" expect_ok "the published release is kept" gr_kept short
t "github-release: no answer for the tag once public (502): kept" expect_ok "the published release is kept" gr_kept tag502
t "github-release: the message says to re-run" expect_fail "could not be read to check it again: kept; re-run the failed job" grstep read502
t "github-release: other files once public: deleted" expect_ok "the published release is deleted" gr_deleted swap
t "github-release: the message says why it is deleted" expect_fail "does not match the signed list once published: deleting it" grstep swap
t "github-release: a tag answer that is not JSON once public: kept" expect_ok "the published release is kept" gr_kept tagjunk
t "github-release: a tag answer without its object once public: kept" expect_ok "the published release is kept" gr_kept tagnoobject
t "github-release: the message for a tag answer that cannot be read" expect_fail "HTTP 200, but the answer cannot be read" grstep tagjunk
t "github-release: draft published by someone else with another .crate: deleted" expect_ok "the published release is deleted" gr_deleted grab
t "github-release: draft published by someone else: the message says so" \
    expect_fail "was made public before this run published it: deleting it" grstep grab
t "github-release: draft published by someone else: the file's uploader is named" \
    expect_fail "cretula-0.2.0.crate someone-else" grstep grab
t "github-release: draft published unchanged by someone else: deleted" expect_ok "the published release is deleted" gr_deleted early
t "github-release: draft published unchanged by someone else: not a draft any more" \
    expect_fail "is no longer a draft: someone else published it" grstep early
t "github-release: same bytes uploaded by someone else: the draft is deleted" expect_ok "the published release is deleted" gr_deleted reupload
t "github-release: same bytes uploaded by someone else: the message says so" \
    expect_fail "did not upload" grstep reupload
c_reupload_draft() {
    if grstep reupload > "$wx/reupload.out" 2>&1; then cat "$wx/reupload.out"; return 1; fi
    grep -Fq "deleting this run's draft 999" "$wx/reupload.out" && [ -f "$gr/gh/deleted" ] && echo "the draft was deleted unpublished"
}
t "github-release: same bytes uploaded by someone else: deleted while still a draft" \
    expect_ok "the draft was deleted unpublished" c_reupload_draft
t "github-release: an upload refused: the draft is deleted" expect_ok "the published release is deleted" gr_deleted upload500
t "github-release: an upload refused: the message says so" expect_fail "answered HTTP 500" grstep upload500
t "github-release: published by someone else, then GitHub cannot be read: kept" \
    expect_ok "the published release is kept" gr_kept grab502
t "github-release: published by someone else, then GitHub cannot be read: says so" \
    expect_fail "GitHub could not be read; kept" grstep grab502
gr_other_deleted() {
    if grstep "$1"; then echo "expected the step to stop"; return 1; fi
    [ -f "$gr/gh/other_deleted" ] && echo "stopped; the other release is deleted"
}
t "github-release: another release published for the tag before the draft: deleted" \
    expect_ok "the other release is deleted" gr_other_deleted taken
t "github-release: another release published before the draft: the message says so" \
    expect_fail "release 777 for v0.2.0 was made public before this run published it: deleting it" grstep taken
c_other() {
    if grstep other > "$wx/other.out" 2>&1; then cat "$wx/other.out"; return 1; fi
    cat "$wx/other.out"
    [ -f "$gr/gh/other_deleted" ] && [ -f "$gr/gh/deleted" ] && echo "both deleted"
}
t "github-release: another release published after the upload: it and the draft deleted" expect_ok "both deleted" c_other
t "github-release: another release published after the upload: the message says why" \
    expect_ok "release 777 for v0.2.0 is public and does not match the signed list: deleting it" c_other
t "github-release: one 502 on the list after the draft: read again, the other release deleted" \
    expect_ok "the other release is deleted" gr_other_deleted list502
t "github-release re-run: published and matching" expect_ok "is published and matches the signed list" grrerun none
t "github-release re-run: other files: stops, deletes nothing" expect_ok "the re-run stopped; nothing deleted" gr_rerun_stops changed
t "github-release re-run: other files: says to check and delete by hand" \
    expect_fail "does not match the signed list; it is not deleted automatically: check it in the browser and delete it by hand" grrerun changed
t "github-release re-run: cannot be read (502): stops, deletes nothing" expect_ok "the re-run stopped; nothing deleted" gr_rerun_stops read502
t "github-release re-run: cannot be read (502): says to re-run" expect_fail "could not be read to check it: re-run the failed job" grrerun read502
t "github-release re-run: tag answer not JSON: says to re-run" expect_fail "could not be read to check it: re-run the failed job" grrerun tagjunk

# Every job: the release scripts are the pinned ones (one byte more; one
# script gone).
pinned=$(ruby -ryaml -e 'print YAML.safe_load(File.read(ARGV[0]))["env"]["RELEASE_SCRIPTS_SHA256"]' "$top/.github/workflows/release.yml")
pincheck() {
    wf step-run "$1" 'Release scripts are the pinned ones' > "$wx/pin.sh" || return 1
    rm -rf "$wx/trusted"
    mkdir -p "$wx/trusted/scripts"
    cp "$top"/scripts/*.sh "$wx/trusted/scripts/"
    case $2 in
    byte) printf '\n' >> "$wx/trusted/scripts/ci_gate.sh" ;;
    gone) rm "$wx/trusted/scripts/verify_signed.sh" ;;
    esac
    (cd "$wx/trusted" && RELEASE_SCRIPTS_SHA256=$pinned gs "$wx/pin.sh")
}
for j in gate verify-signed github-release publish; do
    t "$j: scripts as pinned" expect_ok "verify_signed.sh: OK" pincheck "$j" none
    t "$j: ci_gate.sh one byte longer" expect_fail "ci_gate.sh: FAILED" pincheck "$j" byte
    t "$j: verify_signed.sh missing" expect_fail "verify_signed.sh" pincheck "$j" gone
done

# release-candidate.yml, list-status: the step as GitHub runs it, with a
# curl that only records its arguments; nothing is sent.
wf rc-step-run list-status "Record the list's SHA-256 on the candidate commit" > "$wx/status.sh"
mkdir -p "$wx/fakecurl"
printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "$FAKE_CURL_LOG"\n' > "$wx/fakecurl/curl"
chmod +x "$wx/fakecurl/curl"
lsha=$(printf 'a list\n' | sha256sum | cut -d ' ' -f 1)
# liststatus <commit> <version> <list hash> <ci run>
liststatus() {
    : > "$wx/curl.log"
    : > "$wx/summary"
    PATH="$wx/fakecurl:$PATH" FAKE_CURL_LOG="$wx/curl.log" GITHUB_STEP_SUMMARY="$wx/summary" GH_TOKEN=not-a-token \
        REPO=cretula/cretula RUN_URL=https://github.com/cretula/cretula/actions/runs/1 \
        HEAD_SHA=$1 VERSION=$2 LIST_SHA256=$3 CI_RUN=$4 gs "$wx/status.sh" || return 1
    cat "$wx/curl.log"
}
c_status_post() {
    liststatus "$sha" 0.2.0 "$lsha" 47150000002 || return 1
    grep -Fqx "https://api.github.com/repos/cretula/cretula/statuses/$sha" "$wx/curl.log" &&
        grep -Fq "\"context\":\"cretula/release-list\"" "$wx/curl.log" &&
        grep -Fq "\"state\":\"success\"" "$wx/curl.log" &&
        echo "posted to the candidate commit"
}
t "list-status: posts the list hash as cretula/release-list on the candidate commit" expect_ok "posted to the candidate commit" c_status_post
t "list-status: the description the signing script compares" \
    expect_ok "\"description\":\"release-v0.2.0.txt sha256=$lsha ci-run=47150000002\"" liststatus "$sha" 0.2.0 "$lsha" 47150000002
# A refusal posts nothing: the fake curl leaves no log.
c_status_refused() {
    if liststatus "$@" > "$wx/refused.out" 2>&1; then cat "$wx/refused.out"; return 1; fi
    cat "$wx/refused.out"
    [ ! -s "$wx/curl.log" ] && echo "nothing posted"
}
t "list-status: short commit, nothing posted" expect_ok "nothing posted" c_status_refused 2a64ace 0.2.0 "$lsha" 47150000002
t "list-status: no list hash from candidate" expect_fail "candidate gave no list hash" liststatus "$sha" 0.2.0 "" 47150000002
t "list-status: list hash in upper case" expect_fail "candidate gave no list hash" liststatus "$sha" 0.2.0 "$(printf '%s' "$lsha" | tr a-f A-F)" 47150000002
t "list-status: a version with a quote (JSON injection)" expect_fail "candidate gave no version" liststatus "$sha" '0.2.0","state":"failure' "$lsha" 47150000002
t "list-status: no version" expect_fail "candidate gave no version" liststatus "$sha" "" "$lsha" 47150000002
t "list-status: ci run is not a run id" expect_fail "the ci run is not a run id" liststatus "$sha" 0.2.0 "$lsha" 0x10

# The checks above catch a changed workflow: the workflows and signer
# scripts in a throwaway tree, one change, then the check.
nl='
'
rsub() { ruby -e 's = File.read(ARGV[0]); s.sub!(ARGV[1], ARGV[2]) or abort("no match: " + ARGV[1]); File.write(ARGV[0], s)' "$@"; }
mut() {
    rm -rf "$wx/mut"
    mkdir -p "$wx/mut/.github" "$wx/mut/ops"
    cp -R "$top/.github/workflows" "$wx/mut/.github/"
    cp -R "$top/ops/signer" "$wx/mut/ops/"
    cp "$top/RELEASING.md" "$wx/mut/"
    rc=$wx/mut/.github/workflows/release-candidate.yml
    case $1 in
    status-perm) rsub "$rc" "      statuses: write" "      statuses: write${nl}      contents: write" ;;
    candidate-statuses) rsub "$rc" "      contents: read" "      contents: read${nl}      statuses: write" ;;
    not-main) rsub "$rc" "      github.event.workflow_run.head_branch == 'main' &&${nl}" "" ;;
    not-push) rsub "$rc" "github.event.workflow_run.event == 'push'" "github.event.workflow_run.event != 'pull_request'" ;;
    other-branch) rsub "$rc" "    branches: [main]" "    branches: [main, release]" ;;
    no-needs) rsub "$rc" "    needs: candidate${nl}" "" ;;
    status-if) rsub "$rc" "    needs: candidate" "    needs: candidate${nl}    if: always()" ;;
    status-action) rsub "$rc" "      - name: Record the list" "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1${nl}      - name: Record the list" ;;
    release-write-all) rsub "$wx/mut/.github/workflows/release.yml" "permissions: {}" "permissions: write-all" ;;
    pin) printf '\n' >> "$wx/mut/ops/signer/run.ps1" ;;
    runs-signer) rsub "$wx/mut/.github/workflows/release.yml" "run: printf '%s' \"\$RELEASE_SCRIPTS_SHA256\"" "run: pwsh ops/signer/run.ps1; printf '%s' \"\$RELEASE_SCRIPTS_SHA256\"" ;;
    other-desc) rsub "$wx/mut/ops/signer/sign_release.ps1" ' ci-run=$($info.CiRun)"' ' run=$($info.CiRun)"' ;;
    install-unchecked) rsub "$rc" "if (\$c -match '^[0-9a-f]{40}\$' -and \$w -match" "if (\$true -or \$w -match" ;;
    install-pin) printf '\n' >> "$wx/mut/ops/signer/install_signer.ps1" ;;
    install-doc) rsub "$wx/mut/RELEASING.md" "-File \$f -Commit \$c }" "-File \$f }" ;;
    no-pins) rsub "$wx/mut/.github/workflows/release.yml" "verify \"\$p/pins\" " "verify " ;;
    pins-late) rsub "$wx/mut/.github/workflows/release.yml" "          printf '%s' \"\$RELEASE_KEY_FINGERPRINTS\" > \"\$p/pins\"${nl}" "" &&
        rsub "$wx/mut/.github/workflows/release.yml" "          read -r pv ck order" "          printf '%s' \"\$RELEASE_KEY_FINGERPRINTS\" > \"\$p/pins\"${nl}          read -r pv ck order" ;;
    no-precheck) rsub "$wx/mut/.github/workflows/release.yml" "- name: The crate to upload matches the signed list" "- name: Pack the crate" ;;
    keep-bad) rsub "$wx/mut/.github/workflows/release.yml" "              gh api -X DELETE \"repos/\$R/releases/\$id\"${nl}" "" ;;
    comment-delete) rsub "$wx/mut/.github/workflows/release.yml" "              gh api -X DELETE \"repos/\$R/releases/\$id\"" "              # gh api -X DELETE \"repos/\$R/releases/\$id\"" ;;
    delete-unread) rsub "$wx/mut/.github/workflows/release.yml" "kept; re-run the failed job to check it\"${nl}" "kept; re-run the failed job to check it\"${nl}              gh api -X DELETE \"repos/\$R/releases/\$id\"${nl}" ;;
    rerun-delete) rsub "$wx/mut/.github/workflows/release.yml" "delete it by hand if it is wrong (RELEASING.md, \\\"If a release stops\\\")\"${nl}" "delete it by hand if it is wrong (RELEASING.md, \\\"If a release stops\\\")\"${nl}                  gh api -X DELETE \"repos/\$R/releases/\$id\"${nl}" ;;
    rerun-plain) rsub "$wx/mut/.github/workflows/release.yml" "              check_release \"\$id\" || rc=\$?${nl}              if [ \"\$rc\" = 0 ]; then tag_on_commit || rc=\$?; fi${nl}" "              check_release \"\$id\"${nl}              tag_on_commit${nl}" ;;
    tag-json) rsub "$wx/mut/.github/workflows/release.yml" "if [ \"\$code\" = 200 ] && ! jq -e" "if false && ! jq -e" ;;
    no-trap) rsub "$wx/mut/.github/workflows/release.yml" "          trap after_draft EXIT${nl}" "" ;;
    keep-grabbed) rsub "$wx/mut/.github/workflows/release.yml" "published it: deleting it\"${nl}                gh api -X DELETE \"repos/\$R/releases/\$rid\"${nl}" "published it: deleting it\"${nl}" ;;
    keep-own-draft) rsub "$wx/mut/.github/workflows/release.yml" "this run's draft \$rid\"${nl}                  gh api -X DELETE \"repos/\$R/releases/\$rid\"${nl}" "this run's draft \$rid\"${nl}" ;;
    no-uploader) rsub "$wx/mut/.github/workflows/release.yml" '.uploader.login == "github-actions[bot]"] | all' '.uploader.login != null] | all' ;;
    no-draft-check) rsub "$wx/mut/.github/workflows/release.yml" '= true ] || { echo "release $id for v$VERSION is no longer' '= true ] || true || { echo "release $id for v$VERSION is no longer' ;;
    sweep-own-only) rsub "$wx/mut/.github/workflows/release.yml" " releases_for_tag | cut -d ' ' -f 1;" "" ;;
    no-precheck-release) rsub "$wx/mut/.github/workflows/release.yml" "          done${nl}          check_release \"\$id\"${nl}" "          done${nl}" ;;
    list-once) rsub "$wx/mut/.github/workflows/release.yml" "            for i in 1 2 3; do${nl}              if gh api --paginate" "            for i in 1; do${nl}              if gh api --paginate" ;;
    trap-kept) rsub "$wx/mut/.github/workflows/release.yml" "tag_on_commit || rc=\$?; fi${nl}          trap - EXIT${nl}" "tag_on_commit || rc=\$?; fi${nl}" ;;
    comment-compare) rsub "$wx/mut/.github/workflows/release.yml" "          sh \"\$S/release_manifest.sh\" compare \"\$m\" \"\$RUNNER_TEMP/upload.txt\"" "          # sh \"\$S/release_manifest.sh\" compare \"\$m\" \"\$RUNNER_TEMP/upload.txt\"" ;;
    comment-pins) rsub "$wx/mut/.github/workflows/release.yml" "          sh \"\$S/verify_signed.sh\" verify \"\$p/pins\"" "          # sh \"\$S/verify_signed.sh\" verify \"\$p/pins\"" ;;
    autoload) rsub "$wx/mut/ops/signer/run.ps1" "\$PSModuleAutoLoadingPreference = 'None'${nl}" "" ;;
    late-lock) rsub "$wx/mut/ops/signer/sign_release.ps1" "\$ErrorActionPreference = 'Stop'${nl}" "\$ErrorActionPreference = 'Stop'${nl}\$x = Join-Path 'a' 'b'${nl}" ;;
    before-help) rsub "$wx/mut/ops/signer/run.ps1" "<#${nl}" "Join-Path a b${nl}<#${nl}" ;;
    param-default) rsub "$wx/mut/ops/signer/run.ps1" "param([switch]\$Rehearsal, [switch]\$NoUpdate)" "param([switch]\$Rehearsal = (Join-Path a b), [switch]\$NoUpdate)" ;;
    help-ends-early) rsub "$wx/mut/ops/signer/sign_release.ps1" ".SYNOPSIS${nl}" ".SYNOPSIS #> Join-Path a b <#${nl}" ;;
    no-cmdlets) rsub "$wx/mut/ops/signer/run.ps1" "'Microsoft.PowerShell.Utility' = @('Invoke-RestMethod', 'New-Object', 'Sort-Object', 'Write-Host')" "'Microsoft.PowerShell.Utility' = @()" ;;
    comment-lock) rsub "$wx/mut/ops/signer/run.ps1" "        \$lockCmd = @(Microsoft.PowerShell.Core\\Get-Command" "        # \$lockCmd = @(Microsoft.PowerShell.Core\\Get-Command" ;;
    esac || return 1
    ruby "$here/check_release_workflow.rb" "$wx/mut" "$2"
}
t "caught: list-status may also write contents" expect_fail "list-status: permissions" mut status-perm candidate-status
t "caught: candidate (which runs cargo) may write statuses" expect_fail "statuses: write in" mut candidate-statuses status-writers
t "caught: candidate also for ci on another branch" expect_fail "candidate: if" mut not-main candidate-status
t "caught: candidate also for ci on events other than push" expect_fail "candidate: if" mut not-push candidate-status
t "caught: started by ci on another branch" expect_fail "release-candidate on:" mut other-branch candidate-status
t "caught: list-status does not wait for candidate" expect_fail "list-status: needs" mut no-needs candidate-status
t "caught: list-status runs whatever candidate did" expect_fail "list-status: if" mut status-if candidate-status
t "caught: list-status runs an action" expect_fail "list-status: steps" mut status-action candidate-status
t "caught: another workflow gets write-all" expect_fail "statuses: write in" mut release-write-all status-writers
t "caught: a signer script changed without its pin" expect_fail "update SIGNER_SCRIPTS_SHA256" mut pin signer-pins
t "caught: a workflow runs a signer script" expect_fail "names ops/signer" mut runs-signer signer-not-run
t "caught: the signing script builds another description" expect_fail "does not build the same description" mut other-desc candidate-status
t "caught: the setup command runs the installer unchecked" expect_fail "not the reviewed one" mut install-unchecked install-command
t "caught: install_signer.ps1 changed without its pin" expect_fail "update SIGNER_SCRIPTS_SHA256" mut install-pin signer-pins
t "caught: RELEASING.md quotes another setup command" expect_fail "does not quote the install command" mut install-doc install-command
t "caught: verify-signed does not pass the pinned keys" expect_fail "does not pass the pinned keys" mut no-pins release-keys
t "caught: the pinned keys are written only when there is a signed release" expect_fail "only after it may stop early" mut pins-late release-keys
t "caught: publish uploads without comparing first" expect_fail "no step compares the crate to upload" mut no-precheck publish-precheck
t "caught: a published release that fails the check is kept" expect_fail "does not delete a published release" mut keep-bad tag-and-release
t "caught: the deletion is only commented out" expect_fail "does not delete a published release" mut comment-delete tag-and-release
t "caught: a published release GitHub could not be read for is deleted" expect_fail "deletes one it could not read" mut delete-unread tag-and-release
t "caught: a re-run deletes a published release that differs" expect_fail "or deletes a published release" mut rerun-delete tag-and-release
t "caught: a re-run does not tell why it stops" expect_fail "a re-run does not tell a release that differs" mut rerun-plain tag-and-release
t "caught: a tag answer that is not a ref counts as an answer" expect_fail "a 200 answer is a ref with an object" mut tag-json tag-and-release
t "caught: no clean-up when the step stops after the draft was made" expect_fail "a stop after the draft was made does not delete" mut no-trap tag-and-release
t "caught: a release someone else published before this run is kept" expect_fail "a stop after the draft was made does not delete" mut keep-grabbed tag-and-release
t "caught: this run's draft is kept when it stops" expect_fail "a stop after the draft was made does not delete" mut keep-own-draft tag-and-release
t "caught: files uploaded by someone else are accepted" expect_fail "does not check that github-actions[bot] uploaded" mut no-uploader tag-and-release
t "caught: no check that the release is still a draft before publishing" expect_fail "still a draft right before publishing" mut no-draft-check tag-and-release
t "caught: the clean-up reads only this run's release" expect_fail "a stop after the draft was made does not delete" mut sweep-own-only tag-and-release
t "caught: the uploaded files are not checked before publishing" expect_fail "does not check the uploaded files before publishing" mut no-precheck-release tag-and-release
t "caught: the list of releases is read once" expect_fail "releases_for_tag does not try three times" mut list-once tag-and-release
t "caught: the clean-up trap still set when the check after publishing decides" expect_fail "does not end the after_draft trap first" mut trap-kept tag-and-release
t "caught: publish's comparison is only commented out" expect_fail "the comparison step lacks" mut comment-compare publish-precheck
t "caught: the pinned keys are passed only in a comment" expect_fail "does not pass the pinned keys" mut comment-pins release-keys
t "caught: run.ps1 runs a cmdlet before its help block" expect_fail "the first line is not the start of the comment-based help" mut before-help signer-lockdown
t "caught: a parameter default runs a cmdlet before the lock-down" expect_fail "run.ps1: runs this before switching" mut param-default signer-lockdown
t "caught: sign_release.ps1 ends its help block inside a line" expect_fail "the comment-based help ends inside a line" mut help-ends-early signer-lockdown
t "caught: run.ps1 checks no cmdlet of Utility" expect_fail "lists no cmdlet of Microsoft.PowerShell.Utility" mut no-cmdlets signer-lockdown
t "caught: the Get-Command check is only commented out" expect_fail "the lock-down lacks" mut comment-lock signer-lockdown
t "caught: run.ps1 leaves module autoloading on" expect_fail "run.ps1: module autoloading is not switched off" mut autoload signer-lockdown
t "caught: sign_release.ps1 runs a cmdlet before the lock-down" expect_fail "sign_release.ps1: runs this before switching" mut late-lock signer-lockdown
summary release.yml

exit "$failed"
