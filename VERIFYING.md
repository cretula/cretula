# Verifying a release

From 0.2.0 on, every release is signed by the maintainer before it is published. The signature covers a list of files, `release-v<version>.txt`, that GitHub Actions built from the release commit. This page shows how to check a release yourself and what the check does and does not prove.

## What is signed

`release-signatures/v<version>/` on the `main` branch holds two files:

- `release-v<version>.txt`, the signed list:

  ```
  cretula release manifest v1
  version: 0.2.0
  commit: <the release commit>
  ci-run: <the ci run that passed on that commit>
  artifact: <sha256> cretula-0.2.0.crate
  artifact: <sha256> sbom.cdx.json
  file: <sha256> <every file inside the .crate, sorted by path>
  ```

  The format is strict, and a signing tool must refuse anything else. `sh scripts/release_manifest.sh check <list> [<version> <commit>]` enforces these rules except the SBOM line: it does not check that a second artifact is there or what it is called. The release workflow does, when it compares the list with the one it rebuilds and requires exactly two artifacts. The rules:

  - The file is ASCII text with LF line endings (no CR), ends with exactly one newline, and has no BOM, no blank lines and no other kinds of lines. Fields are separated by exactly one space. Sign the file's exact bytes; never re-save it or convert its line endings.
  - Line 1 is exactly `cretula release manifest v1`.
  - Line 2 is `version: ` and the version (`X.Y.Z` or `X.Y.Z-pre`, where the pre-release part uses `0-9 A-Z a-z .`).
  - Line 3 is `commit: ` and the full 40-character commit SHA in lowercase hex.
  - Line 4 is `ci-run: ` and the id of the `ci` run (a positive decimal number, no leading zero).
  - Then one or more `artifact: <sha256> <name>` lines, all before any `file:` line. The first artifact is the `.crate` and its name ends in `-<version>.crate`; the next is the SBOM, `sbom.md` or `sbom.cdx.json`. Names use `A-Z a-z 0-9 . _ + -` and start with a letter or digit; none repeats.
  - Then one or more `file: <sha256> <path>` lines, one for every file in the `.crate`, sorted by path in byte order with no duplicates; `check` refuses a list whose paths are out of that order or repeated, also when the paths look like numbers. Paths are relative, use `A-Z a-z 0-9 . _ + - /`, and have no empty, `.` or `..` segments.
  - Every `<sha256>` is 64 lowercase hex digits.

- `release-v<version>.txt.sig`, an SSH signature (`ssh-keygen -Y sign`) over that list with the namespace `cretula-release`.

The keys allowed to sign are in `release-signatures/allowed_signers` (OpenSSH allowed_signers format).

## Check a release

You need `git`, `ssh-keygen` from OpenSSH 8.2 or later, and `sha256sum` or `shasum -a 256`.

1. Get the keys and the signature files:

   ```
   git clone https://github.com/cretula/cretula
   cd cretula
   ```

   Take `allowed_signers` from a release you already trust, not from the one you are checking (see [Where the keys come from](#where-the-keys-come-from)).

2. Check the signature:

   ```
   ssh-keygen -Y find-principals -f allowed_signers -s release-signatures/v0.2.0/release-v0.2.0.txt.sig
   ssh-keygen -Y verify -f allowed_signers -I <principal printed above> -n cretula-release \
       -s release-signatures/v0.2.0/release-v0.2.0.txt.sig < release-signatures/v0.2.0/release-v0.2.0.txt
   ```

   The second command must print `Good "cretula-release" signature for ...`.

3. Check the crate against the list. Download it from crates.io and compare its hash with the `artifact:` line:

   ```
   curl -fsSLO https://static.crates.io/crates/cretula/cretula-0.2.0.crate
   sha256sum cretula-0.2.0.crate        # or: shasum -a 256 cretula-0.2.0.crate
   ```

   The hash must equal the `.crate`'s `artifact:` line; the release workflow checked the same thing right after publishing. `cargo package` writes the same `.crate` for the same commit and toolchain: measured identical on Linux and macOS ([RELEASING.md, "The `.crate` is reproducible"](https://github.com/cretula/cretula/blob/main/RELEASING.md#the-crate-is-reproducible)). To check file by file instead, unpack it (`tar -xzf cretula-0.2.0.crate`) and compare each file's SHA-256 with its `file:` line.

4. Only after steps 2 and 3 pass, check that the commit in the list is the tag: `git rev-parse v0.2.0^{commit}` prints the same SHA as the `commit:` line. The tag, the GitHub release page and its notes are not signed; the signed list and the `.crate`'s hash are what count.

Optionally, recompute the whole list: `sh scripts/recompute_manifest.sh <commit> release-v0.2.0.txt` packages that commit again (no build) and compares every file, the `.crate` and the SBOM with the list; it prints `manifest match N/N`. This runs programs from the repository and runs `cargo package --no-verify` on the release commit (the script first refuses a commit with a `.cargo` folder, a `build.rs` file, a `build` key in the usual `[package]` form of `Cargo.toml`, or a toolchain file that is not a plain `X.Y.Z` channel), so do it only after steps 2 and 3 passed, with the scripts from a commit you already trust (the script itself, `release_manifest.sh`, `sbom.sh` and `check_sbom.sh` are taken from the folder the script is in, not from the commit being checked), and in a throwaway environment such as a container. The `.crate`'s hash in step 3 is the main check.

## Where the keys come from

The keys are in `release-signatures/allowed_signers`, and each release's notes list their fingerprints; README.md and SECURITY.md (which ship in the `.crate`, so crates.io shows them) may repeat the fingerprints. All of these live under the same GitHub account. They are **not independent sources**: whoever controls that account can replace all of them in one commit. So:

- **The first check is trust on first use.** The first time you verify a release, you are trusting that the keys you got were the right ones at that moment.
- **After that, rely on key continuity.** Keep the `allowed_signers` from a release you already checked, and use it to check the next one. A release that changes `allowed_signers` must also carry `release-signatures/allowed_signers.sig`, made with a key from the previous file and the namespace `cretula-release-signers`. Check it with your old file before accepting the new one:

  ```
  ssh-keygen -Y verify -f <your old allowed_signers> -I <principal> -n cretula-release-signers \
      -s release-signatures/allowed_signers.sig < release-signatures/allowed_signers
  ```

  If that signature is missing or does not verify, do not trust the new keys.
- **There is no revocation of release keys, and no sequence number on `allowed_signers`.** Any key in the file you hold can sign a new file, also a key the maintainer has since taken out. If you skipped releases, do not check the newest `allowed_signers` against your old file directly: walk every release in between, in order, and wherever a release changed the file, check the `allowed_signers.sig` at that release's commit with the file of the release before it.
- **Get the fingerprint from a release you trusted before, or from a channel outside this repository and GitHub account**, never from the release you are checking.

The release workflow is stricter than this rule. Every release's `allowed_signers` must list exactly the release keys whose fingerprints are written in `.github/workflows/release.yml` (`RELEASE_KEY_FINGERPRINTS`), so the keys change only with a change to that workflow file, which reaches `main` only after the maintainer approves it. When `allowed_signers` differs from that of the newest signed release on crates.io (the highest version at or above 0.2.0, by SemVer order), the workflow also requires `allowed_signers.sig` by a key of that release, and a version above every version on crates.io: a key the maintainer took out cannot sign a release of an older line, and an older line never changes the keys. It also refuses a version when crates.io already has a higher version with the same major.minor. None of this changes what you check: a release key that was taken out still verifies against an old `allowed_signers` you kept, and an `allowed_signers.sig` it made still verifies against that file. Compare the fingerprints with those in the release notes, or with `release.yml` at the release commit, as well.

## Later changes to the signatures

When releases move to the `.sig5` signature format, check them with a `cretula-verify` you already trust, or one you built yourself from a tag you already verified. Do not use a binary attached to the release you are checking to check that same release.

When prebuilt binaries are attached (planned from 0.5), only the Linux build can be reproduced. For the macOS and Windows binaries, the signature proves only that GitHub Actions built them from the signed commit, not that you could rebuild the same bytes.

## What the release workflow checks

The `release` workflow runs its own scripts from `main`, checked against SHA-256 values written in the workflow, and no program from the release commit: on that commit it only packages and uploads with `cargo --no-verify` (nothing compiled), after refusing a commit with a `.cargo` folder, a `build.rs` file, or a `build` key in the usual `[package]` form of `Cargo.toml` (other spellings of that key are not caught; `--no-verify` is what keeps a build script from running), with the toolchain fixed by the workflow. Before anything is published, it:

1. checks that it was started with `workflow_dispatch` from `main` (Run workflow, or the same request through the API), that the release commit is on `main`, that the tag for this version does not exist yet (or, when a stopped release is being finished, is already on that commit), and through the GitHub API that the `ci` workflow (`.github/workflows/ci.yml`) passed on it for a push to `main`, with all 13 matrix cells, `agent-boundary` and `ref-py`, in the run named on the list's `ci-run:` line;
2. checks that the release commit's `allowed_signers` lists exactly the release keys whose fingerprints are written in the workflow, the signature as above, and that the list names this version and that commit;
3. rebuilds the `.crate` and the SBOM from the commit and compares every hash with the signed list.

Then it creates the version's tag (such as `v0.2.0`) on the commit it checked (it never moves an existing tag), creates the GitHub release as a draft with only files built by the workflow, checks those files against the signed list, and publishes it (and deletes it again if, once published, it no longer passes that check). No person approves these steps, except while the `release` environment keeps a temporary required reviewer (`RELEASING.md`, "Repository settings"), when the maintainer approves each job that runs in it; the maintainer's signature, checked in step 2, is what lets a release through.

Then it packs the release commit again and compares it with the list, publishes to crates.io, downloads the crate back, and compares it with the list again. A release takes nothing from a registry: a list is not built for a `.crate` that names a dependency. For a short time, or if that last part fails, a version can be on GitHub and not yet on crates.io; it is never the other way round.
