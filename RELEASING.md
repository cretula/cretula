# Releasing

Releases are signed by the maintainer before they are published, and published only by GitHub Actions; nobody publishes from a laptop. The maintainer signs a list of files that Actions built from a commit on `main`; the `release` workflow publishes only if that signature and every hash check out. [VERIFYING.md](VERIFYING.md) explains how anyone can check a release afterwards and defines the signed list's format.

## Steps

1. **Prepare the release.** Update `version` in `Cargo.toml` and add the new section at the top of `CHANGELOG.md`. If this release changes the release keys, this pull request also carries the new `release-signatures/allowed_signers` and its `release-signatures/allowed_signers.sig` (see [Changing the release keys](#changing-the-release-keys)). Open the pull request; merge it once `ci` passes. The merged commit is the **candidate commit**.

2. **Candidate.** When `ci` passes on the candidate commit for the push to `main`, the `release-candidate` workflow starts on its own. It builds the `.crate` and the SBOM and writes the list to sign, `release-v<version>.txt`, with the id of that `ci` run on its `ci-run:` line. They are stored as the Actions artifact `release-candidate-v<version>`. Only a `ci` run of `.github/workflows/ci.yml` for a push to `main` in this repository starts it; pull requests and forks never do.

3. **Recompute before signing.** Take the list from the `release-candidate` run that the `ci` run for `push` on `main` at the candidate commit started (workflow file, event, branch and commit all match). On a machine with a clone of the repository, check it independently:

   ```
   git fetch origin
   sh scripts/recompute_manifest.sh <commit> release-v<version>.txt
   ```

   It must print `manifest match N/N`, and the `ci-run` it prints must be the run you took the list from. If not, do not sign; find out why.

4. **Sign.** The maintainer signs the list with a release key, namespace `cretula-release`, which produces `release-v<version>.txt.sig`. Sign the file's exact bytes: LF line endings, no BOM, nothing re-saved by an editor (the rules are in [VERIFYING.md](VERIFYING.md#what-is-signed)). The signature must verify against `release-signatures/allowed_signers`.

5. **Add the signature to `main`.** Commit `release-v<version>.txt` and `release-v<version>.txt.sig` into `release-signatures/v<version>/`, and nothing else, through a pull request. These files are not in the `.crate`, so the package does not change. (Key changes are not part of this step; they belong to step 1.)

6. **Run the workflow.** In the browser: Actions, `release`, Run workflow. Leave "Use workflow from" on `main`. Enter the version and the full SHA of the candidate commit (the commit from step 1, not the signature commit), set `mode` to `release`, and choose Run workflow. Nobody pushes a tag: the workflow creates it in step 9.

7. **Gate and signature check.** The `release` workflow runs:
   - `gate` first checks that the run was started by hand from `refs/heads/main`, and stops if not. It then checks that the candidate commit is on `main`, that its `Cargo.toml` has this version, and that no tag `v<version>` exists yet. Then it checks through the GitHub API that `ci` ran on that commit for the workflow file `.github/workflows/ci.yml`, the event `push` and the branch `main`, concluded with success, and that all 18 matrix cells and `agent-boundary` exist and passed, in the `ci` run that the signed list names on its `ci-run:` line (`scripts/ci_gate.sh`).
   - `verify-signed` reads the signature files from `main`, checks that the list names the run `gate` checked, and checks the signature against the `allowed_signers` of the previous release on crates.io (`scripts/verify_signed.sh`). It then checks that the list names this version and the candidate commit, rebuilds the `.crate` and the SBOM, and compares every hash (`scripts/release_manifest.sh compare`).

   If anything does not match, the run stops here and nothing is published.

8. **Approve.** Under Actions, open the `release` run, choose Review deployments, tick `release` and approve. `publish` starts.

9. **Publish.** `publish` publishes to crates.io with a short-lived Trusted Publishing token, downloads the crate back from crates.io, and compares it with the signed list again. `github-release` then waits in the `release` environment as well: approve it the same way (a second approval). It creates the tag `v<version>` on the candidate commit that `gate` checked; if that tag already exists, it stops and leaves the tag where it is. Then it creates the GitHub release, attaches only files built by the workflow (the `.crate` and the SBOM), and links to the signature files and to VERIFYING.md. Only this last job can write to the repository.

Without the maintainer, the signing key, or the signing account, a version is not released. That is by design.

## Rehearsal

Run the workflow as in step 6 with `mode` left on `rehearsal` (the default), after the signature files are on `main` (step 5). It runs only `gate` and `verify-signed`, publishes nothing, and creates no tag. Before the first release made this way, run one rehearsal from `main`.

## What a push credential can still do

The workflow has no tag trigger, so pushing a tag starts nothing. A credential that can push tags can still push a tag `v<version>` by hand. That publishes nothing, but it takes the name: `gate` stops every run for that version, and the workflow never moves the tag. Check who made it and which commit it names. Then either the maintainer deletes it in the browser, or the release takes the next version. If such a tag appears after `gate` passed, `github-release` stops when the crate is already on crates.io; delete the tag the same way, then re-run the failed job (Re-run failed jobs) and approve it again.

Nothing here relies on a tag ruleset that lets workflows create tags others may not; whether GitHub can be set up that way has not been checked. That is why creating `v*` tags is not restricted (see below).

## Changing the release keys

A release that changes `release-signatures/allowed_signers` must also commit `release-signatures/allowed_signers.sig`, a signature over the new file by a key listed in the previous release's file:

```
ssh-keygen -Y sign -f <key from the previous file> -n cretula-release-signers allowed_signers
```

Both files go into the candidate commit (step 1), signed before that pull request is merged; `verify-signed` reads them from the candidate commit, not from `main`. Without the signature, `verify-signed` stops.

The previous release is the highest version below this one that crates.io lists (SemVer order, pre-releases included), and its keys come from the commit recorded in the `.crate` crates.io serves. The first signed release (0.2.0) has no previous signed release; it trusts its own `allowed_signers` (first use), and VERIFYING.md says so. Once any release at or above 0.2.0 is on crates.io, first use is never allowed again: a version with no signed release below it is refused.

## SBOM

The release attaches one SBOM, chosen by `sh scripts/release_manifest.sh sbom`:

- `sbom.md` (a copy of `docs/security/sbom.md`) until `docs/security/SBOM_VALIDATION.md` records the CycloneDX schema check as passed (`| Result | pass |`);
- after that, `sbom.cdx.json` from `scripts/sbom.sh`, checked by `scripts/check_sbom.sh`.

`scripts/sbom.sh` must print the same bytes for the same `.crate` (no timestamp, no random serial number). The SBOM is rebuilt and compared in steps 3, 7 and 9, so any difference stops the release.

## The `.crate` is reproducible

The signed list includes the `.crate`'s own hash because `cargo package` writes the same bytes for the same commit and toolchain (fixed timestamps and owners in the archive). Measured on 2026-12-04 with the Rust 1.97 toolchain (`cargo -V`: 1.97.0 on macOS, 1.97.1 on Linux, both build `c980f4866`), commit `2a64ace` packaged with `cargo package --no-verify` in two separate clones on each machine:

| Machine | `cretula-0.1.0.crate` SHA-256 |
|---|---|
| macOS, aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |
| Linux (Debian container), aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |

Not yet measured on the GitHub-hosted x86_64 runner; the first rehearsal or release compares it (step 7 rebuilds on that runner and compares with the candidate, and step 3 compares the candidate with a local build).

## Repository settings

These settings live on GitHub, not in this repository. The workflows rely on them:

- **Environment `release`**: required reviewer is the maintainer; administrators cannot bypass it; deployment branches and tags: the branch `main` only. Both `publish` (crates.io) and `github-release` (`contents: write`) run in it, so a run started from any other branch or tag, or a changed copy of the workflow on one, cannot use it.
- **crates.io Trusted Publishing** for `cretula`: workflow `release.yml`, environment `release`. Both names stay as they are; renaming either one stops publishing until crates.io is changed to match.
- **Tag ruleset for `v*`**: deleting and moving (updating) these tags is blocked; only the maintainer may bypass it. Creating them is not restricted, because `github-release` creates the tag with the workflow's own token.
- **Branch protection on `main`**: changes only through pull requests.
- **Push credential on the maintainer's working machine**: can push branches and tags only, with neither the Workflows nor the Actions permission. With Workflows, anyone holding it could push a branch carrying a changed workflow that runs on that push and asks for `contents: write`; it could not enter the `release` environment, but it could write tags and releases. With Actions, it could start this workflow through the API; the run would still wait for the maintainer's approval, so approve only runs you started. Changes to `.github/workflows/` are made in the browser.

## Workflow permissions

| Workflow and job | Permissions |
|---|---|
| `release-candidate` / `candidate` | `contents: read` |
| `release` / `gate` | `contents: read`, `actions: read` |
| `release` / `verify-signed` | `contents: read` |
| `release` / `publish` | `contents: read`, `id-token: write`; waits in the `release` environment |
| `release` / `github-release` | `contents: write` (creates the tag and the release); waits in the `release` environment |

Every action is pinned to a full commit SHA. `sh scripts/test_release_scripts.sh` runs the release scripts against recorded API answers and throwaway keys in `tests/release_fixtures/`.

## Fixing a bad release

A published version cannot be changed or deleted. If a release is wrong, or the crates.io comparison in step 9 fails, publish a fixed version and yank the bad one (`cargo yank --version X.Y.Z cretula`).
