# Releasing

Releases are signed by the maintainer before they are published, and published only by GitHub Actions; nobody publishes from a laptop. The maintainer signs a list of files that Actions built from a commit on `main`; the `release` workflow publishes only if that signature and every hash check out. [VERIFYING.md](VERIFYING.md) explains how anyone can check a release afterwards.

## Steps

1. **Prepare the release.** Update `version` in `Cargo.toml` and add the new section at the top of `CHANGELOG.md`. Open a pull request; merge it once `ci` passes.

2. **Candidate.** When `ci` passes on that commit for the push to `main`, the `release-candidate` workflow starts on its own. It builds the `.crate` and the SBOM and writes the list to sign, `release-v<version>.txt` (format in [VERIFYING.md](VERIFYING.md#what-is-signed)). They are stored as the Actions artifact `release-candidate-v<version>`. Only a `ci` run of `.github/workflows/ci.yml` for a push to `main` in this repository starts it; pull requests and forks never do.

3. **Recompute before signing.** Take the list from the run that matches all four of: workflow `release-candidate`, triggered by the `ci` run for `push` on `main`, at the release commit. On a machine with a clone of the repository, check it independently:

   ```
   git fetch origin
   sh scripts/recompute_manifest.sh <commit> release-v<version>.txt
   ```

   It must print `manifest match N/N`. If it does not, do not sign; find out why.

4. **Sign.** The maintainer signs the list with a release key, namespace `cretula-release`, which produces `release-v<version>.txt.sig`. The signature must verify against `release-signatures/allowed_signers`.

5. **Add the signature to `main`.** Commit `release-v<version>.txt` and `release-v<version>.txt.sig` into `release-signatures/v<version>/`, and nothing else, through a pull request. These files are not in the `.crate`, so the package does not change.

6. **Tag the candidate commit** (the commit from step 2, not the signature commit) and push the tag:

   ```
   git tag v<version> <commit>
   git push origin v<version>
   ```

7. **Gate and signature check.** The `release` workflow runs:
   - `gate` checks through the GitHub API that `ci` ran on the tagged commit for the workflow file `.github/workflows/ci.yml`, the event `push` and the branch `main`, concluded with success, and that all 18 matrix cells and `agent-boundary` exist and passed (`scripts/ci_gate.sh`).
   - `verify-signed` reads the signature files from `main` and checks them against the `allowed_signers` of the previous release on crates.io (`scripts/verify_signed.sh`). It then checks that the list names this version and the tagged commit, rebuilds the `.crate` and the SBOM, and compares every hash (`scripts/release_manifest.sh compare`).

   If anything does not match, the run stops here and nothing is published.

8. **Approve.** Under Actions, open the `release` run, choose Review deployments, tick `release` and approve.

9. **Publish.** `publish` publishes to crates.io with a short-lived Trusted Publishing token, downloads the crate back from crates.io, and compares it with the signed list again. `github-release` then creates the GitHub release; it attaches only files built by the workflow (the `.crate` and the SBOM) and links to the signature files and to VERIFYING.md. Only this last job can write to the repository.

Without the maintainer, the signing key, or the signing account, a version is not released. That is by design.

## Rehearsal

Run the `release` workflow by hand (Actions, release, Run workflow) with a version and the full SHA of the candidate commit. It runs only `gate` and `verify-signed`, publishes nothing, and needs no tag.

## Changing the release keys

A release that changes `release-signatures/allowed_signers` must also commit `release-signatures/allowed_signers.sig`, a signature over the new file by a key listed in the previous release's file:

```
ssh-keygen -Y sign -f <key from the previous file> -n cretula-release-signers allowed_signers
```

Without it, `verify-signed` stops. The first signed release (0.2.0) has no previous file; it trusts its own `allowed_signers` (first use), and VERIFYING.md says so.

## Workflow permissions

| Workflow and job | Permissions |
|---|---|
| `release-candidate` / `candidate` | `contents: read` |
| `release` / `gate` | `contents: read`, `actions: read` |
| `release` / `verify-signed` | `contents: read` |
| `release` / `publish` | `contents: read`, `id-token: write`; waits in the `release` environment |
| `release` / `github-release` | `contents: write` |

Every action is pinned to a full commit SHA. `sh scripts/test_release_scripts.sh` runs the release scripts against recorded API answers and throwaway keys in `tests/release_fixtures/`.

## Fixing a bad release

A published version cannot be changed or deleted. If a release is wrong, or the crates.io comparison in step 9 fails, publish a fixed version and yank the bad one (`cargo yank --version X.Y.Z cretula`).
