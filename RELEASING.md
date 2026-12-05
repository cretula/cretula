# Releasing

Releases are signed by the maintainer before they are published, and published only by GitHub Actions; nobody publishes from a laptop. The maintainer signs a list of files that Actions built from a commit on `main`; the `release` workflow publishes only if that signature and every hash check out. [VERIFYING.md](VERIFYING.md) explains how anyone can check a release afterwards and defines the signed list's format. All of this holds only with the [repository settings and credentials](#repository-settings) below in place.

## Steps

1. **Prepare the release.** Update `version` in `Cargo.toml` and add the new section at the top of `CHANGELOG.md`. If this release changes the release keys, this pull request also carries the new `release-signatures/allowed_signers` and its `release-signatures/allowed_signers.sig` (see [Changing the release keys](#changing-the-release-keys)). Open the pull request; merge it once `ci` passes. The merged commit is the **candidate commit**.

2. **Candidate.** When `ci` passes on the candidate commit for the push to `main`, the `release-candidate` workflow starts on its own. It builds the `.crate` and the SBOM and writes the list to sign, `release-v<version>.txt`, with the id of that `ci` run on its `ci-run:` line. They are stored as the Actions artifact `release-candidate-v<version>`, and the run's summary shows the version, the candidate commit, the `ci` run and the SHA-256 of the list. Only a `ci` run of `.github/workflows/ci.yml` for a push to `main` in this repository starts it; pull requests and forks never do. A second job, `list-status`, then records the list on the candidate commit as the commit status `cretula/release-list`, with the description `release-v<version>.txt sha256=<SHA-256 of the list> ci-run=<ci run>`. It runs only after the build succeeded, has the `statuses: write` permission and no other, and runs no program from the candidate: no checkout and no action, one request to the statuses API with values it checks first.

3. **Recompute before signing.** The `release-candidate` run builds the list with the candidate commit's own `scripts/` and `cargo package`, which nothing pins, and its status (step 4) only repeats what that run recorded. This step is the one that checks the list's content against the commit with scripts that were reviewed before; the signing script cannot tell whether it was done. It is done before the list is handed to the signing account, by whoever prepares the release for the maintainer (for this project, on a separate macOS machine, not by the maintainer at the signing step). Take the list from the `release-candidate` run that the `ci` run for `push` on `main` at the candidate commit started (workflow file, event, branch and commit all match). On a machine with a clone of the repository, check it independently, with a copy of `scripts/` from a commit that was reviewed before, not from the candidate:

   ```
   git fetch origin
   sh <reviewed copy>/recompute_manifest.sh <commit> release-v<version>.txt
   ```

   The scripts that run are the ones in that folder. `cargo package --no-verify` still runs on the candidate tree; it compiles nothing, and the script refuses a candidate with a `.cargo` folder, a `build.rs` file, a `build` key in the usual `[package]` form of `Cargo.toml`, or a `rust-toolchain.toml` that names anything but a plain `X.Y.Z` channel (which it then fixes with `RUSTUP_TOOLCHAIN`). Use a throwaway environment all the same. It must print `manifest match N/N`, and the `ci-run` it prints must be the run you took the list from. If not, do not sign; find out why.

4. **Sign.** The maintainer signs the list with a release key, namespace `cretula-release`, which produces `release-v<version>.txt.sig`. Sign the file's exact bytes: LF line endings, no BOM, nothing re-saved by an editor (the rules are in [VERIFYING.md](VERIFYING.md#what-is-signed)). The signature must verify against `release-signatures/allowed_signers`.

   Before signing, the maintainer switches to the signing account. The working account, a standard user, may stay signed in, and its programs keep running while the maintainer signs. Windows keeps each session's screen and keyboard input to that session, so they do not see what the signing account shows or what is typed there; they can still try to use the card reader. They can guess PINs and use up the token's tries, which locks the token, and with it every other key on the same token; the script reads the token's flags only before it asks for the PIN, so it stops the maintainer at the last try but does not stop another program. Signing needs a login with the PIN; whether the token's software lets a program in another session use a login made in the signing session has not been tried with the token. SafeNet Authentication Client's "single logon", which lets other programs reuse a PIN entered once, is off unless set; the signing script reads its setting (`SingleLogon` under `SOFTWARE\SafeNet\Authentication\SAC\General` and the policy key, in HKLM and HKCU) and stops if it is set to anything but 0. The signing script refuses to start while another session belongs to a member of the local Administrators group (also one that was only switched away from), or when it cannot tell (`quser.exe` or the group cannot be read; without `quser.exe` it refuses any other session), and names each standard user it lets stay. A program in the working account that was started elevated with an administrator's password runs as that administrator and is not detected, so an administrator password is never typed in the working account. The script also refuses a key that is inserted before it asks for one.

   The list to sign reaches the signing account from the working account, so the signing script checks it against GitHub, not against what the working account says. With anonymous, read-only requests to the GitHub API it checks that the candidate commit is on `main` (the comparison of `main` with the commit says identical or behind; when `main` has newer commits, the maintainer has to confirm), and that the newest `cretula/release-list` status on that commit was made by GitHub Actions (`github-actions[bot]`), says success, and has exactly the description that step 2 writes for the list it is about to sign: its version, its SHA-256 and its `ci` run. If GitHub says otherwise, the script stops. Only then does it ask for the key.

   If GitHub cannot be reached, refuses the anonymous requests (they are limited per hour), or has no such status (for example for a candidate built before this check existed), the script says so and offers the manual check instead: open the `release-candidate` run of step 2 on a phone or another device; the commit on its summary must be the commit merged in step 1, and its `ci` run the one on the signing screen. The script then asks for the first 8 and the last 8 characters of the list's SHA-256 as that summary shows them, compares them with the list it is about to sign, and stops if they differ.

   Why the working account cannot fake the status: creating a commit status takes the Commit statuses permission of a fine-grained token (or the `repo:status` or `repo` scope of a classic one); the Contents permission alone does not allow it, and the working machine's token has only Contents (see [Repository settings](#repository-settings)). The only job that asks for `statuses: write` is `list-status`, and changing `release-candidate.yml` takes the Workflows permission. What the check shows is that the `candidate` job of `release-candidate`, running the scripts of a commit that is on `main`, recorded this list's hash. It does not show that reviewed scripts built the list (step 3 checks that), and it does not show who merged that commit: see [What a push credential can still do](#what-a-push-credential-can-still-do). It also relies on GitHub's answers and on the maintainer's GitHub account; whoever controls either can make the check pass.

   A version is signed once. If the candidate has to change after signing, release it under the next version number, and take the abandoned signature files off `main`; do not sign a second list for the same version.

5. **Add the signature to `main`.** Commit `release-v<version>.txt` and `release-v<version>.txt.sig` into `release-signatures/v<version>/`, and nothing else, through a pull request. These files are not in the `.crate`, so the package does not change. (Key changes are not part of this step; they belong to step 1.)

6. **Run the workflow.** In the browser: Actions, `release`, Run workflow. Leave "Use workflow from" on `main`. Enter the version and the full SHA of the candidate commit (the commit from step 1, not the signature commit), set `mode` to `release`, and choose Run workflow. Nobody pushes a tag: the workflow creates it in step 9. Before the first release made this way, run a [rehearsal](#rehearsal) first.

7. **Gate and signature check.** No program from the candidate commit runs. The `release` workflow runs its scripts from the `main` commit it started from, and only if their SHA-256 matches the values written in `release.yml`. On the candidate tree it runs only `cargo package --no-verify` and `cargo publish --no-verify`, which compile nothing; before either, it refuses a candidate with a `.cargo` folder (cargo configuration can name programs for cargo to run), a `build.rs` file, or a `build` key in the usual `[package]` form of `Cargo.toml`; other spellings of that key are not caught, and `--no-verify` is what keeps any build script from running. `RUSTUP_TOOLCHAIN` in `release.yml` fixes the toolchain, so the candidate's `rust-toolchain.toml` chooses nothing. The refusal above does not look for symbolic links or a `readme` path that point outside the tree, and cargo packs what they point at into the `.crate`. `verify-signed` compares every packed file with the signed list, so such content passes only if it was already known when the list was signed; but `publish` packs the candidate again for `cargo publish` and compares the crate with the list only after crates.io has it. Keep symbolic links and out-of-tree `readme` paths out of a candidate; the 0.2.0 tree has none.
   - `gate` first checks that the run was started by hand from `refs/heads/main`, and stops if not. It then checks that the candidate commit is on `main`, that its `Cargo.toml` has this version, and that the tag `v<version>` does not exist, or is already a plain tag on the candidate commit (a release being finished). Then it checks through the GitHub API that `ci` ran on that commit for the workflow file `.github/workflows/ci.yml`, the event `push` and the branch `main`, concluded with success, and that all 13 matrix cells, `agent-boundary` and `ref-py` exist and passed, in the `ci` run that the signed list names on its `ci-run:` line (`scripts/ci_gate.sh`). It asks GitHub only for push runs on `main`, so pull requests cannot crowd that list.
   - `verify-signed` reads the signature files from `main`, checks that the list names the run `gate` checked, and checks the signature against the `allowed_signers` of the previous release on crates.io (`scripts/verify_signed.sh`); for the first signed release, against the candidate's `allowed_signers` only if it lists exactly the two release keys whose fingerprints are written in `release.yml`. It then checks that the list names this version and the candidate commit, rebuilds the `.crate` and the SBOM, and compares every hash (`scripts/release_manifest.sh compare`). Its summary shows the candidate commit, the `ci` run, the SHA-256 of the signed list, where the keys came from, and the release keys' fingerprints.

   If anything does not match, the run stops here and nothing is published.

8. **Approve.** First open the run's summary: the release key fingerprints must be the ones on the maintainer's paper (for 0.2.0, exactly the two), and the commit and the SHA-256 of the signed list the ones from step 4. Then, under Actions, open the `release` run, choose Review deployments, tick `release` and approve. `github-release` starts. Do this on a phone or in a browser of an account that runs no AI, never in the working account (see [Repository settings](#repository-settings)).

9. **Tag, GitHub release, then crates.io.** `github-release` checks that the list it downloaded is the one `verify-signed` checked, creates the tag `v<version>` on the candidate commit that `gate` checked (an existing tag is used only if it is already a plain tag on that commit; it is never moved), creates the GitHub release as a draft with only files built by the workflow (the `.crate` and the SBOM), downloads them back and compares them with the signed list, checks the tag once more, and publishes the release. It is the only job that can write to the repository. It runs before anything reaches crates.io, so if the tag name is taken, the run stops while the version is still unpublished. `publish` then waits in the `release` environment as well: approve it the same way (a second approval). It publishes to crates.io with a short-lived Trusted Publishing token (`cargo publish --no-verify`), downloads the crate back from crates.io, and compares it with the signed list again. From here on the crate is public.

With the settings below in place, a version is not released without the maintainer, the signing key, and the signing account. That is by design.

## Rehearsal

Run the workflow as in step 6 with `mode` left on `rehearsal` (the default), after the signature files are on `main` (step 5). It runs only `gate` and `verify-signed`, publishes nothing, and creates no tag. Before the first release made this way, run one rehearsal from `main`. A rehearsal cannot try the tag or the GitHub release: nothing with write access runs.

## The signing scripts

`ops/signer/` holds what the signing account runs: `run.ps1` (the launcher behind its desktop icon), `sign_release.ps1`, the screen texts `messages.zh-TW.txt`, the one-time setup `install_signer.ps1`, and `test_signer.ps1`, a dry run in Windows PowerShell with recorded GitHub answers (`-Live` adds a few anonymous read-only requests). They are not in the `.crate`, and no workflow runs them. `SIGNER_SCRIPTS_SHA256` in `.github/workflows/release-candidate.yml` pins the SHA-256 of the first four.

Each time it starts, `run.ps1` asks the GitHub API (anonymous, read only) for the commit `main` points at, the git blob SHA of `run.ps1`, `sign_release.ps1` and `messages.zh-TW.txt` in `ops/signer/` of that commit, and `SIGNER_SCRIPTS_SHA256` of the same commit. A script that differs from the copy in the signing account is downloaded from that commit and installed only if its blob SHA is the one listed and its SHA-256 the pinned one; any other answer installs nothing and stops, and the screen says what failed. Each file is written beside the old one and then renamed over it; if an update stops half way, the next start removes what it left and finishes or repairs the record of hashes. Then `run.ps1` starts again with the new files. Without an answer from GitHub (no network, or the hourly limit of anonymous requests, which the working account on the same network uses up too) it says so and asks whether to go on with the scripts it has; Enter cancels. The signing account's `release-key.conf`, which lists the release keys, is never taken from GitHub, and its hash is kept from when the maintainer recorded it.

Because the pins sit in a workflow file, changing a signing script also takes a change under `.github/workflows/`; `sh scripts/test_release_scripts.sh` checks that the pins match `ops/signer/`. Whoever can merge into `main`, workflow files included, can change what the signing account runs.

The one-time setup does not pass through the working account. In the signing account, open `.github/workflows/release-candidate.yml` on `main` at github.com in a browser (no sign-in needed), copy the command from its comment (without the leading `#`), paste it into Windows PowerShell and press Enter. It is this line:

```
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $c = (Invoke-RestMethod -UseBasicParsing https://api.github.com/repos/cretula/cretula/branches/main).commit.sha; $u = "https://raw.githubusercontent.com/cretula/cretula/$c"; $f = "$env:TEMP\install_signer.ps1"; Invoke-WebRequest -UseBasicParsing "$u/ops/signer/install_signer.ps1" -OutFile $f; $w = (Invoke-WebRequest -UseBasicParsing "$u/.github/workflows/release-candidate.yml").Content; if ($c -match '^[0-9a-f]{40}$' -and $w -match ('(?m)^ +' + (Get-FileHash $f).Hash.ToLower() + '  ops/signer/install_signer\.ps1\r?$')) { powershell -NoProfile -ExecutionPolicy Bypass -File $f -Commit $c } else { Write-Host 'STOP: install_signer.ps1 is not the one pinned on main' -ForegroundColor Red }
```

It reads the commit `main` points at, downloads `install_signer.ps1` from that commit to the account's temporary folder, and starts it only if its SHA-256 is the one pinned in `release-candidate.yml` of the same commit; `install_signer.ps1` then installs the other three scripts with the same checks as an update, records their hashes, and makes the desktop icon. The command is copied from the workflow file because changing that file takes the Workflows permission; `sh scripts/test_release_scripts.sh` checks that this page quotes it word for word. So the setup rests on `main` like the updates. Do it only after the branch that adds `ops/signer/` is merged, the working account is a standard user, its earlier GitHub credentials are replaced, and the assumption under [Repository settings](#repository-settings) has been tried: until then a credential in the working account might change the pinned scripts.

## If a release stops

Before `github-release` has run, nothing is public: fix the cause and run the workflow again. Once the GitHub release is published but `publish` has not, the version is on GitHub and not yet on crates.io: finish it as below; if it can never be published, edit that release's notes to say so and release the next version.

To finish a run, use Re-run failed jobs, or start a new run with the same inputs; approve again. Every job checks what is already done instead of redoing it:

- `publish` sees the version on crates.io, does not publish again, and still compares the crate crates.io serves with the signed list. If that comparison fails, the release is wrong: see [Fixing a bad release](#fixing-a-bad-release). If the crate is not downloadable yet, wait a few minutes and re-run.
- `gate` and `github-release` accept a tag `v<version>` only if it is a plain tag on the candidate commit.
- `github-release` replaces an unpublished draft (it is not public) and checks a published release's files, notes and tag against the signed list instead of changing them.
- `verify-signed` does not count the version being finished as the previous release.

If the workflow's own token cannot create the tag (public reports say GitHub sometimes refuses a tag on an older commit to a token without the Workflows permission; this has not been tried on this repository), the maintainer creates it on the exact candidate commit, never on another one, then re-runs the failed job, which checks it:

```
git push origin <candidate commit>:refs/tags/v<version>
```

If a tag `v<version>` exists on another commit, or annotated, the workflow stops and never moves it. Check who made it. If no published release uses it, the maintainer can switch the tag ruleset off in the browser, delete the tag, switch the ruleset on again, and re-run. If a published release uses it, release immutability keeps that tag; deleting such a release frees the tag but never the name, so the release takes the next version. Either way this happens in `github-release`, before `publish`, so nothing is on crates.io yet; say in the next release's notes that the skipped version number was taken by someone else and holds nothing from this project.

## What a push credential can still do

The `release.yml` on `main` has no tag trigger. Older commits in the history still carry earlier versions of `release.yml` that start when a `v*` tag is pushed, and a tag pushed on such a commit runs that old workflow, from that commit, with whatever scripts that commit holds. What keeps such a run from publishing is not a missing trigger but the `release` environment: it admits only runs from the branch `main` (see [Repository settings](#repository-settings)), and every job of those old workflows that can write or publish runs in it or needs a job that does. Only a run from `main` may enter the `release` environment, and only the workflow file on `main` has `gate`. Approve only the run you started yourself with Run workflow from `main` in step 6; a `release` run waiting for approval that you did not start is not one to approve. With only the Contents permission (see below), a credential on the working machine can still:

- push a tag `v<version>` by hand. On a commit whose `release.yml` has no tag trigger that runs nothing; on an older commit it starts the old workflow, which the `release` environment keeps from publishing. Either way it takes the name: the workflow stops for that version, as described above.
- create GitHub releases and edit their notes, so a release page or notes that look official can be faked. With release immutability on, a fake published release for `v<version>` takes that version number for good; the workflow notices it before anything reaches crates.io. The signed list, the signature and the crate's hash are what count ([VERIFYING.md](VERIFYING.md)); the release page and the tag are not signed.
- merge, through the API, a pull request that passed `ci` and does not change `.github/workflows/`, as the branch rule allows. That cannot start or approve a release, and the release scripts the workflow runs are pinned in `release.yml`. But the merged commit is on `main` like any other: `release-candidate` builds a list for it and records it, and the signing script's check against GitHub (step 4) accepts that list, because the check shows where a list was built, not who merged the commit. Nothing in the signing step tells such a commit from one the maintainer merged. Such a pull request does not change the signing scripts the signing account runs: they are installed only if their SHA-256 matches the pins in `release-candidate.yml`, and changing those pins is a change under `.github/workflows/` (see [The signing scripts](#the-signing-scripts) and the assumption under [Repository settings](#repository-settings)).

A credential with more than that (Workflows, Actions, Deployments, Administration, a classic token with `repo`, the GitHub CLI's token, an SSH key on the account or a deploy key with write access, a signed-in GitHub or crates.io session in a browser of the working account) can do much more, up to approving a run as the maintainer or changing the `release` environment. Then the signature protects only users who check it with keys they got elsewhere. With the Workflows permission it can also change the signing scripts and their pins on `main`, and the signing account installs them the next time it starts: the maintainer's key then signs what that credential chose, and the signature protects no one. So the signing account takes its scripts from `main` only after the working machine's earlier credentials are replaced and the assumption under [Repository settings](#repository-settings) has been tried; every GitHub sign-in or token added to the working account later must lack the Workflows permission.

Nothing here relies on a tag ruleset that lets workflows create tags others may not; whether GitHub can be set up that way has not been checked. That is why creating `v*` tags is not restricted (see below).

## Changing the release keys

A release that changes `release-signatures/allowed_signers` must also commit `release-signatures/allowed_signers.sig`, a signature over the new file by a key listed in the previous release's file:

```
ssh-keygen -Y sign -f <key from the previous file> -n cretula-release-signers allowed_signers
```

Both files go into the candidate commit (step 1), signed before that pull request is merged; `verify-signed` reads them from the candidate commit, not from `main`. Without the signature, `verify-signed` stops.

The previous release is the highest version below this one that crates.io lists (SemVer order, pre-releases included), and its keys come from the commit recorded in the `.crate` crates.io serves. The first signed release (0.2.0) has no previous signed release; it trusts its own `allowed_signers` (first use) only if that file lists exactly the two keys pinned in `release.yml`, and VERIFYING.md says so. Once any release at or above 0.2.0 other than the one being finished is on crates.io, first use is never allowed again: a version with no signed release below it is refused.

## SBOM

The release attaches one SBOM, chosen by `sh scripts/release_manifest.sh sbom`:

- `sbom.md` (a copy of `docs/security/sbom.md`) until `docs/security/SBOM_VALIDATION.md` records the CycloneDX schema check as passed (`| Result | pass |`);
- after that, `sbom.cdx.json` from `scripts/sbom.sh`, checked by `scripts/check_sbom.sh`.

`sbom.sh` and `check_sbom.sh` are always the ones next to `release_manifest.sh`, never the copies in the commit being checked. `scripts/sbom.sh` must print the same bytes for the same `.crate` (no timestamp, no random serial number). The SBOM is rebuilt and compared in steps 3, 7 and 9, so any difference stops the release.

## The `.crate` is reproducible

The signed list includes the `.crate`'s own hash because `cargo package` writes the same bytes for the same commit and toolchain (fixed timestamps and owners in the archive). Measured on 2026-12-04 with the Rust 1.97 toolchain (`cargo -V`: 1.97.0 on macOS, 1.97.1 on Linux, both build `c980f4866`), commit `2a64ace` packaged with `cargo package --no-verify` in two separate clones on each machine:

| Machine | `cretula-0.1.0.crate` SHA-256 |
|---|---|
| macOS, aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |
| Linux (Debian container), aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |

Not yet measured on the GitHub-hosted x86_64 runner; the first rehearsal or release compares it (step 7 rebuilds on that runner and compares with the candidate, and step 3 compares the candidate with a local build).

## Repository settings

These settings live on GitHub and crates.io, not in this repository. The workflows rely on them:

- **Environment `release`**: required reviewer is the maintainer; administrators cannot bypass it; deployment branches and tags: the branch `main` only. Both `publish` (crates.io) and `github-release` (`contents: write`) run in it, so a run started from any other branch or tag, or a changed copy of the workflow on one, cannot use it.
- **crates.io Trusted Publishing** for `cretula`: workflow `release.yml`, environment `release`. Both names stay as they are; renaming either one stops publishing until crates.io is changed to match. The crate accepts Trusted Publishing only, and no crates.io API token for it exists.
- **Tag ruleset for `v*`** (`refs/tags/v*`): deleting, moving (updating) and non-fast-forward updates of these tags are blocked, with an empty bypass list. Creating them is not restricted, because `github-release` creates the tag with the workflow's own token. To remove a wrong tag, the maintainer switches the ruleset off in the browser and on again afterwards.
- **Release immutability** is on, so a published release's files and tag cannot be changed. Its notes still can.
- **Branch ruleset on `main`**: changes only through pull requests; the required checks are the 13 `test` cells, `agent-boundary` and `ref-py`; deleting the branch and force pushes are blocked; the bypass list is empty. It requires no approving review, so a credential that may merge (see above) can merge a pull request that passed these checks.
- **Actions**: workflows get read-only repository permissions unless they ask for more.
- **Credentials on the maintainer's working machine**: one fine-grained token for this repository with Contents read and write only (no Workflows, Actions, Commit statuses, Deployments or Administration); no GitHub CLI login, no classic token, OAuth app or GitHub App with access to this repository, no SSH key on the account and no deploy key on the repository. No browser in the working account is signed in to GitHub or crates.io: merging, Run workflow, approving and every settings change are done on a phone or in an account that runs no AI. Changes to `.github/workflows/` are made there too.
- **Assumed, to be tried once on a throwaway repository**: a token with only the Contents permission cannot merge, through the API, a pull request that changes `.github/workflows/`. The script hashes and the first-use fingerprints are pinned in `release.yml`, and the signing scripts' hashes in `release-candidate.yml`, on that assumption.

## Workflow permissions

| Workflow and job | Permissions |
|---|---|
| `release-candidate` / `candidate` | `contents: read` |
| `release-candidate` / `list-status` | `statuses: write` (records the list on the candidate commit); runs only after `candidate` |
| `release` / `gate` | `contents: read`, `actions: read` |
| `release` / `verify-signed` | `contents: read` |
| `release` / `github-release` | `contents: write` (creates the tag and the release); waits in the `release` environment (first approval) |
| `release` / `publish` | `contents: read`, `id-token: write`; waits in the `release` environment (second approval) |

Every action is pinned to a full commit SHA. `sh scripts/test_release_scripts.sh`, which `ci` runs in its `agent-boundary` job, runs the release scripts against recorded API answers and throwaway keys in `tests/release_fixtures/`, builds and recomputes a list to sign for the current commit with the real scripts, and checks the parsed `release.yml` (`scripts/check_release_workflow.rb`), including that the script hashes pinned in it match `scripts/`, that every script a step runs is one of the pinned ones, and that no job or step carries on after a failure (`continue-on-error`) or is skipped by an `if`, except the two `publish` steps that skip a version crates.io already has. It also runs the steps that stop a release (the candidate commit is on `main`, the signed list names the `ci` run `gate` checked, the downloaded list has the hash `verify-signed` checked, the release scripts are the pinned ones) as GitHub runs them, in throwaway repositories, and checks that each one fails when it should. For `release-candidate.yml` it checks that `list-status` can write commit statuses and nothing else, runs only after `candidate` (which starts only for `ci` on a push to `main`) and runs no action; that no other job can write commit statuses; that the signer pins match `ops/signer/` and no workflow runs those scripts; it runs the `list-status` step with a `curl` that only records what it would send, and checks that changed copies of the workflows are refused.

## Fixing a bad release

A version published on crates.io cannot be changed or deleted. If a release is wrong, or the crates.io comparison in step 9 fails, publish a fixed version and yank the bad one (`cargo yank --version X.Y.Z cretula`).
