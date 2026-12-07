# Releasing

Releases are signed by the maintainer before they are published, and published only by GitHub Actions; nobody publishes from a laptop. The maintainer signs a list of files that Actions built from a commit on `main`; the `release` workflow publishes only if that signature and every hash check out. [VERIFYING.md](VERIFYING.md) explains how anyone can check a release afterwards and defines the signed list's format. All of this holds only with the [repository settings and credentials](#repository-settings) below in place.

The maintainer's own part is step 4: insert the hardware token when the signing screen asks, type its PIN once, and pull the token out. Nobody approves anything on GitHub: the signature is the maintainer's consent, and the `release` workflow publishes nothing without it. An AI assistant does the other steps ([Done by the AI assistant](#done-by-the-ai-assistant)).

## Steps

1. **Prepare the release.** Update `version` in `Cargo.toml` and add the new section at the top of `CHANGELOG.md`. If this release changes the release keys, this pull request also carries the new `release-signatures/allowed_signers`, its `release-signatures/allowed_signers.sig`, and the new fingerprints in `RELEASE_KEY_FINGERPRINTS` of `.github/workflows/release.yml`; the maintainer merges it, and its version must be above every version on crates.io (see [Changing the release keys](#changing-the-release-keys)). Open the pull request; merge it once `ci` passes. The merged commit is the **candidate commit**.

2. **Candidate.** When `ci` passes on the candidate commit for the push to `main`, the `release-candidate` workflow starts on its own. It builds the `.crate` and the SBOM and writes the list to sign, `release-v<version>.txt`, with the id of that `ci` run on its `ci-run:` line. They are stored as the Actions artifact `release-candidate-v<version>`, and the run's summary shows the version, the candidate commit, the `ci` run and the SHA-256 of the list. Only a `ci` run of `.github/workflows/ci.yml` for a push to `main` in this repository starts it; pull requests and forks never do. A second job, `list-status`, then records the list on the candidate commit as the commit status `cretula/release-list`, with the description `release-v<version>.txt sha256=<SHA-256 of the list> ci-run=<ci run>`. It runs only after the build succeeded, has the `statuses: write` permission and no other, and runs no program from the candidate: no checkout and no action, one request to the statuses API with values it checks first.

3. **Recompute before signing.** The `release-candidate` run builds the list with the candidate commit's own `scripts/` and `cargo package`, which nothing pins, and its status (step 4) only repeats what that run recorded. This step is the one that checks the list's content against the commit with scripts that were reviewed before; the signing script cannot tell whether it was done. It is done before the list is put into the signing inbox, by whoever prepares the release for the maintainer (for this project, the AI assistant, on a separate macOS machine, not the maintainer at the signing step). Take the list from the `release-candidate` run that the `ci` run for `push` on `main` at the candidate commit started (workflow file, event, branch and commit all match). On a machine with a clone of the repository, check it independently, with a copy of `scripts/` from a commit that was reviewed before, not from the candidate:

   ```
   git fetch origin
   sh <reviewed copy>/recompute_manifest.sh <commit> release-v<version>.txt
   ```

   The scripts that run are the ones in that folder. `cargo package --no-verify` still runs on the candidate tree; it compiles nothing, and the script refuses a candidate with a `.cargo` folder, a `build.rs` file, a `build` key in the usual `[package]` form of `Cargo.toml`, or a `rust-toolchain.toml` that names anything but a plain `X.Y.Z` channel (which it then fixes with `RUSTUP_TOOLCHAIN`). Use a throwaway environment all the same. It must print `manifest match N/N`, and the `ci-run` it prints must be the run you took the list from. If not, do not sign; find out why.

4. **Sign.** The maintainer signs the list with a release key, namespace `cretula-release`, which produces `release-v<version>.txt.sig`. Sign the file's exact bytes: LF line endings, no BOM, nothing re-saved by an editor (the rules are in [VERIFYING.md](VERIFYING.md#what-is-signed)). The signature must verify against `release-signatures/allowed_signers`.

   The maintainer signs in the everyday Windows account, the same account the AI assistants run in; there is no separate signing account. The maintainer double-clicks the desktop icon "Sign cretula release" ([The signing scripts](#the-signing-scripts)), inserts the token when the screen asks, types the PIN once, and pulls the token out when the screen says the signature checked out. The script refuses a token that is inserted before it asks for one. It asks the token for one signature per PIN entry, and a failed login stops it without a retry; it reads the token's flags before it asks for the PIN and stops at the last try. It checks the signature against the pinned release key twice (in .NET and with `ssh-keygen -Y verify`) before it writes it to the outbox. SafeNet Authentication Client's "single logon", which lets other programs reuse a PIN entered once, is off unless set; the script reads its setting (`SingleLogon` under `SOFTWARE\SafeNet\Authentication\SAC\General` and the policy key, in HKLM and HKCU) and stops if it is set to anything but 0.

   Not defended here: a program in the same account (an AI assistant that went wrong, or anything it started) can see that screen and the keyboard, so it can learn the PIN; it can change the signing scripts on that machine or the running signing process, so the screen can show one list while the token signs another; and while the token is inserted it can ask it for more signatures, or guess PINs until the token locks, with every other key on it. Such a program can make the screen look entirely normal: every hash matching, the right version and commit, `Good "cretula-release" signature` at the end, with no sign that the token signed something else, such as another list or a new `allowed_signers`. What the scripts do stop: a PowerShell module put into a folder of `PSModulePath` (the account's `Documents\WindowsPowerShell\Modules` comes first), which PowerShell would otherwise load into the signing process on the first use of a command it names, `-NoProfile` or not. `run.ps1` and `sign_release.ps1` switch module autoloading off before anything else, set `PSModulePath` to `$PSHOME\Modules`, import the two modules they use from there by full path, and check with `Get-Command` that every command they use is the cmdlet of the expected module. While the token signs, `signed-data.bin` (the bytes the token gets) stays open in the script read only, so no other program can write, rename or delete it; if the signature does not check out, the script reads it again and says whether it was swapped. What limits the harm of the rest: the token is inserted only while the script asks for it; whatever it signs, the `release` workflow publishes only a list for a commit on `main` whose `ci` passed and whose rebuilt package and SBOM have the hashes in the list (step 7); and a signature over a new `allowed_signers` changes no keys, because every release must list exactly the keys pinned in `release.yml` ([Changing the release keys](#changing-the-release-keys)). A signature taken this way can therefore release only a commit that is already on `main` and passed `ci`; see [What a push credential can still do](#what-a-push-credential-can-still-do). A failure on the signing screen that nobody can explain is handled as a signature over unknown content: see [If the signing screen shows a failure it cannot explain](#if-the-signing-screen-shows-a-failure-it-cannot-explain).

   The list to sign is put into the inbox by the AI assistant, so the signing script checks it against GitHub, not against the inbox. With anonymous, read-only requests to the GitHub API it checks that the candidate commit is on `main` (the comparison of `main` with the commit says identical or behind; when `main` has newer commits, the maintainer has to confirm), and that the newest `cretula/release-list` status on that commit was made by GitHub Actions (`github-actions[bot]`), says success, and has exactly the description that step 2 writes for the list it is about to sign: its version, its SHA-256 and its `ci` run. If GitHub says otherwise, the script stops. Only then does it ask for the key.

   If GitHub cannot be reached, refuses the anonymous requests (they are limited per hour), or has no such status (for example for a candidate built before this check existed), the script says so and offers the manual check instead: open the `release-candidate` run of step 2 on a phone or another device; the commit on its summary must be the commit merged in step 1, and its `ci` run the one on the signing screen. The script then asks for the first 8 and the last 8 characters of the list's SHA-256 as that summary shows them, compares them with the list it is about to sign, and stops if they differ.

   Why the AI assistant cannot fake the status: the script accepts only a status made by GitHub Actions, and creating any commit status takes the Commit statuses permission of a fine-grained token (or the `repo:status` or `repo` scope of a classic one), which the assistant's token does not have (see [Repository settings](#repository-settings)). The only job that asks for `statuses: write` is `list-status`, and changing `release-candidate.yml` takes the Workflows permission. What the check shows is that the `candidate` job of `release-candidate`, running the scripts of a commit that is on `main`, recorded this list's hash. It does not show that reviewed scripts built the list (step 3 checks that), and it does not show who merged that commit: see [What a push credential can still do](#what-a-push-credential-can-still-do). It also relies on GitHub's answers and on the maintainer's GitHub account; whoever controls either can make the check pass.

   A version is signed once; do not sign a second list for the same version. A signed list cannot be withdrawn: the signature files stay in the git history, and whoever can merge into `main` can put them back. So if the candidate has to change after signing, the version number is burned, in this order:

   1. Push a plain (lightweight) tag `v<version>` on a commit of `main` that is later than the candidate and is not the candidate: `git push origin <that commit>:refs/tags/v<version>`. Use a commit from the one that brought this procedure to `main` on; older commits carry a `release.yml` that a `v*` tag starts. `gate` stops for a version whose tag is on any commit but the candidate, and the tag ruleset keeps the tag from being moved or deleted, so the abandoned list can no longer be released. The tag cannot be taken back.
   2. Take the abandoned signature files off `main`, and delete the list and its `.sig` from the signing outbox and inbox.
   3. Release the fix under the next version number.

   As a fallback, `verify-signed` refuses a version when crates.io already has a higher version with the same major.minor (`scripts/verify_signed.sh previous`), so once the next version of that line is out, the abandoned one cannot be released even without the tag.

5. **Add the signature to `main`.** Commit `release-v<version>.txt` and `release-v<version>.txt.sig` from the outbox into `release-signatures/v<version>/`, and nothing else, through a pull request; merge it once `ci` passes. These files are not in the `.crate`, so the package does not change. (Key changes are not part of this step; they belong to step 1.)

6. **Run the workflow.** Start `release` from `main` with `workflow_dispatch`: through the API ([Done by the AI assistant](#done-by-the-ai-assistant)), or in the browser with Actions, `release`, Run workflow, "Use workflow from" left on `main`. Give the version and the full SHA of the candidate commit (the commit from step 1, not the signature commit), and `mode` `release`. Nobody pushes a tag: the workflow creates it in step 8. Before the first release made this way, run a [rehearsal](#rehearsal) first.

7. **Gate and signature check.** No program from the candidate commit runs. The `release` workflow runs its scripts from the `main` commit it started from, and only if their SHA-256 matches the values written in `release.yml`. On the candidate tree it runs only `cargo package --no-verify` and `cargo publish --no-verify`, which compile nothing; before either, it refuses a candidate with a `.cargo` folder (cargo configuration can name programs for cargo to run), a `build.rs` file, or a `build` key in the usual `[package]` form of `Cargo.toml`; other spellings of that key are not caught, and `--no-verify` is what keeps any build script from running. `RUSTUP_TOOLCHAIN` in `release.yml` fixes the toolchain, so the candidate's `rust-toolchain.toml` chooses nothing. The refusal above does not look for symbolic links or a `readme` path that point outside the tree, and cargo packs what they point at into the `.crate`. `verify-signed` compares every packed file with the signed list, so such content passes only if it was already known when the list was signed. `publish` packs the candidate again and compares it with the signed list before the token exchange and `cargo publish`, and compares the crate crates.io serves with it afterwards; `cargo publish` packs once more in between, which the first comparison does not see. A release takes nothing from a registry: `scripts/release_manifest.sh build`, which builds every list (in `release-candidate`, in step 3 and in both comparisons here), refuses a `.crate` whose `Cargo.toml` names any dependency or whose `Cargo.lock` lists any package but its own, because a dependency could resolve to another version between `verify-signed` and `cargo publish`. Keep symbolic links and out-of-tree `readme` paths out of a candidate; the 0.2.0 tree has none.
   - `gate` first checks that the run was started with `workflow_dispatch` (Run workflow, or the same request through the API) from `refs/heads/main`, and stops if not. It then checks that the candidate commit is on `main`, that its `Cargo.toml` has this version, and that the tag `v<version>` does not exist, or is already a plain tag on the candidate commit (a release being finished). Then it checks through the GitHub API that `ci` ran on that commit for the workflow file `.github/workflows/ci.yml`, the event `push` and the branch `main`, concluded with success, and that all 13 matrix cells, `agent-boundary` and `ref-py` exist and passed, in the `ci` run that the signed list names on its `ci-run:` line (`scripts/ci_gate.sh`). It asks GitHub only for push runs on `main`, so pull requests cannot crowd that list.
   - `verify-signed` reads the signature files from `main`, checks that the list names the run `gate` checked, that the candidate's `allowed_signers` lists exactly the release keys whose fingerprints are written in `release.yml` (`RELEASE_KEY_FINGERPRINTS`, for every release), and that the signature is by one of them (`scripts/verify_signed.sh`). If `allowed_signers` differs from that of the newest signed release on crates.io, it also needs `allowed_signers.sig` by a key of that release and a version above every version on crates.io ([Changing the release keys](#changing-the-release-keys)). It refuses a version when crates.io has a higher one with the same major.minor. It then checks that the list names this version and the candidate commit, rebuilds the `.crate` and the SBOM, and compares every hash (`scripts/release_manifest.sh compare`). Its summary shows the candidate commit, the `ci` run, the SHA-256 of the signed list, the release that the keys were compared with, and the release keys' fingerprints.

   If anything does not match, the run stops here and nothing is published. No job waits for an approval: when both pass, step 8 follows at once.

8. **Tag, GitHub release, then crates.io.** `github-release` checks that the list it downloaded is the one `verify-signed` checked, creates the tag `v<version>` on the candidate commit that `gate` checked (an existing tag is used only if it is already a plain tag on that commit; it is never moved), creates the GitHub release as a draft with only files built by the workflow (the `.crate` and the SBOM), downloads them back and compares them with the signed list, checks that `github-actions[bot]` uploaded every file, checks the tag once more and that the release is still a draft, and publishes the release; if GitHub then answers and the published release fails the same check, it is deleted at once and the run stops before `publish` (the version number is then used up), and if GitHub cannot be read for that check, the release is kept and the run stops for a re-run. A draft can be changed or published by anyone who can write to the repository, so once the draft exists, any stop of this job reads the releases for the tag again by id: it deletes its own draft, deletes a public release that someone else published before the job asked to, or one that fails the check, and keeps only one GitHub cannot be read for. It is the only job that can write to the repository. It runs before anything reaches crates.io, so if the tag name is taken, the run stops while the version is still unpublished. `publish` then runs, in the `release` environment as well. It packs the candidate again and compares it with the signed list, then publishes to crates.io with a short-lived Trusted Publishing token (`cargo publish --no-verify`), downloads the crate back from crates.io, and compares it with the signed list again. From here on the crate is public.

With the settings below in place, a version is not released without a signature, by a release key on the maintainer's token, on a list for a commit on `main` that passed `ci`, and the release keys change only through a change to `release.yml` that the maintainer merges. That is by design. It does not tell a signature the maintainer meant from one a program in the same Windows account obtained (step 4). What it does not stop is under [What a push credential can still do](#what-a-push-credential-can-still-do).

## Rehearsal

Run the workflow as in step 6 with `mode` left on `rehearsal` (the default), after the signature files are on `main` (step 5). It runs only `gate` and `verify-signed`, publishes nothing, and creates no tag. Before the first release made this way, run one rehearsal from `main`. A rehearsal cannot try the tag or the GitHub release: nothing with write access runs.

## The signing scripts

`ops/signer/` holds what the maintainer's Windows account runs to sign: `run.ps1` (the launcher behind the desktop icon), `sign_release.ps1`, the screen texts `messages.zh-TW.txt`, the one-time setup `install_signer.ps1`, and `test_signer.ps1`, a dry run in Windows PowerShell with recorded GitHub answers (`-Live` adds a few anonymous read-only requests). They are not in the `.crate`, and no workflow runs them. `SIGNER_SCRIPTS_SHA256` in `.github/workflows/release-candidate.yml` pins the SHA-256 of the first four.

Each time it starts, `run.ps1` asks the GitHub API (anonymous, read only) for the commit `main` points at, the git blob SHA of `run.ps1`, `sign_release.ps1` and `messages.zh-TW.txt` in `ops/signer/` of that commit, and `SIGNER_SCRIPTS_SHA256` of the same commit. A script that differs from the installed copy is downloaded from that commit and installed only if its blob SHA is the one listed and its SHA-256 the pinned one; any other answer installs nothing and stops, and the screen says what failed. Each file is written beside the old one and then renamed over it; if an update stops half way, the next start removes what it left and finishes or repairs the record of hashes. Then `run.ps1` starts again with the new files. Without an answer from GitHub (no network, or the hourly limit of anonymous requests, which other programs on the same network use up too) it says so and asks whether to go on with the scripts it has; Enter cancels. The installed `release-key.conf`, which lists the release keys, is never taken from GitHub, and its hash is kept from when it was recorded.

Because the pins sit in a workflow file, changing a signing script also takes a change under `.github/workflows/`; `sh scripts/test_release_scripts.sh` checks that the pins match `ops/signer/`. Whoever can merge into `main`, workflow files included, can change what the signing script does. A program in the same Windows account can change the installed copy directly, and the pins do not stop that (step 4). They are kept because they stop something else: a change merged into `main` that does not touch `.github/workflows/`, which a token without the Workflows permission can merge, never reaches the signing script. Copying the scripts from a local clone would be simpler but would give that up.

The one-time setup is one command, run in Windows PowerShell in the maintainer's account; the AI assistant may run it. It sits in a comment of `.github/workflows/release-candidate.yml` on `main`:

```
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $c = (Invoke-RestMethod -UseBasicParsing https://api.github.com/repos/cretula/cretula/branches/main).commit.sha; $u = "https://raw.githubusercontent.com/cretula/cretula/$c"; $f = "$env:TEMP\install_signer.ps1"; Invoke-WebRequest -UseBasicParsing "$u/ops/signer/install_signer.ps1" -OutFile $f; $w = (Invoke-WebRequest -UseBasicParsing "$u/.github/workflows/release-candidate.yml").Content; if ($c -match '^[0-9a-f]{40}$' -and $w -match ('(?m)^ +' + (Get-FileHash $f).Hash.ToLower() + '  ops/signer/install_signer\.ps1\r?$')) { powershell -NoProfile -ExecutionPolicy Bypass -File $f -Commit $c } else { Write-Host 'STOP: install_signer.ps1 is not the one pinned on main' -ForegroundColor Red }
```

It reads the commit `main` points at, downloads `install_signer.ps1` from that commit to the account's temporary folder, and starts it only if its SHA-256 is the one pinned in `release-candidate.yml` of the same commit. `install_signer.ps1` makes the plain folders `%USERPROFILE%\cretula-sign\` with `bin`, `inbox` and `outbox` where they are missing, installs the other three scripts into `bin` with the same checks as an update, records their hashes, and makes the desktop icon "Sign cretula release". The command sits in the workflow file because changing that file takes the Workflows permission; `sh scripts/test_release_scripts.sh` checks that this page quotes it word for word. So the setup rests on `main` like the updates.

`bin\release-key.conf` names each token's serial number, the object ID of its release key and that key's public key (no secret); it is copied into `bin` by hand, from the maintainer's backup or read from the token without a PIN, and the command is run once more so that its hash is recorded. A rehearsal (`run.ps1 -Rehearsal`, a throwaway key, no token) works without it.

## Done by the AI assistant

The maintainer's part is step 4 and nothing else. An AI assistant on the maintainer's machines does the rest with the commands below. `GH_TOKEN` holds the assistant's fine-grained token (see [Repository settings](#repository-settings)); it is read from the credential store into the environment and never printed or written to a file. `<v>` is the version, `<c>` the full SHA of the candidate commit, `<pr>` a pull request number and `<run>` a workflow run id; `gh` is the GitHub CLI, used with `GH_TOKEN` and no login.

1. Steps 1 and 2. Push the release branch, open the pull request, merge it once `ci` passed, then fetch the list that `release-candidate` built:

   ```
   gh pr create --repo cretula/cretula --base main --head <branch> --title "Release <v>" --body "Version <v>"
   gh pr checks <pr> --repo cretula/cretula
   gh pr merge <pr> --repo cretula/cretula --merge
   gh run list --repo cretula/cretula --workflow release-candidate.yml --commit <c>
   gh run download <run> --repo cretula/cretula --name release-candidate-v<v>
   ```

2. Step 3, on the separate macOS machine, with `scripts/` from a commit reviewed before: `sh <reviewed copy>/recompute_manifest.sh <c> release-v<v>.txt` must print `manifest match N/N` and the `ci-run` of that run.

3. Put `release-v<v>.txt`, and nothing else, into `%USERPROFILE%\cretula-sign\inbox\` (one list at a time), and ask the maintainer to sign.

4. When the maintainer says it is signed, take `release-v<v>.txt` and `release-v<v>.txt.sig` from `%USERPROFILE%\cretula-sign\outbox\`, empty the inbox, and check the signature as the workflow will (for a release that keeps the keys of the newest signed release), with the keys pinned in `release.yml`:

   ```
   ruby scripts/check_release_workflow.rb . release-key-pins > pins.txt
   sh scripts/verify_signed.sh verify pins.txt release-signatures/allowed_signers newest release-signatures/allowed_signers - release-v<v>.txt release-v<v>.txt.sig <v> <c>
   ```

5. Step 5. On a branch `sig/v<v>` from `main`, add exactly those two files under `release-signatures/v<v>/`, then:

   ```
   git add release-signatures/v<v>/release-v<v>.txt release-signatures/v<v>/release-v<v>.txt.sig
   git commit -m "Release signature for <v>"
   git push origin sig/v<v>
   gh pr create --repo cretula/cretula --base main --head sig/v<v> --title "Release signature for <v>" --body "Signed list for <v>"
   gh pr checks <pr> --repo cretula/cretula
   gh pr merge <pr> --repo cretula/cretula --merge
   ```

6. Step 6. Start the release and follow it:

   ```
   gh workflow run release.yml --repo cretula/cretula --ref main -f version=<v> -f commit=<c> -f mode=release
   gh run list --repo cretula/cretula --workflow release.yml --limit 1
   gh run view <run> --repo cretula/cretula
   ```

   If it stops, read the failed step (`gh run view <run> --repo cretula/cretula --log-failed`) and see [If a release stops](#if-a-release-stops); `gh run rerun <run> --repo cretula/cretula --failed` finishes it. A stop in `verify-signed` means the signature or the list does not match: do not retry, tell the maintainer.

7. Afterwards, check the release as a user would ([VERIFYING.md](VERIFYING.md)): the `.crate` crates.io serves has the hash in the signed list.

The assistant's token needs, for `cretula/cretula` only: Contents read and write (push branches, merge), Pull requests read and write (open them), Actions read and write (start `release.yml`, read runs, download artifacts, re-run). Reading checks and commit statuses is fine; writing them is not. Nothing else: no Workflows, Administration, Commit statuses write, Deployments, Environments, Secrets or Variables.

## If a release stops

Before `github-release` has run, nothing is public: fix the cause and run the workflow again. Once the GitHub release is published but `publish` has not, the version is on GitHub and not yet on crates.io: finish it as below; if it can never be published, edit that release's notes to say so and release the next version.

To finish a run, use Re-run failed jobs, or start a new run with the same inputs. Every job checks what is already done instead of redoing it:

- `publish` sees the version on crates.io, does not publish again, and still compares the crate crates.io serves with the signed list. If that comparison fails, the release is wrong: see [Fixing a bad release](#fixing-a-bad-release). If the crate is not downloadable yet, wait a few minutes and re-run.
- `gate` and `github-release` accept a tag `v<version>` only if it is a plain tag on the candidate commit.
- `github-release` replaces an unpublished draft (it is not public) and checks a published release's files, notes and tag against the signed list instead of changing them. A release that the same run has just published and that then fails that check, with GitHub answering (its files were changed while it was a draft), is deleted at once, and the run stops before `publish`: nothing is on crates.io, the version number is used up, and the fix is released under the next one. The same holds when the run stops after it made the draft and before it asked to publish it, and finds the release public: someone else published it (a test on a throwaway repository did, a few seconds after swapping the `.crate`), so it is deleted whatever its files are. A file not uploaded by `github-actions[bot]` counts as a change even with the same bytes. Find out who changed the draft before that. If GitHub cannot be read for that check (an API or network error after three tries, or a download that is not the size GitHub gives), the release is kept and the run stops; Re-run failed jobs checks it again. A re-run never deletes a published release: if it finds one that does not match, it stops, and the maintainer looks at it and deletes it by hand if it is wrong. Accepted: a run that is cancelled (or whose runner dies) while its draft exists deletes nothing, so if someone published the draft with other files and then cancelled the run, the fake release stays on the release page until someone deletes it by hand; nothing reaches crates.io and the version number is used up.
- `verify-signed` does not count the version being finished as the newest signed release, nor as a higher version of its line.

If the workflow's own token cannot create the tag (public reports say GitHub sometimes refuses a tag on an older commit to a token without the Workflows permission; this has not been tried on this repository), the maintainer creates it on the exact candidate commit, never on another one, then re-runs the failed job, which checks it:

```
git push origin <candidate commit>:refs/tags/v<version>
```

If a tag `v<version>` exists on another commit, or annotated, the workflow stops and never moves it. Check who made it. If no published release uses it, the maintainer can switch the tag ruleset off in the browser, delete the tag, switch the ruleset on again, and re-run. If a published release uses it, release immutability keeps that tag; deleting such a release frees the tag but never the name, so the release takes the next version. Either way this happens in `github-release`, before `publish`, so nothing is on crates.io yet; say in the next release's notes that the skipped version number was taken by someone else and holds nothing from this project.

## If the signing screen shows a failure it cannot explain

A program in the same Windows account can make the signing screen show anything (step 4). So when the screen stops after the PIN was typed, and the reason is not a mistyped PIN or a token pulled out too early (the signature is not the pinned key's, `signed-data.bin` was swapped, `pkcs11-tool` failed for no known reason), or anything else happens there that nobody can explain, it counts as one signature by that release key over content nobody knows: another list, or a new `allowed_signers`.

1. Pull the token out. Do not sign again on that machine until the cause is known.
2. The maintainer handles it, not an AI assistant in that account: the assistants run where the screen was changed, and the screen tells the maintainer so.
3. Assume the unknown signature is in someone's hands. What it can do: release a commit that is on `main` and passed `ci`, under a version that names that commit; it cannot change the release keys, which also need a change to `release.yml` that the maintainer merges. So until the cause is found, the maintainer merges nothing into `main` that they did not read, watches `main`, the pull requests that add files under `release-signatures/`, the `release` runs and the `v*` tags, and checks every release afterwards as [VERIFYING.md](VERIFYING.md) says. If a version shows up that the maintainer did not mean to release, follow [Fixing a bad release](#fixing-a-bad-release).
4. If the list on the screen was the one meant, do not sign it again: burn that version number as in step 4 and release the next one.
5. If the PIN may have been seen, change it on a machine outside that account, or treat the key as lost and change the keys ([Changing the release keys](#changing-the-release-keys)).

## What a push credential can still do

The `release.yml` on `main` has no tag trigger. Older commits in the history still carry earlier versions of `release.yml` that start when a `v*` tag is pushed, and a tag pushed on such a commit runs that old workflow, from that commit, with whatever scripts that commit holds. What keeps such a run from publishing is not a missing trigger but the `release` environment: it admits only runs from the branch `main` (see [Repository settings](#repository-settings)), and every job of those old workflows that can write or publish runs in it or needs a job that does. Only a run from `main` may enter the `release` environment, and only the workflow file on `main` has `gate` and `verify-signed`, which nothing passes without the maintainer's signature on a list for that version and commit. With the permissions of the assistant's token (see below), a credential on the maintainer's machine can still:

- push a tag `v<version>` by hand. On a commit whose `release.yml` has no tag trigger that runs nothing; on an older commit it starts the old workflow, which the `release` environment keeps from publishing. Either way it takes the name: the workflow stops for that version, as described above.
- create GitHub releases and edit their notes, so a release page or notes that look official can be faked. With release immutability on, a fake published release for `v<version>` takes that version number for good; the workflow notices it before anything reaches crates.io. The signed list, the signature and the crate's hash are what count ([VERIFYING.md](VERIFYING.md)); the release page and the tag are not signed.
- publish the `release` workflow's draft first, with its files swapped, in the seconds between the job making the draft and publishing it. That release looks official: GitHub shows `github-actions[bot]` as its author and the workflow's notes, and only the API shows who uploaded the swapped file. `github-release` then finds it public before it asked to publish it, deletes it and stops, so nothing reaches crates.io; the version number is used up. If the same credential cancels the run first (Actions write), the fake release stays until someone deletes it by hand ([If a release stops](#if-a-release-stops)). Trust rests on the signed list and crates.io, not on the release page.
- merge, through the API, a pull request that passed `ci` and does not change `.github/workflows/`, as the branch rule allows. The release scripts the workflow runs are pinned in `release.yml`. But the merged commit is on `main` like any other: `release-candidate` builds a list for it and records it, and the signing script's check against GitHub (step 4) accepts that list, because the check shows where a list was built, not who merged the commit. Nothing in the signing step tells such a commit from one the maintainer merged; the screen shows the version and commit, and a program in the same Windows account can make it show something else (step 4). Such a pull request does not change the signing scripts that `run.ps1` installs: they are installed only if their SHA-256 matches the pins in `release-candidate.yml`, and changing those pins is a change under `.github/workflows/` (see [The signing scripts](#the-signing-scripts) and the assumption under [Repository settings](#repository-settings)).
- start the `release` workflow. Without a signature by a release key on a list for that version and commit it stops in `verify-signed`. With a signature already made it can finish or re-check that version, and it can release, for the first time, a version that was signed and then given up, by merging the signature files back: unless that version number was burned with a tag as in step 4, which stops `gate`, or crates.io already has a higher version with the same major.minor, which stops `verify-signed`.

A credential with more than that (Workflows, Deployments, Administration, a classic token with `repo` or `workflow`, the GitHub CLI's or Git Credential Manager's own sign-in, an SSH key on the account or a deploy key with write access, a signed-in GitHub or crates.io session in a browser on that machine) can do much more. With the Workflows permission it can push and merge a change to `release.yml` on `main` (the branch rule requires no review), for instance one that skips the signature check, and the next run publishes without the maintainer; it can also change the signing scripts and their pins. With Administration it can change the `release` environment or the rulesets. Then the signature protects only users who check it with keys they got elsewhere ([VERIFYING.md](VERIFYING.md)). So no credential kept on the maintainer's machine has more than the permissions listed under [Done by the AI assistant](#done-by-the-ai-assistant), no browser there is signed in to GitHub or crates.io, and changes under `.github/workflows/` are pushed with a token that has the Workflows permission, made by the maintainer for that change and deleted before the pull request is merged; the maintainer merges it in the browser on a phone.

Nothing here relies on a tag ruleset that lets workflows create tags others may not; whether GitHub can be set up that way has not been checked. That is why creating `v*` tags is not restricted (see below).

## Changing the release keys

Every release's `release-signatures/allowed_signers` must list exactly the keys whose fingerprints `RELEASE_KEY_FINGERPRINTS` in `.github/workflows/release.yml` pins; `verify-signed` checks that for every version, the first signed release (0.2.0) included. A signature by a release key over a new `allowed_signers` is therefore not enough to change the keys: the pins have to change too, and changing a workflow file takes the Workflows permission, which no credential on the maintainer's machine has (see [Repository settings](#repository-settings)).

A change of keys is one pull request that carries three things:

- the new `release-signatures/allowed_signers`;
- `release-signatures/allowed_signers.sig`, a signature over the new file by a key listed in the file of the newest signed release (if one of the two keys is lost, sign with the other):

  ```
  ssh-keygen -Y sign -f <key from the newest signed release's file> -n cretula-release-signers allowed_signers
  ```

- the new fingerprints in `RELEASE_KEY_FINGERPRINTS` of `release.yml` (`sh scripts/verify_signed.sh fingerprints allowed_signers` prints them; compare them with the maintainer's paper).

It is the candidate pull request of a release (step 1), signed before it is merged, and the maintainer merges it on a phone, as any change under `.github/workflows/`; `verify-signed` reads `allowed_signers` and its `.sig` from the candidate commit, not from `main`. That release must be a version above every version on crates.io: `verify-signed` refuses a change of keys in a lower version, so an older line is released only after the new keys are out in the newest one. If both keys are lost, nobody can sign `allowed_signers.sig`; the maintainer then merges a one-time change to `release.yml` for that release (written for the case, and removed again afterwards).

The newest signed release is the highest version at or above 0.2.0 that crates.io lists (SemVer order, pre-releases included), the version being released not counted; its `allowed_signers` comes from the commit recorded in the `.crate` crates.io serves. It is used only to tell whether the keys changed. While crates.io has no signed release, there is nothing to compare with (first use), and only the pins count. `sh scripts/test_release_scripts.sh` checks that the pins in `release.yml` are exactly the keys in `allowed_signers` on every commit.

## SBOM

The release attaches one SBOM, chosen by `sh scripts/release_manifest.sh sbom`:

- `sbom.md` (a copy of `docs/security/sbom.md`) until `docs/security/SBOM_VALIDATION.md` records the CycloneDX schema check as passed (`| Result | pass |`);
- after that, `sbom.cdx.json` from `scripts/sbom.sh`, checked by `scripts/check_sbom.sh`.

`sbom.sh` and `check_sbom.sh` are always the ones next to `release_manifest.sh`, never the copies in the commit being checked. `scripts/sbom.sh` must print the same bytes for the same `.crate` (no timestamp, no random serial number). The SBOM is rebuilt and compared in steps 3, 7 and 8, so any difference stops the release.

## The `.crate` is reproducible

The signed list includes the `.crate`'s own hash because `cargo package` writes the same bytes for the same commit and toolchain (fixed timestamps and owners in the archive). Measured on 2026-12-04 with the Rust 1.97 toolchain (`cargo -V`: 1.97.0 on macOS, 1.97.1 on Linux, both build `c980f4866`), commit `2a64ace` packaged with `cargo package --no-verify` in two separate clones on each machine:

| Machine | `cretula-0.1.0.crate` SHA-256 |
|---|---|
| macOS, aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |
| Linux (Debian container), aarch64 (clone 1 and clone 2) | `1d16a46194f89c19050c2213a16f3fa62fb1ad681bfb0339ba6b49acfdf48764` |

Not yet measured on the GitHub-hosted x86_64 runner; the first rehearsal or release compares it (step 7 rebuilds on that runner and compares with the candidate, and step 3 compares the candidate with a local build).

## Repository settings

These settings live on GitHub and crates.io, not in this repository. The workflows rely on them:

- **Environment `release`**: no required reviewers and no wait timer; deployment branches and tags: the branch `main` only. Both `publish` (crates.io) and `github-release` (`contents: write`) run in it, so a run started from any other branch or tag, or a changed copy of the workflow on one, cannot use it. It stays even without reviewers, for that branch rule and because Trusted Publishing names it.
- **crates.io Trusted Publishing** for `cretula`: workflow `release.yml`, environment `release`. Both names stay as they are; renaming either one stops publishing until crates.io is changed to match. The crate accepts Trusted Publishing only, and no crates.io API token for it exists.
- **Tag ruleset for `v*`** (`refs/tags/v*`): deleting, moving (updating) and non-fast-forward updates of these tags are blocked, with an empty bypass list. Creating them is not restricted, because `github-release` creates the tag with the workflow's own token. To remove a wrong tag, the maintainer switches the ruleset off in the browser and on again afterwards.
- **Release immutability** is on, so a published release's files and tag cannot be changed. Its notes still can.
- **Branch ruleset on `main`**: changes only through pull requests; the required checks are the 13 `test` cells, `agent-boundary` and `ref-py`; deleting the branch and force pushes are blocked; the bypass list is empty. It requires no approving review, so a credential that may merge (see above) can merge a pull request that passed these checks.
- **Actions**: workflows get read-only repository permissions unless they ask for more.
- **Credentials on the maintainer's Windows machine**, where the AI assistants run in the same account as the maintainer: one fine-grained token for this repository with the permissions listed under [Done by the AI assistant](#done-by-the-ai-assistant) (Contents, Pull requests and Actions; no Workflows, Administration, Commit statuses write, Deployments or Environments); no GitHub CLI or Git Credential Manager sign-in, no classic token, OAuth app or GitHub App with access to this repository, no SSH key on the account and no deploy key on the repository. No browser on that machine is signed in to GitHub or crates.io: settings changes, and merging changes to `.github/workflows/`, are done on a phone.
- **Assumed, to be tried once on a throwaway repository**: a token without the Workflows permission cannot push, or merge through the API, a change to `.github/workflows/`. The script hashes and the release keys' fingerprints are pinned in `release.yml`, and the signing scripts' hashes in `release-candidate.yml`, on that assumption; GitHub documents the push refusal, the merge has not been tried.

## Workflow permissions

| Workflow and job | Permissions |
|---|---|
| `release-candidate` / `candidate` | `contents: read` |
| `release-candidate` / `list-status` | `statuses: write` (records the list on the candidate commit); runs only after `candidate` |
| `release` / `gate` | `contents: read`, `actions: read` |
| `release` / `verify-signed` | `contents: read` |
| `release` / `github-release` | `contents: write` (creates the tag and the release); runs in the `release` environment, after `gate` and `verify-signed` |
| `release` / `publish` | `contents: read`, `id-token: write`; runs in the `release` environment, after `github-release` |

Every action is pinned to a full commit SHA. `sh scripts/test_release_scripts.sh`, which `ci` runs in its `agent-boundary` job, runs the release scripts against recorded API answers and throwaway keys in `tests/release_fixtures/`, builds and recomputes a list to sign for the current commit with the real scripts, and checks the parsed `release.yml` (`scripts/check_release_workflow.rb`), including that the script hashes pinned in it match `scripts/`, that every script a step runs is one of the pinned ones, and that no job or step carries on after a failure (`continue-on-error`) or is skipped by an `if`, except the two `publish` steps that skip a version crates.io already has. It also runs the steps that stop a release (the candidate commit is on `main`, the signed list names the `ci` run `gate` checked, the downloaded list has the hash `verify-signed` checked, the release scripts are the pinned ones) as GitHub runs them, in throwaway repositories, and checks that each one fails when it should. For `release-candidate.yml` it checks that `list-status` can write commit statuses and nothing else, runs only after `candidate` (which starts only for `ci` on a push to `main`) and runs no action; that no other job can write commit statuses; that the signer pins match `ops/signer/` and no workflow runs those scripts; it runs the `list-status` step with a `curl` that only records what it would send, and checks that changed copies of the workflows are refused. It also checks that `verify-signed` checks every release against the pinned release keys, and runs `verify_signed.sh` on changes of keys, removed keys and given-up versions; that `release_manifest.sh build` refuses a `.crate` with a dependency; that `publish` compares the crate it would upload with the signed list before uploading (and runs that step); that `github-release` deletes a release it published that then fails its check, and, when it stops after making the draft, deletes that draft and a release someone else published or whose files someone else uploaded (with a fake `gh` and `curl`); and that `run.ps1` and `sign_release.ps1` switch module autoloading off before anything else.

## Fixing a bad release

A version published on crates.io cannot be changed or deleted. If a release is wrong, or the crates.io comparison in step 8 fails, publish a fixed version and yank the bad one (`cargo yank --version X.Y.Z cretula`).
