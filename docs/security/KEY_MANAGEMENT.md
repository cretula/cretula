# Key Management

> **Draft — wording subject to maintainer approval**

This document has two parts. Section 1 says which keys this project uses today and how they are kept. Sections 2 to 12 are about the role keys of an anchor chain, the trust root of formal data packs. Sections 2, 9, and 10 state rules the engine enforces in this tree. Sections 3 to 8, 11, and 12 describe the handling planned for the project's own role keys. This project publishes no anchor chain and no trust bundle of its own today, and that planned handling is not in place.

## 1. In Use Today: the Release Signing Keys

The only keys this project uses today sign releases (`VERIFYING.md`, [`RELEASING.md`](https://github.com/cretula/cretula/blob/main/RELEASING.md)):

- Two RSA-4096 keys, `cretula-release-1` and `cretula-release-2`, are listed in `release-signatures/allowed_signers`; README.md lists their fingerprints. Either key alone signs a release list (namespace `cretula-release`). Two keys give a second way to sign when one token is unavailable. They are not two signatures that a release needs.
- Each key was generated on its own PKCS#11 hardware token and marked sensitive there, so the token does not hand out the private key in plaintext.
- The maintainer signs in the everyday Windows account, the same account the AI assistants run in ([`RELEASING.md`](https://github.com/cretula/cretula/blob/main/RELEASING.md), step 4): insert the token when the signing screen asks, type the PIN once, pull the token out. A program in that account can see the screen and the keyboard, so it can learn the PIN; it can change the signing scripts there; and while the token is inserted it can ask it for signatures, or guess PINs and use up the token's tries, which locks the token and every key on it. The token is inserted only while the signing script asks for it, and the `release` workflow publishes only a list for a commit on `main` whose CI passed and whose rebuild has the signed hashes. The token's "single logon" setting, which would share a PIN between programs, is off unless set, and the signing script stops when it finds it set. The signing script asks the token for one signature per login, and a failed login stops it without a retry; one PIN entry signs one list because of that script, not because of a token setting. The key is not loaded into `ssh-agent`.
- Before it asks for the key, the signing script checks the list against GitHub: the candidate commit must be on `main`, and the commit status `cretula/release-list` on it must have been made by GitHub Actions and carry the list's SHA-256. That status repeats what the `release-candidate` run recorded while running the candidate commit's own scripts; the list's content is checked against the commit with reviewed scripts before it is put into the signing inbox (`RELEASING.md`, step 3). Only the `release-candidate` workflow asks for the permission to write commit statuses; the AI assistant's token cannot write them, and the script accepts only a status made by GitHub Actions. When GitHub gives no answer, the maintainer compares the list's hash with the run's summary by hand instead. The signing scripts themselves come from `main` (`ops/signer/`), installed only when their SHA-256 matches the pins in a workflow file. Signing therefore trusts `main` and the maintainer's GitHub account: whoever can merge into `main` can have a list built that the check accepts, whoever can also change workflow files can change what the signing script does or make the `release` workflow publish without a signature, and whoever controls the maintainer's GitHub account can do both. A change under `.github/` reaches `main` only after the maintainer approves it as Code Owner; the Workflows permission does not keep it out (a token without it can merge a pull request that changes a workflow, as a test on a throwaway repository showed), so this rests on that review, on the AI assistants using their own GitHub account, and on no credential of the maintainer's account being on their machine ([`RELEASING.md`](https://github.com/cretula/cretula/blob/main/RELEASING.md), "Repository settings"). The one-time setup is fetched from `main` and run only if its SHA-256 matches its pin, so it rests on `main` too ([`RELEASING.md`](https://github.com/cretula/cretula/blob/main/RELEASING.md), steps 2 to 4, and "The signing scripts").
- The `release` workflow accepts only an `allowed_signers` that lists exactly the keys whose fingerprints `.github/workflows/release.yml` pins, for every release; changing the keys is one pull request with the new file, `release-signatures/allowed_signers.sig` (a signature over the new file by a key from the newest signed release's file) and the new pins, opened by the AI assistant's account and merged only after the maintainer approves it as Code Owner of `.github/`, in a version above every version on crates.io ([`RELEASING.md`](https://github.com/cretula/cretula/blob/main/RELEASING.md), "Changing the release keys"). So a key that was taken out can no longer release an older version line through the workflow, and a release key that signs a new `allowed_signers` (for example because a program in the signing account made the screen show something else) does not change the keys by itself. Outside the workflow nothing changes: there is no revocation of release signing keys and no sequence number on that file, so any key in an `allowed_signers` a verifier still holds can sign a new file, also a key that was taken out since. A verifier who skipped releases checks every file in between, in order (`VERIFYING.md`).
- Whoever holds either key can sign a release list that verifies. See `THREAT_MODEL.md`.

## 2. Roles and Algorithm Registry

Trust anchor statements (`AnchorStatement`) bind public keys to four reserved roles under a strict one-key, one-identity invariant:

- `owner` (`1..=2` active keys): signs new `AnchorStatement` records, sets revocation cuts and `release_floor`, and holds a `High` confirmation ceiling (`low` and `high` severities).
- `maintainer` (`0..=4` active keys): signs engineering evidence claims and seals with a `Low` confirmation ceiling.
- `release` (`0..=4` active keys): signs chained `Release` seals shipped in trust bundles (`VTB1`).
- `automation` (`0..=2` active keys): signs unattended verification claims and batch seals within a bounded engine-enforced ceiling.

No key that has ever appeared in the anchor chain may be reused in `_actors`, shared between two roles, or shared between two actors.

A role's keys are alternatives, not a threshold. The next `AnchorStatement` needs the signature of exactly one owner key of the statement before it, plus each owner key it adds, and it may add or remove the keys of every role (`src/evidence/chain.rs`). One owner key is therefore enough to rewrite the whole trust root. A key that was an owner at an earlier anchor, also one removed or revoked since, can still sign a fork from that anchor, and a verifier whose minimum anchor is at or below that anchor accepts it (`docs/security/FACTS.md`, Verification). Seals do not carry the genesis id, so a seal signed for one chain verifies in another chain that lists the same key as a release key (an anchor statement is bound to its genesis through `prev`): never use one key in two anchor chains.

Signature verification uses a closed algorithm registry:

| Code | Algorithm | Status |
| --- | --- | --- |
| `1` | Ed25519 | Active |
| `2` | RSA-4096 | Active (anchor roles other than `automation`) |
| `3` | Ed25519 + ML-DSA composite | Reserved |
| `4` | RSA-4096 + ML-DSA composite | Reserved |

The reserved codes are names in the registry only: no parameter set is chosen, they are not produced, and no version is promised for them (`docs/security/CRYPTO.md`).

## 3. Key Generation

Role keys are to be generated by cryptographically strong random number generators inside an isolated signing environment. Where the hardware token and the algorithm allow it, classical role key pairs (`owner`, `maintainer`, and `release`) are to be generated directly on the token, so the private key never exists outside it. A newly generated public key enters service only after an active `owner` key signs an updated `AnchorStatement` adding it to the target role; the engine enforces that last step.

## 4. Hardware Storage

Classical human-operated role keys (`owner`, `maintainer`, and `release`) are to be stored on dedicated PKCS#11 hardware tokens:

- **One signature per PIN entry:** The signing tool logs in to the token for one signature and asks for the PIN again for the next. Signing many items from one unlock is not used.
- **No agent caching:** Role keys are not loaded into `ssh-agent`, cached in resident memory daemons, or forwarded across remote sessions.

## 5. Backup and Redundancy

Redundancy is planned through independent keys rather than duplicated secret keys:

- Each human-operated role keeps two separate PKCS#11 hardware tokens.
- Each token holds its own independently generated key pair; private keys are not cloned, exported, or backed up across tokens.
- Both public keys are authorized together in the `AnchorStatement`, so either token can sign alone when the other is unavailable, damaged, or awaiting replacement.

Because either key signs alone, the second token protects against losing one token, not against theft of one. Whoever holds either owner key can rewrite every role (section 2), and whoever holds either release key signs seals that verifiers accept.

## 6. Pre-Rotation Token Capacity Verification

Before generating a replacement key, rotating an active key, or importing new metadata onto a PKCS#11 hardware token, the operator inspects the token's remaining non-volatile storage space and free key/container slot count. Rotation proceeds only after confirming that the token has enough free storage bytes and open container slots to hold the new key object without exhausting token memory or overwriting active slots.

## 7. Key Rotation Schedule

The planned schedule rotates keys regularly and on operational triggers:

- `automation` keys rotate on the shortest periodic cycle because they operate in unattended build and verification jobs.
- `release` and `maintainer` keys rotate on a scheduled maintenance cadence across major or minor release cycles.
- `owner` keys rotate on a longer multi-cycle cadence, replacing one of the two independent `owner` keys at a time so the anchor chain continues.
- Unscheduled rotation is performed on hardware wear, personnel changes, or suspected exposure.

During normal scheduled rotation, the outgoing key is moved to `revoked` with kind `retired` (`Revocation::Retired`) in the next `owner`-signed `AnchorStatement`. Retiring a `release` key with a cut leaves a cut on the chain, which changes what a withdrawal stops (section 8).

## 8. Revocation of Lost or Compromised Keys

If a hardware token or removable signing medium is lost, stolen, misplaced, or suspected of unauthorized access:

1. An unaffected active `owner` key signs a new `AnchorStatement` removing the key from its active role list and recording it in `revoked`.
2. Keys retired under full custody use `Revocation::Retired`; keys that are lost without certainty of destruction or suspected of leakage use `Revocation::Compromised`.
3. When revoking a `release` key, the `owner` statement sets `cut` (`Option<(u64, Hash)>`) to the highest `(seq, seal_id)` on the release chain that remains accepted (`None` if no seals by that key count), lists any specific invalidated seals in `withdrawn`, or raises `release_floor`.

What a revocation does not do:

- It reaches only a verifier that receives a trust bundle carrying it and whose minimum anchor is at or above the anchor that revokes. A verifier with a lower minimum anchor, or one pinned to the genesis alone, still accepts a fork that the revoked key signs from an anchor where it was an owner. Publish the new anchor head, and ask verifiers to raise their minimum anchor to it.
- A withdrawal listed in `withdrawn` refuses that one seal. It does not stop whoever holds a current `release` key from signing the same pack body again, and once any revocation cut lies below the withdrawn `seq`, such a seal at that `seq` or a later one is accepted (`docs/security/FACTS.md`, Verification). When a `release` key is in doubt, revoke it and set a cut; do not rely on a withdrawal.

An `AnchorStatement` lists at most 64 withdrawn seals (`MAX_WITHDRAWN`). Before `withdrawn` reaches that size, the owner raises `release_floor`, below which no seal counts; that is not a key change. A raised floor is not a listing: an unchanged pack body may ship again above it.

## 9. Publishing Rule for `Compromised` Release Keys

The trust bundle writer enforces `BundleFault::CompromisedAlone` whenever a `VTB1` trust bundle is produced:

- Any `Revocation::Compromised` entry for a `release` key that is new relative to the previously published `TrustFloor` (and every `Compromised` `release` revocation on first publication) **cannot** be published alone.
- The last `Release` seal in the same bundle must be signed by a `release` key that is authorized at the newest anchor, and that seal must not be withdrawn there (neither below `release_floor` nor listed in `withdrawn`). The writer does not check that this seal is new: a bundle that ends in an earlier seal by a current key passes the rule.
- The rule is meant to leave a verifying client whose state falls back below the compromised point a seal at the end of the chain that it accepts. It does not guarantee more than that check.
- Every other trust tightening (recording a `Retired` key, adding `withdrawn` entries, raising `release_floor`, or revoking an `owner`, `maintainer`, or `automation` key) may be published on its own without a new release seal.

## 10. `automation` Key Permission Ceiling

Because `automation` keys run in unattended jobs, the engine hardcodes structural ceilings that configuration cannot widen:

- **Key count and algorithm:** An `AnchorStatement` may list at most `2` `automation` keys (`MAX_AUTOMATION_KEYS = 2`). Every `automation` key must be Ed25519 (code `1`, never RSA-4096), never carries a revocation `cut`, and reserves the `automation` actor name.
- **Permitted actions:** `automation` may sign `confirm` and `retract` claims, and the emergency `freeze` and `suspend` (`may_sign_emergency` in `src/guard/emergency.rs`). Only an `owner` or a `maintainer` can `unfreeze`, so a stolen `automation` key can freeze a store until one of them lifts it. Any other claim action, `_grants` entry, or anchor signature by an `automation` key is rejected.
- **Severity ceiling:** Confirmations signed by `automation` are capped at `Ceiling::Low` (`low` severity only). `high` severity confirmations require `owner`.
- **Mandatory 30-day expiry window:** Every `automation` `confirm` claim must include `expires_ms` satisfying `event_ms < expires_ms <= event_ms + 30 days` (`AUTOMATION_CONFIRM_MAX_MS`), evaluated against the engine commit `event_ms` where the claim first appears rather than the signer's `valid_ms` field.
- **Batch-only seals:** `automation` may sign only unchained `Scope::Batch` seals with empty `items` and empty `sessions`, and every claim listed in that batch must be `automation`'s own `confirm` or `retract` claim. `automation` cannot sign `Snapshot`, `Release`, or `Carry` seals.

## 11. Two-Tier Signing Isolation

Human signing operations are divided into two isolation tiers:

- **Release tier (`release` and routine `maintainer` signing):** Performed under a dedicated operating-system user account where AI assistants, model-driven coding agents, and untrusted third-party extensions are not installed or run. The release signing keys of section 1 are not used this way today: they are used in the everyday account the AI assistants run in (section 1).
- **Owner tier (`owner` anchor signing), planned:** Performed under a dedicated non-AI user account with three additional controls before any signature is produced: all network interfaces are disconnected, all automated background programs and scheduled tasks are stopped, and the operator reads the printed human-readable text of the `AnchorStatement` in full to verify every key, floor, cut, and revocation entry before signing.

## 12. Composite Keys and Software Key Principles

Composite codes are reserved and not implemented, and no version is promised for them (section 2). If code `3` (`Ed25519 + ML-DSA composite`) is ever enabled for role keys: current PKCS#11 hardware tokens do not execute that composite signing as one token-bound key, so **selecting algorithm code `3` for a role key would make that entire composite role key a software key**.

Such a software private key would be handled under these rules:

1. **Passphrase encryption:** Each private key is encrypted at rest under a long, randomly generated passphrase.
2. **Dual-media redundancy:** Every software private key is stored as two encrypted copies across two separate physical removable media.
3. **Dedicated release medium:** The removable medium inserted during each release holds **only** the `release` key and no other role's key material.
4. **Role and passphrase separation:** `owner` and `maintainer` keys reside on separate removable media from `release` and from each other, and each role uses its own distinct passphrase.
5. **Zero hard-drive persistence:** Unencrypted or encrypted software role private keys are never written to, copied onto, or backed up on a computer hard drive or solid-state system disk; signing reads directly from the mounted removable medium in volatile memory, which stays physically detached whenever signing is not taking place.
