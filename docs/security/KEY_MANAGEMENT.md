# Key Management

> **Draft — wording subject to maintainer approval**

This document describes how cryptographic role keys are generated, stored, backed up, rotated, and revoked for Cretula trust anchors, release seals, and evidence claims.

## 1. Roles and Algorithm Registry

Trust anchor statements (`AnchorStatement`) bind public keys to four reserved roles under a strict one-key, one-identity invariant:

- `owner` (`1..=2` active keys): signs new `AnchorStatement` records, sets revocation cuts and `release_floor`, and holds a `High` confirmation ceiling (`low` and `high` severities).
- `maintainer` (`0..=4` active keys): signs engineering evidence claims and seals with a `Low` confirmation ceiling.
- `release` (`0..=4` active keys): signs chained `Release` seals shipped in trust bundles (`VTB1`).
- `automation` (`0..=2` active keys): signs unattended verification claims and batch seals within a bounded engine-enforced ceiling.

No key that has ever appeared in the anchor chain may be reused in `_actors`, shared between two roles, or shared between two actors.

Signature verification uses a closed algorithm registry:

| Code | Algorithm | Status |
| --- | --- | --- |
| `1` | Ed25519 | Active |
| `2` | RSA-4096 | Active (anchor roles other than `automation`) |
| `3` | Ed25519 + ML-DSA composite | Reserved; planned for role keys starting in `0.4` |
| `4` | RSA-4096 + ML-DSA composite | Reserved |

## 2. Key Generation

All role keys are generated from cryptographically strong random number generators inside an isolated signing environment. Where supported by the hardware token and algorithm, classical role key pairs (`owner`, `maintainer`, and `release`) are generated directly on the token so private key material never exists outside token boundaries. Every newly generated public key enters service only after an active `owner` key signs an updated `AnchorStatement` adding it to the target role.

## 3. Hardware Storage

Classical human-operated role keys (`owner`, `maintainer`, and `release`) are stored in dedicated PKCS#11 hardware security tokens:

- **Per-item PIN authorization:** Token slots are configured so that one PIN entry signs strictly one item. Touch or PIN confirmation is required for every individual signature operation; batch or session-cached signing across multiple items from a single unlock is not permitted.
- **No agent caching:** Role keys are never loaded into `ssh-agent`, cached in resident memory daemons, or forwarded across remote sessions.

## 4. Backup and Redundancy

Redundancy is achieved through independent keys rather than secret key duplication:

- Each human-operated role maintains two separate PKCS#11 hardware tokens.
- Each token holds its own independently generated key pair; private keys are never cloned, exported, or backed up across multiple tokens.
- Both public keys are authorized concurrently in the `AnchorStatement` so that either token can sign independently if the companion token is unavailable, damaged, or awaiting replacement.

## 5. Pre-Rotation Token Capacity Verification

Before generating a replacement key, rotating an active key, or importing new metadata onto a PKCS#11 hardware token, the operator must inspect the token's remaining non-volatile storage space and free key/container slot count. Rotation proceeds only after confirming that the token has enough free storage bytes and open container slots to hold the new key object cleanly without exhausting token memory or overwriting active slots.

## 6. Key Rotation Schedule

Keys are rotated on a regular schedule and upon operational triggers:

- `automation` keys rotate on the shortest periodic cycle because they operate in unattended build and verification jobs.
- `release` and `maintainer` keys rotate on a scheduled maintenance cadence across major or minor release cycles.
- `owner` keys rotate on a longer scheduled multi-cycle cadence, replacing one of the two independent `owner` keys at a time so continuity of the anchor chain is preserved.
- Unscheduled rotation is performed before `withdrawn` reaches `MAX_WITHDRAWN` (`64` entries, consolidated by advancing `release_floor`) or whenever hardware wear, personnel changes, or suspected exposure occurs.

During normal scheduled rotation, the outgoing key is moved to `revoked` with kind `retired` (`Revocation::Retired`) in the next `owner`-signed `AnchorStatement`.

## 7. Revocation of Lost or Compromised Keys

If a hardware token or removable signing medium is lost, stolen, misplaced, or suspected of unauthorized access:

1. An unaffected active `owner` token signs a new `AnchorStatement` removing the key from its active role list and recording it in `revoked`.
2. Keys retired under full custody use `Revocation::Retired`; keys that are lost without certainty of destruction or suspected of leakage use `Revocation::Compromised`.
3. When revoking a `release` key, the `owner` statement sets `cut` (`Option<(u64, Hash)>`) to the highest `(seq, seal_id)` on the release chain that remains accepted (`None` if no seals by that key count), lists any specific invalidated seals in `withdrawn`, or raises `release_floor`.

## 8. Publishing Rule for `Compromised` Release Keys

The trust bundle writer enforces `BundleFault::CompromisedAlone` whenever a `VTB1` trust bundle is produced:

- Any `Revocation::Compromised` entry for a `release` key that is new relative to the previously published `TrustFloor` (and every `Compromised` `release` revocation on first publication) **cannot** be published alone.
- The updated anchor chain must ship in the same bundle as a new trailing `Release` seal signed by a `release` key that is currently authorized at the newest anchor and is not withdrawn (neither below `release_floor` nor listed in `withdrawn`).
- This guarantees that any verifying client whose state rolls back below the compromised point can immediately verify and climb to an accepted current seal.
- Every other trust tightening—recording a `Retired` key, adding `withdrawn` entries, raising `release_floor`, or revoking an `owner`, `maintainer`, or `automation` key—may be published on its own without a new release seal.

## 9. `automation` Key Permission Ceiling

Because `automation` keys run in unattended jobs, the engine hardcodes strict structural ceilings that cannot be widened by configuration:

- **Key count and algorithm:** An `AnchorStatement` may list at most `2` `automation` keys (`MAX_AUTOMATION_KEYS = 2`). Every `automation` key must be Ed25519 (code `1`, never RSA-4096), never carries a revocation `cut`, and reserves the `automation` actor name.
- **Permitted claim actions:** `automation` may sign only `confirm` and `retract` claims. Any other claim action, `_grants` entry, or anchor signature by an `automation` key is rejected.
- **Severity ceiling:** Confirmations signed by `automation` are capped at `Ceiling::Low` (`low` severity only). `high` severity confirmations require `owner`.
- **Mandatory 30-day expiry window:** Every `automation` `confirm` claim must include `expires_ms` satisfying `event_ms < expires_ms <= event_ms + 30 days` (`AUTOMATION_CONFIRM_MAX_MS`), evaluated against the engine commit `event_ms` where the claim first appears rather than the signer's `valid_ms` field.
- **Batch-only seals:** `automation` may sign only unchained `Scope::Batch` seals with empty `items` and empty `sessions`, and every claim listed in that batch must be `automation`'s own `confirm` or `retract` claim. `automation` cannot sign `Snapshot`, `Release`, or `Carry` seals.

## 10. Two-Tier Signing Isolation

Human signing operations are divided into two isolation tiers:

- **Release tier (`release` and routine `maintainer` signing):** Performed under a dedicated operating-system user account where AI assistants, model-driven coding agents, and untrusted third-party extensions are never installed or executed.
- **Owner tier (`owner` anchor signing):** Performed under a dedicated non-AI user account with three additional controls before any signature is produced: all network interfaces are disconnected, all automated background programs and scheduled tasks are stopped, and the operator reads the printed human-readable text representation of the `AnchorStatement` in full to verify every key, floor, cut, and revocation entry before signing.

## 11. Post-Quantum Composite Keys (`0.4+`) and Software Key Principles

Starting in version `0.4`, role keys may use algorithm code `3` (`Ed25519 + ML-DSA composite`). Because current PKCS#11 hardware tokens do not natively execute the combined `Ed25519 + ML-DSA` composite signing primitive as a single token-bound key, **selecting algorithm code `3` for a role key makes that entire composite role key a software key**.

Every post-quantum composite software private key is governed by the following handling rules:

1. **Passphrase encryption:** Each private key is encrypted at rest under a long, randomly generated passphrase.
2. **Dual-media redundancy:** Every software private key is stored as two encrypted copies across two separate physical removable media.
3. **Dedicated release medium:** The removable medium inserted during each release holds **only** the `release` key and no other role's key material.
4. **Role and passphrase separation:** `owner` and `maintainer` keys reside on separate removable media from `release` and from each other, and each role uses its own distinct passphrase.
5. **Zero hard-drive persistence:** Unencrypted or encrypted software role private keys are never written to, copied onto, or backed up on a computer hard drive or solid-state system disk; signing reads directly from the mounted removable medium in volatile memory, which stays physically detached whenever signing is not taking place.
