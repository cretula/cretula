# Roadmap to 1.0

> **Draft — wording subject to maintainer approval**

Advancement toward `cretula` `1.0` is governed strictly by technical, verification, and operational readiness conditions rather than calendar schedules. No release or format freeze occurs until every gate listed for that stage is satisfied.

Until Verification Format 1 is frozen in `0.5` and Storage Format 1 and the public API are frozen in `1.0-rc`, wire/on-disk byte layouts and Rust/CLI interfaces may change between releases. Pre-freeze releases are for evaluation and development only and must not hold the sole copy of irreplaceable data. Statements in this document describe current engineering policy and release gates, not contractual warranties, support-duration commitments, or regulatory compliance claims.

Verification Format 1 will not be frozen before this crate can verify a post-quantum composite signature on a seal (condition `V3`). No date is given. Today the crate verifies Ed25519 and RSA-4096 signatures only.

## 1. Planned Version Trajectory

- **`0.2` — Security facts, release signing, and whole-pack offline verification:** Planned to publish baseline security documentation (threat model, cryptographic inventory, key management, verification guide, and machine-readable software/cryptography bills of materials), sign release artifacts with hardware-backed keys for offline verification, and add offline verification for complete frozen packs (`cretula-verify pack`) using separately supplied trust material and minimum anchors.
- **`0.3` — Pre-freeze format foundations:** Planned to define all v2 verification format extension mechanisms—algorithm registry codes, canonical identifier rules, mandatory minimum anchors, explicit object size bounds, encryption framing reservations, and non-SSHSIG authorization framing—while keeping v1 as the default writer output until the format freeze.
- **`0.4` — Post-quantum signature verification:** Planned to implement signature verification for two composite classical/post-quantum key types (Ed25519 + ML-DSA-44 as defined by OpenSSH, and RSA-4096 + SLH-DSA for trust-root and release roles), cross-checked against standard primitive, composite, and framing test vectors and an independent reference implementation while remaining pre-freeze.
- **`0.5` — Verification Format 1 freeze:** Planned to freeze Verification Format 1 (`VERIFY_FORMAT_1.md`), switch default writer output to the frozen format, and publish formal verification compatibility commitments once all `V1`–`V14` freeze gates pass.
- **`0.6` — Entropy interface and Windows store writes:** Planned to introduce an explicit randomness source interface (`NonceSource`) and complete atomic local-store write support on Windows with full Windows continuous-integration execution, without modifying frozen verification formats.
- **`0.7` — At-rest encryption (conditional on demand):** Planned as an optional milestone to add authenticated at-rest storage encryption over the reserved framing if required by target deployments; if omitted before `1.0`, unshipped encryption headers remain recognized-and-rejected and stay outside the storage freeze scope.
- **`1.0-rc` — Storage Format 1 and public API freeze:** Planned to freeze the on-disk storage format (`STORAGE_FORMAT_1.md`) and stable library/CLI surface (`1.0-rc.1` onward) for evaluation and controlled production pilots while external security review, external pilot operation, and project trust-root key rotation are completed.
- **`1.0` — General availability:** Planned once all `1.0-rc` compatibility and quality gates hold alongside published third-party security review results, external production validation of `1.0-rc`, and completion of the project's own trust-root transition to post-quantum composite signing.

## 2. Verification Format 1 Freeze Conditions (`0.5`)

Verification Format 1 is frozen only when all fourteen conditions (`V1`–`V14`) hold simultaneously:

- **`V1` — Architecture decisions documented:** Core design decisions for format versioning, canonical identifiers, algorithm registry rules, minimum anchors, size bounds, encryption reservations, and verification provider boundaries are finalized and recorded in `VERIFY_FORMAT_1.md`.
- **`V2` — Pre-freeze format mechanisms shipped:** All `0.3` format foundations (versioned records, canonical key and signature encoding rules, distinct-key threshold counting, explicit size bounds, compatibility error taxonomy, and authorization framing) are shipped.
- **`V3` — Post-quantum verification and test vectors shipped:** The `0.4` release is shipped; every enabled algorithm code in the registry passes primitive, composite-construction, and tool-framing test vectors and matches an independent Python reference implementation, while reserved codes are rejected and covered by negative tests.
- **`V4` — Offline pack verification across versions:** `cretula-verify pack` verifies both `VPK` 1.1 and 1.2 containers offline using trust material and minimum anchors obtained separately from the pack.
- **`V5` — Specification-only independent implementation:** An independent implementation written solely from `VERIFY_FORMAT_1.md` passes conformance verification.
- **`V6` — Cross-platform conformance CI:** The verification conformance corpus executes in continuous integration across Linux, macOS, and Windows.
- **`V7` — Legacy artifact and reader behavior verified:** Artifacts produced by `0.1.0` continue to verify, and the exact error behavior of the `0.1.0` library when encountering newer format versions is tested and documented.
- **`V8` — Format security review closure:** Security and specification reviews of the verification format have zero unresolved high- or medium-severity findings, malformed-input testing is complete, and compatibility wording is cleared (if an external review precedes the freeze, format-affecting findings are closed first; any post-freeze format finding moves to Verification Format 2).
- **`V9` — Compatibility commitment sign-off:** Maintainer approval is recorded for the exact Verification Format 1 compatibility commitment wording and its operating conditions.
- **`V10` — Pre-freeze verification checklist complete:** All executable pre-freeze verification gates—specification lock, pinned signing-tool interoperability, primitive and third-party test vectors, independent cross-checks, key rotation and policy transition drills, legacy reader/size-bound tests, offline CLI pack checks, and multi-platform review alignment—are completed with recorded evidence.
- **`V11` — Baseline integrity fixes included:** Pre-release baseline correctness fixes, including scratch value-log append handling, are present in the exact commit selected for freeze.
- **`V12` — Mandatory minimum anchor at verification boundaries:** Verification entry points enforce an explicit minimum anchor (`--min-anchor` required on `cretula-verify pack` and `carry`, `DeviceConfig.anchor_floor` required in library configuration, and unanchored legacy entry points absent from the stable API).
- **`V13` — Windows toolchain key-rotation rehearsal:** An end-to-end key-rotation rehearsal passes on the Windows signing and verification toolchain, confirming post-cutover rejection of retired classical keys and operational signing/verification with post-quantum role keys.
- **`V14` — Negative security invariants verified:** Negative tests confirm that duplicate signatures from a single key fail multi-key thresholds, identical raw key bytes submitted under distinct algorithm codes are rejected, and all seven identifier-matching points reject inputs where an identifier matches an invalid signature.

## 3. Storage Format 1 and Public API Freeze Summary (`1.0-rc`)

Advancing to `1.0-rc.1` freezes Storage Format 1 and the stable public API/CLI surface. Compatibility commitments take effect at `1.0-rc.1` so organizations can evaluate `cretula` and run controlled pilots while `1.0` release evidence is gathered. The storage and API freeze requires the following category gates:

- **Frozen verification layer:** Verification Format 1 (`V1`–`V14`) is already frozen.
- **Validated encryption framing reservations:** Reserved at-rest encryption framing is proven sufficient by prototype and nonce-safety/usage-bound analysis (if `0.7` is not shipped, AEAD internals and key-slot file layouts remain outside the freeze).
- **Cross-platform entropy and atomic Windows writes:** The `0.6` `NonceSource` interface and atomic Windows write support are shipped without storage format regressions, with full Windows CI execution.
- **Storage specification, recovery, and known-limit closure:** Known storage limitations are resolved or bounded, `STORAGE_FORMAT_1.md` and its conformance corpus match the independent reference, and crash recovery, index rebuild, compaction swap, and backup/downgrade drills pass.
- **Public API, CLI, and feature-boundary verification:** Minimal standalone downstream consumers compile and pass against the frozen public API, `agent` write-exclusion boundary, and documented CLI exit codes.
- **Security review closure, support policy, and release provenance:** High- and medium-severity security review findings on storage and APIs are resolved, the support policy is published (separating project policy from any jurisdiction-specific or contractual obligations), release provenance gates bind signed artifacts and bills of materials to verified CI commits, and maintainer approval is recorded.

## 4. Formal `1.0` Release Criteria

`cretula` advances from `1.0-rc` to `1.0` only after all `1.0-rc` freeze gates remain satisfied and three independent pieces of release evidence are complete:

1. **Public third-party security review report:** An external security assessment report explicitly naming the reviewed scope and commit SHA is published, and all high- and medium-severity findings are resolved. No third-party review is underway or scheduled today; see `docs/security/STATUS.md`.
2. **External production deployment of `1.0-rc`:** At least one organization independent of the maintainer (excluding internal maintainer projects) has operated `1.0-rc` in a production environment and verified initial trust setup, version upgrade, and backup/restore procedures.
3. **Project trust-root transition to post-quantum composite signing:** The project's own trust root has rotated to post-quantum composite keys, with the new minimum anchor published, prior evidence carried forward, and live post-quantum composite seals issued and verified independently for both frozen data packs and software release artifacts.
