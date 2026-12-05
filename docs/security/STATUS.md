# Security and compliance status

Update this page before every release. It records the state of this tree. It is not a certification.

| Item | When | State in this tree |
| --- | --- | --- |
| No network code and no telemetry | Done | In this tree. See `FACTS.md`. |
| No Cargo dependencies; default build forbids `unsafe` | Done | In this tree. Runtime still runs external `git`. |
| Unix mode 0600 for new files, and tighten on a writable open (refused for a link or a file that cannot be narrowed) | Done | In this tree (`src/fsperm.rs`, `src/storage/log.rs`). |
| Grade stamp trusted only after this open store committed and read it back, or a full regrade matched | Done | In this tree (`check_stamp`). The in-process trust is a residual in `FACTS.md`, not a closed item. |
| Vulnerability reporting policy | 0.2 | In this tree (`SECURITY.md`). |
| Security facts and threat model | 0.2 | This page's companions, `FACTS.md` and `THREAT_MODEL.md`. |
| Cryptographic inventory and the document checks | 0.2 | In this tree (`CRYPTO.md`, `tests/doc_claims.rs`, `tests/doc_crypto_inventory.rs`). |
| SBOM and CBOM scripts | 0.2 | In this tree (`scripts/sbom.sh`, `scripts/cbom.sh`, `scripts/check_sbom.sh`). |
| Release file list signed before publish | 0.2 | Scripts and `VERIFYING.md` are in this tree. The first signed release is the 0.2 publication. The first check is trust on first use. |
| `cretula-verify file` and offline `cretula-verify pack` | 0.2 | In this tree. The minimum anchor is required for `pack`. |
| Wycheproof signature vectors | 0.2 | In this tree (`testdata/wycheproof/`). |
| Key management note | 0.2 | In this tree (`KEY_MANAGEMENT.md`). |
| OpenSSF Scorecard workflow | 0.2 | The workflow file is in this tree. This page does not quote a score. |
| Format inventory | 0.2 | In this tree ([`docs/spec/FORMAT_INVENTORY.md`](https://github.com/cretula/cretula/blob/main/docs/spec/FORMAT_INVENTORY.md)). The format is not frozen. |
| Disk encryption guidance | 0.2 | In this tree (`DISK_ENCRYPTION.md`). Guidance only. The library does not encrypt files. |
| Evaluation guide | 0.2 | In this tree (`docs/EVALUATION.md`). Evaluation only. Do not store the only copy of production data. |
| First stamp bound into the gate leaf | 0.3 | Not in this tree. See the residual in `FACTS.md`. |
| Verification-format reservations (codes, identifier rules, size bounds, minimum anchor on every new entry) | 0.3 | Not in this tree, beyond the `pack` minimum anchor already required. |
| Post-quantum signature verification | 0.4 | Not in this tree. Codes 3 and 4 are reserved and are not produced (`src/evidence/sig.rs`). |
| Verification format freeze (conditions V1 through V14) | 0.5 | Not frozen. |
| Caller-supplied randomness and store writes on Windows | 0.6 | Not in this tree. Windows has no store writes today, because `/dev/urandom` is absent. |
| Windows mode 0600 and Windows directory sync | Not provided | Not in this tree, and not a 0.6 promise. `FACTS.md` states the current behavior. |
| Stored-data encryption of the library files | Not in this version | Not in this tree. Use disk encryption. It is not a commitment of this version. |
| Storage format and public API freeze (see [`docs/ROADMAP.md`](https://github.com/cretula/cretula/blob/main/docs/ROADMAP.md), section 3) | 1.0-rc | Not frozen. |
| Outside security review | Not started | Not underway. This project does not present one. |
| Outside production use of a release candidate, as a 1.0 condition | Not underway | Not in this tree. |
| This project's own move to composite signatures on the trust root | 1.0 condition | Not in this tree. It waits on the 0.4 verification work. |
| Content hash moved to SHA-384 or SHA-512 | Not doing | SHA-256 does not meet CNSA 2.0. The hash stays SHA-256. |
| Encrypted erasure | Not in 1.0 | Not in this tree. A purge does not encrypt, and it matches a whole value only. |
| Best Practices badge | Not scheduled | Not in this tree. |
