# Public claims checklist

Read this page before changing `README.md`, `README.zh-TW.md`,
`SECURITY.md`, `VERIFYING.md`, `RELEASING.md`, or any file under `docs/`. Then run
`cargo test --release --test doc_claims -- --nocapture`.

A line that contains `banned-example:` shows a phrase that must not be
used as a claim. The line is an illustration. It is not itself a claim.
Write a denial on the same line as a phrase only when the sentence really
is a denial (`not`, `no`, `never`, `沒有`, `不是`, `尚未`, or the same
kind of word).

## Always banned

- banned-example: FIPS validated
- banned-example: FIPS compliant
- banned-example: FIPS certified
- banned-example: FIPS compatible
- banned-example: FIPS approved
- banned-example: quantum-safe
- banned-example: quantum-resistant
- banned-example: quantum-proof
- banned-example: post-quantum secure
- banned-example: CNSA 2.0 compliant
- banned-example: NIST compliant
- banned-example: NIST approved
- banned-example: NIST certified
- banned-example: relies only on SHA-2
- banned-example: 抗量子
- banned-example: 防量子破解
- banned-example: 後量子安全
- banned-example: FIPS 相容
- banned-example: FIPS 認證
- banned-example: 符合 NIST
- banned-example: 符合 CNSA
- banned-example: 只依賴 SHA-2

## Banned until a version

Read `version` in `Cargo.toml`. Major and minor are what the checker
compares.

- Until 0.5: banned-example: 支援後量子簽章
- Until 0.5: banned-example: post-quantum signature support
- Until 0.7, and still after 0.7 until stored-data encryption ships: banned-example: 靜態加密
- Same stored-data gate: banned-example: encryption at rest
- Until a third-party audit is finished and its report is the one a release points at: banned-example: 經第三方稽核
- Same audit gate: banned-example: third-party audited

A stored-data phrase may share a line with a disk-encryption suggestion
(FileVault, LUKS, BitLocker, disk encryption, 磁碟加密, 請搭配). That is
the only extra allowance for those two phrases.

## Allowed, and must stay green

- 證明與資料結構只依賴雜湊
- Proofs and data structures rely only on hash functions.

## Before you publish a sentence

Say only what the current code does. For this tree that includes: no
Cargo dependencies, no `unsafe` in the default build, `git` invoked at
run time, no network code, no telemetry, this inventory, and the software
bill of materials. The engine verifies and does not sign. Proofs and data
structures rely only on hash functions, and a quantum computer threatens
the signatures. Field nonces are 16 bytes. SHA-256 is not a CNSA 2.0
hash. There is no module certificate. Through 1.0 the daily layer
(`_actors`, automation) stays on Ed25519 and does not take composite keys.

Do not say the product implements the signature phrase banned until 0.5,
do not say it encrypts stored data, and do not say an outside audit is
finished.
