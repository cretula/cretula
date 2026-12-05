# Cryptographic inventory

This file lists the cryptographic algorithms in this crate, the parameters
the code actually uses, and where they live. It is an inventory of the
current tree. It is not a certification, and it is not a promise about a
later version.

The machine-readable copy is `docs/security/crypto_assets.txt`.
`scripts/cbom.sh` reads that file. `tests/doc_crypto_inventory.rs` fails
when the signature codes in `src/evidence/sig.rs`, the registry table
below, and that file disagree.

## Daily layer through 1.0

Through 1.0, the daily layer stays on Ed25519. `_actors` and automation
do not accept composite keys. Verification format 1 keeps that layer on
Ed25519 only. Composite keys are not opened there.

1.0 以前，日常層（`_actors`、automation）維持 Ed25519，不開放複合鑰。

Anchor-chain roles are a different entry from this daily layer. This
version does not implement composite signatures for those roles either.
Codes 3 and 4 below are reserved names only.

## What this inventory claims

Proofs and data structures rely only on hash functions. A quantum
computer threatens the signatures. The field nonce is a separate question
and is described below.

證明與資料結構只依賴雜湊。量子電腦威脅的是簽章。

The engine verifies signatures. It does not sign, and it does not contain
a secret key.

## Signature registry

The closed table in `src/evidence/sig.rs`. Codes 0 and 5 through 255 are
unassigned. Codes 3 and 4 are reserved: parameter set, key length,
signature length, and byte layout are unset, and the code is not produced.

| code | algorithm | key bytes | signature bytes | seal alg | quantum weakness | state |
|---|---|---|---|---|---|---|
| 1 | Ed25519 | 32, the raw key | 64, R then S | sshsig-ed25519 (wire ssh-ed25519) | yes | implemented |
| 2 | RSA-4096 | 535, the OpenSSH key blob | 512, big-endian, zero-padded | sshsig-rsa-sha2-512 (key ssh-rsa, signature rsa-sha2-512) | yes | implemented |
| 3 | Ed25519 + ML-DSA composite | reserved, unset | reserved, unset | reserved, unset | not assessed | reserved |
| 4 | RSA-4096 + ML-DSA composite | reserved, unset | reserved, unset | reserved, unset | not assessed | reserved |

Ed25519 verification is in `src/ed25519.rs` (RFC 8032, cofactorless
equation, small-order points rejected). RSA-4096 verification is in
`src/rsa.rs`: modulus 4096 bits, public exponent 65537, SHA-512,
RSASSA-PKCS1-v1_5, the whole encoded block compared. The quantum-weakness
column is `yes` only for these two signature algorithms. For the
reserved codes it is not assessed, because no parameter set is chosen;
`crypto_assets.txt` carries `no` there only because that field takes
`yes` or `no`.

The names of codes 3 and 4 are labels in the registry, not a choice of
algorithm. The roadmap
(<https://github.com/cretula/cretula/blob/main/docs/ROADMAP.md>) names
SLH-DSA, not ML-DSA, for the planned
RSA-4096 composite; neither planned key type is bound to a code yet.

## Other algorithms

| name | primitive | parameters | purpose | location | quantum weakness |
|---|---|---|---|---|---|
| SHA-256 | hash | 32-byte digest | content addresses, commitments, and identifiers | src/hash/sha256.rs, src/hashing.rs | no |
| SHA-512 | hash | 64-byte digest | hash inside RSA-4096 signatures | src/hash/sha512.rs | no |
| field-nonce | nonce | 16 bytes | per-field commitment nonce | src/record.rs, src/hashing.rs | no |

CRC-32C (`src/crc32c.rs`) is a frame checksum. It is not a cryptographic
hash and it is not a row in the machine-readable list.

`SplitMix64` (`src/rand.rs`) is not a cryptographic random source and it
does not mint field nonces.

## SHA-256 and CNSA 2.0

SHA-256 does not meet CNSA 2.0. CNSA 2.0 names SHA-384 and SHA-512 for
its hash functions. This crate still uses SHA-256 for content addresses,
commitments, and identifiers. SHA-512 is the hash inside RSA-4096
signatures (`rsa-sha2-512`). It does not replace those SHA-256
commitments.

SHA-256 不符 CNSA 2.0。

## Field nonce

Field nonces are 16 bytes. `NONCE_LEN` in `src/record.rs` is 16, and
`vcommit` in `src/hashing.rs` hashes that 16-byte nonce with the value.
The length stays 16 so that existing commitments, and records that are
already masked, remain verifiable. An idealized quantum-search estimate
would matter only if the nonce stayed secret, and only with further
assumptions. This inventory does not treat that estimate as a NIST
security category.

長度維持 16 位元組，是為了保留既有承諾與已遮蔽紀錄的可驗性。

On Unix, `os_nonce` in `src/record.rs` reads `/dev/urandom` and cuts
16-byte values. There is no fallback source. A three-way merge draws no
new nonce: a field whose merged value combines both sides gets the first
16 bytes of SHA-256 over a domain string and the two source nonces
(`merge_nonce` in `src/record.rs`), which anyone who can read the source
nonces can compute; see `docs/security/FACTS.md`, Random nonces.

The machine-readable bill sets the NIST quantum-security category field
to 0 on every row. In that bill, 0 means none of the categories are met.
It is not a category this project claims to have earned.

## Draft stance on module validation

The following stance is the inventory's draft. It is not copied into the
README until it is approved for publication.

SHA-256 and SHA-512 follow FIPS 180-4 and are checked against the NIST
example vectors. Ed25519 follows RFC 8032 and RSA-4096 follows PKCS #1
v1.5; they are checked against RFC 8032 vectors, the Wycheproof vectors,
and an independent Python reference, not against NIST signature vectors.
Ed25519 verification uses the cofactorless equation, which refuses some
signatures that a cofactored check would accept. This project has no
FIPS 140 validation.

SHA-256、SHA-512 依 FIPS 180-4，用 NIST 的範例向量核對；Ed25519 依 RFC 8032、RSA-4096 依 PKCS #1 v1.5，用 RFC 8032 向量、Wycheproof 向量與獨立的 Python 參考核對，沒有用 NIST 的簽章向量；Ed25519 驗章採不乘餘因子的等式。本專案沒有 FIPS 140 驗證。

Hash and signature code in this crate is written here. It has not been
reviewed by an independent laboratory, and this project does not hold a
module certificate.

## Post-quantum signatures

Codes 3 and 4 are reserved. This version does not implement them. This
file does not promise that seals will use a composite signature before
1.0. A public sentence about that later work needs a separate approval
before it is written here.

Nothing in this file says the product has a quantum property beyond the
signature column above. The daily-layer rule in the section near the top
stays in force through 1.0.
