# RSA-4096 SSHSIG Reference Vectors

Reference verifier and test vectors for the engine's RSA-4096 SSHSIG implementation (`src/rsa.rs`, `src/sshsig.rs`). Three files live in this directory:

- `rsa_sshsig_ref.py`: verify-only reference. Computes `pow(s, 65537, n)`, encodes the result as 512 big-endian bytes, and compares byte-for-byte against the single strict EMSA-PKCS1-v1_5 SHA-512 encoding (no ASN.1 DigestInfo parsing and no loose padding stripping).
- `rsa_vectors.json`: 6 positive vectors and 41 negative vectors. Each entry specifies `expect` (`accept` or `reject`) and `reason` (`null` on accept).
- `test_rsa_sshsig_ref.py`: unittest suite covering all vectors and independently verifying `s^e mod n` for selected negative cases.

## Format Profile

The supported SSHSIG profile requires:

- SSHSIG version `1`
- Public key type `ssh-rsa` (canonical 535-byte blob)
- Public exponent `e = 65537`
- Odd modulus of exactly 4096 bits
- Signature type `rsa-sha2-512` (512-byte raw signature)
- Hash algorithm name `sha512`
- Empty `reserved` field (`""`)

The signed data matches the Ed25519 SSHSIG preimage:

```text
"SSHSIG" || string namespace || string "" || string "sha512" || string SHA-512(message)
```

The blob's `reserved` field is not included in the preimage above. RSA signing applies SHA-512 to the complete preimage. Validation order and exact rejection reason codes are defined at the top of `rsa_sshsig_ref.py`.

## Vector Provenance and Regeneration

All test keys are ephemeral test-only keys generated in a temporary directory and destroyed immediately after vector generation; no private key material is stored in the repository. `rsa_vectors.json` contains only public keys, messages, and signatures (no PEM private headers, OpenSSH private key blocks, or private exponent fields).

Test public key fingerprints (regenerating keys produces new fingerprints):

| Key ID | Fingerprint |
|---|---|
| `k1` | `SHA256:ZCkZiPlkzWXsxEbzr5pqjm1yYZ5FqaKWM3t27W8bwXs` |
| `k2` | `SHA256:yLJ6Qfl5CQ3jjeGqrICrkShXk12w5MUAb9xTm0Hp2Fo` |
| `e3` | `SHA256:s9kmIOW4QsBJKZzY6y2XyiLPe1s8kiwL7Dd18nJrUxo` (exponent `3`, generated with `openssl genpkey`) |
| `k3` | `SHA256:D16p0tloXeJdVrojMvWd+Lmwp6VzDKdYBmlr5nVLXYQ` (ephemeral RSA-4096 key for `cretula` namespace vectors) |

### Commands Used for Generation and Cross-Checking

```text
ssh-keygen -q -t rsa -b 4096 -N "" -C k1 -f work/k1
ssh-keygen -q -t rsa -b 4096 -N "" -C k2 -f work/k2
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -pkeyopt rsa_keygen_pubexp:3 -out work/e3.pem
ssh-keygen -Y sign -f work/k1 -n NAMESPACE work/msg.bin
ssh-keygen -e -m PKCS8 -f work/k1
ssh-keygen -Y verify -f work/allowed -I k1 -n NAMESPACE -s work/check.sig
openssl dgst -sha512 -verify work/k1.spki.pem -signature work/sig.raw work/tbs.bin
```

`allowed` contains `<id> ` followed by the `<id>.pub` line. The input to `openssl dgst` is the SSHSIG preimage (`tbs.bin`), not the raw user message. Each positive vector is cross-checked with `ssh-keygen -Y verify`, `openssl dgst -sha512 -verify`, and the strict `pow(s, 65537, n)` encoding check.

### Regeneration Procedure

1. Place a copy of `rsa_sshsig_ref.py` in a temporary directory on a Unix host with `ssh-keygen` and `openssl`.
2. Generate ephemeral passphraseless RSA-4096 keys (`k1`, `k2`, `k3`) and one `e = 3` RSA-4096 key (`e3`) using the commands above.
3. Produce the six positive vectors (ASCII namespaces, no trailing NUL):
   - empty message, namespace `file`, key `k1`
   - `hello\n` (hex `68656c6c6f0a`), namespace `file`, key `k1`
   - 64-byte SHA-512 digest of 1,048,576 `0x00` bytes (the digest is signed rather than storing 1 MiB in JSON), namespace `file`, key `k1`
   - `hello\n`, namespace `cretula`, key `k3`
   - `hello\n`, namespace `file`, key `k2`
   - `bin\x00\xff` (hex `62696e00ff`), namespace `datadesk-test`, key `k2`
4. Store the exact blob written by `ssh-keygen -Y sign` in JSON without re-encoding, and verify byte equality against the reference encoder.
5. Cross-check every positive vector with `ssh-keygen -Y verify` and `openssl dgst -sha512 -verify` over the SSHSIG preimage.
6. Derive negative vectors by mutating one field at a time from a positive vector (using ephemeral private keys only for `exponent_3`, modified EM encodings, and the `key_swapped_in_blob` vector where `s < n_k2`). Overwrite and remove all private key files before writing JSON.
7. Run the reference suite to confirm all cases pass:

```text
python3 -m unittest test_rsa_sshsig_ref
```

Regenerating keys changes moduli, signatures, and fingerprints; vector counts, `expect`, and `reason` remain unchanged.

## Positive Vectors

All six cases have `expect = accept` and `reason = null` (535-byte public key with the canonical 23-byte RSA prefix, `rsa-sha2-512`, 512-byte signature, empty reserved field, `sha512` hash).

| Name | Key | Namespace | Message |
|---|---|---|---|
| `ok_empty_k1_file` | `k1` | `file` | empty |
| `ok_hello_k1_file` | `k1` | `file` | `hello\n` |
| `ok_mib_hash_k1_file` | `k1` | `file` | `SHA-512(1 MiB of 0x00)` |
| `ok_hello_k3_cretula` | `k3` | `cretula` | `hello\n` |
| `ok_hello_k2_file` | `k2` | `file` | `hello\n` |
| `ok_binary_k2_datadesk` | `k2` | `datadesk-test` | `bin\x00\xff` |

`ok_mib_hash_k1_file` carries `proof = "preimage-zeros-1mib"`; the test suite recomputes the 1 MiB SHA-512 digest before verifying the signature.

## Negative Vectors

Each case breaks a single check. `Reason` is the exact string returned by `rsa_sshsig_ref.verify_with_reason`.

### Framing

| Name | Reason | Description |
|---|---|---|
| `bad_magic` | `BadMagic` | First byte of magic altered |
| `bad_version_0` | `BadVersion` | Version `0` (rejected even though OpenSSH accepts it) |
| `bad_version_2` | `BadVersion` | Version `2` |
| `truncated` | `Truncated` | Final byte removed so declared length exceeds buffer |
| `trailing_byte` | `TrailingBytes` | Extra `0x00` byte appended after a valid blob |
| `empty_namespace` | `EmptyNamespace` | Both blob and caller namespaces are empty |
| `caller_namespace_empty` | `EmptyNamespace` | Blob namespace is `file`, caller namespace is empty |
| `reserved_not_empty` | `ReservedNotEmpty` | `reserved` set to `x` while signature still covers empty reserved (OpenSSH ignores this field; rejected here) |
| `hash_sha256` | `UnsupportedHash` | Hash name changed to `sha256` while signature integer still covers `sha512` |
| `hash_sha1` | `UnsupportedHash` | Hash name `sha1` |
| `hash_sha512_upper` | `UnsupportedHash` | Hash name `SHA512` (case-sensitive) |
| `sigtype_ssh_rsa` | `SigTypeSshRsa` | Signature algorithm `ssh-rsa` (legacy SHA-1 name) |
| `sigtype_rsa_sha2_256` | `SigTypeRsaSha256` | Signature algorithm changed to `rsa-sha2-256` on a SHA-512 signature |
| `sigtype_rsa_sha2_256_math` | `SigTypeRsaSha256` | Genuine SHA-256 PKCS#1 signature, rejected on algorithm name (`proof = "sha256-sigtype"`) |
| `sigtype_ssh_ed25519` | `UnexpectedSigType` | Non-RSA signature algorithm name |
| `sig_len_511` | `SignatureLength` | 511-byte signature (no left zero-padding) |
| `sig_len_513` | `SignatureLength` | 513-byte signature |
| `sig_wrapper_trailing` | `BadSignature` | Extra byte inside the signature wrapper after its two strings |

### Public Key

| Name | Reason | Description |
|---|---|---|
| `key_type_ssh_dss` | `UnexpectedKeyType` | Key type string changed from `ssh-rsa` to `ssh-dss` |
| `exponent_65539` | `ExponentNot65537` | Last byte of exponent mpint changed from `01` to `03` (`e = 65539`) |
| `exponent_3` | `ExponentNot65537` | Valid `e = 3` 4096-bit signature where `pow(s, 3, n)` equals the strict SHA-512 EM (`proof = "e3"`) |
| `modulus_4095` | `ModulusBitLength` | Top bit cleared and next bit set (4095 bits) |
| `modulus_4097` | `ModulusBitLength` | `n + 2^4096` (4097 bits) |
| `modulus_even` | `ModulusEven` | Lowest bit cleared (4096-bit even modulus; bit-length check runs first) |
| `noncanonical_leading_zero` | `NonCanonicalPublicKey` | Extra leading `0x00` in modulus mpint encoding the same integer `n` |
| `modulus_missing_sign_byte` | `BadPublicKey` | 4096-bit modulus missing its leading `0x00` mpint sign byte |

### Signature Integer

| Name | Reason | Description |
|---|---|---|
| `sig_eq_n` | `SignatureGeModulus` | `s = n` |
| `sig_eq_n_plus_1` | `SignatureGeModulus` | `s = n + 1` (still fits in 512 bytes) |
| `sig_plus_n` | `SignatureGeModulus` | Valid signature plus `n`, still fitting in 512 bytes; prevents `(s + n)^e == s^e (mod n)` malleability (`proof = "malleable"`) |

### Strict EMSA-PKCS1-v1_5 Encoding Mismatches

All cases below return `EncodingMismatch`: the 512-byte encoding of `s^65537 mod n` differs from `00 01 || FF*426 || 00 || SHA-512 DigestInfo`.

| Name | Description |
|---|---|
| `sig_bitflip` | Lowest bit of signature flipped, still `< n` |
| `sig_zero` | `s = 0` |
| `sig_n_minus_1` | `s = n - 1` (`s^e == n - 1 (mod n)` for odd `e`) |
| `wrong_message` | Message changed from `hello\n` to `hellp\n` with unchanged blob |
| `namespace_swapped` | Key `k3`: both blob and caller set to `cretula-other` while signature covers `cretula` |
| `key_swapped_in_blob` | Both blob and caller use `k2`, signature integer signed by `k1` with `s < n_k2` |
| `ff_byte_cleared` | Recovered EM has byte 10 changed from `FF` to `FE` (`proof = "ff-byte"`) |
| `short_ff_padding` | `0x00` separator shifted 20 bytes early with `0x11` gap before valid 83-byte SHA-512 DigestInfo (`proof = "short-padding"`) |
| `digestinfo_sha256` | Recovered EM is a well-formed SHA-256 PKCS#1 encoding (`proof = "sha256-digestinfo"`) |

### Caller Binding

| Name | Reason | Description |
|---|---|---|
| `namespace_mismatch` | `NamespaceMismatch` | Key `k3`: caller expects `cretula-other`, blob carries `cretula` |
| `namespace_trailing_nul` | `NamespaceMismatch` | Blob namespace is `file\0`, caller expects `file` (raw byte comparison, not C-string) |
| `key_mismatch` | `KeyMismatch` | Caller key is `k2`, blob carries `k1` |

## Scope Notes

- Performance targets (sub-millisecond single-threaded release verification) apply to the Rust engine (`src/rsa.rs`), not this Python reference.
- Large random key/message corpora, Wycheproof suites, modular-arithmetic differential vectors, and hardware-token probes are maintained separately in the Rust test suites (`tests/rsa_keygen.rs`, `tests/rsa_token.rs`, `tests/rsa_vectors.rs`).
