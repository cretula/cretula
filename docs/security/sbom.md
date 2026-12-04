# Software bill of materials

Human-readable bill for the `cretula` library. The machine-readable
CycloneDX 1.6 files are produced by the scripts when a package is built.
`docs/security/SBOM_VALIDATION.md` records the schema check.

| Item | Value |
|---|---|
| Component | cretula |
| Kind | Rust library |
| Version | the `version` field in `Cargo.toml` (0.1.0 in this tree) |
| Cargo dependencies | none |
| Optional runtime component | `git`, invoked by the program, not linked |
| Package hash | SHA-256 of the `.crate` file, written by `sh scripts/sbom.sh <file.crate>` |
| Cryptographic assets | `sh scripts/cbom.sh`, from `docs/security/crypto_assets.txt` |

`sh scripts/sbom.sh <file.crate>` prints the software bill as JSON on
standard output. Two runs on the same `.crate` print the same bytes:
there is no timestamp, and `serialNumber` is `urn:uuid:` plus the crate
SHA-256 written as `8-4-4-4-12`. Field order does not change.
`sh scripts/check_sbom.sh <json>` exits 0 when the required fields are
present and non-zero when they are not. `sh scripts/cbom.sh` prints the
cryptographic bill as JSON, also with no timestamp. Its `serialNumber`
is the asset-list SHA-256 in the same `urn:uuid:` form, so two runs on
the same list print the same bytes.

The hash inside the software bill is the hash of that `.crate` file.
`sha256sum` is used when it is installed. Otherwise the script uses
`shasum -a 256`.
