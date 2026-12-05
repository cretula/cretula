# SBOM schema validation

Record of the check against the CycloneDX 1.6 JSON schema. The check is a
development tool. It is not a crate dependency and it is not a release-CI
job.

| Item | Value |
|---|---|
| Schema repository | https://github.com/CycloneDX/specification |
| Tag | 1.6 |
| Tag object | 55343ba19dee1785acf1ce9191540d5fd7b590db |
| Tag commit | 55343ba19dee1785acf1ce9191540d5fd7b590db |
| `schema/bom-1.6.schema.json` SHA-256 | 3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93 |
| `schema/spdx.schema.json` SHA-256 | baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e |
| `schema/jsf-0.82.schema.json` SHA-256 | 8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae |
| Validator | Python package `jsonschema` version 4.23.0 |
| Documents checked | output of `scripts/sbom.sh` and `scripts/cbom.sh` |
| Result | pass |

The validator resolved the two schema references
(`spdx.schema.json` and `jsf-0.82.schema.json`) from the same tag and
printed `valid` for the software bill and the cryptographic bill.

While the result above is not a pass, a release attaches `sbom.md`. With
the result a pass, as it is now, a release attaches `sbom.cdx.json`
instead, produced by `scripts/sbom.sh` from the packaged `.crate`
([RELEASING.md, "SBOM"](https://github.com/cretula/cretula/blob/main/RELEASING.md#sbom)). `scripts/cbom.sh` output is not attached. The
JSON is not stored in this tree, because the package hash changes when
the packaged bytes change.

`scripts/check_sbom.sh` checks required fields for a regression test. It
does not replace the schema check in this file.
