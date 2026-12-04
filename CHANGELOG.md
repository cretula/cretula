# Changelog

## Unreleased

- Security: grading no longer takes the verification cache rows stored in the grade table as verified signatures (anyone who could write the store file could plant one); only checks run in the current process are reused. The gate no longer acts on a stored grade stamp and rows that this process did not write: the first time, it compares them with a full regrade and uses the regrade when they differ. On Unix, the files and directories the engine creates (store files, dump files, the publish output, device pack-state files and directories, temporary copies; not the dump's directories in the Git working tree) are owner-only (0600, 0700); the `compare-root` copy now sits beside the store file instead of the system temporary directory and never reuses an existing path. Opening a store for writing narrows the current user's existing log and index to 0600 and fails with an error if that fails; a read-only open changes nothing.

## 0.1.0

- First release of cretula as a standalone crate, split out of an application repository.
- Content-addressed local store, canonical encoding, Prolly trees and inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded writes, Git history replay and rebuild, and read-only frozen packs. Standard library only.
- `cretula-verify`, an offline checker for single member files, proofs, slices, and recompute containers.
- Byte formats may still change before 1.0.
- Licensed under AGPL-3.0-only, with a commercial license available.

## 0.0.1

- Name reservation only. It contained no engine code.
