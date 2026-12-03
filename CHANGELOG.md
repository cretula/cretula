# Changelog

## Unreleased

- Security: grading no longer takes the verification cache rows stored in the grade table as verified signatures (anyone who could write the store file could plant one); only checks run in the current process are reused. On Unix, store files, device pack-state files and directories, and the publish output and `compare-root` scratch copy are now created owner-only (0600, 0700); the scratch copy gets a random name and never reuses an existing path. Files that already exist keep their permissions: nothing is changed or reported when an older store is opened (a file the engine later replaces by rename, such as the index, is created anew and so becomes 0600); run `chmod 600` on older store files yourself.

## 0.1.0

- First release of cretula as a standalone crate, split out of an application repository.
- Content-addressed local store, canonical encoding, Prolly trees and inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded writes, Git history replay and rebuild, and read-only frozen packs. Standard library only.
- `cretula-verify`, an offline checker for single member files, proofs, slices, and recompute containers.
- Byte formats may still change before 1.0.
- Licensed under AGPL-3.0-only, with a commercial license available.

## 0.0.1

- Name reservation only. It contained no engine code.
