# Changelog

## Unreleased

- Security: grading no longer takes the verification cache rows stored in the grade table as verified signatures (anyone who could write the store file could plant one); only checks run in the current process are reused. The gate acts on a stored grade stamp and rows only when this open of the store wrote them and the commit returned success, or when they equal a full regrade (every signature checked, the anchor chain followed through commits); otherwise it uses the regrade. Incremental grading no longer reads the stored `_ref:` tags. On Unix, the files and directories the engine creates (store files, dump files, the publish output, device pack-state files and directories, temporary copies; not the dump's directories in the Git working tree) are owner-only (0600, 0700); the `compare-root`, publish, and refresh copies sit beside their store under names no one can guess and never reuse an existing path. Opening a store for writing narrows its log, index, and the files a rewrite or a create left beside them to 0600; it fails if one of them is not a regular file (a symbolic link is never followed) or cannot be narrowed (for example, it belongs to another account). A read-only open changes nothing.

## 0.1.0

- First release of cretula as a standalone crate, split out of an application repository.
- Content-addressed local store, canonical encoding, Prolly trees and inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded writes, Git history replay and rebuild, and read-only frozen packs. Standard library only.
- `cretula-verify`, an offline checker for single member files, proofs, slices, and recompute containers.
- Byte formats may still change before 1.0.
- Licensed under AGPL-3.0-only, with a commercial license available.

## 0.0.1

- Name reservation only. It contained no engine code.
