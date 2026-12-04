# Changelog

## Unreleased

- Security: grading no longer takes the verification cache rows stored in the grade table as verified signatures (anyone who could write the store file could plant one); only checks run in the current process are reused. The gate acts on a stored grade stamp and rows only when this open of the store wrote them and the commit returned success, or when they equal a full regrade (every signature checked, the anchor chain followed through commits); otherwise it uses the regrade. Incremental grading no longer reads the stored `_ref:` tags. On Unix, the files and directories the engine creates (store files, dump files, the publish output, device pack-state files and directories, temporary copies; not the dump's directories in the Git working tree) are owner-only (0600, 0700); the `compare-root`, publish, and refresh copies sit beside their store under names no one can guess and never reuse an existing path. Opening a store for writing narrows its log, index, and the files a rewrite or a create left beside them to 0600; it fails if one of them is not a regular file (a symbolic link is never followed) or cannot be narrowed (for example, it belongs to another account). Taking the maintenance lock narrows the same files before it settles a leftover rewrite. A read-only open changes nothing.
- Security: purge recovery checks a kept candidate's length and hash before adopting it, clears the index before the Git check, and checks them again right before the rename; it keeps a `.rewrite-pending-git` file it cannot tie to a recorded P1 instead of deleting it, refuses one placed in advance, and checks the `0x0E5E` purge-done mark against the original local state, also across `Compact`.
- Security: Git preview errors use fixed texts that keep their error class and never echo a masked value or nonce, including nonces written with `0x`, separators, UUID or Base64 forms.
- Security: formal replay decides what a release reveals before it masks anything, judges a record hidden by a hold under the record's own table and id, checks revealed claims for claim-future (code 20), and keeps a retracted purge open when the `_reverts` mark cannot be read. Non-formal step decisions keep such a purge open as well (`retract-in-doubt`).
- Security: opening a pack checks every declared count against the bytes left before reserving memory; compressed hot blocks may decode to at most min(1 GiB, 64 × the file size) in total, cold blocks to 64 × the file size per call or verification pass, and the bytes a proof pass copies out of the pack to 256 × the file size. A legitimate pack whose text repeats far beyond these ratios is refused.
- Security: the purge scan and the write gate read malformed CE bytes at every offset, including untagged map keys, within a work budget linear in the value size, so a target wrapped in malformed bytes is found. A value still too costly to scan is an "unproven" preview hit that the owner can keep or add to the targets (a target too costly to scan is masked whole); the write gate refuses it with a readable `Limit`. Engine code words are exempt only at the fixed fields the engine fills in, and `purge-output-hit` names the record field and the remedy without printing the value. For `raw` users: `PurgePreview` gained an `unproven` field.
- Security: purge preview lists pending entries that keep a target nonce or value (`Unerasable::Pending`) and the engine's own `<name>-backup-*` copies; the owner can release a stuck Git-bound purge (`purge_release_git_os`); `import_git_rev` waits while a purge waits; an open refuses with `commit-slot-lost` instead of silently dropping a commit that `.vidx` proves.
- Purge receipts report a candidate that was synced before a failed check or rename as written, and carry the head that the same maintenance session read back. For `raw` users: `RewriteReport` and `Recovered` gained a `head` field, and `Maintenance` has two more required methods.
- Docs: `docs/EVALUATION.md` and `examples/offline_pack_demo.rs` check a test-only formal pack offline. The format is not yet frozen; the page is evaluation only.

## 0.1.0

- First release of cretula as a standalone crate, split out of an application repository.
- Content-addressed local store, canonical encoding, Prolly trees and inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded writes, Git history replay and rebuild, and read-only frozen packs. Standard library only.
- `cretula-verify`, an offline checker for single member files, proofs, slices, and recompute containers.
- Byte formats may still change before 1.0.
- Licensed under AGPL-3.0-only, with a commercial license available.

## 0.0.1

- Name reservation only. It contained no engine code.
