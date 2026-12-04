# Security facts

This page states what this tree does. It is not a certification, and it is not a promise about a later version.

## Network and telemetry

This crate has no network code and no telemetry. Nothing under `src` opens a socket or sends a report.

## Dependencies and Git

The crate has no Cargo dependencies. The default build forbids `unsafe` code (`src/lib.rs`). The `accel` feature is off by default.

Reading a Git repository runs the external `git` program (`src/gitsrc.rs`). The commands include `git cat-file --batch-command`, and the tests require Git 2.36 or newer (`tests/e5b_gitsrc.rs`). This library does not read `git --version` itself.

`Git::open` runs `git` from the search path. `Git::open_with` takes the program path, so the caller can pass an absolute path (`src/gitsrc.rs`).

System Git configuration and global Git configuration are not read. The environment variables that would point Git at another repository, object store, or configuration file are removed, and lazy fetch is off. The repository's own `.git/config` is still read. Replay only a repository you trust. An untrusted repository can change what that external `git` program does through `.git/config`.

## Random nonces

On Unix, a new field nonce comes from `/dev/urandom` (`os_nonce` in `src/record.rs`). There is no fallback source. The crate does not test whether the kernel's random pool is already seeded. On a host where `/dev/urandom` can return bytes early in boot, before that pool is seeded, those bytes are what this crate uses.

One read takes 1024 nonces, which is 16 KiB, into a process-local pool (`OS_POOL_NONCES`). Unused nonces from that read stay in the process until they are handed out. After `fork` the pool is dropped and read again, so two processes do not share a nonce. The pool does not produce nonces beyond the bytes it read.

On Windows, `os_nonce` returns an error. A store cannot be written there. Caller-supplied randomness, and store writes on Windows, are planned for 0.6.

## Files are not encrypted

This crate does not encrypt store files, index files, text dumps, inclusion proofs, frozen packs, or device state files. Protect the disk with FileVault, LUKS, BitLocker, or Android file encryption. See `docs/security/DISK_ENCRYPTION.md`.

Git remotes, backups, and exported copies are outside that encryption. A frozen pack is a public artifact. Do not put confidential data in a pack.

The store file has no keyed integrity protection. Someone who can write the store file can change the local grade results stored in it. A process that has not yet accepted the stamp compares the stored table with a full regrade and uses the regrade when they differ (`check_stamp` in `src/grade/store.rs`). That comparison is not a key.

## File permissions

New files and directories this crate creates go through `src/fsperm.rs`, or are listed with a reason in `tests/write_sites_allow.txt`.

On Unix, `create_private_file` creates a file at mode 0600 and fails if the path already exists, including when it is a symbolic link. `create_private_dir` creates a directory at mode 0700 and fails if the path already exists. `private_options` asks for mode 0600 when a file is created. Opening a file that already exists does not change its mode. The umask can only remove bits.

A writable open tightens the log, the index, and the files an interrupted rewrite left beside them (`open_shared` in `src/storage/log.rs`); taking the maintenance lock does the same before it settles a leftover rewrite. On Unix that clears the group and other permission bits, so mode 0644 becomes 0600. A missing file is left alone. A symbolic link or anything else that is not a regular file is not followed, and the open stops with an error. If the mode cannot be changed, for example because the file belongs to another account, the open stops with an error. A read-only open does not change modes (`open_snapshot`).

The publish, refresh, and `compare-root` copies sit beside their store under names that include a per-process counter and, on Unix, 16 bytes from the operating system (`scratch_tag` in `src/j1_ci.rs`). A path that already exists is never reused.

On Windows these functions create the file or directory and do not set a mode. There is no 0600 guarantee. Directory sync is not available: `sync_dir` returns success without syncing the directory (`src/storage/vfs.rs`). NTFS may journal a rename. That is not a durability guarantee from this crate.

## Erasure

A field value can be purged while its commitment stays, so the record hash does not change. The table name, the record id, and the field name are not purged, so none of them should hold personal data. A purge matches a whole value only: a value inside a longer string, or stored in another encoding, is not found. In the store file the old bytes are gone only after the purge's whole-file rewrite finishes, and that rewrite does not wipe old disk blocks. See `docs/security/DISK_ENCRYPTION.md`. Backups, Git history, and other copies are the user's responsibility. Whether what remains counts as anonymized is a legal judgment. This library does not make that judgment.

## Verification

The engine verifies signatures. It does not sign, and it holds no secret key. Ed25519 (`src/ed25519.rs`) and RSA-4096 (`src/rsa.rs`) implement verification only. Building a release pack calls a signer the caller supplies (`sign_release` in `src/frozen/build.rs`). The private key stays with that caller.

The verifier handles public data only. The signature checks are not constant-time, and every input to them is public.

`cretula-verify pack` does not open a store, call Git, or use the network (`src/frozen/offline.rs`). The trust bundle, the genesis id, the minimum anchor, the profile, and the required list come from the caller, not from the pack. When they come from the same place as the pack, a pass only says the pack matches what that place claims.

Offline verification knows only the revocations in the trust bundle it was given. The minimum anchor is the only freshness floor. Compare the anchor head and the release seal sequence that the check prints with what the publisher currently announces.

## Known residual risks

These are limits of this tree. They are not presented as closed.

The gate trusts a grade stamp only for the open store that committed it and read it back, or after a full regrade found the stored table equal (`CHECKED` and `WRITTEN` in `src/grade/store.rs`, the latest 16, held in process memory). It records the stamp and not the grade rows. If the store file is then rewritten while that store stays open and the stamp stays the same, the gate still uses the grade row in the file. `grade::ids`, `grade::ref_status`, and `grade::is_unreadable` read the file contents and do not consult that trust; the gate and incremental maintenance do not rely on them.

That trust belongs to the process memory, not to the process id. A child made by `fork` that keeps using a store handle it shares with its parent keeps the parent's trust. Open the store again in the child.

Between the check that a store file is a regular file and the moment it is opened, someone who can write the store directory can replace the file with a named pipe; the open then waits. On Windows, the scratch copy names have no random part, so someone who can write the store directory can create a name in advance and make that copy fail. The copy is not written to the other path. Store writes on Windows are planned for 0.6.

On a formal replay, the first stamp of an object id is written once (`src/j1_step.rs`). A later version of the same claim id does not take its own stamp. If a forged version of that claim id takes a failing first stamp first, the owner has to publish the retraction again under a new claim id before purge apply (`PurgePhase::Apply` in `src/replay.rs`). Otherwise the purge still masks its targets. A failing first stamp with reason `bad-signature` or `grant-bad-signature` opens code 19 (`BadSignature`), which blocks publication. Other failing reasons, such as `unsigned`, `malformed`, `unknown-actor`, or `key-revoked`, do not open code 19. Code 1 (`UndeclaredDelete`) opens only when a commit deletes or replaces an existing row in the append-only `_claims` table, for example a later version written over the forged one, and that open item also blocks publication. A key change under a claim id that already has a stamp does not take another stamp and does not open code 19. Binding the first stamp into the gate leaf is format work for 0.3. It is not in this tree.

A purge compares a whole value. A value embedded in a longer string, or stored in another encoding, is not found. That limit is what the scan does (`src/guard/erase.rs`).

The scan also reads malformed CE bytes at every offset, within a work budget linear in the value size. Some targets wrapped in malformed bytes are still not found: a non-UTF-8 binary target of 128 bytes or more with junk after it, and a string target that contains a NUL byte when it is written as an untagged map key. The purge credential stores salted digests and not target lengths; closing these gaps needs lengths in the credential, a persistent format change planned for 0.3. A value the scan cannot finish within its budget is never passed silently: the preview lists it as an unproven hit, which may hold a target value, for the owner to erase or keep, and the write gate refuses it while a purge waits for its rewrite. Tab-dense text and 8-bit data with most bytes between 1 and 40 can reach that budget from about 4 KiB. When such a value is itself a purge target, it is masked whole, but the inner values the scan could not reach are not looked for elsewhere afterwards.

Opening a pack refuses, before decode, compressed hot blocks whose declared uncompressed lengths sum past the minimum of 1 GiB and 64 times the pack file, and cold blocks past 64 times the pack file in one call or one verification pass; a proof pass stops when the bytes it copies out of the pack pass 256 times the pack file (`src/frozen/format.rs`, `src/frozen/pack.rs`). A legitimate pack whose text repeats far beyond these ratios is refused; a run of one byte reaches about 150 times.

A purge does not change pending entries. A `NonceMismatch` keeps the nonce of the version that opened it, and the event record of a `GuardUnconfirmed` or `GuardRejected` keeps reason dimensions, impact groups, and the step's actors as written. The rewritten file keeps these entries. The preview lists each one that holds a target nonce or value as `Unerasable::Pending`. With such a nonce and the masked leaf hash, someone who reads the file can test guesses of the erased value offline. Rewriting these entries needs a persistent format change. It is not in this tree.

`rebuild` leaves the old store file beside the store as `<name>-backup-<txn>.vlog`, or `.vlog.tmp` when it was cut short (`src/rebuild.rs`). A purge does not rewrite or remove these copies. The formal preview lists them by name only (`engine_copies` in `src/trash.rs`).

When the source of a Git-bound purge can no longer be checked (the repository was moved or cloned again, a device number changed, or the engine's replay rule changed), only the owner's release (`purge_release_git_os`) finishes it. The release finishes the local store only. It does not check or change the Git repository or its history, and the store does not record the release claim; the receipt marks it (`git_released`). While a Git-bound purge keeps its candidate file, every other open of the store is refused, read-only included, until the Git resume or the owner's release finishes the purge.

Each commit is published by one slot write. When `.vidx` proves a commit later than the newest readable slot, the open refuses with `commit-slot-lost` (`src/storage/log.rs`). When `.vidx` is missing, damaged, or behind, a damaged newest slot opens the store at the previous transaction without warning.
