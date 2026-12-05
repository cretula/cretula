# Threat model

This page names the assets, the trust boundaries, and the attackers this tree actually deals with. A row that says "not defended" is not a future control. The limits in `docs/security/FACTS.md` are the same facts, stated as risks.

## Assets

The store log (`<name>.vlog`) and the index (`<name>.vidx`) hold the library's data in the clear, including grade rows. The engine does not keep a separate log of who read the store.

A frozen pack is a public artifact. It is signed so a receiver can check it. It is not a confidential container.

Trust material is the trust bundle, the genesis id, the minimum anchor, the release profile, and the required list. The caller obtains them apart from the pack.

Release signing keys are not in this crate. The engine holds no secret key. A release pack is signed by a callback the caller supplies.

## Trust boundaries

The local operating-system account can read and write the store once the volume is unlocked. On Unix, files this crate creates are mode 0600 and directories it creates are mode 0700, and a writable open clears group and other bits on the log, the index, and the lock files. That is the access control. It looks at the owner and the mode bits only: an access control list is neither read nor cleared, and on macOS store files created in a directory with an inheritable ACL take that ACL (`FACTS.md`). There is no caller authentication.

Someone who can write the store file is inside the boundary the file's permissions draw. The file has no keyed integrity protection.

Someone who can merge a change into `main` changes the source a later release is built from. This crate does not review that diff.

A Git remote is outside the crate. The crate does not fetch or push. Replaying a repository runs the external `git` program against that repository, and that program still reads `.git/config`.

The external `git` program runs with the caller's rights. `Git::open_with` can name an absolute path. `Git::open` uses whatever `git` is on the search path, and so do the formal build and the CI entries (`build_from_git`, `check`, `refresh`, `publish`, `compare_root`, `on_main_first_parent`), which take no program path.

A publisher and a device exchange public bytes: the pack, and trust material the device already holds. The check does not open a store and does not use the network.

## Attackers

Another user on the same machine, without the ability to write this user's files. On Unix, mode 0600 on a new file and the tighten step on a writable open keep the log, the index, and the lock files from group and other. A directory this crate creates is mode 0700. This is not a defense on Windows: there is no 0600 guarantee, and directory sync is not performed. It is not a defense against a process running as the same user, or against a volume that is unlocked.

Someone who can write the store file, including the same user and anyone who can write the bytes under an advisory lock. They can change stored data and the grade rows. An open store that did not commit and read back that stamp itself compares those rows with a full regrade before it trusts them (`check_stamp`). Signatures are verified by this crate, not taken from the file as a substitute for that check. Grade maintenance steps incrementally only from a stamp the open store wrote or checked, so rows changed under an unchanged stamp are recomputed and written back by the next write instead of being carried forward. Not defended: the in-process trust described in `FACTS.md`. After an open store has accepted a stamp, a rewrite that keeps the stamp is still what the gate reads while that store stays open, and incremental maintenance carries the changed row into that open's later stamps until a full recompute. The derived history index that maintenance reads is not compared with the commits. `grade::ids` and the other file reads named there are not defended against that writer. There is no keyed integrity on the file. Someone who can write `.vidx` changes the key-value tables and the older commit log records an open serves until a full verify compares them with the log (`FACTS.md`).

Someone who can write the store's directory but not its files: remove or rename a lock file, put a link or a named pipe at a store file's name. On Unix a writable open refuses a directory another account may remove files from (other than a sticky one of `root`) and takes group and other write off this account's own; a handle refuses to start or commit a transaction, or to go on with a rewrite, and `rebuild apply` refuses to publish, once a lock file or the log it holds is no longer the file at its name; a link or a named pipe at a store file's name is not followed or waited on. Not defended: the window between a check and the write it guards, the directories above the store's, `root`, Windows, the store account itself, and an access control list on the directory, which the directory rule does not read, within the limits in `FACTS.md`.

Someone who can merge into `main`. The release scripts bind a published file list to a commit whose CI succeeded, and the maintainer signs that list (`VERIFYING.md`). Not defended: a change that is merged, passes CI, and is then signed. That change is the release. This page does not claim a branch-protection setting.

A Git remote, or a repository the user chose to replay. Every Git transport is refused (`GIT_ALLOW_PROTOCOL`, Git 2.12 or newer, whatever `.git/config` allows), so a partial clone's missing object is not fetched and a configured `ext::` remote command is not run; `GIT_NO_LAZY_FETCH` alone would stop a lazy fetch only in Git 2.45 or newer or a release with the May 2024 security fixes. Replace refs are off, and system and global Git configuration are not read. Not defended: the contents of that repository, or its `.git/config`. Replay only a repository you trust. Git history and remotes are also outside disk encryption of the store directory.

A substituted or malicious `git` program. The caller can pin an absolute path with `Git::open_with`; the formal build and the CI entries cannot, and run `git` from the search path. Commands have a time limit and an output limit. Not defended: the program the caller actually runs, including `git` found on the search path. That program can do whatever the caller's account can do.

A publisher, or anyone who hands a device a pack. The device checks the pack offline against trust material and a minimum anchor that were obtained apart from the pack. The engine only verifies. It does not sign. Not defended: trust material that came from the same place as the pack. A pass then only says the pack matches what that place claims. A trust file with seals signed by a key the anchor chain never named as a release key is refused without checking the signatures from the first such seal on; reading it is still linear in its size, up to the 16 MiB cap. A device's stored path is judged the same way: a seal there by such a key voids the path from it on, and its signature is not checked. Freshness is not defended beyond the minimum anchor and a comparison of the printed anchor head, release seal id, and pack hash with what the publisher currently announces. Confidential data in the pack is not defended. The pack is a public artifact. The erasure limits in `FACTS.md` apply to data before it is packed: a table name, a record id, and a field name are not purged, and a purge matches a whole value only.

Someone who holds a stolen key: an owner, maintainer, release, or automation key of an anchor chain, or a release signing key listed in `release-signatures/allowed_signers`. Not defended. Any one key that was an owner at some anchor, also one removed or revoked since, can sign a fork from that anchor that adds or removes every role key. A revocation protects only a verifier that got a trust bundle carrying it and whose minimum anchor is at or above the anchor that revokes; a verifier pinned to the genesis alone trusts every key that was ever an owner. A release key signs seals that verifiers accept, and once a revocation cut lies below a withdrawn `seq` it can sign a withdrawn pack body again (`FACTS.md`). An automation key can sign a `freeze`, which only an owner or a maintainer lifts. A release signing key can sign a new `allowed_signers`; there is no revocation of those keys, so a verifier who checks a new file only against an old one accepts a file signed by a key the maintainer has since removed (`VERIFYING.md`).

Someone who can write the device's pack-state directory. Installed packs are read back by hash, length, and Release trailer, so a changed pack file is not served. A `pack-state`, pack file, or update lock `pack-state.lock` that is not a regular file (a symbolic link, a named pipe) is not followed or waited on, within the limits in `FACTS.md`; such a lock file stops the update with an error. Defended only when the app keeps `Device::durable_anchor()` and `Device::durable_release()` and passes both back at boot: a `pack-state` written back from an older release, also with a trust file under a newer anchor, or a missing or unreadable one, is then not served and leaves `resume_blocked` set, and no older pack installs, also with such a trust file. A newer anchor takes the device below the kept release only when it voids that release (`FACTS.md`). Not defended without the kept release: the device then serves any release written back that was not withdrawn under the same anchor, and a missing `pack-state` makes it a new device.

Early boot on a Unix host whose `/dev/urandom` returns bytes before the kernel pool is seeded. Not defended: this crate reads `/dev/urandom` and does not test that the pool is seeded. It refuses a `/dev/urandom` that is not a character device and a read of zero bytes only. The 16 KiB nonce pool holds that read in the process until the nonces are handed out, and is read again when the process id or the parent process id changes; the cases in `FACTS.md` where both stay the same are not defended. It is not a second source.

## What this tree does not defend

There is no network service to defend. There is no telemetry channel to defend.

Disk theft of a machine whose volume is unlocked, or of a copy on an unencrypted disk, is not defended by this crate. Use disk encryption. This crate does not encrypt its files.

Windows file modes and Windows directory durability are not defended.

A read audit is not kept. The caller is not authenticated.

The residual risks in `FACTS.md` are not defended: the in-process grade cache, the first-stamp race on a formal replay (code 19 only for a `bad-signature` or `grant-bad-signature` first stamp, and code 1 only when an append-only `_claims` row is replaced or deleted), the whole-value purge scan and the targets it cannot find inside malformed bytes, the ratios that bound memory when a pack is opened, trust kept across `fork`, the named-pipe wait on a store file where the non-blocking open is not used, the window of the lock-file checks and the directories above a store's directory, a `.vidx` whose tables an open serves without comparing them, scratch names on Windows, store copies an interrupted compare, refresh, publish, or rebuild leaves (a purge does not remove them), and the directories above the device's pack-state directory. Nor are the purge and durability limits listed there: pending entries and A14 window keys a purge leaves as written, full bytes a replayed purge leaves in the store file when its rewrite cannot run or the process stops before it, the copies `rebuild` leaves beside the store, a released Git purge that leaves Git as it was, every open refused while a Git candidate is kept, and a damaged newest slot with no `.vidx` that proves the later commit. Nor are the other limits there: storage that does not keep the four platform facts a commit rests on, a withdrawal that does not pin its `seq` once a cut lies below it, the time to check a cached automaton, format characters in the summary lines of a proof's text form, and the purge holds `recomputed` does not see.
