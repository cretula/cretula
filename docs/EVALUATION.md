# Evaluation

The byte format is not yet frozen. This page is evaluation only. Do not store production data, and do not keep the only copy of anything you cannot regenerate.

## Check a pack offline

`cretula-verify` can check one formal data pack offline. The check does not open a database, call Git, or use the network. You obtain the trust bundle, the genesis id, the lowest anchor, the release profile, and the required list from the publisher, apart from the pack. When those come from the same place as the pack, a pass only says the pack agrees with that place.

The lowest anchor is required. Offline verification knows only the revocations in the trust bundle it was given. Compare the printed anchor head, release seal id, and pack hash with what the publisher currently announces; the release sequence alone does not tell two seals of one sequence apart. `release-head` is the newest release in the trust bundle, and `superseded: yes` says the pack is older than it.

The first time you accept a publisher's keys, that step is trust on first use. After that, rely on key continuity.

## Run the example

The example uses the default build and `cretula::frozen::offline`. The files in `testdata/offline_pack_demo/` are a test-only fixture. They are not a release, and they hold no production key.

```
cargo run --release --example offline_pack_demo
```

```
offline pack demo
fixture: test-only
verdict: accepted
level: admitted
anchor-head: 1:cc0eff76b15539e797551187b70b955deec833ce8fa02f9750142631ba8451f9
release-seal: 2
tampered-pack
verdict: tampered
exit: 2
reason: tampered: pack hash
wrong-min-anchor
verdict: untrusted
exit: 3
reason: anchor-behind
```

`tampered-pack` is that pack with one byte changed. `wrong-min-anchor` asks for a lowest anchor past the head of the trust bundle. The process exits 0 when the untouched pack is accepted and both of those are refused.

## The same check as a command

On the test fixture:

```
cargo run --release --bin cretula-verify -- pack \
  --trust testdata/offline_pack_demo/test-only-trust.vtb \
  --genesis 9aa765dccb19105dac53a142b97f93c48382be54adcc21175b13ca5e2ef43bb0 \
  --min-anchor 1:cc0eff76b15539e797551187b70b955deec833ce8fa02f9750142631ba8451f9 \
  --profile testdata/offline_pack_demo/test-only-profile.ce \
  --manifest testdata/offline_pack_demo/test-only-manifest.txt \
  testdata/offline_pack_demo/test-only-pack.vpk
```

```
cretula-verify 1
input pack
verdict: accepted
level: admitted
anchor-head: 1:cc0eff76b15539e797551187b70b955deec833ce8fa02f9750142631ba8451f9
release-seal: 2
release-seal-id: abdf493d9075d6d2d33e04f77e71abb6c298d353e1666c17519a120044675a40
pack-hash: 6b4099313d869fe179abf9f26933420c0361d6979597515b1661382fe39e0ea7
release-head: 2:abdf493d9075d6d2d33e04f77e71abb6c298d353e1666c17519a120044675a40
```

Exit 0 accepts the pack. Exit 2 means the bytes do not check. Exit 3 means the bytes check and the trust does not. Exit 4 is usage, including a missing `--min-anchor`. A device uses the files the publisher handed it, not this fixture.

## What this build is

The default build has no third-party dependencies and contains no `unsafe` code. Reading a Git repository calls the `git` program. The crate has no network code and no telemetry.

Proofs and data structures rely only on hash functions. A quantum computer threatens the signatures. Post-quantum signature verification is not in this release. It is planned for 0.4, and no date is given; see `docs/ROADMAP.md`.

Signature checks in this repository are tested with the Wycheproof signature vectors. The cryptographic inventory and the software bill of materials are under `docs/security/`.

A field value can be erased while its commitment stays, so the record hash does not change. The table name, the record id, and the field names are not erased, so none of them should hold personal data. Erasure matches whole values only: a value inside a longer string, or stored in another encoding, is not found. In the store file the old bytes are gone only after the purge's whole-file rewrite finishes, and that rewrite does not wipe old disk blocks; see `docs/security/DISK_ENCRYPTION.md`. Backups, Git history, and other copies are the user's responsibility. Whether what remains counts as anonymized is a legal judgment. This library does not make that judgment.

## An agent build previews and does not write

A program that should read, preview, and judge, and should not write, depends on the `agent` feature with the default features turned off:

```toml
[dependencies]
cretula = { version = "0.1", default-features = false, features = ["agent"] }
```

That build can preview and judge. It has no write entry: the compiler removes that entry. The separate `agent_check` crate checks this from outside (`cd agent_check`, then `cargo test --release --doc`). The example above does not show that split, because a preview takes a store and the default build used by the example still has the write entry.
