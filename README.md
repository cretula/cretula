<p align="center">
  <a href="https://github.com/cretula/cretula"><img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/banner.svg" alt="cretula: storage you can prove" width="100%"></a>
</p>

<p align="center">
  <a href="https://crates.io/crates/cretula"><img src="https://img.shields.io/crates/v/cretula?style=flat-square&label=crates.io&color=e9825a" alt="crates.io"></a>
  <a href="https://docs.rs/cretula"><img src="https://img.shields.io/docsrs/cretula?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/cretula/cretula/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cretula/cretula/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-7aa2f7?style=flat-square" alt="Rust 1.97 or newer">
  <img src="https://img.shields.io/badge/dependencies-0-4fd1c5?style=flat-square" alt="0 dependencies">
  <img src="https://img.shields.io/badge/unsafe-forbidden_by_default-7ee2a8?style=flat-square" alt="unsafe forbidden by default">
  <a href="https://github.com/cretula/cretula/blob/main/LICENSING.md"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-b79cf5?style=flat-square" alt="License: AGPL-3.0-only"></a>
</p>

<p align="center">
  <b>English</b> · <a href="https://github.com/cretula/cretula/blob/main/README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <a href="https://github.com/cretula/cretula#quick-start">Quick start</a> ·
  <a href="https://github.com/cretula/cretula#how-it-works">How it works</a> ·
  <a href="https://github.com/cretula/cretula#cargo-features">Cargo features</a> ·
  <a href="https://github.com/cretula/cretula#what-it-costs">What it costs</a> ·
  <a href="https://github.com/cretula/cretula#testing">Testing</a> ·
  <a href="https://github.com/cretula/cretula#where-it-fits">Where it fits</a> ·
  <a href="https://github.com/cretula/cretula#license">License</a>
</p>

# cretula

A storage engine written in Rust using only the standard library. It implements a content-addressed local store, canonical encoding, Prolly trees and standalone inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded write workflows, Git history replay and rebuild, and read-only frozen packs. Checksums, hashes, and byte codecs are implemented in this crate; there are no third-party dependencies.

Every record, table, and version hashes into one root. Hand someone that root and a proof of a few kilobytes, and they can check a record without your database, without Git, and without a network.

> A *cretula* (Latin) is a sealing: a lump of clay pressed over a cord or a lid and stamped. While the clay is whole, nobody has opened what it closes.

## Why

| Prove it offline | Same data, same root | One verdict, three paths |
| :-- | :-- | :-- |
| Checking a proof is a pure function of the proof bytes and a root you trust. No store, no Git, no network. | A table is a Prolly tree. Its shape depends only on the records it holds, never on the order they were written in. | A local write, a CI check, and a replay of Git history judge every step with the same rules on the same view. |
| **Erase without breaking history** | **A build that cannot write** | **Standard library only** |
| Every field commits to its value under its own nonce. A purged value leaves the commitment: the record hash and every root above it stay the same. | The `agent` build previews and judges but has no write entry. The compiler removes it, and a separate crate checks that from outside. | SHA-256, SHA-512, CRC-32C, Ed25519 and RSA verification, compression, and every byte codec are in this crate. The default build forbids `unsafe`. |

## Status

Version 0.2.0, under development. Until 1.0 the byte formats and the public API may change between releases. Do not rely on it for data you cannot regenerate.

The crate also ships one small binary, `cretula-verify`, an offline checker for a single member file, proof, slice, or recompute container. It does not open a database, run Git, or use the network. `cretula-verify pack` can check a formal data pack offline; the trust material and the minimum anchor have to be obtained separately.

## Quick start

```toml
[dependencies]
cretula = "0.2"
```

Build a table, take its root, prove one record, and check the proof with nothing but the root:

```rust
use std::collections::HashMap;

use cretula::ce::Value;
use cretula::commit::DbRoot;
use cretula::prolly::{self, MemNodes};
use cretula::proof::{self, AnchorSpec, RecordSource, RecordVersion, Reveal, Tree};
use cretula::record::{self, Record};
use cretula::{Error, Hash, Result};

struct Records(HashMap<Hash, Record>);

impl RecordSource for Records {
    fn record(&self, h: &Hash) -> Result<RecordVersion> {
        self.0.get(h).cloned().map(RecordVersion::Full).ok_or(Error::NotFound)
    }
}

fn main() -> Result<()> {
    // 1. Three records. Every field commits to its value under its own nonce.
    let mut records = Records(HashMap::new());
    let mut entries = Vec::new();
    for (id, title, year) in [("b1", "Dune", 1965), ("b2", "Solaris", 1961), ("b3", "Ubik", 1969)] {
        let fields = vec![
            ("title".to_owned(), Value::Str(title.to_owned())),
            ("year".to_owned(), Value::Int(year)),
        ];
        let rec = Record::from_values("books", id, fields, None, &mut record::os_nonce)?;
        let hash = rec.hash()?;
        entries.push((id.as_bytes().to_vec(), hash));
        records.0.insert(hash, rec);
    }

    // 2. One Prolly tree per table, one root for the whole database.
    let tree = prolly::build(&entries)?;
    let mut nodes = MemNodes::new();
    nodes.insert(&tree);
    let db = DbRoot::new(&[("books", tree.root)])?;
    let root = db.hash()?;

    // 3. Prove that `books/b2` is in that database, opening only `title`.
    let reveal = Reveal::Paths(vec!["title".to_owned()]);
    let proof = proof::prove(&nodes, &records, &db, &AnchorSpec::Db, "books", "b2", &reveal)?;
    let text = proof.to_text()?;

    // 4. Whoever holds `root` checks the text. No store, no Git, no network.
    let seen = proof::verify_proof_text(&text, &root)?;
    seen.check(Tree::Db, "books", "b2", None)?;
    assert_eq!(seen.value("title"), Some(Value::Str("Solaris".to_owned())));
    assert_eq!(seen.value("year"), None); // `year` stays sealed

    // A proof checked against any other root is refused.
    assert!(proof::verify_proof_text(&text, &Hash([7; 32])).is_err());

    println!("root {root}");
    print!("{text}");
    Ok(())
}
```

It prints a root and a proof that fits in a chat message (223 bytes in binary form). The root differs on every run, because the nonces are random:

```text
root 73f5ede109cd265b6646254b889c153010099239fb3a8c8ea47293afde68ce02
cretula-proof 1
root db v1:73f5ede109cd265b6646254b889c153010099239fb3a8c8ea47293afde68ce02
tree db
table books
id b2
open 1 title
begin
AQFz9e3hCc0mW2ZGJUuInBUwEAmSOfs6jI6kcpOv3mjOAgAFYm9va3MCYjIAAWsA
AAJiMctT116dQAxZmPXrQRgSfcDxzMt+JnrbyfUkxc1hgBXNAQEyC4fU/IEvAj3W
43I5ZxJmecCrI3iuZtggTYuSuTZ6a0YBATPPGTUyeFb3bhruwe096H4UVN2CMw29
oYJ9gIsNylNwxgICAQAFdGl0bGVlGNV8oM0wIzTVpzi5PZKjCQUHU29sYXJpcwHW
1gCG492SgmihLdrM/gXYo3J2wSEsJFbnylcMZRvEGw==
end
```

This example reads nonces from the operating system's random source, so it runs on Unix. The API reference is on [docs.rs](https://docs.rs/cretula).

`cretula-verify` does the checking side from a terminal:

```
cargo install cretula
cretula-verify
```

Run without arguments, it prints its usage. It exits `0` when the math and the trust both pass, `2` when the math or the framing fails, `3` when the math passes and the trust does not, `4` for a usage error, and `5` when a version or an algorithm is not supported. `member`, `proof`, and `slice` check no signature: their trust line (`trust claim-consistent`, `signature unchecked`) only says that the flags you gave agree with the rebuilt root. Only `pack` and `file` check signatures.

## How it works

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/architecture.svg" alt="The layers of cretula, from entry points down to primitives" width="100%">
</p>

One crate holds every layer, from the hash functions up to the gate that decides whether a write lands. The byte formats are specified in the module documentation of the code that reads and writes them.

### From one field to a signed root

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/proof.svg" alt="A field hashes into a record, a table, a database root, a state, and a signed seal" width="100%">
</p>

- **Records.** A record is a table name, an id, and ordered fields. Every top-level field has its own 16-byte nonce from the operating system, and the record commits to each value through that nonce.
- **Masked form.** A record whose values were purged keeps only field names and value commitments. It hashes to the same record hash, so the trees and roots above it do not change.
- **Prolly trees.** One history-independent Merkle tree per table. Two machines that hold the same records compute the same root, whatever order the writes came in.
- **Proofs and slices.** An inclusion proof shows that a root holds one record, and opens only the fields you choose. A slice is the whole tree with parts cut out; its verifier also checks that nothing inside the kept ranges is missing.
- **Seals.** A state hash covers the database root and the roots of the grade levels. A seal signs it. Signatures are OpenSSH `SSHSIG`: Ed25519, or RSA-4096 for keys on hardware tokens. The crate verifies signatures and has no signing code.

### One verdict, three paths

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/write-path.svg" alt="Local writes, CI candidates, and Git replay are judged on the same view, then checked in a fixed order inside the writer lock" width="100%">
</p>

A write is a step, and a step is judged before it lands. Detectors A1 to A15 look at what the step changes: how much, in which groups, by whom, and against which baseline. A step whose verdict calls for confirmation lands only when signed confirmations cover it. The same judgement runs in three places: when a write is applied locally, when CI checks a candidate, and when a Git history is replayed from its root. All three read the rules as they stood before the step.

Inside the writer lock the gate checks everything again, in a fixed order, and the commit is the last item. A step that fails any check writes nothing.

### Where the commit point is

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/commit.svg" alt="The six steps of a commit; the second sync is the commit point" width="100%">
</p>

The persistent backend is an append-only log with two superblock slots. Committed bytes are never written again. A commit appends its frames in one write, syncs, writes one slot, and syncs again; that second sync is the commit point. After power loss, the newest slot that passes every check wins, so the store opens in the previous state or the new one, on storage that keeps the platform facts listed in [Security facts](https://github.com/cretula/cretula/blob/main/docs/security/FACTS.md). The index file beside the log is a cache: delete it and the log replays to the same contents.

### Queries

A query reads one table. It runs on the index when the index covers the snapshot and falls back to a scan when it does not; the answer is the same either way.

```text
count lang = "zh-TW" and level >= 2 group by region
title = Sol* and year between 1960 and 1970 order id limit 20
text ~ "clay seal" as of time 2026-11-30T00:00:00Z
```

Predicates cover equality, prefixes, `in`, ranges, full-text terms, and validity dates, with `count`, `group by` on up to four fields, and `as of` a commit, a time, a tag, a seal, or a Git revision. There are no joins and no subqueries. A list returns 50 rows by default and 10,000 at most.

## Cargo features

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/features.svg" alt="How the Cargo features include each other, and which combinations are compile errors" width="100%">
</p>

Default features are `frozen`, `build`, `store`, and `admin`.

| Feature | Role |
| --- | --- |
| `frozen` | Read and verify frozen packs. On by default. |
| `build` | Build frozen packs from dumps or snapshots. Depends on `frozen`. Does not depend on `store`. |
| `store` | Storage interface, backends, and store writes. Depends on `frozen` and `build`. |
| `admin` | The gate write entry. Depends on `store`. Leave it off for a preview-only build. |
| `agent` | Preview-only build: `store` without `admin`. A compile error together with `admin`, `raw`, `install`, or `fault-injection`. |
| `raw` | Low-level store access for tests, fixtures, and tools. A compile error together with `agent`. |
| `install` | Pack installer: the engine keeps the state directory and takes pack and trust bytes only. Depends on `build`. A compile error together with `agent`. Separate from `admin`. |
| `accel` | Hardware SHA-256 on aarch64, detected at run time, with the portable code as fallback. Off by default. The default build contains no `unsafe` code. |
| `fault-injection` | Test-only faults. Depends on `raw`. Do not enable it in a release build. |

A program that should read, preview, and judge, but never write, depends on the `agent` build:

```toml
[dependencies]
cretula = { version = "0.2", default-features = false, features = ["agent"] }
```

## Build

The toolchain is pinned in [`rust-toolchain.toml`](https://github.com/cretula/cretula/blob/main/rust-toolchain.toml). The minimum supported Rust version is 1.97 (edition 2024); older compilers are not tested.

Writing a store needs the operating system's random source, which the engine reads on Unix (Linux, macOS, Android). On Windows the crate builds, but writing a store returns an error, and continuous integration only builds the tests there.

```
cargo build --release
```

| Platform | Reading, proofs, packs | Writing a store | Continuous integration |
| --- | --- | --- | --- |
| Linux | Yes | Yes | Tests and Clippy, six feature sets |
| macOS | Yes | Yes | Tests and Clippy, one feature set (`--features raw`, Intel runner) |
| Windows | Builds | No: returns an error | Tests are built, not run |

The parts that read a Git repository (history replay, rebuild, and snapshots of a revision) call the `git` program and need it on the search path.

## What it costs

<p align="center">
  <img src="https://raw.githubusercontent.com/cretula/cretula/main/docs/assets/performance.svg" alt="Timings and hash throughput measured on an Apple M4" width="100%">
</p>

One run on an Apple M4 (macOS, Rust 1.97, `--release`). The proof timings include decoding the proof; proofs in the 100,000-record table are about 6.7 KB at the median. Your numbers will differ. To measure them:

```
cargo test --release --features raw --test e2d_bench -- --ignored --nocapture
cargo run --release --example bench_e0
cargo run --release --features accel --example bench_e0
```

The hash functions are written for this crate and are slower than the tuned assembly in dedicated cryptography libraries. `accel` uses the SHA-256 instructions of aarch64 processors and is the only place the crate uses `unsafe`. The continuous integration runners are all x86-64, so that path is not run there; it is tested on an aarch64 Mac outside continuous integration (`--features raw,accel`).

## Testing

| In the repository | Size at 0.1.0 |
| --- | --- |
| Source | 127 Rust files, about 118,000 lines |
| Tests | 191 Rust files, about 132,000 lines, more than 2,300 test functions |
| Independent reference | 62 Python files, about 35,000 lines, standard library only |
| Scenario files | 43 guard incident scenarios, 37 three-way merge cases |
| Third-party dependencies | 0 |

```
cargo test --release
cargo test --release --features raw
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --all-targets --features raw -- -D warnings
```

A plain `cargo test --release` skips targets that require `raw`; `cargo test --release --features raw` runs them. Continuous integration also builds `--no-default-features --features raw`, `--features raw,install`, `--features raw,accel`, and `--features raw,accel,fault-injection` on Linux and Windows.

Some tests need Git on the search path. Set `CRETULA_SKIP_GIT_TESTS=1` to skip them.

`agent_check/` is a separate crate whose doc tests check, from outside, what each feature build can and cannot reach:

```
cd agent_check
cargo test --release --doc
```

`tests/ref_py/` holds independent Python reference implementations that recompute the golden vectors the Rust tests compare against (Python 3, standard library only). From that directory: `python3 run_all.py`.

The crash tests stop the log backend at every event boundary of a commit, try the possible fates of the writes that were not yet synced, and reopen it. The store must show the last acknowledged state or the next one, never anything else. In the storage module Clippy denies `unwrap`, `expect`, `panic`, and unchecked indexing.

## Where it fits

cretula is a library for one writer on one machine. It is not an encrypted database, and it is not a general-purpose database.

- **A signed data pack, checked offline.** Curated data can be shipped to a device, or handed to someone who should not have to trust the sender. The pack is signed, the device can check it offline, and the pack is read-only there. The history keeps every version, and a record can be proved against a signed root. `cretula-verify pack` does that offline check. The trust material and the minimum anchor are obtained apart from the pack. When they come from the same place as the pack, a pass only says the pack matches what that place claims.
- **A build for AI agents that has no write entry.** A program built on the `agent` feature can preview and judge a change. It has no write entry: the compiler removes that entry, and a separate crate checks the result from outside. This is a property of that build. It does not stop a process that can write the store files directly; file permissions do that.
- **An audit record that can be erased.** Each field commits to its value under its own nonce. After the value is purged, the commitment stays, so the record hash and every root above it stay the same. The table name, the record id, and the field names are not purged, so none of them should hold personal data. A purge matches whole values only: a value inside a longer string, or stored in another encoding, is not found. In the store file the old bytes are gone only after the purge's whole-file rewrite finishes, and that rewrite does not wipe old disk blocks. Backups, Git history, and other copies are the user's responsibility. Whether what remains counts as anonymized is a legal judgment. This library does not make that judgment.

What cretula does not have today: more than one writer, replication, a network protocol, joins, store writes on Windows, a stable format, and a third-party audit.

## Security

The cryptographic code is implemented in this crate and has not had a third-party security audit.

Signature code is verify-only: there is no signing function and no secret key in the engine. Ed25519 uses the cofactorless equation, which is the stricter of the two in RFC 8032, and rejects small-order points. RSA accepts one shape only (a 4096-bit modulus, exponent 65537, SHA-512, PKCS #1 v1.5) and compares the whole encoded block instead of parsing it. Neither is constant-time, and every input to them is public.

The data files are not encrypted. Use disk encryption on the disk that holds them: [Disk encryption](https://github.com/cretula/cretula/blob/main/docs/security/DISK_ENCRYPTION.md).

On Unix, a new file is created as mode 0600, and the umask can only remove bits. Opening a store for writing tightens the existing log, the index, and the files an interrupted rewrite left beside them: the group and other permission bits are cleared, so mode 0644 becomes 0600. The open is refused if one of them is a symbolic link or anything else that is not a regular file, or if its mode cannot be changed (for example, the file belongs to another account). A read-only open does not change modes.

To report a vulnerability, see [SECURITY.md](https://github.com/cretula/cretula/blob/main/SECURITY.md). The other notes under `docs/security/` are [Cryptographic inventory](https://github.com/cretula/cretula/blob/main/docs/security/CRYPTO.md), [machine-readable inventory](https://github.com/cretula/cretula/blob/main/docs/security/crypto_assets.txt), [Key management](https://github.com/cretula/cretula/blob/main/docs/security/KEY_MANAGEMENT.md), [Public claims checklist](https://github.com/cretula/cretula/blob/main/docs/security/CLAIMS_CHECKLIST.md), [Software bill of materials](https://github.com/cretula/cretula/blob/main/docs/security/sbom.md), [SBOM schema validation](https://github.com/cretula/cretula/blob/main/docs/security/SBOM_VALIDATION.md), [Security facts](https://github.com/cretula/cretula/blob/main/docs/security/FACTS.md), [Threat model](https://github.com/cretula/cretula/blob/main/docs/security/THREAT_MODEL.md), and [Security and compliance status](https://github.com/cretula/cretula/blob/main/docs/security/STATUS.md).

## Verifying releases

From 0.2.0, a release is signed before it is published. The signature covers a list of what GitHub Actions built from the release commit: the `.crate`, the software bill of materials, and the hash of every file inside the crate. How to check that list is in [VERIFYING.md](https://github.com/cretula/cretula/blob/main/VERIFYING.md).

The first check is trust on first use. You are trusting that the keys you obtained then were the right ones. After that, rely on key continuity: keep the `allowed_signers` file from a release you already checked, and use that file to check the next release. A release that changes `allowed_signers` also has to carry a signature over the new file, made by a key from the previous file. Take a fingerprint from a release you already trust, or from a channel outside this repository and its GitHub account, not from the release you are checking. This project does not publish such a channel today.

Release public key fingerprints (either key signs a release; both are listed in `release-signatures/allowed_signers`):

- `cretula-release-1`: `SHA256:yR6CNGEIRNzIMdHXSEC4jJ9GEB/niHusXeTvERqdbrY` (RSA 4096)
- `cretula-release-2`: `SHA256:xsMrCHfjb0qxJbTH1AMgiYYa99i1DUMusyKCy6uwDx8` (RSA 4096)

## License

cretula is dual-licensed:

- **Open source**: [GNU Affero General Public License v3.0 only](https://github.com/cretula/cretula/blob/main/LICENSE) (AGPL-3.0-only).
- **Commercial**: a separate license from the copyright holder (h4lo-void). You need one if you compile cretula into a closed-source application or device that you give to customers or anyone else outside your organization, or use it in a closed-source backend of a service that people outside your organization use over a network.

The AGPL already allows evaluating cretula and using it inside a single organization, as long as no copy leaves the organization and nobody outside it uses it over a network; that needs no commercial license. For a commercial license, write to <licensing@gleesying.com>. See [LICENSING.md](https://github.com/cretula/cretula/blob/main/LICENSING.md) for the details and a table of common cases.

The official locations of this project are <https://github.com/cretula/cretula> and <https://crates.io/crates/cretula>.

## Contributing

For now cretula accepts bug reports and discussion only, not code pull requests. See [CONTRIBUTING.md](https://github.com/cretula/cretula/blob/main/CONTRIBUTING.md).
