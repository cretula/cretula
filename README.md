# cretula

A storage engine written in Rust using only the standard library. It implements a content-addressed local store, canonical encoding, Prolly trees and standalone inclusion proofs, full-text and SimHash indexing, rule-based grading, guarded write workflows, Git history replay and rebuild, and read-only frozen packs. Checksums, hashes, and byte codecs are implemented in this crate; there are no third-party dependencies.

Also in [README.zh-TW.md](https://github.com/cretula/cretula/blob/main/README.zh-TW.md) (繁體中文).

## Status

Version 0.1.0, under development. Until 1.0 the byte formats and the public API may change between releases. Do not rely on it for data you cannot regenerate.

The crate also ships one small binary, `cretula-verify`, an offline checker for a single member file, proof, slice, or recompute container. It does not open a database, run Git, or use the network. Verifying a whole frozen pack (`cretula-verify pack`) is not available yet.

## Build

The toolchain is pinned in [`rust-toolchain.toml`](https://github.com/cretula/cretula/blob/main/rust-toolchain.toml). The minimum supported Rust version is 1.97 (edition 2024); older compilers are not tested.

Writing a store needs the operating system's random source, which the engine reads on Unix (Linux, macOS, Android). On Windows the crate builds, but writing a store returns an error, and continuous integration only builds the tests there.

```
cargo build --release
```

Default features are `frozen`, `build`, `store`, and `admin`.

## Features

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

## Tests

```
cargo test --release
cargo test --release --features raw
cargo clippy --release --all-targets -- -D warnings
cargo clippy --release --all-targets --features raw -- -D warnings
```

A plain `cargo test --release` skips targets that require `raw`; `cargo test --release --features raw` runs them. Continuous integration also builds `--no-default-features --features raw`, `--features raw,install`, `--features raw,accel`, and `--features raw,accel,fault-injection` on Linux, macOS, and Windows.

Some tests need Git on the search path. Set `CRETULA_SKIP_GIT_TESTS=1` to skip them.

`agent_check/` is a separate crate whose doc tests check, from outside, what each feature build can and cannot reach:

```
cd agent_check
cargo test --release --doc
```

`tests/ref_py/` holds independent Python reference implementations that recompute the golden vectors the Rust tests compare against (Python 3, standard library only). From that directory: `python3 run_all.py`.

## Security

The cryptographic code is implemented in this crate and has not had a third-party security audit.

To report a vulnerability, see [SECURITY.md](https://github.com/cretula/cretula/blob/main/SECURITY.md).

## License

cretula is dual-licensed:

- **Open source**: [GNU Affero General Public License v3.0 only](https://github.com/cretula/cretula/blob/main/LICENSE) (AGPL-3.0-only).
- **Commercial**: a separate license from the copyright holder (h4lo-void). You need one if you compile cretula into a closed-source application or device that you give to customers or anyone else outside your organization, or use it in a closed-source backend of a service that people outside your organization use over a network.

The AGPL already allows evaluating cretula and using it inside a single organization, as long as no copy leaves the organization and nobody outside it uses it over a network; that needs no commercial license. For a commercial license, write to <licensing@gleesying.com>. See [LICENSING.md](https://github.com/cretula/cretula/blob/main/LICENSING.md) for the details and a table of common cases.

The official locations of this project are <https://github.com/cretula/cretula> and <https://crates.io/crates/cretula>.

## Contributing

For now cretula accepts bug reports and discussion only, not code pull requests. See [CONTRIBUTING.md](https://github.com/cretula/cretula/blob/main/CONTRIBUTING.md).
