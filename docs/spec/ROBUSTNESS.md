# Parser robustness

Safety checks for every byte format in [FORMAT_INVENTORY.md](FORMAT_INVENTORY.md). This note is not shipped. It records what the readers already rejected before this suite, what the suite now requires, and two length paths that must not be executed.

A reader meets the contract when a bad input returns an error, finishes, and does not panic. `Ok(None)` from a superblock slot counts as rejected. A recomputed container that still parses may return `Ok` with `Verdict::Insufficient`. A damaged `.vidx` beside a valid `.vlog` may open by rebuilding the index; that is the specified recovery, and the byte decoder itself must still return an error.

## Coverage before this suite

"Yes" means that exact axis already existed: every prefix of one sample, 10 000 single-bit flips, a huge length field, unstructured random bytes, and `catch_unwind` around each call. No format had that whole matrix. The cells below are the closest existing checks (`tests/parser_corruption.rs`, `tests/proof_fuzz.rs`, `tests/*_props.rs`, and the format suites).

| Format | Every prefix | 10 000 one-bit flips | Huge length field | Random bytes |
| --- | --- | --- | --- | --- |
| proof-text | partial (binary prefixes, not every text byte) | partial (mutating fuzz, not this count) | no | partial |
| proof-bin | yes | partial | partial | yes |
| slice | yes | partial | partial | yes |
| member | no | no | no | no |
| recomputed | no | no | no | no |
| vpk-1.0 | partial | partial | partial | partial |
| vpk-1.1 | partial | partial | partial | partial |
| vtb1 | partial | partial | partial | partial |
| vps1 | no | no | no | no |
| seal | partial | partial | partial | partial |
| anchor | partial | partial | partial (file longer than the cap) | partial |
| claim | partial | no | no | no |
| batch | partial | no | no | no |
| maint-auth | no | no | no | no |
| grants | partial | no | no | no |
| guard-freeze | no | no | no | no |
| hold-leaf | no | no | no | no |
| vlog | no | no | no | no |
| vidx | no | no | no | no |
| vtx | partial (five cut points) | partial | partial (one oversized integer) | partial |
| vlz1 | partial | partial (mutating fuzz) | no safe capped probe | partial |

## What this suite requires

`tests/robust_parsers.rs` holds one case per public reader. `src/storage/robust_read.rs` holds the crate-private superblock and `.vidx` decoders. Each case uses `SplitMix64` with a fixed seed and `std::panic::catch_unwind`.

For every format the case checks:

- the unmutated minimal sample is accepted, so the case is not vacuous
- every proper prefix is rejected, except one `.vtx` prefix: the header line alone is a valid empty dump, so `parse_bytes` returns `Ok`. Every other cut of that file is rejected. The engine is unchanged.
- 10 000 single-bit flips do not panic, and at least one is rejected
- each safe huge length field below is rejected
- 64 deterministic random buffers of lengths 0 through 63, plus a few magic prefixes, are rejected

A case must finish in under 60 seconds. The ignored case is not part of that run.

Checksummed inputs must reject every one-bit flip: `vpk-1.0`, `vpk-1.1`, `vtb1`, `vps1`, a superblock slot, and a `.vidx` base. Other formats accept a flip that leaves a complete layout. That includes proof and slice hash bytes (layout only), member wrapping a still-decodable proof, text inside `vtx` or proof text, a VLZ literal, a recomputed frame that still parses, a record nonce, unused superblock padding, and an empty second log slot. Public `.vidx` open may succeed by rebuilding; `decode_vidx` must reject.

Safe length fields, each one rejected before a large allocation:

| Format | Field |
| --- | --- |
| proof-text | header version of 40 nines; `open` count of 40 nines |
| proof-bin | tables count replaced by the longest `u64` LEB128 |
| slice | tables count replaced by the longest `u64` LEB128 |
| member | length LEB128 of `u64::MAX` after the header |
| recomputed | slice length LEB128 of `u64::MAX` after the 55-byte prefix |
| vpk-1.0 | `section_count` = `u32::MAX`, header CRC and body hash repaired |
| vpk-1.1 | `body_len` = `u32::MAX`; `section_count` = `u32::MAX` with the header CRC repaired |
| vtb1 | `anchor_count` = `u32::MAX` with the CRC repaired |
| vps1 | `trust_len` one past the bundle cap; path count = `u32::MAX`; both with the CRC repaired |
| seal | 4097-byte buffer; a byte-string tag with a `u64::MAX` length |
| anchor | one byte past the statement cap; a byte-string tag with a `u64::MAX` length |
| claim, batch, grants, guard-freeze | record field count of `u64::MAX` on a four-byte key |
| maint-auth | one byte past the file cap; a map tag with a `u64::MAX` count |
| hold-leaf | target count of `u64::MAX` |
| vlog | `log_len` = `u64::MAX` in both slot copies, both CRCs repaired; public open rejects it. The slot decoder still returns the slot and does not allocate that length |
| vidx | `base_len` = `u64::MAX`; object count of `u64::MAX` with a repaired base CRC. Public open of a small damaged index must not panic |
| vtx | header version of 40 nines; a 40-digit integer |
| vlz1 | `raw_len` = `u64::MAX` with `max_output` = 1 MiB, which is `OutputLimit` |

Random pack buffers stay under the 96-byte header, so they never reach a block decoder. VLZ bit flips use `max_output` equal to the sample's plaintext length.

## Do not execute

`tests/data/robust/vlz1-raw-len-max.bin` is the 12-byte header `VLZ1` followed by `raw_len` = `u64::MAX`. `vlz::decompress` compares that length with `max_output` and, when the declared length is inside the cap, reserves it before it notices that the body is missing. `decompress(header, 1 << 20)` returns `OutputLimit` and is what the suite runs. `decompress(header, usize::MAX)` would reserve the declared length. The ignored test `vlz1_uncapped_declared_length` keeps the header and does not make that call. Do not pass `--ignored`.

The same reservation exists on a hot compressed pack block: the block decoder passes the stored `raw_len` through as the VLZ cap. The write path leaves hot blocks uncompressed, and this suite does not build a compressed block with a huge `raw_len`. That path is a review finding, not a fixture.
