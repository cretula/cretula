# Parser robustness

Safety checks for every byte format in [FORMAT_INVENTORY.md](FORMAT_INVENTORY.md). This note is not shipped. It records what the readers already rejected before this suite, what the suite now requires, and two length paths that once reserved a declared length and are now fixed.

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

A case must finish in under 60 seconds. No case is ignored.

Checksummed inputs must reject every one-bit flip: `vpk-1.0`, `vpk-1.1`, `vtb1`, `vps1`, a superblock slot, and a `.vidx` base. Other formats accept a flip that leaves a complete layout. That includes proof and slice hash bytes (layout only), member wrapping a still-decodable proof, text inside `vtx` or proof text, a VLZ literal, a recomputed frame that still parses, a record nonce, unused superblock padding, and an empty second log slot. Public `.vidx` open may succeed by rebuilding; `decode_vidx` must reject.

Safe length fields, each one rejected before a large allocation:

| Format | Field |
| --- | --- |
| proof-text | header version of 40 nines; `open` count of 40 nines |
| proof-bin | tables count replaced by the longest `u64` LEB128 |
| slice | tables count replaced by the longest `u64` LEB128 |
| slice | tables count of a third of the bytes left: at most 1024 items are reserved for any count before they are read |
| proof-bin | node count past 65, the most a path that verifies holds (root height at most 64) |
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
| vlz1 | `raw_len` = `u64::MAX` with `max_output` = 1 MiB, which is `OutputLimit`; the same header with `max_output` = `usize::MAX`, which is `Truncated` |

Random pack buffers stay under the 96-byte header, so they never reach a block decoder. VLZ bit flips use `max_output` equal to the sample's plaintext length.

## Fixed length paths

`tests/data/robust/vlz1-raw-len-max.bin` is the 12-byte header `VLZ1` followed by `raw_len` = `u64::MAX`. `vlz::decompress` used to reserve a declared length inside `max_output` before it noticed that the body was missing, so `decompress(header, usize::MAX)` asked for the whole address space. The first reservation is now the smaller of `raw_len` and 255 bytes per body byte, which no valid block exceeds. `vlz1_uncapped_declared_length` makes that call and expects `Truncated`; `tests/decode_reserve.rs` checks that a 4 GiB declared length over a two-byte body makes no allocation of 64 KiB or more.

A compressed pack string block passed its stored `raw_len` through as the VLZ cap. A block whose `raw_len` is above `BLOCK_RAW_MAX` (1 GiB, the same as `BODY_MAX`) is now refused with `Error::Limit` before it is decoded. `tests/decode_reserve.rs` builds a pack with compressed hot blocks (a profile option; the default write path is unchanged), sets one block's `raw_len` and VLZ header to `u32::MAX`, repairs the section CRC and pack hash, and expects `Error::Limit` without a large allocation. In a small pack the hot and cold totals below are reached first; the per-block cap stays as the last check in the block decoder.

The pack section readers (`PART`, `STRB`, `RECS`, `NAME`, the hash slots, `BNDL`, `LTR2`, `POOL`, `TRIE`, `GRP`, the proof index, and a proof record's field list) used to reserve a count read from the file before reading the items, so a 4-byte section declaring `u32::MAX` parts asked for 32 GiB. Each count is now compared with the bytes left in the section, at the smallest size one item can take, before anything is reserved; a count that cannot fit fails as a truncated section. `tests/decode_reserve.rs` sets the count of parts, tables, bundles, letters, pools, tries, trie nodes, and groups to a large value and to `u32::MAX` in a resealed pack and expects an error, no panic, and no allocation of 64 KiB or more. Counts already capped at 10 000 (record and proof field lists) are unchanged.

Every open decodes all compressed hot blocks and keeps the text, so a pack of about 1 MiB with four 64 MiB hot blocks held 256 MiB. The declared `raw_len` of the compressed hot blocks is now summed before any is decoded and must stay within `HOT_RAW_MAX` (1 GiB, the most text an uncompressed hot pack can hold) and `HOT_RAW_RATIO` (64) times the file length; otherwise the open returns `Error::Limit`. Packs built from mixed records measured 0.25 to 0.35 hot bytes per file byte; a pack of long single-byte runs measured 66 to 147 and is refused. `tests/decode_reserve.rs` builds the four-block pack by hand and expects the refusal with no allocation larger than the file.

Cold blocks are decoded later, by a call context or by proof work (full open, self-test, release binding), which keeps every block it decodes. Both now count the `raw_len` of the cold blocks they decode and stop with `Error::Limit` before a block that would take the total past `COLD_RAW_RATIO` (64) times the file length; `call_cx` sums its blocks before decoding any. There is no fixed cap, because cold text is meant to be loaded a part at a time. `tests/decode_reserve.rs` replaces a cold block with 64 MiB of one byte (about 260 KiB of file) and expects the refusal from `call_cx`, a full open, and the self-test, while mixed-text and catalog packs with every partition cold still verify and load.

Proof work also copies text out of the file: each record's table name, id, and body, each field name, and each string a value names, once per reference. A string reference is 13 bytes, so many references to one long string made a small file copy far more than it holds, past both block caps. Every proof pass (a full open, one self-test, one release binding, one record hash) now counts those bytes, cache hits included, and returns `Error::Limit` (`proof copies`) past `PROOF_COPY_RATIO` (256) times the file length. A pack whose 2000 rows share one 4 KiB text copies about 20 times its size and still verifies. The self-test shares one cache and one count across its queries, so repeated queries and rows in different cold partitions add up, and a cold block is decoded once. `parse_tables` now also checks that the rows of all tables together fit the section, so tables cannot share one run of row entries, and `bind_release` refuses a `REQM` over `REQM_MAX` (1 MiB) before decoding it. `verify_formal` returns a `Limit` from `bind_release` instead of recording a failed slice and decoding the pack again for the self-test.

The caps above bound memory, not time. Rows could all name one long id or one large body, the hash slots could be laid out as one long run, and a self-test could ask for that run a million times, so a 226 KB file nobody signed took 10.8 seconds and doubling it took about eight times as long. `parse_tables` now refuses a record id over `READ_ID_MAX` (1024 bytes) and a table name over `READ_TABLE_NAME_MAX` (255 bytes), and requires the ids of all rows together to fit their region and the bodies theirs (writers lay both out one after another). Table names must not repeat and are found by binary search, and a probe compares bytes. A full open's walk, one self-test, and one release binding each stop with `Error::Limit` (`pack work`) past `WORK_RATIO` (64) steps per byte of the file, a probe being one step plus the id bytes it compares. A row's proof entry is found from its table's first row number, kept at open, instead of by counting the rows of every table before it: that count was outside the work bound, and 200,000 empty tables (27 bytes each) ahead of the rows made a self-test of 200,000 lookups take 17.8 seconds for an 8.8 MB file. A name is at most `READ_NAME_MAX` (1024 bytes) and a lookup compares its bytes, so fields that all name one long name no longer make each `field()` take time that grows with the square of the file. Values are checked and converted in one pass instead of once per nesting level, and the values built from a record count toward `PROOF_COPY_RATIO`. `cretula-verify pack` opens a 1.0 file with the checksums only and decodes no formal section before the trust bundle vouches for the Release seal. `tests/decode_reserve.rs` refuses overlapping ids at open, stops a self-test of many misses over one crowded run at the work bound, counts the values of a million-null list toward the copy bound, times a self-test and a full open behind many empty tables against the same pack without them, and refuses a name over the bound at open.
