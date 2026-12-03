# Independent Python Reference Implementation

This directory reimplements the Cretula engine formats and rules using only the Python standard library, providing an independent cross-check against the Rust engine. Python 3.9 or newer is required. Files that use union syntax in type annotations include `from __future__ import annotations` so annotations are not evaluated at runtime; `RecordPart` in `proof_ref.py` is a runtime alias written with `typing.Union` for Python 3.9 compatibility.

Run the full reference suite from this directory:

```text
python3 run_all.py
```

The runner discovers every `test_*.py` in this directory and its subdirectories, prints each file name, test count, and `OK` or `FAIL`, and exits with code 0 if all pass or 1 on any failure.

`test_vtx_ref.py` and `run_v11.py` read the three-way merge fixtures in `../../testdata/v11/` (`testdata/v11`).

## Reference Modules

| Reference | Scope | Rust Counterpart | Tests |
|---|---|---|---|
| `cretula_ref.py` | Values, canonical encoding (CE), hashing, record objects | `src/ce.rs`, `src/record.rs`, `src/hashing.rs` | `test_cretula_ref.py` |
| `prolly_ref.py` | Prolly trees, node hashing, `db_root` | `src/prolly.rs` | `test_prolly_ref.py` |
| `proof_ref.py` | Text and binary proof format | `src/proof.rs` | `test_proof_ref.py` |
| `versions_ref.py` | Commits, history indices, time travel, diff, retention | `src/commit.rs`, `src/history.rs`, `src/refs.rs` | `test_versions_ref.py` |
| `vtx_ref.py` | `.vtx` text dump parser and writer | `src/vtx.rs` | `test_vtx_ref.py` |
| `merge_ref.py` | Three-way record and dump merge | `src/merge.rs` | `test_merge_ref.py` |
| `text_ref.py` | Full-text normalization, tokenization, SimHash v1 | `src/text.rs`, `src/simhash.rs` | `test_text_ref.py` |
| `index_ref.py` | Roaring bitmaps, dictionary keys, columnar scan segments | `src/index/` | `test_index_ref.py` |
| `vlz_ref.py` | VLZ1 block compression | `src/vlz.rs` | `test_vlz_ref.py` (`vlz_vectors.json`) |
| `ed25519_ref.py` | Ed25519 signature verification (RFC 8032, verify-only) | `src/ed25519.rs` | `test_ed25519_ref.py` |
| `rsa_sshsig_ref.py` | RSA-4096 SSHSIG verification (verify-only) | `src/rsa.rs`, `src/sshsig.rs` | `test_rsa_sshsig_ref.py` |
| `evidence_ref.py` | Claims, seals, trust anchors | `src/evidence/` | `test_evidence_ref.py` |
| `e4_evidence_ref.py` | Evidence format golden vectors for `tests/e4_evidence.rs` and `tests/e4_chain.rs` | `src/evidence/` | `test_e4_evidence_ref.py` (compares `NAME=value` output against both Rust test files) |
| `e4t3_ref.py` | Claim status reason codes, gate stamps, grant signature layer, `PurgeHeld` step | `src/evidence/status.rs` | `test_e4t3_ref.py` (`e4t3_vectors.json`; `tests/e4_t3_vectors.rs` cross-checks against the engine) |
| `rules_ref.py` | Data quality level grading | `src/rules/` | `test_rules_ref.py` |
| `systables_ref.py` | System tables and session headers | `src/systables.rs` | `test_systables_ref.py` |
| `guard_ref.py` | Core guard detectors and confirmation checks (legacy `change_digest` domain) | `src/guard/` | `test_guard_ref.py` |
| `e8_ref.py` | Guard hashed structures: `change_digest`, reports, confirmations, freeze rows, materialization, nominal sessions | `src/guard/` | `test_e8_ref.py` (`e8_vectors.json`) |
| `e8_t2_ref.py` | Guard detectors A1–A15, control rows, freeze/suspend rules | `src/guard/` | `test_e8_t2_ref.py` (`e8_t2_vectors.json`) |
| `trash_ref.py` | Deletion markers, recycle bin, undelete, immediate purge | `src/trash.rs` | `test_trash_ref.py` |
| `check.py` | Cross-checks `index_ref.py` against `index_vectors.json` and the Rust index tests | `src/index/` | Manual run (not in `run_all.py`) |

## Vector Files

| File | Purpose | Regeneration |
|---|---|---|
| `index_vectors.json` | Fixed inputs and expected hex for portable Roaring bitmaps, dictionary keys, and column scan payloads | `python3 gen_index_vectors.py` |
| `evidence_vectors.json` | Regression lock for `evidence_ref.py` (not Rust golden vectors) | Computed by `vectors_payload()` in `test_evidence_ref.py` |
| `guard_vectors.json` | Fixed inputs and expected outputs for `guard_ref.py` | `python3 guard_ref.py > guard_vectors.json` |
| `e8_vectors.json` | Fixed inputs and hex digests for `change_digest`, reports, reason keys, item keys, and freeze rows | `python3 test_e8_ref.py --emit > e8_vectors.json` |
| `trash_vectors.json` | Expected store states and hashes for delete, undelete, and purge sequences | `python3 trash_ref.py` |
| `e4t3_vectors.json` | Integer-model claim-status cases, harness comparison reasons, coverage, and `check_batch` | Hand-maintained; checked by `test_e4t3_ref.py` and `tests/e4_t3_vectors.rs` |
| `versions_vectors.json` | Fixed commit, history, and retention scenarios locking `versions_ref.py` (not Rust golden vectors; see Known Differences) | `python3 versions_ref.py` |
| `rules_cases.json` | At least 300 seeded grading test cases | Written and verified by `python3 test_rules_ref.py` |
| `rsa_vectors.json` | Positive and negative RSA-4096 SSHSIG vectors | Documented in `RSA_VECTORS.md` (verify-only reference; cannot re-sign itself) |

`testdata/v11` holds 37 three-way merge `.vtx` cases. `python3 run_v11.py` runs all cases through `merge_ref` and checks symmetry when swapping ours/theirs. Those `.vtx` fixtures belong to the engine test suite and are not regenerated here.

## Known Differences

`evidence_ref.py` and `versions_ref.py` diverge from the Rust engine in specific legacy formulas; their vector files lock the Python reference against regressions rather than acting as Rust golden vectors:

- `evidence_ref.py`: `seal_id` uses the `seal` domain (Rust uses `seal-id`); `anchor_id` uses the `anchor` domain and an 8-field statement layout (Rust uses `anchor-id` and the extended layout with `automation_keys`, `release_floor`, and `withdrawn`); batch leaves use the `batch` domain plus `CE(value)` (Rust uses `batch-leaf` plus raw bytes) and omit actor and count from the batch root; grant, suspend, and freeze signing messages use per-kind domains plus CE maps (Rust uses `grant-sig` / `suspend-sig` with the 32-byte id, and `freeze-sig` with `CE(List[reason, epoch])`). Rust golden values for evidence formats are recomputed by `e4_evidence_ref.py`.
- `versions_ref.py`: synthetic `_sessions` records carry a single field with nonce `SHA256(session-nonce || sid)[:16]`, whereas Rust `src/session.rs` derives per-field nonces as `SHA256(session-nonce || id || field_index)[:16]`. The `report-nonce` domain for synthetic `_reports` exists only in Python. Hashes derived from those synthetic records in `versions_vectors.json` therefore differ from Rust.

`merge_ref.py` implements line-level diff3 (`_merge_text`) for multiline strings, flagging `TextBothChanged` only when both sides modify the same line. Rust `src/merge.rs` intentionally defers line-level merging and treats any divergent modification of a string field by both sides as `TextBothChanged`.

`index_ref.py` enforces strict index framing:

- Empty facet names are rejected on encoding (`Invalid` / `facet name`), and the legacy hex `74000000000000010076` decodes as `Corrupt` / `dict key`.
- Columnar scan payloads use the `SCN1` frame (`SCN1`, row count `u32`, width `u8`, optional `i64` min when width != 0, presence bitmap, and deltas; all-absent columns use width 0 with no min or deltas). An empty 0-row segment is encoded as a 16-byte `SEG1` frame.
- All-dead in-range row ids yield an empty live set (only row ids `>= row_count` are `dead row`); strings over 512 bytes remain in the dictionary and are included in `prefix` unions with `overflow_scan = True`; out-of-range `select` returns `None`.

Parts of the binary proof layout in `proof_ref.py` match `tests/e2d_proof.rs` and are annotated in module comments. Index text frames always use uncompressed flag `0` (VLZ compression is not applied to index text frames).
