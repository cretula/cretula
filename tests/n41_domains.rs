// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Hash domains that no Python reference recomputes, checked against
//! literals spelled here. Each expected digest was computed with Python's
//! `hashlib` from the same literal, so a missed rename, a lost trailing NUL,
//! or a length slip fails here even when the engine agrees with itself.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use std::collections::BTreeSet;

use cretula::Hash;
use cretula::hash::sha256::sha256;
use cretula::storage::{DigestHasher, ObjKind, ObjectHasher};

const PROBE: &[u8] = b"n41";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest(parts: &[&[u8]]) -> String {
    hex(&sha256(&parts.concat()))
}

#[test]
fn domain_constants_are_the_spelled_literals() {
    let table: [(&[u8], &[u8], &str); 9] = [
        (
            cretula::dump::DOMAIN_DUMP_PLAN,
            b"cretula/v1/dump-plan\0",
            "f40d937d7d0808da9a84b26096e0acd58720add2e48f82e4aeeb8a7b895ebfd8",
        ),
        (
            cretula::query::spec::DOMAIN_SPEC,
            b"cretula/v1/index-spec\0",
            "12e7b6fe8c96e87f352aae3cf27622d1096701fe2c3b8ca6d0fb8eaeb26077dd",
        ),
        (
            cretula::replay::DOMAIN_PENDING,
            b"cretula/v1/pending\0",
            "ee16a9b64d8b8969920d21658e5d7335abd7264b586b7837d85894b21b882392",
        ),
        (
            cretula::replay::DOMAIN_REPLAY_CONFIG,
            b"cretula/v1/replay-config\0",
            "a0277241a618c9b0d83ab38be1972be863dd715ac46b509e2f1c0d297eda99ec",
        ),
        (
            cretula::replay::DOMAIN_REPLAY_POLICY,
            b"cretula/v1/replay-policy\0",
            "6292070a2775f6a12f85f916ec7850783bd7372e69324ca4844774072d213463",
        ),
        (
            cretula::rules::POLICY_DOMAIN,
            b"cretula/v1/policy\0",
            "1b9b7b2aa7efec29503386672a445541a5a45e8f8548d2c0f6bf1874844ab40c",
        ),
        (
            cretula::hashing::DOMAIN_OBJECT,
            b"cretula/v1/object\0",
            "05b5ac506e661832d27799b76760d14b8a3689139594ec7760bd5869f9ef4707",
        ),
        (
            cretula::storage::DOMAIN_TXN,
            b"cretula/txn\0",
            "f18a977317970c1174468e6c6f7a6d8133449c8e87a87f58534aa938a2210cfa",
        ),
        (
            cretula::evidence::DOMAIN_SUSPEND_SIG,
            b"cretula/v1/suspend-sig\0",
            "b8c4cd0cb37c8e2590c712bc90fdbb014aeefe805ca7bdc26183c54279a25e7f",
        ),
    ];
    for (constant, literal, want) in table {
        let name = String::from_utf8_lossy(literal);
        assert_eq!(constant, literal, "{name}");
        assert_eq!(digest(&[literal, PROBE]), want, "{name}");
    }
}

/// The domains used inline, through the functions that use them.
#[test]
fn inline_domains_through_their_functions() {
    let held = cretula::index::maint::held_digest("v", &BTreeSet::<Hash>::new());
    assert_eq!(held.to_hex(), digest(&[b"cretula/v1/index-held\0", &1u64.to_le_bytes(), b"v"]));
    assert_eq!(held.to_hex(), "8b09aad464a4428667b2fe053395d7a784b2a976506c565351d85ae0e51dab56");

    let inner = DigestHasher::mask(PROBE);
    assert_eq!(hex(&inner), digest(&[b"cretula/ref/body\0", PROBE]));
    assert_eq!(hex(&inner), "d03b4f14158179f76c1c9742be4bb68a76eb270a2a0ed64e0017933486465b08");

    let full = DigestHasher.full(ObjKind(1), PROBE).expect("full");
    assert_eq!(full.to_hex(), digest(&[b"cretula/ref/obj\0", &[1], &inner]));
    assert_eq!(full.to_hex(), "4c6a2718fc04ae6b7b5414c18e39ec12138ee4eaa39ce818a4dfd6685c648785");
}
