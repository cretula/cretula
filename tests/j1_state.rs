// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Replay state (`0x04`, six roots), the five `gate` key
//! spaces and their blobs, refusal of non-canonical bytes,
//! diagnosis of legacy states (bare, behind a pointer, behind a
//! checkpoint), and the walk, copy, and rewrite closure of the gate tree.

#![cfg(feature = "store")]

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::path::Path;

use cretula::Hash;
use cretula::error::{Error, Result};
use cretula::evidence::{AnchorStatement, PublicKey};
use cretula::hashing::{self, write_nodes};
use cretula::history;
use cretula::j1_state::{
    self, AnchorLeaf, Carry, GateKey, GateLeaf, GrantUsage, J1State, Located, ObjectCode, Stamp, WindowEvent,
};
use cretula::prolly;
use cretula::record::Record;
use cretula::replay::{self, LocalRoots};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::MemVfs;
use cretula::storage::{
    Backend, ReadStore, BackendRead, BackendTxn, Durability, LocalChange, ObjKind, ObjectWalker, Repr, RewritePlan,
    RewritePurpose, SpaceBudget, StoreIdentity, WriteClass, reachable,
};
use cretula::varint;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn leb(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode_u64(n as u64, &mut out);
    out
}

fn corrupt<T: Debug>(r: Result<T>) -> bool {
    matches!(r, Err(Error::Corrupt { .. }))
}

fn invalid<T: Debug>(r: Result<T>) -> bool {
    matches!(r, Err(Error::Invalid { .. }))
}

fn rebuild<T: Debug>(r: Result<T>) -> bool {
    match r {
        Err(e) => j1_state::is_rebuild_from_git(&e),
        Ok(_) => false,
    }
}

fn statement(seq: u64, prev: Option<Hash>, owner: u8) -> AnchorStatement {
    AnchorStatement {
        seq,
        prev,
        owner_keys: vec![PublicKey::Ed25519([owner; 32])],
        maintainer_keys: Vec::new(),
        release_keys: Vec::new(),
        automation_keys: Vec::new(),
        revoked: Vec::new(),
        release_floor: 0,
        withdrawn: Vec::new(),
        sigs: Vec::new(),
    }
}

fn chain(n: u64) -> Vec<AnchorStatement> {
    let mut out: Vec<AnchorStatement> = Vec::new();
    for i in 0..n {
        let prev = out.last().map(|s| s.id().expect("id"));
        out.push(statement(i, prev, 0x10 + u8::try_from(i).expect("small")));
    }
    out
}

fn state(gate: Hash) -> J1State {
    J1State {
        id_len: 20,
        cursor: vec![0xC1; 20],
        commit: h(0xC2),
        rule_version: j1_state::RULE_VERSION,
        config: h(0xC3),
        files: h(0xD1),
        paths: h(0xD2),
        open: h(0xD3),
        closed: h(0xD4),
        purged: h(0xD5),
        gate,
    }
}

/// `0x01 | id_len | cursor | commit | LEB rule | config | five roots`, as
/// the store wrote it in the legacy five-root format (rule version 2).
fn legacy_bytes(roots: [Hash; 5]) -> Vec<u8> {
    let mut b = vec![0x01, 20];
    b.extend([0xC1; 20]);
    b.extend([0xC2; 32]);
    b.push(0x02);
    b.extend([0xC3; 32]);
    for r in roots {
        b.extend(r.0);
    }
    b
}

// ---------------------------------------------------------------- byte vectors

#[test]
fn state_object_has_six_roots_in_order() {
    let st = state(h(0xD6));
    let mut want = vec![0x04, 20];
    want.extend([0xC1; 20]);
    want.extend([0xC2; 32]);
    want.push(0x02);
    want.extend([0xC3; 32]);
    for b in 0xD1..=0xD6 {
        want.extend([b; 32]);
    }
    assert_eq!(want.len(), 2 + 20 + 32 + 1 + 32 + 6 * 32);
    assert_eq!(st.encode().expect("encode"), want);
    assert_eq!(J1State::decode(&want).expect("decode"), st);
    assert_eq!(st.roots(), [h(0xD1), h(0xD2), h(0xD3), h(0xD4), h(0xD5), h(0xD6)]);
    assert_eq!(st.id().expect("id"), hashing::object_hash(ObjKind::PENDING.0, &want));
    assert_eq!(j1_state::STATE_FORMAT, 0x04);
    assert_eq!(j1_state::RULE_VERSION, 2);

    let mut wide = st.clone();
    wide.id_len = 32;
    wide.cursor = vec![0xC7; 32];
    wide.rule_version = 300;
    let b = wide.encode().expect("encode");
    assert_eq!(&b[..2], &[0x04, 32]);
    assert_eq!(&b[2 + 32 + 32..2 + 32 + 32 + 2], &[0xAC, 0x02]);
    assert_eq!(b.len(), 2 + 32 + 32 + 2 + 32 + 6 * 32);
    assert_eq!(J1State::decode(&b).expect("decode"), wide);
}

#[test]
fn five_key_spaces_have_their_bytes() {
    let cases: Vec<(GateKey, Vec<u8>)> = vec![
        (GateKey::Anchor, vec![0x01]),
        (
            GateKey::Control {
                table: "_guard".into(),
                id: "limits".into(),
            },
            [&[0x02][..], b"_guard", &[0], b"limits"].concat(),
        ),
        (
            GateKey::Stamp {
                object: ObjectCode::Claim,
                id: h(0xAB),
            },
            [&[0x03, 0x01][..], &[0xAB; 32]].concat(),
        ),
        (GateKey::Grant { grant_id: h(0xCD) }, [&[0x04][..], &[0xCD; 32]].concat()),
        (
            GateKey::Window {
                event_ms: 0x0102_0304_0506_0708,
                actor: "owner".into(),
                change: h(0xEE),
            },
            [&[0x05, 1, 2, 3, 4, 5, 6, 7, 8][..], b"owner", &[0], &[0xEE; 32]].concat(),
        ),
    ];
    for (i, (key, bytes)) in cases.iter().enumerate() {
        assert_eq!(&key.encode().expect("encode"), bytes, "key {i}");
        assert_eq!(&GateKey::decode(bytes).expect("decode"), key, "key {i}");
        assert_eq!(key.space(), u8::try_from(i + 1).expect("small"));
    }
    let codes: Vec<u8> = ObjectCode::ALL.iter().map(|c| c.code()).collect();
    assert_eq!(codes, vec![1, 2, 3, 4, 5]);
    // Window keys sort by time first: 255 ms before 256 ms whatever the actor.
    let w = |ms, actor: &str| {
        GateKey::Window {
            event_ms: ms,
            actor: actor.into(),
            change: h(1),
        }
        .encode()
        .expect("encode")
    };
    assert!(w(255, "zz") < w(256, "aa"));
}

#[test]
fn gate_blobs_have_their_bytes() {
    let ms: i64 = 1_700_000_000_000;
    let counted = Stamp {
        verdict: true,
        event_ms: ms,
        reason: String::new(),
        carry: None,
    };
    let want = [&[0x05, 0x01, 0x01][..], &ms.to_be_bytes(), &[0x00, 0x00]].concat();
    assert_eq!(counted.encode().expect("encode"), want);
    assert_eq!(Stamp::decode(&want).expect("decode"), counted);
    assert!(counted.counts());

    let carried = Stamp {
        verdict: false,
        event_ms: ms,
        reason: "bad-signature".into(),
        carry: Some(Carry {
            seal_id: h(0x5E),
            carry_ms: ms + 1,
        }),
    };
    let want = [
        &[0x05, 0x01, 0x00][..],
        &ms.to_be_bytes(),
        &[13],
        b"bad-signature",
        &[0x01],
        &[0x5E; 32],
        &(ms + 1).to_be_bytes(),
    ]
    .concat();
    assert_eq!(carried.encode().expect("encode"), want);
    assert_eq!(Stamp::decode(&want).expect("decode"), carried);
    assert!(carried.counts());
    let mut uncarried = carried.clone();
    uncarried.carry = None;
    assert!(!uncarried.counts());

    let usage = GrantUsage {
        insert: 1,
        modify: 2,
        delete: 3,
        level: 4,
        loss: 5,
    };
    let want = [
        &[0x06, 0x01][..],
        &1u64.to_be_bytes(),
        &2u64.to_be_bytes(),
        &3u64.to_be_bytes(),
        &[4],
        &5u64.to_be_bytes(),
    ]
    .concat();
    assert_eq!(usage.encode(), want);
    assert_eq!(GrantUsage::decode(&want).expect("decode"), usage);

    let ev = WindowEvent { score: 0x0A0B };
    let want = [&[0x07, 0x01][..], &0x0A0Bu64.to_be_bytes()].concat();
    assert_eq!(ev.encode(), want);
    assert_eq!(WindowEvent::decode(&want).expect("decode"), ev);

    let c = chain(2);
    let e: Vec<Vec<u8>> = c.iter().map(|s| s.encode().expect("ce")).collect();
    let tail = c[1].id().expect("id");
    let leaf = AnchorLeaf::new(c.clone()).expect("leaf");
    let mut want = vec![0x04, 0x01];
    want.extend(tail.0);
    want.extend(leb(2));
    for s in &e {
        want.extend(leb(s.len()));
        want.extend(s);
    }
    assert_eq!(leaf.encode(), want);
    assert_eq!(leaf.tail(), tail);
    let back = AnchorLeaf::decode(&want).expect("decode");
    assert_eq!(back.statements(), &c[..]);
    assert_eq!(back, leaf);
}

// ---------------------------------------------------------------- non-canonical input

#[test]
fn non_canonical_states_are_refused() {
    let good = state(h(0xD6)).encode().expect("encode");
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(corrupt(J1State::decode(&trailing)));
    assert!(corrupt(J1State::decode(&good[..good.len() - 1])));
    // Five roots under 0x04: the old layout with the new byte.
    assert!(corrupt(J1State::decode(&good[..good.len() - 32])));
    let mut odd = good.clone();
    odd[1] = 21;
    assert!(corrupt(J1State::decode(&odd)));
    // Rule version 2 written in two bytes.
    let at = 2 + 20 + 32;
    let long = [&good[..at], &[0x82, 0x00], &good[at + 1..]].concat();
    assert!(corrupt(J1State::decode(&long)));
    for first in [0x00, 0x05, 0xFF] {
        let mut b = good.clone();
        b[0] = first;
        assert!(corrupt(J1State::decode(&b)), "first byte {first:#04x}");
    }
    assert!(corrupt(J1State::decode(&[])));
    // A checkpoint entry and a pointer are not states.
    assert!(corrupt(J1State::decode(&replay::encode_checkpoint(&h(1), &h(2)))));
    let ptr = replay::encode_pointer(
        Some(&h(1)),
        &LocalRoots {
            checkpoints: h(3),
            ..LocalRoots::empty()
        },
    );
    assert!(corrupt(J1State::decode(&ptr)));
    // The legacy five-root state, even with rule version 2, triggers the rebuild refusal.
    let old = legacy_bytes([h(0xD1), h(0xD2), h(0xD3), h(0xD4), h(0xD5)]);
    let e = J1State::decode(&old).expect_err("legacy");
    assert!(j1_state::is_rebuild_from_git(&e), "{e:?}");
    assert!(!matches!(e, Error::Corrupt { .. }));

    let mut bad = state(h(0xD6));
    bad.cursor.pop();
    assert!(invalid(bad.encode()));
}

#[test]
fn non_canonical_keys_are_refused() {
    let long = |n: usize| "t".repeat(n);
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x06],
        vec![0xFF, 1],
        vec![0x01, 0x00],
        [&[0x02][..], b"_guard"].concat(),
        [&[0x02, 0x00][..], b"id"].concat(),
        [&[0x02][..], b"t", &[0]].concat(),
        [&[0x02][..], b"t", &[0], b"a", &[0], b"b"].concat(),
        [&[0x02][..], long(129).as_bytes(), &[0], b"id"].concat(),
        [&[0x02][..], b"t", &[0], long(513).as_bytes()].concat(),
        [&[0x02, 0xFF, 0x00][..], b"id"].concat(),
        [&[0x03, 0x00][..], &[1; 32]].concat(),
        [&[0x03, 0x06][..], &[1; 32]].concat(),
        [&[0x03, 0x01][..], &[1; 31]].concat(),
        [&[0x03, 0x01][..], &[1; 33]].concat(),
        [&[0x04][..], &[1; 31]].concat(),
        [&[0x04][..], &[1; 33]].concat(),
        [&[0x05][..], &[0; 8], &[0], &[1; 32]].concat(),
        [&[0x05][..], &[0; 8], b"ab", &[1], &[1; 32]].concat(),
        [&[0x05][..], &[0; 8], b"ab", &[0], &[1; 31]].concat(),
        [&[0x05][..], &[0; 8], b"a", &[0], b"b", &[0], &[1; 32]].concat(),
        [&[0x05][..], &[0; 7]].concat(),
    ];
    for (i, k) in bad.iter().enumerate() {
        assert!(corrupt(GateKey::decode(k)), "key {i}: {k:?}");
    }
    assert!(invalid(
        GateKey::Control {
            table: String::new(),
            id: "x".into()
        }
        .encode()
    ));
    assert!(invalid(
        GateKey::Control {
            table: "t".into(),
            id: "a\0b".into()
        }
        .encode()
    ));
    assert!(invalid(
        GateKey::Window {
            event_ms: 1,
            actor: String::new(),
            change: h(1)
        }
        .encode()
    ));
}

#[test]
fn non_canonical_blobs_are_refused() {
    let ms: i64 = 5_000;
    let stamp = |verdict: bool, reason: &str, carry: Option<Carry>| Stamp {
        verdict,
        event_ms: ms,
        reason: reason.into(),
        carry,
    };
    let carry = |at: i64| {
        Some(Carry {
            seal_id: h(9),
            carry_ms: at,
        })
    };
    let goods: Vec<Vec<u8>> = vec![
        stamp(true, "", None).encode().expect("s"),
        stamp(false, "key-revoked", carry(ms)).encode().expect("s"),
        GrantUsage::default().encode(),
        WindowEvent { score: 7 }.encode(),
        AnchorLeaf::new(chain(1)).expect("leaf").encode(),
    ];
    let decode = |b: &[u8]| -> Result<()> {
        match b.first() {
            Some(5) => Stamp::decode(b).map(|_| ()),
            Some(6) => GrantUsage::decode(b).map(|_| ()),
            Some(7) => WindowEvent::decode(b).map(|_| ()),
            _ => AnchorLeaf::decode(b).map(|_| ()),
        }
    };
    for (i, g) in goods.iter().enumerate() {
        assert!(decode(g).is_ok(), "blob {i}");
        let mut t = g.clone();
        t.push(0);
        assert!(corrupt(decode(&t)), "blob {i} with a trailing byte");
        assert!(corrupt(decode(&g[..g.len() - 1])), "blob {i} truncated");
        let mut v = g.clone();
        v[1] = 0x02;
        assert!(corrupt(decode(&v)), "blob {i} version");
    }
    assert!(corrupt(Stamp::decode(&goods[2])));
    assert!(corrupt(GrantUsage::decode(&goods[3])));
    assert!(corrupt(WindowEvent::decode(&goods[0])));
    assert!(corrupt(AnchorLeaf::decode(&goods[0])));

    // Stamps: each rule, both directions.
    let bad_stamps = [
        Stamp { event_ms: 0, ..stamp(true, "", None) },
        stamp(true, "malformed", None),
        stamp(false, "", None),
        stamp(false, "Bad", None),
        stamp(false, "a--b", None),
        stamp(false, "-a", None),
        stamp(false, "a-", None),
        stamp(false, "a1", None),
        stamp(false, &"a".repeat(33), None),
        stamp(true, "", carry(ms)),
        stamp(false, "unsigned", carry(ms - 1)),
    ];
    for (i, s) in bad_stamps.iter().enumerate() {
        assert!(invalid(s.encode()), "stamp {i}");
    }
    assert!(stamp(false, &"a".repeat(32), None).encode().is_ok());
    let raw = |verdict: u8, at: i64, reason: &[u8], tail: &[u8]| {
        [&[0x05, 0x01, verdict][..], &at.to_be_bytes(), &leb(reason.len()), reason, tail].concat()
    };
    let raw_bad: Vec<Vec<u8>> = vec![
        raw(2, ms, b"", &[0]),
        raw(1, 0, b"", &[0]),
        raw(1, ms, b"x", &[0]),
        raw(0, ms, b"", &[0]),
        raw(0, ms, b"A", &[0]),
        raw(0, ms, b"x", &[2]),
        raw(1, ms, b"", &[[1u8].as_slice(), &[9; 32], &ms.to_be_bytes()].concat()),
        raw(0, ms, b"x", &[[1u8].as_slice(), &[9; 32], &(ms - 1).to_be_bytes()].concat()),
        [&[0x05, 0x01, 0x00][..], &ms.to_be_bytes(), &[0x81, 0x00], b"x", &[0]].concat(),
    ];
    for (i, b) in raw_bad.iter().enumerate() {
        assert!(corrupt(Stamp::decode(b)), "raw stamp {i}");
    }

    // Anchor leaves.
    let c = chain(2);
    let e: Vec<Vec<u8>> = c.iter().map(|s| s.encode().expect("ce")).collect();
    let leaf = |tail: Hash, items: &[&Vec<u8>]| {
        let mut b = vec![0x04, 0x01];
        b.extend(tail.0);
        b.extend(leb(items.len()));
        for s in items {
            b.extend(leb(s.len()));
            b.extend(s.iter());
        }
        b
    };
    let tail = c[1].id().expect("id");
    assert!(AnchorLeaf::decode(&leaf(tail, &[&e[0], &e[1]])).is_ok());
    assert!(corrupt(AnchorLeaf::decode(&leaf(tail, &[]))), "empty");
    assert!(corrupt(AnchorLeaf::decode(&leaf(tail, &[&e[1], &e[0]]))), "unsorted");
    assert!(corrupt(AnchorLeaf::decode(&leaf(tail, &[&e[1]]))), "not from seq 0");
    assert!(corrupt(AnchorLeaf::decode(&leaf(tail, &[&e[0], &e[0]]))), "seq repeated");
    assert!(corrupt(AnchorLeaf::decode(&leaf(c[0].id().expect("id"), &[&e[0], &e[1]]))), "tail");
    let mut padded = e[0].clone();
    padded.push(0);
    assert!(corrupt(AnchorLeaf::decode(&leaf(c[0].id().expect("id"), &[&padded]))), "statement CE");
    let long_len = {
        let mut b = vec![0x04, 0x01];
        b.extend(c[0].id().expect("id").0);
        b.extend([0x81, 0x00]);
        b.extend(leb(e[0].len()));
        b.extend(&e[0]);
        b
    };
    assert!(corrupt(AnchorLeaf::decode(&long_len)), "count in two bytes");
    assert!(invalid(AnchorLeaf::new(Vec::new())));
    assert!(invalid(AnchorLeaf::new(vec![c[1].clone(), c[0].clone()])));
    assert!(invalid(AnchorLeaf::new(vec![c[1].clone()])));
}

#[test]
fn stamps_are_written_once_and_usage_only_grows() {
    let base = Stamp {
        verdict: false,
        event_ms: 10,
        reason: "unknown-actor".into(),
        carry: None,
    };
    let carried = Stamp {
        carry: Some(Carry {
            seal_id: h(3),
            carry_ms: 12,
        }),
        ..base.clone()
    };
    assert!(Stamp::may_replace(&base, &base));
    assert!(Stamp::may_replace(&base, &carried));
    assert!(!Stamp::may_replace(&carried, &base));
    let other_carry = Stamp {
        carry: Some(Carry {
            seal_id: h(4),
            carry_ms: 13,
        }),
        ..base.clone()
    };
    assert!(!Stamp::may_replace(&carried, &other_carry));
    assert!(!Stamp::may_replace(&base, &Stamp { event_ms: 11, ..base.clone() }));
    assert!(!Stamp::may_replace(
        &base,
        &Stamp {
            verdict: true,
            reason: String::new(),
            ..base.clone()
        }
    ));
    let u = GrantUsage {
        insert: 5,
        modify: 5,
        delete: 5,
        level: 2,
        loss: 5,
    };
    assert!(GrantUsage::may_replace(&u, &GrantUsage { insert: 6, ..u }));
    assert!(GrantUsage::may_replace(&u, &u));
    for less in [
        GrantUsage { insert: 4, ..u },
        GrantUsage { modify: 4, ..u },
        GrantUsage { delete: 4, ..u },
        GrantUsage { level: 1, ..u },
        GrantUsage { loss: 4, ..u },
    ] {
        assert!(!GrantUsage::may_replace(&u, &less));
    }
}

// ---------------------------------------------------------------- stores

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 30)
}

fn cfg() -> cretula::storage::BackendConfig {
    history::engine_config([0x3A; 16], Hash::ZERO)
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn put(txn: &mut dyn BackendTxn, kind: ObjKind, b: &[u8]) -> Hash {
    txn.put_object(kind, b).expect("put")
}

fn set_pending(b: &mut dyn Backend, p: Option<Hash>) {
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    txn.set_local(LocalChange::SetPending(p)).expect("set");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

fn tree(txn: &mut dyn BackendTxn, entries: &[(Vec<u8>, Hash)]) -> Hash {
    let up = prolly::build(entries).expect("build");
    write_nodes(txn, &up.nodes).expect("nodes");
    up.root
}

fn record(txn: &mut dyn BackendTxn, table: &str, id: &str, masked: bool) -> Hash {
    let r = Record::new(table, id);
    if masked {
        let full = r.hash().expect("hash");
        txn.put_masked(ObjKind::RECORD, &r.mask().expect("mask").encode().expect("masked"), &full)
            .expect("put masked");
        full
    } else {
        put(txn, ObjKind::RECORD, &r.encode().expect("record"))
    }
}

fn gate(txn: &mut dyn BackendTxn, entries: &[(GateKey, Hash)]) -> Hash {
    let up = j1_state::build_gate(entries).expect("gate");
    write_nodes(txn, &up.nodes).expect("nodes");
    up.root
}

/// Everything one populated store holds.
struct Fixture {
    pointer: Hash,
    state: Hash,
    gate: Hash,
    full: Hash,
    masked: Hash,
    blobs: Vec<Hash>,
    old_state: Hash,
    old_record: Hash,
    cp_commit: Hash,
    file_blob: Hash,
    garbage: Hash,
}

/// A six-root replay state behind a pointer whose checkpoint names an older six-root state.
/// Two control versions (one masked) and the old state's control version
/// are reachable only through gate leaves.
fn populate(b: &mut dyn Backend) -> Fixture {
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let t = &mut *txn;
    let empty = put(t, ObjKind::NODE, &[0]);
    assert_eq!(empty, prolly::empty_root());
    let full = record(t, "_guard", "limits", false);
    let masked = record(t, "_actors", "owner", true);
    let anchor = put(t, ObjKind::BLOB, &AnchorLeaf::new(chain(2)).expect("leaf").encode());
    let stamp = Stamp {
        verdict: true,
        event_ms: 7,
        reason: String::new(),
        carry: None,
    };
    let stamp = put(t, ObjKind::BLOB, &stamp.encode().expect("stamp"));
    let usage = put(t, ObjKind::BLOB, &GrantUsage { insert: 3, ..GrantUsage::default() }.encode());
    let window = put(t, ObjKind::BLOB, &WindowEvent { score: 9 }.encode());
    let gate_root = gate(
        t,
        &[
            (GateKey::Anchor, anchor),
            (
                GateKey::Control {
                    table: "_actors".into(),
                    id: "owner".into(),
                },
                masked,
            ),
            (
                GateKey::Control {
                    table: "_guard".into(),
                    id: "limits".into(),
                },
                full,
            ),
            (
                GateKey::Stamp {
                    object: ObjectCode::Claim,
                    id: h(0x31),
                },
                stamp,
            ),
            (GateKey::Grant { grant_id: h(0x41) }, usage),
            (
                GateKey::Window {
                    event_ms: 7,
                    actor: "owner".into(),
                    change: h(0x51),
                },
                window,
            ),
        ],
    );
    let file_blob = put(t, ObjKind::BLOB, b"file body");
    let files = tree(t, &[(b"db/a.vtx".to_vec(), file_blob)]);

    let old_record = record(t, "_policy", "main", false);
    let old_gate = gate(
        t,
        &[(
            GateKey::Control {
                table: "_policy".into(),
                id: "main".into(),
            },
            old_record,
        )],
    );
    let mut old = state(old_gate);
    for r in [&mut old.files, &mut old.paths, &mut old.open, &mut old.closed, &mut old.purged] {
        *r = empty;
    }
    let old_state = put(t, ObjKind::PENDING, &old.encode().expect("old"));
    let cp_commit = put(t, ObjKind::BLOB, b"stands in for the checkpoint's commit");
    let entry = put(t, ObjKind::PENDING, &replay::encode_checkpoint(&old_state, &cp_commit));
    let checkpoints = tree(t, &[(cp_commit.0.to_vec(), entry)]);

    let mut st = state(gate_root);
    st.files = files;
    for r in [&mut st.paths, &mut st.open, &mut st.closed, &mut st.purged] {
        *r = empty;
    }
    let state_h = put(t, ObjKind::PENDING, &st.encode().expect("state"));
    let pointer = put(
        t,
        ObjKind::PENDING,
        &replay::encode_pointer(
            Some(&state_h),
            &LocalRoots {
                checkpoints,
                ..LocalRoots::empty()
            },
        ),
    );
    let garbage = record(t, "_guard", "garbage", false);
    txn.set_local(LocalChange::SetPending(Some(pointer))).expect("set");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    Fixture {
        pointer,
        state: state_h,
        gate: gate_root,
        full,
        masked,
        blobs: vec![anchor, stamp, usage, window],
        old_state,
        old_record,
        cp_commit,
        file_blob,
        garbage,
    }
}

impl Fixture {
    /// Objects that only the gate leaves, the six roots, or the pointer's
    /// checkpoint keep.
    fn needed(&self) -> Vec<Hash> {
        let mut v = vec![
            self.pointer,
            self.state,
            self.gate,
            self.full,
            self.masked,
            self.old_state,
            self.old_record,
            self.cp_commit,
            self.file_blob,
        ];
        v.extend(&self.blobs);
        v
    }
}

fn compact(b: &mut dyn Backend) {
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &j1_state::WALKER).expect("reachable"),
        }
    };
    let mut m = b.maintain().expect("maintain");
    m.rewrite(&plan, &j1_state::WALKER).expect("rewrite");
}

fn check_gate(r: &dyn BackendRead, fx: &Fixture) {
    let mut seen = Vec::new();
    j1_state::scan_gate(r, &fx.gate, &mut |k, v| {
        seen.push((k.space(), v));
        Ok(())
    })
    .expect("scan");
    let spaces: Vec<u8> = seen.iter().map(|(s, _)| *s).collect();
    assert_eq!(spaces, vec![1, 2, 2, 3, 4, 5]);
    assert_eq!(
        seen[1].1,
        GateLeaf::Control {
            version: fx.masked,
            masked: true
        }
    );
    assert_eq!(
        seen[2].1,
        GateLeaf::Control {
            version: fx.full,
            masked: false
        }
    );
    match &seen[0].1 {
        GateLeaf::Anchor(a) => assert_eq!(a.statements().len(), 2),
        other => panic!("anchor leaf: {other:?}"),
    }
}

#[test]
fn walk_keeps_the_gate_closure() {
    let mut b = mem();
    let fx = populate(&mut b);
    let s = b.snapshot().expect("snapshot");
    let all = reachable(&*s, &j1_state::WALKER).expect("reachable");
    for (i, n) in fx.needed().iter().enumerate() {
        assert!(all.contains(n), "object {i} is reachable");
    }
    assert!(!all.contains(&fx.garbage));
    let objs = j1_state::gate_objects(&*s, &fx.gate).expect("gate objects");
    for n in [fx.gate, fx.full, fx.masked].iter().chain(&fx.blobs) {
        assert!(objs.contains(n), "gate objects hold {n:?}");
    }
    assert!(objs.is_subset(&all));
    check_gate(&*s, &fx);
    let st = j1_state::read_state(&*s).expect("read").expect("state");
    assert_eq!(st.gate, fx.gate);
    assert_eq!(
        j1_state::locate(&*s).expect("locate"),
        Located::Current {
            state: fx.state,
            pointer: Some(fx.pointer)
        }
    );
}

#[test]
fn copy_keeps_the_gate_closure() {
    let mut src = mem();
    let fx = populate(&mut src);
    let mut dst = mem();
    {
        let s = src.snapshot().expect("snapshot");
        let mut txn = dst.begin(WriteClass::Normal, budget()).expect("begin");
        let mut seen = BTreeSet::new();
        let mut stack = vec![fx.pointer];
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            let o = s.object(&x).expect("read").expect("present");
            stack.extend(j1_state::WALKER.children(o.kind, o.repr, &o.bytes).expect("children"));
            match o.repr {
                Repr::Full => assert_eq!(txn.put_object(o.kind, &o.bytes).expect("put"), x),
                Repr::Masked => txn.put_masked(o.kind, &o.bytes, &x).expect("put masked"),
            }
        }
        txn.set_local(LocalChange::SetPending(Some(fx.pointer))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let a = reachable(&*src.snapshot().expect("s"), &j1_state::WALKER).expect("src");
    let d = dst.snapshot().expect("snapshot");
    assert_eq!(reachable(&*d, &j1_state::WALKER).expect("dst"), a);
    for n in fx.needed() {
        assert!(d.object(&n).expect("read").is_some());
    }
    assert_eq!(d.object(&fx.masked).expect("read").map(|o| o.repr), Some(Repr::Masked));
    assert!(d.object(&fx.garbage).expect("read").is_none());
    check_gate(&*d, &fx);
}

fn rewrite_keeps(b: &mut dyn Backend) {
    let fx = populate(b);
    compact(b);
    let s = b.snapshot().expect("snapshot");
    for (i, n) in fx.needed().iter().enumerate() {
        assert!(s.object(n).expect("read").is_some(), "object {i} survives the rewrite");
    }
    assert_eq!(s.object(&fx.masked).expect("read").map(|o| o.repr), Some(Repr::Masked));
    assert!(s.object(&fx.garbage).expect("read").is_none(), "the rewrite drops what nothing reaches");
    check_gate(&*s, &fx);
    assert_eq!(j1_state::read_state(&*s).expect("read").map(|st| st.gate), Some(fx.gate));
}

#[test]
fn rewrite_keeps_the_gate_closure_memory() {
    rewrite_keeps(&mut mem());
}

#[test]
fn rewrite_keeps_the_gate_closure_log() {
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs, Path::new("/s"), "store", cfg()).expect("create");
    rewrite_keeps(&mut b);
}

#[test]
fn a_pre_j1_store_keeps_its_five_roots_through_a_rewrite() {
    let mut b = mem();
    let (old, kept) = {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
        let t = &mut *txn;
        let empty = put(t, ObjKind::NODE, &[0]);
        let kept = put(t, ObjKind::BLOB, b"legacy state file");
        let files = tree(t, &[(b"db/x.vtx".to_vec(), kept)]);
        let old = put(t, ObjKind::PENDING, &legacy_bytes([files, empty, empty, empty, empty]));
        txn.set_local(LocalChange::SetPending(Some(old))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        (old, kept)
    };
    compact(&mut b);
    let s = b.snapshot().expect("snapshot");
    assert!(s.object(&kept).expect("read").is_some());
    assert_eq!(
        j1_state::locate(&*s).expect("locate"),
        Located::Legacy {
            state: old,
            pointer: None
        }
    );
}

// ---------------------------------------------------------------- diagnosis

#[test]
fn pre_j1_states_are_diagnosed_with_their_pointer() {
    let mut b = mem();
    let (old, ptr_old, cur, ptr_cur, entry, ptr_none, ptr_entry, entry_of_entry, cur_entry) = {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
        let t = &mut *txn;
        let empty = put(t, ObjKind::NODE, &[0]);
        let blob = put(t, ObjKind::BLOB, b"x");
        let erased = tree(t, &[(b"k".to_vec(), blob)]);
        let roots = LocalRoots {
            erased,
            ..LocalRoots::empty()
        };
        let old = put(t, ObjKind::PENDING, &legacy_bytes([empty; 5]));
        let ptr_old = put(t, ObjKind::PENDING, &replay::encode_pointer(Some(&old), &roots));
        let mut st = state(empty);
        st.files = empty;
        let cur = put(t, ObjKind::PENDING, &st.encode().expect("state"));
        let ptr_cur = put(t, ObjKind::PENDING, &replay::encode_pointer(Some(&cur), &roots));
        let entry = put(t, ObjKind::PENDING, &replay::encode_checkpoint(&old, &blob));
        let ptr_none = put(t, ObjKind::PENDING, &replay::encode_pointer(None, &roots));
        let ptr_entry = put(t, ObjKind::PENDING, &replay::encode_pointer(Some(&entry), &roots));
        let entry_of_entry = replay::encode_checkpoint(&entry, &blob);
        let cur_entry = replay::encode_checkpoint(&cur, &blob);
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        (old, ptr_old, cur, ptr_cur, entry, ptr_none, ptr_entry, entry_of_entry, cur_entry)
    };
    let locate = |b: &mut MemBackend, p: Option<Hash>| {
        set_pending(b, p);
        let s = b.snapshot().expect("snapshot");
        (j1_state::locate(&*s), j1_state::read_state(&*s).map(|o| o.is_some()))
    };

    let (l, r) = locate(&mut b, None);
    assert_eq!(l.expect("none"), Located::Unreplayed { pointer: None });
    assert!(!r.expect("none"));
    let (l, r) = locate(&mut b, Some(ptr_none));
    assert_eq!(l.expect("unreplayed"), Located::Unreplayed { pointer: Some(ptr_none) });
    assert!(!r.expect("unreplayed"));

    let (l, r) = locate(&mut b, Some(old));
    let l = l.expect("legacy");
    assert_eq!(l, Located::Legacy { state: old, pointer: None });
    assert!(rebuild(l.state()));
    assert!(rebuild(r));
    let (l, r) = locate(&mut b, Some(ptr_old));
    assert_eq!(
        l.expect("legacy via pointer"),
        Located::Legacy {
            state: old,
            pointer: Some(ptr_old)
        }
    );
    assert!(rebuild(r));

    let (l, r) = locate(&mut b, Some(cur));
    assert_eq!(l.expect("current"), Located::Current { state: cur, pointer: None });
    assert!(r.expect("current"));
    let (l, r) = locate(&mut b, Some(ptr_cur));
    assert_eq!(
        l.expect("current via pointer"),
        Located::Current {
            state: cur,
            pointer: Some(ptr_cur)
        }
    );
    assert!(r.expect("current"));

    // 0x03 is never a state: not as the pending set, not behind a pointer,
    // not behind another checkpoint.
    let (l, r) = locate(&mut b, Some(entry));
    assert!(corrupt(l));
    assert!(corrupt(r));
    let (l, r) = locate(&mut b, Some(ptr_entry));
    assert!(corrupt(l));
    assert!(corrupt(r));
    let s = b.snapshot().expect("snapshot");
    assert!(corrupt(j1_state::checkpoint_state(&*s, &entry_of_entry)));
    let entry_bytes = s.object(&entry).expect("read").expect("entry").bytes.into_owned();
    assert!(rebuild(j1_state::checkpoint_state(&*s, &entry_bytes)));
    let (st, commit) = j1_state::checkpoint_state(&*s, &cur_entry).expect("current checkpoint");
    assert_eq!(st.id().expect("id"), cur);
    assert_eq!(commit, hashing::object_hash(ObjKind::BLOB.0, b"x"));
}

// ---------------------------------------------------------------- typed leaves

#[test]
fn gate_leaves_are_typed() {
    let mut b = mem();
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let t = &mut *txn;
    put(t, ObjKind::NODE, &[0]);
    let rec = record(t, "_guard", "limits", false);
    let other = record(t, "_guard", "other", false);
    let blob = put(t, ObjKind::BLOB, &WindowEvent { score: 1 }.encode());
    let carried = Stamp {
        verdict: false,
        event_ms: 3,
        reason: "unsigned".into(),
        carry: Some(Carry {
            seal_id: h(8),
            carry_ms: 3,
        }),
    };
    let carried = put(t, ObjKind::BLOB, &carried.encode().expect("stamp"));
    let mut long = WindowEvent { score: 1 }.encode();
    long.push(0);
    let long = put(t, ObjKind::BLOB, &long);
    let limits = || GateKey::Control {
        table: "_guard".into(),
        id: "limits".into(),
    };
    let stamp_of = |object| GateKey::Stamp { object, id: h(0x77) };
    let window = GateKey::Window {
        event_ms: 1,
        actor: "a".into(),
        change: h(2),
    };
    let ok_cases = [
        vec![(limits(), rec)],
        vec![(stamp_of(ObjectCode::Claim), carried)],
        vec![(stamp_of(ObjectCode::Grant), carried)],
        vec![(window.clone(), blob)],
    ];
    let bad_cases = [
        vec![(limits(), blob)],
        vec![(limits(), other)],
        vec![(limits(), h(0x99))],
        vec![(GateKey::Anchor, rec)],
        vec![(GateKey::Anchor, blob)],
        vec![(GateKey::Grant { grant_id: h(1) }, blob)],
        vec![(stamp_of(ObjectCode::Adopt), carried)],
        vec![(stamp_of(ObjectCode::Revert), carried)],
        vec![(stamp_of(ObjectCode::Seal), carried)],
        vec![(window, long)],
    ];
    let ok: Vec<Hash> = ok_cases.iter().map(|e| gate(t, e)).collect();
    let bad: Vec<Hash> = bad_cases.iter().map(|e| gate(t, e)).collect();
    let unknown = tree(t, &[(vec![0x06], blob)]);
    let raw_bad_key = tree(t, &[(vec![0x01, 0x00], blob)]);
    for (i, root) in ok.iter().enumerate() {
        assert!(j1_state::scan_gate(&*t, root, &mut |_, _| Ok(())).is_ok(), "ok {i}");
        assert!(j1_state::gate_objects(&*t, root).is_ok(), "ok {i}");
    }
    for (i, root) in bad.iter().chain([&unknown, &raw_bad_key]).enumerate() {
        assert!(corrupt(j1_state::scan_gate(&*t, root, &mut |_, _| Ok(()))), "bad {i}");
        assert!(corrupt(j1_state::gate_objects(&*t, root)), "bad {i}");
    }
    // Entries out of key order are not a tree.
    let unsorted = [(GateKey::Grant { grant_id: h(1) }, blob), (GateKey::Anchor, blob)];
    assert!(j1_state::build_gate(&unsorted).is_err());
    let twice = [(GateKey::Anchor, blob), (GateKey::Anchor, blob)];
    assert!(j1_state::build_gate(&twice).is_err());
}

// ---------------------------------------------------------------- key length limits

/// A control key's table is at most 100 bytes (table-name limit),
/// not the 128-byte cap used for record tables.
#[test]
fn control_key_table_is_at_most_100_bytes() {
    let key = |n: usize| GateKey::Control {
        table: "t".repeat(n),
        id: "i".repeat(512),
    };
    let raw = |n: usize| [&[0x02][..], "t".repeat(n).as_bytes(), &[0], "i".repeat(512).as_bytes()].concat();
    let k100 = key(100).encode().expect("100 bytes");
    assert_eq!(k100, raw(100));
    assert_eq!(k100.len(), 1 + 100 + 1 + 512);
    assert_eq!(GateKey::decode(&k100).expect("decode"), key(100));
    for n in [101, 128] {
        assert!(invalid(key(n).encode()), "{n} bytes encode");
        assert!(corrupt(GateKey::decode(&raw(n))), "{n} bytes decode");
    }
}

/// The walker lists a checkpoint entry's state and its commit, a pointer's
/// state and three local roots, and a state's six roots, in that order.
#[test]
fn walker_edges_of_each_replay_object() {
    let kids = |b: &[u8]| j1_state::WALKER.children(ObjKind::PENDING, Repr::Full, b).expect("children");
    assert_eq!(kids(&replay::encode_checkpoint(&h(1), &h(2))), vec![h(1), h(2)]);
    let roots = LocalRoots {
        checkpoints: h(3),
        erased: h(4),
        imports: h(5),
    };
    assert_eq!(kids(&replay::encode_pointer(Some(&h(6)), &roots)), vec![h(6), h(3), h(4), h(5)]);
    assert_eq!(kids(&state(h(0xD6)).encode().expect("state")), state(h(0xD6)).roots().to_vec());
}