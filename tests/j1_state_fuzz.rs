// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of replay state `0x04` / `0x01`, gate leaves,
//! checkpoints, and state pointers. One [`SplitMix64`] stream, seed
//! [`SEED`]. Every accepted value stays inside the module caps and
//! re-encodes to the same bytes. Hostile bytes must return, not panic, and
//! the error class is the one `j1_state` already uses.

#![cfg(feature = "store")]
#![forbid(unsafe_code)]

use std::panic::catch_unwind;
use std::time::Instant;

use cretula::error::Error;
use cretula::evidence::{AnchorStatement, PublicKey, MAX_ANCHOR_LEN};
use cretula::hashing;
use cretula::history;
use cretula::j1_state::{
    self, AnchorLeaf, GateKey, GrantUsage, J1State, J1Walker, Located, ObjectCode, Stamp, WindowEvent,
};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::replay::{self, LocalRoots};
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, ReadStore, Durability, LocalChange, ObjKind, ObjectWalker, Repr, SpaceBudget, WriteClass,
};
use cretula::varint;
use cretula::Hash;

const SEED: u64 = 0x6A31_5A7E_F022_0004;
const ROUNDS: u32 = 100_000;
const MAX_REASON: usize = 32;

fn max_window_actor() -> usize {
    prolly::MAX_KEY_LEN - 1 - 8 - 1 - 32
}

fn fill(rng: &mut SplitMix64, dst: &mut [u8]) {
    for chunk in dst.chunks_mut(8) {
        let bytes = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

fn hash_of(rng: &mut SplitMix64) -> Hash {
    let mut b = [0u8; 32];
    fill(rng, &mut b);
    Hash(b)
}

fn push_hash(out: &mut Vec<u8>, h: &Hash) {
    out.extend_from_slice(&h.0);
}

fn head(b: &[u8]) -> String {
    let n = b.len().min(8);
    let mut hex = String::with_capacity(n * 2);
    for byte in &b[..n] {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("len {} [{hex}]", b.len())
}

fn call<T>(what: &str, input: &[u8], f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    match catch_unwind(f) {
        Ok(v) => v,
        Err(_) => panic!("{what} panicked on {}", head(input)),
    }
}

fn corrupt_what(err: &Error) -> Option<&'static str> {
    match err {
        Error::Corrupt { what, .. } => Some(*what),
        _ => None,
    }
}

fn reason_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REASON
        && s.split('-').all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_lowercase()))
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

fn anchor_chain() -> Vec<u8> {
    let first = statement(0, None, 0x11);
    let prev = first.id().expect("anchor id");
    let second = statement(1, Some(prev), 0x22);
    AnchorLeaf::new(vec![first, second]).expect("leaf").encode()
}

fn encode_state(rng: &mut SplitMix64, id_len: u8, rule_version: u64) -> Vec<u8> {
    let st = J1State {
        id_len,
        cursor: {
            let mut c = vec![0; usize::from(id_len)];
            fill(rng, &mut c);
            c
        },
        commit: hash_of(rng),
        rule_version,
        config: hash_of(rng),
        files: hash_of(rng),
        paths: hash_of(rng),
        open: hash_of(rng),
        closed: hash_of(rng),
        purged: hash_of(rng),
        gate: hash_of(rng),
    };
    st.encode().expect("state")
}

fn legacy_of(rng: &mut SplitMix64, id_len: u8, rule_version: u64) -> Vec<u8> {
    let mut b = vec![j1_state::LEGACY_STATE_FORMAT, id_len];
    let mut cursor = vec![0; usize::from(id_len)];
    fill(rng, &mut cursor);
    b.extend_from_slice(&cursor);
    push_hash(&mut b, &hash_of(rng));
    varint::encode_u64(rule_version, &mut b);
    for _ in 0..6 {
        push_hash(&mut b, &hash_of(rng));
    }
    b
}

fn roots_held() -> LocalRoots {
    LocalRoots {
        checkpoints: Hash([0x11; 32]),
        erased: Hash([0x22; 32]),
        imports: Hash([0x33; 32]),
    }
}

fn pointer_bytes(state: Option<&Hash>) -> Vec<u8> {
    replay::encode_pointer(state, &roots_held())
}

fn counted_stamp(event_ms: i64) -> Vec<u8> {
    Stamp {
        verdict: true,
        event_ms,
        reason: String::new(),
        carry: None,
    }
    .encode()
    .expect("stamp")
}

fn refused_stamp(reason: &str, carry_ms: Option<i64>) -> Vec<u8> {
    Stamp {
        verdict: false,
        event_ms: 8,
        reason: reason.to_owned(),
        carry: carry_ms.map(|carry_ms| j1_state::Carry {
            seal_id: Hash([0x44; 32]),
            carry_ms,
        }),
    }
    .encode()
    .expect("stamp")
}

fn control_key(table: usize, id: usize) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + table + id);
    k.push(j1_state::KEY_CONTROL);
    k.extend(std::iter::repeat_n(b't', table));
    k.push(0);
    k.extend(std::iter::repeat_n(b'i', id));
    k
}

fn window_key(actor: usize) -> Vec<u8> {
    let mut k = vec![j1_state::KEY_WINDOW];
    k.extend_from_slice(&9u64.to_be_bytes());
    k.extend(std::iter::repeat_n(b'a', actor));
    k.push(0);
    k.extend_from_slice(&[0x5A; 32]);
    k
}

fn stamp_claimed_reason(len: usize) -> Vec<u8> {
    let mut b = vec![j1_state::STAMP_TAG, j1_state::BLOB_VERSION, 0];
    b.extend_from_slice(&1i64.to_be_bytes());
    varint::encode_u64(len as u64, &mut b);
    b.extend(std::iter::repeat_n(b'a', len));
    b.push(0);
    b
}

fn anchor_claimed_len(len: usize) -> Vec<u8> {
    let mut b = vec![j1_state::ANCHOR_TAG, j1_state::BLOB_VERSION];
    b.extend_from_slice(&[0xAB; 32]);
    b.push(1);
    varint::encode_u64(len as u64, &mut b);
    b
}

fn corpus() -> Vec<Vec<u8>> {
    let mut rng = SplitMix64::new(SEED);
    let mut out = Vec::new();
    for (id_len, rule) in [(20, 0u64), (20, 2), (32, 127), (32, 300), (20, u64::MAX)] {
        out.push(encode_state(&mut rng, id_len, rule));
        out.push(legacy_of(&mut rng, id_len, rule));
    }
    out.push(GateKey::Anchor.encode().expect("anchor key"));
    out.push(control_key(1, 1));
    out.push(control_key(j1_state::MAX_CONTROL_TABLE, 1));
    out.push(control_key(1, j1_state::MAX_CONTROL_ID));
    for code in ObjectCode::ALL {
        out.push(
            GateKey::Stamp {
                object: code,
                id: hash_of(&mut rng),
            }
            .encode()
            .expect("stamp key"),
        );
    }
    out.push(
        GateKey::Grant {
            grant_id: hash_of(&mut rng),
        }
        .encode()
        .expect("grant key"),
    );
    out.push(window_key(1));
    out.push(window_key(max_window_actor()));
    out.push(counted_stamp(1));
    out.push(refused_stamp("unknown-actor", None));
    out.push(refused_stamp(&"a".repeat(MAX_REASON), Some(8)));
    out.push(
        GrantUsage {
            insert: 0,
            modify: u64::MAX,
            delete: 3,
            level: 255,
            loss: 1,
        }
        .encode(),
    );
    out.push(WindowEvent { score: 0 }.encode());
    out.push(WindowEvent { score: u64::MAX }.encode());
    out.push(anchor_chain());
    let state = hash_of(&mut rng);
    out.push(pointer_bytes(Some(&state)));
    out.push(pointer_bytes(None));
    out.push(replay::encode_checkpoint(&state, &hash_of(&mut rng)));
    out
}

fn catalog(i: u64) -> Vec<u8> {
    match i % 12 {
        0 => control_key(j1_state::MAX_CONTROL_TABLE + 1, 1),
        1 => control_key(1, j1_state::MAX_CONTROL_ID + 1),
        2 => window_key(max_window_actor() + 1),
        3 => stamp_claimed_reason(MAX_REASON + 1),
        4 => anchor_claimed_len(MAX_ANCHOR_LEN + 1),
        5 => vec![j1_state::STATE_FORMAT, 19],
        6 => noncanonical_rule(),
        7 => {
            let mut s = counted_stamp(1);
            s.extend_from_slice(&s.clone());
            s
        }
        8 => {
            let mut p = pointer_bytes(None);
            p.push(0);
            p
        }
        9 => {
            let mut c = replay::encode_checkpoint(&Hash([1; 32]), &Hash([2; 32]));
            c.push(0xFF);
            c
        }
        10 => control_key(0, 1),
        _ => anchor_claimed_len(0).into_iter().take(34).collect(),
    }
}

fn noncanonical_rule() -> Vec<u8> {
    let mut rng = SplitMix64::new(SEED ^ 0x1111);
    let mut b = encode_state(&mut rng, 20, 2);
    let at = 2 + 20 + 32;
    assert_eq!(b[at], 2, "rule version 2 is one byte");
    b[at] = 0x82;
    b.insert(at + 1, 0x00);
    b
}

fn mutate(buf: &mut Vec<u8>, rng: &mut SplitMix64, mode: u32) {
    match mode % 8 {
        0 => {
            if !buf.is_empty() {
                buf.truncate(rng.next_below(buf.len() as u64) as usize);
            }
        }
        1 => {
            if buf.is_empty() {
                buf.push(rng.next_u64() as u8);
            }
            let flips = 1 + rng.next_below(3) as usize;
            for _ in 0..flips {
                let i = rng.next_below(buf.len() as u64) as usize;
                let bit = u32::try_from(rng.next_below(8)).expect("bit");
                buf[i] ^= 1u8 << bit;
            }
        }
        2 => {
            if buf.is_empty() {
                buf.push(1);
            } else {
                let i = rng.next_below(buf.len() as u64) as usize;
                let bump = 1 + u8::try_from(rng.next_below(16)).expect("bump");
                buf[i] = buf[i].wrapping_add(bump);
            }
        }
        3 => {
            let i = rng.next_below(buf.len() as u64 + 1) as usize;
            buf.insert(i, rng.next_u64() as u8);
        }
        4 => {
            if buf.is_empty() {
                buf.extend_from_slice(&[0, 0]);
            } else {
                let start = rng.next_below(buf.len() as u64) as usize;
                let n = 1 + rng.next_below((buf.len() - start) as u64) as usize;
                let extra = buf[start..start + n].to_vec();
                buf.extend_from_slice(&extra);
            }
        }
        5 => *buf = catalog(rng.next_below(12)),
        6 => {
            if buf.is_empty() {
                buf.extend_from_slice(&[0x80, 0x00]);
            } else {
                let i = rng.next_below(buf.len() as u64) as usize;
                buf[i] |= 0x80;
                buf.insert(i + 1, 0x00);
            }
        }
        _ => {}
    }
}

fn classify_state(input: &[u8]) {
    let decoded = call("J1State::decode", input, || J1State::decode(input));
    if input.first() == Some(&j1_state::LEGACY_STATE_FORMAT) {
        let err = decoded.expect_err("0x01");
        assert!(j1_state::is_rebuild_from_git(&err), "{err}");
        return;
    }
    if input.first() == Some(&replay::POINTER_FORMAT) || input.first() == Some(&replay::CHECKPOINT_FORMAT) {
        let err = decoded.expect_err("pointer or checkpoint");
        assert_eq!(
            corrupt_what(&err),
            Some("a state pointer or checkpoint entry is not a replay state"),
            "{err}"
        );
        return;
    }
    match decoded {
        Ok(st) => {
            assert!(st.id_len == 20 || st.id_len == 32, "id_len {}", st.id_len);
            assert_eq!(st.cursor.len(), usize::from(st.id_len));
            assert_eq!(st.config.0.len(), 32);
            assert_eq!(st.encode().expect("re-encode"), input);
        }
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("state class {} {}", e.code(), head(input)),
    }
}

fn classify_key(input: &[u8]) {
    let decoded = call("GateKey::decode", input, || GateKey::decode(input));
    match decoded {
        Ok(k) => {
            assert_eq!(k.encode().expect("re-encode"), input);
            match &k {
                GateKey::Control { table, id } => {
                    assert!(!table.is_empty() && table.len() <= j1_state::MAX_CONTROL_TABLE, "table {}", table.len());
                    assert!(!id.is_empty() && id.len() <= j1_state::MAX_CONTROL_ID, "id {}", id.len());
                    assert!(!table.contains('\0') && !id.contains('\0'));
                }
                GateKey::Window { actor, .. } => {
                    assert!(!actor.is_empty() && actor.len() <= max_window_actor(), "actor {}", actor.len());
                    assert!(!actor.contains('\0'));
                }
                GateKey::Anchor | GateKey::Stamp { .. } | GateKey::Grant { .. } | GateKey::Hold { .. } => {}
            }
        }
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("gate key class {} {}", e.code(), head(input)),
    }
}

fn classify_stamp(input: &[u8]) {
    let decoded = call("Stamp::decode", input, || Stamp::decode(input));
    match decoded {
        Ok(s) => {
            assert_eq!(s.encode().expect("re-encode"), input);
            assert!(s.event_ms >= 1);
            assert_eq!(s.verdict, s.reason.is_empty());
            assert!(s.reason.len() <= MAX_REASON, "reason {}", s.reason.len());
            if s.verdict {
                assert!(s.carry.is_none());
            } else {
                assert!(reason_ok(&s.reason), "reason {}", s.reason);
                if let Some(c) = s.carry {
                    assert!(c.carry_ms >= s.event_ms);
                }
            }
        }
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("stamp class {} {}", e.code(), head(input)),
    }
}

fn classify_grant(input: &[u8]) {
    let decoded = call("GrantUsage::decode", input, || GrantUsage::decode(input));
    match decoded {
        Ok(u) => assert_eq!(u.encode(), input),
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("grant class {} {}", e.code(), head(input)),
    }
}

fn classify_window(input: &[u8]) {
    let decoded = call("WindowEvent::decode", input, || WindowEvent::decode(input));
    match decoded {
        Ok(e) => assert_eq!(e.encode(), input),
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("window class {} {}", e.code(), head(input)),
    }
}

fn classify_anchor(input: &[u8]) {
    let decoded = call("AnchorLeaf::decode", input, || AnchorLeaf::decode(input));
    match decoded {
        Ok(leaf) => {
            assert_eq!(leaf.encode(), input);
            let ss = leaf.statements();
            assert!(!ss.is_empty());
            for (i, s) in ss.iter().enumerate() {
                assert_eq!(s.seq, i as u64);
                assert!(s.encode().expect("statement").len() <= MAX_ANCHOR_LEN);
            }
            let last = ss.last().expect("statement");
            assert_eq!(leaf.tail(), last.id().expect("tail"));
        }
        Err(Error::Corrupt { .. }) => {}
        Err(e) => panic!("anchor class {} {}", e.code(), head(input)),
    }
}

fn classify_walker(input: &[u8]) {
    let w = J1Walker;
    let wrong_kind = call("walker kind", input, || w.children(ObjKind::BLOB, Repr::Full, input));
    assert!(matches!(wrong_kind, Err(Error::Invalid { .. })), "{}", head(input));
    let wrong_repr = call("walker repr", input, || w.children(ObjKind::PENDING, Repr::Masked, input));
    assert!(matches!(wrong_repr, Err(Error::Invalid { .. })), "{}", head(input));
    let got = call("walker", input, || w.children(ObjKind::PENDING, Repr::Full, input));
    match input.first().copied() {
        Some(j1_state::STATE_FORMAT) => match got {
            Ok(ch) => {
                let st = J1State::decode(input).expect("state");
                assert_eq!(ch, st.roots().to_vec());
            }
            Err(Error::Corrupt { .. }) => assert!(J1State::decode(input).is_err()),
            Err(e) => panic!("walker state {} {}", e.code(), head(input)),
        },
        Some(j1_state::LEGACY_STATE_FORMAT) => {
            let err = J1State::decode(input).expect_err("0x01");
            assert!(j1_state::is_rebuild_from_git(&err), "{err}");
            match got {
                Ok(ch) => assert_eq!(ch.len(), 5),
                Err(Error::Corrupt { .. }) => {}
                Err(e) => panic!("walker legacy {} {}", e.code(), head(input)),
            }
        }
        Some(replay::POINTER_FORMAT) => match got {
            Ok(ch) => {
                let (state, roots) = replay::decode_pointer(input).expect("pointer");
                assert!(!roots.is_empty());
                let mut expect = Vec::new();
                if let Some(s) = state {
                    expect.push(s);
                }
                expect.extend([roots.checkpoints, roots.erased, roots.imports]);
                assert_eq!(ch, expect);
                assert_eq!(replay::encode_pointer(state.as_ref(), &roots), input);
            }
            Err(Error::Corrupt { .. }) => assert!(replay::decode_pointer(input).is_err()),
            Err(e) => panic!("walker pointer {} {}", e.code(), head(input)),
        },
        Some(replay::CHECKPOINT_FORMAT) => match got {
            Ok(ch) => {
                let (state, commit) = replay::decode_checkpoint(input).expect("checkpoint");
                assert_eq!(ch, vec![state, commit]);
                assert_eq!(replay::encode_checkpoint(&state, &commit), input);
            }
            Err(Error::Corrupt { .. }) => assert!(replay::decode_checkpoint(input).is_err()),
            Err(e) => panic!("walker checkpoint {} {}", e.code(), head(input)),
        },
        _ => match got {
            Err(Error::Corrupt { .. }) => {}
            other => panic!("walker other {other:?} {}", head(input)),
        },
    }
}

fn classify_all(input: &[u8]) {
    classify_state(input);
    classify_key(input);
    classify_stamp(input);
    classify_grant(input);
    classify_window(input);
    classify_anchor(input);
    classify_walker(input);
}

#[test]
fn legal_inputs_roundtrip_byte_for_byte() {
    let samples = corpus();
    assert!(samples.len() >= 16);
    for sample in &samples {
        let state = J1State::decode(sample);
        let key = GateKey::decode(sample);
        let stamp = Stamp::decode(sample);
        let grant = GrantUsage::decode(sample);
        let window = WindowEvent::decode(sample);
        let anchor = AnchorLeaf::decode(sample);
        let pointer = replay::decode_pointer(sample);
        let checkpoint = replay::decode_checkpoint(sample);
        if let Ok(st) = &state {
            assert_eq!(st.encode().expect("state"), *sample);
        }
        if let Ok(k) = &key {
            assert_eq!(k.encode().expect("key"), *sample);
        }
        if let Ok(s) = &stamp {
            assert_eq!(s.encode().expect("stamp"), *sample);
        }
        if let Ok(u) = &grant {
            assert_eq!(u.encode(), *sample);
        }
        if let Ok(e) = &window {
            assert_eq!(e.encode(), *sample);
        }
        if let Ok(leaf) = &anchor {
            assert_eq!(leaf.encode(), *sample);
        }
        if let Ok((st, roots)) = &pointer {
            assert_eq!(replay::encode_pointer(st.as_ref(), roots), *sample);
        }
        if let Ok((st, commit)) = &checkpoint {
            assert_eq!(replay::encode_checkpoint(st, commit), *sample);
        }
        let legacy_byte = sample.first() == Some(&j1_state::LEGACY_STATE_FORMAT);
        let accepted = state.is_ok()
            || key.is_ok()
            || stamp.is_ok()
            || grant.is_ok()
            || window.is_ok()
            || anchor.is_ok()
            || pointer.is_ok()
            || checkpoint.is_ok()
            || legacy_byte;
        assert!(accepted, "corpus sample was not a known form: {}", head(sample));
        if legacy_byte {
            assert!(j1_state::is_rebuild_from_git(&J1State::decode(sample).expect_err("legacy")));
            match J1Walker.children(ObjKind::PENDING, Repr::Full, sample) {
                Ok(ch) => assert_eq!(ch.len(), 5),
                Err(Error::Corrupt { .. }) => {}
                Err(e) => panic!("legacy walker {} {}", e.code(), head(sample)),
            }
        }
    }
    let mut once = encode_state(&mut SplitMix64::new(SEED), 20, j1_state::RULE_VERSION);
    let again = J1State::decode(&once).expect("decode").encode().expect("encode");
    assert_eq!(again, once);
    once.push(0);
    assert!(matches!(J1State::decode(&once), Err(Error::Corrupt { .. })));
}

#[test]
fn hostile_inputs_do_not_panic_and_keep_error_classes() {
    let started = Instant::now();
    let mut samples = corpus();
    samples.push(replay::encode_pointer(None, &LocalRoots::empty()));
    let mut variants: u64 = 0;
    for sample in &samples {
        classify_all(sample);
        variants += 7;
    }
    for i in 0..12 {
        classify_all(&catalog(i));
        variants += 7;
    }
    let mut rng = SplitMix64::new(SEED.wrapping_add(1));
    let mut buf = Vec::with_capacity(prolly::MAX_KEY_LEN + 64);
    for round in 0..ROUNDS {
        buf.clear();
        if rng.next_below(5) == 0 {
            let n = rng.next_below(64) as usize;
            buf.resize(n, 0);
            fill(&mut rng, &mut buf);
        } else {
            let pick = rng.next_below(samples.len() as u64) as usize;
            buf.extend_from_slice(&samples[pick]);
            mutate(&mut buf, &mut rng, round);
        }
        match round % 7 {
            0 => classify_state(&buf),
            1 => classify_key(&buf),
            2 => classify_stamp(&buf),
            3 => classify_grant(&buf),
            4 => classify_window(&buf),
            5 => classify_anchor(&buf),
            _ => classify_walker(&buf),
        }
        variants += 1;
    }
    assert!(variants >= 100_000, "variants {variants}");
    assert!(started.elapsed().as_secs() < 60, "elapsed {:?}", started.elapsed());
}

#[test]
fn configuration_caps_reject_over_max_names() {
    let table_max = control_key(j1_state::MAX_CONTROL_TABLE, 2);
    let table_over = control_key(j1_state::MAX_CONTROL_TABLE + 1, 2);
    assert_eq!(GateKey::decode(&table_max).expect("table max").encode().expect("enc"), table_max);
    assert!(GateKey::decode(&table_over).is_err(), "table over the cap must be rejected");
    let id_max = control_key(3, j1_state::MAX_CONTROL_ID);
    let id_over = control_key(3, j1_state::MAX_CONTROL_ID + 1);
    assert_eq!(GateKey::decode(&id_max).expect("id max").encode().expect("enc"), id_max);
    assert!(GateKey::decode(&id_over).is_err(), "id over the cap must be rejected");
    let actor_max = window_key(max_window_actor());
    let actor_over = window_key(max_window_actor() + 1);
    assert_eq!(actor_max.len(), prolly::MAX_KEY_LEN);
    assert_eq!(GateKey::decode(&actor_max).expect("actor max").encode().expect("enc"), actor_max);
    assert!(GateKey::decode(&actor_over).is_err(), "actor over the cap must be rejected");
    assert!(matches!(
        GateKey::Control {
            table: "t".repeat(j1_state::MAX_CONTROL_TABLE + 1),
            id: "i".into(),
        }
        .encode(),
        Err(Error::Invalid { .. })
    ));
    let nul = {
        let mut k = vec![j1_state::KEY_CONTROL];
        k.extend(b"ta");
        k.push(0);
        k.extend(b"i\0d");
        k
    };
    assert!(matches!(GateKey::decode(&nul), Err(Error::Corrupt { .. })));
}

#[test]
fn stamp_reason_over_max_is_too_long() {
    let ok = refused_stamp(&"b".repeat(MAX_REASON), None);
    assert_eq!(Stamp::decode(&ok).expect("reason max").encode().expect("enc"), ok);
    for len in [MAX_REASON + 1, 40, 200] {
        let raw = stamp_claimed_reason(len);
        let err = Stamp::decode(&raw).expect_err("over reason");
        assert_eq!(corrupt_what(&err), Some("stamp reason is too long"), "{err} len {len}");
    }
    assert!(matches!(
        Stamp {
            verdict: false,
            event_ms: 1,
            reason: "c".repeat(MAX_REASON + 1),
            carry: None,
        }
        .encode(),
        Err(Error::Invalid { .. })
    ));
}

#[test]
fn anchor_statement_over_max_is_too_long() {
    let leaf = anchor_chain();
    assert_eq!(AnchorLeaf::decode(&leaf).expect("leaf").encode(), leaf);
    let err = AnchorLeaf::decode(&anchor_claimed_len(MAX_ANCHOR_LEN + 1)).expect_err("over");
    assert_eq!(corrupt_what(&err), Some("anchor leaf statement is too long"), "{err}");
    let empty = {
        let mut b = vec![j1_state::ANCHOR_TAG, j1_state::BLOB_VERSION];
        b.extend_from_slice(&[0xAB; 32]);
        b.push(0);
        b
    };
    let err = AnchorLeaf::decode(&empty).expect_err("empty");
    assert_eq!(corrupt_what(&err), Some("anchor leaf is empty"), "{err}");
    assert!(matches!(AnchorLeaf::new(Vec::new()), Err(Error::Invalid { .. })));
}

#[test]
fn replay_state_classifies_format_bytes() {
    assert!(matches!(J1State::decode(&[]), Err(Error::Corrupt { .. })));
    for bad in [0u8, 5, 0xFF] {
        let err = J1State::decode(&[bad]).expect_err("format");
        assert_eq!(corrupt_what(&err), Some("unknown replay state format"), "{err}");
    }
    for fmt in [replay::POINTER_FORMAT, replay::CHECKPOINT_FORMAT] {
        let err = J1State::decode(&[fmt, 0]).expect_err("not a state");
        assert_eq!(
            corrupt_what(&err),
            Some("a state pointer or checkpoint entry is not a replay state"),
            "{err}"
        );
    }
    let legacy = legacy_of(&mut SplitMix64::new(3), 20, 2);
    assert!(j1_state::is_rebuild_from_git(&J1State::decode(&legacy).expect_err("legacy")));
    assert!(j1_state::is_rebuild_from_git(&J1State::decode(&[j1_state::LEGACY_STATE_FORMAT]).expect_err("short legacy")));
    for id_len in [0u8, 19, 21, 31, 33, 255] {
        let err = J1State::decode(&[j1_state::STATE_FORMAT, id_len]).expect_err("id_len");
        assert_eq!(corrupt_what(&err), Some("replay state git id length"), "{err} id_len {id_len}");
    }
    let err = J1State::decode(&noncanonical_rule()).expect_err("leb");
    assert_eq!(corrupt_what(&err), Some("gate varint"), "{err}");
    let mut short = encode_state(&mut SplitMix64::new(4), 32, 2);
    short.truncate(10);
    assert!(matches!(J1State::decode(&short), Err(Error::Corrupt { .. })));
}

fn open() -> MemBackend {
    MemBackend::new(history::engine_config([0x51; 16], Hash::ZERO)).expect("mem")
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 28)
}

fn commit_object(b: &mut MemBackend, kind: ObjKind, bytes: &[u8]) -> Hash {
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let h = txn.put_object(kind, bytes).expect("put");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    h
}

fn commit_pending(bytes: &[u8]) -> (MemBackend, Hash) {
    let mut b = open();
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let h = txn.put_object(ObjKind::PENDING, bytes).expect("put");
    txn.set_local(LocalChange::SetPending(Some(h))).expect("set");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    (b, h)
}

fn locate(b: &MemBackend) -> cretula::error::Result<Located> {
    let snap = b.snapshot().expect("snapshot");
    j1_state::locate(&*snap)
}

fn read(b: &MemBackend) -> cretula::error::Result<Option<J1State>> {
    let snap = b.snapshot().expect("snapshot");
    j1_state::read_state(&*snap)
}

fn checkpoint(b: &MemBackend, entry: &[u8]) -> cretula::error::Result<(J1State, Hash)> {
    let snap = b.snapshot().expect("snapshot");
    j1_state::checkpoint_state(&*snap, entry)
}

#[test]
fn pointer_and_checkpoint_diagnosis_matches_the_bytes() {
    let fresh = open();
    assert_eq!(locate(&fresh).expect("locate"), Located::Unreplayed { pointer: None });
    assert_eq!(read(&fresh).expect("read"), None);

    let state_bytes = encode_state(&mut SplitMix64::new(9), 20, 2);
    let (bare, state_h) = commit_pending(&state_bytes);
    assert_eq!(
        locate(&bare).expect("locate"),
        Located::Current {
            state: state_h,
            pointer: None
        }
    );
    let got = read(&bare).expect("read").expect("state");
    assert_eq!(got.encode().expect("enc"), state_bytes);
    assert_eq!(got.id().expect("id"), hashing::object_hash(ObjKind::PENDING.0, &state_bytes));

    let legacy = legacy_of(&mut SplitMix64::new(10), 32, 2);
    let (old, old_h) = commit_pending(&legacy);
    assert_eq!(
        locate(&old).expect("locate"),
        Located::Legacy {
            state: old_h,
            pointer: None
        }
    );
    assert!(j1_state::is_rebuild_from_git(&read(&old).expect_err("legacy")));
    let ch = J1Walker
        .children(ObjKind::PENDING, Repr::Full, &legacy)
        .expect("five roots");
    assert_eq!(ch.len(), 5);

    let entry_bytes = replay::encode_checkpoint(&Hash([7; 32]), &Hash([8; 32]));
    let (as_pending, _) = commit_pending(&entry_bytes);
    let err = locate(&as_pending).expect_err("checkpoint pending");
    assert_eq!(corrupt_what(&err), Some("the pending set is a checkpoint entry"), "{err}");

    let (unknown, _) = commit_pending(&[0x05]);
    let err = locate(&unknown).expect_err("unknown");
    assert_eq!(corrupt_what(&err), Some("unknown replay object"), "{err}");

    let (empty_ptr, _) = commit_pending(&replay::encode_pointer(None, &LocalRoots::empty()));
    let err = locate(&empty_ptr).expect_err("empty pointer");
    assert_eq!(corrupt_what(&err), Some("replay state pointer is not canonical"), "{err}");

    let mut held = open();
    let none = commit_object(&mut held, ObjKind::PENDING, &pointer_bytes(None));
    {
        let mut txn = held.begin(WriteClass::Normal, budget()).expect("begin");
        txn.set_local(LocalChange::SetPending(Some(none))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    assert_eq!(locate(&held).expect("unreplayed"), Located::Unreplayed { pointer: Some(none) });
    assert_eq!(read(&held).expect("read"), None);

    let mut linked = open();
    let cur = commit_object(&mut linked, ObjKind::PENDING, &state_bytes);
    let ptr = commit_object(&mut linked, ObjKind::PENDING, &pointer_bytes(Some(&cur)));
    {
        let mut txn = linked.begin(WriteClass::Normal, budget()).expect("begin");
        txn.set_local(LocalChange::SetPending(Some(ptr))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    assert_eq!(
        locate(&linked).expect("current"),
        Located::Current {
            state: cur,
            pointer: Some(ptr)
        }
    );
    assert_eq!(read(&linked).expect("read").expect("state").encode().expect("enc"), state_bytes);

    let mut to_old = open();
    let old_state = commit_object(&mut to_old, ObjKind::PENDING, &legacy);
    let old_ptr = commit_object(&mut to_old, ObjKind::PENDING, &pointer_bytes(Some(&old_state)));
    {
        let mut txn = to_old.begin(WriteClass::Normal, budget()).expect("begin");
        txn.set_local(LocalChange::SetPending(Some(old_ptr))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    assert_eq!(
        locate(&to_old).expect("legacy"),
        Located::Legacy {
            state: old_state,
            pointer: Some(old_ptr)
        }
    );
    assert!(j1_state::is_rebuild_from_git(&read(&to_old).expect_err("legacy")));

    let (missing, _) = commit_pending(&pointer_bytes(Some(&Hash([0xEE; 32]))));
    assert!(matches!(locate(&missing), Err(Error::NotFound)));

    let mut blob_store = open();
    let blob = commit_object(&mut blob_store, ObjKind::BLOB, b"nope");
    let blob_ptr = commit_object(&mut blob_store, ObjKind::PENDING, &pointer_bytes(Some(&blob)));
    {
        let mut txn = blob_store.begin(WriteClass::Normal, budget()).expect("begin");
        txn.set_local(LocalChange::SetPending(Some(blob_ptr))).expect("set");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let err = locate(&blob_store).expect_err("blob");
    assert_eq!(corrupt_what(&err), Some("object is not a replay object"), "{err}");

    let (short_old, _) = commit_pending(&[j1_state::LEGACY_STATE_FORMAT]);
    assert!(matches!(locate(&short_old), Err(Error::Corrupt { .. })));
    assert!(j1_state::is_rebuild_from_git(
        &J1State::decode(&[j1_state::LEGACY_STATE_FORMAT]).expect_err("bytes")
    ));

    let commit = Hash([0xC0; 32]);
    let mut stored = open();
    let named = commit_object(&mut stored, ObjKind::PENDING, &state_bytes);
    let entry = replay::encode_checkpoint(&named, &commit);
    let (st, got_commit) = checkpoint(&stored, &entry).expect("checkpoint");
    assert_eq!(got_commit, commit);
    assert_eq!(st.encode().expect("enc"), state_bytes);
    assert_eq!(J1Walker.children(ObjKind::PENDING, Repr::Full, &entry).expect("children"), vec![named, commit]);

    let mut old_stored = open();
    let named_old = commit_object(&mut old_stored, ObjKind::PENDING, &legacy);
    let old_entry = replay::encode_checkpoint(&named_old, &commit);
    assert!(j1_state::is_rebuild_from_git(&checkpoint(&old_stored, &old_entry).expect_err("old")));

    let err = checkpoint(&open(), &[replay::CHECKPOINT_FORMAT]).expect_err("short entry");
    assert!(matches!(err, Error::Corrupt { .. }));
    let err = checkpoint(&open(), &replay::encode_checkpoint(&Hash([0xEE; 32]), &commit)).expect_err("missing");
    assert!(matches!(err, Error::NotFound));

    let mut named_blob = open();
    let blob_h = commit_object(&mut named_blob, ObjKind::BLOB, b"x");
    let err = checkpoint(&named_blob, &replay::encode_checkpoint(&blob_h, &commit)).expect_err("blob");
    assert_eq!(corrupt_what(&err), Some("object is not a replay object"), "{err}");

    let mut named_ptr = open();
    let ptr_h = commit_object(&mut named_ptr, ObjKind::PENDING, &pointer_bytes(None));
    let err = checkpoint(&named_ptr, &replay::encode_checkpoint(&ptr_h, &commit)).expect_err("pointer");
    assert_eq!(
        corrupt_what(&err),
        Some("a pointer or checkpoint names an object that is not a replay state"),
        "{err}"
    );
}
