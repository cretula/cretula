// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Cross-check of `tests/ref_py/j1_state_vectors.json` against `j1_state`.
//! The Python reference writes the file. This test rebuilds each row.

#![cfg(feature = "store")]

use std::collections::BTreeMap;

use cretula::Hash;
use cretula::error::Error;
use cretula::evidence::{AnchorStatement, PublicKey};
use cretula::j1_state::{
    self, AnchorLeaf, Carry, GateKey, GrantUsage, J1State, ObjectCode, Stamp, WindowEvent,
};
use cretula::prolly;
use cretula::replay::{self, LocalRoots};
use cretula::storage::{ObjKind, ObjectWalker, Repr};

const VECTORS: &str = include_str!("ref_py/j1_state_vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hash_of(s: &str) -> Hash {
    let v = unhex(s);
    assert_eq!(v.len(), 32, "hash len");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Hash(a)
}

fn need<'a>(row: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    row.get(key).map(String::as_str).unwrap_or_else(|| panic!("missing {key} in {}", row.get("name").map(String::as_str).unwrap_or("?")))
}

fn class(e: &Error) -> &'static str {
    if j1_state::is_rebuild_from_git(e) {
        "rebuild"
    } else if matches!(e, Error::Corrupt { .. }) {
        "corrupt"
    } else if matches!(e, Error::Invalid { .. }) {
        "invalid"
    } else {
        "other"
    }
}

fn code_of(s: &str) -> ObjectCode {
    match s {
        "1" => ObjectCode::Claim,
        "2" => ObjectCode::Grant,
        "3" => ObjectCode::Adopt,
        "4" => ObjectCode::Revert,
        "5" => ObjectCode::Seal,
        other => panic!("object code {other}"),
    }
}

fn owners_of(s: &str) -> Vec<u8> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(',').map(|p| p.parse::<u8>().expect("owner")).collect()
    }
}

fn chain(owners: &[u8]) -> Vec<AnchorStatement> {
    let mut out = Vec::new();
    for (i, &owner) in owners.iter().enumerate() {
        let prev = out.last().map(|s: &AnchorStatement| s.id().expect("anchor id"));
        out.push(AnchorStatement {
            seq: u64::try_from(i).expect("seq"),
            prev,
            owner_keys: vec![PublicKey::Ed25519([owner; 32])],
            maintainer_keys: Vec::new(),
            release_keys: Vec::new(),
            automation_keys: Vec::new(),
            revoked: Vec::new(),
            release_floor: 0,
            withdrawn: Vec::new(),
            sigs: Vec::new(),
        });
    }
    out
}

fn state_of(row: &BTreeMap<String, String>) -> J1State {
    J1State {
        id_len: need(row, "id_len").parse().expect("id_len"),
        cursor: unhex(need(row, "cursor")),
        commit: hash_of(need(row, "commit")),
        rule_version: need(row, "rule_version").parse().expect("rule"),
        config: hash_of(need(row, "config")),
        files: hash_of(need(row, "files")),
        paths: hash_of(need(row, "paths")),
        open: hash_of(need(row, "open")),
        closed: hash_of(need(row, "closed")),
        purged: hash_of(need(row, "purged")),
        gate: hash_of(need(row, "gate")),
    }
}

fn key_of(row: &BTreeMap<String, String>) -> GateKey {
    match need(row, "kind") {
        "anchor" => GateKey::Anchor,
        "control" => GateKey::Control {
            table: need(row, "table").to_owned(),
            id: need(row, "id").to_owned(),
        },
        "stamp" => GateKey::Stamp {
            object: code_of(need(row, "code")),
            id: hash_of(need(row, "obj")),
        },
        "grant" => GateKey::Grant { grant_id: hash_of(need(row, "grant")) },
        "window" => GateKey::Window {
            event_ms: need(row, "event_ms").parse().expect("event_ms"),
            actor: need(row, "actor").to_owned(),
            change: hash_of(need(row, "change")),
        },
        other => panic!("key kind {other}"),
    }
}

fn carry_of(seal: &str, ms: &str) -> Option<Carry> {
    if seal.is_empty() {
        None
    } else {
        Some(Carry { seal_id: hash_of(seal), carry_ms: ms.parse().expect("carry_ms") })
    }
}

fn stamp_of(row: &BTreeMap<String, String>, prefix: &str) -> Stamp {
    let seal = need(row, &format!("{prefix}seal"));
    let carry_ms = need(row, &format!("{prefix}carry_ms"));
    Stamp {
        verdict: need(row, &format!("{prefix}verdict")) == "1",
        event_ms: need(row, &format!("{prefix}event_ms")).parse().expect("event_ms"),
        reason: need(row, &format!("{prefix}reason")).to_owned(),
        carry: carry_of(seal, carry_ms),
    }
}

fn usage_of(row: &BTreeMap<String, String>, prefix: &str) -> GrantUsage {
    GrantUsage {
        insert: need(row, &format!("{prefix}insert")).parse().expect("insert"),
        modify: need(row, &format!("{prefix}modify")).parse().expect("modify"),
        delete: need(row, &format!("{prefix}delete")).parse().expect("delete"),
        level: need(row, &format!("{prefix}level")).parse().expect("level"),
        loss: need(row, &format!("{prefix}loss")).parse().expect("loss"),
    }
}

fn children_of(s: &str) -> Vec<Hash> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(',').map(hash_of).collect()
    }
}

fn check(row: &BTreeMap<String, String>) {
    let name = need(row, "name");
    let expect = need(row, "expect");
    match need(row, "op") {
        "empty_root" => assert_eq!(hex(&prolly::empty_root().0), need(row, "bytes"), "{name}"),
        "state_encode" => match state_of(row).encode() {
            Ok(b) => {
                let st = state_of(row);
                assert_eq!(expect, "ok", "{name}");
                assert_eq!(hex(&b), need(row, "bytes"), "{name}");
                assert_eq!(J1State::decode(&b).expect(name), st, "{name}");
                assert_eq!(hex(&st.id().expect(name).0), need(row, "object_id"), "{name}");
                assert_eq!(st.roots().len(), 6, "{name}");
            }
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "state_decode" => match J1State::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "key_encode" => match key_of(row).encode() {
            Ok(b) => {
                assert_eq!(expect, "ok", "{name}");
                assert_eq!(hex(&b), need(row, "bytes"), "{name}");
                assert_eq!(GateKey::decode(&b).expect(name), key_of(row), "{name}");
            }
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "key_decode" => match GateKey::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "stamp_encode" => {
            let stamp = stamp_of(row, "");
            match stamp.encode() {
                Ok(b) => {
                    assert_eq!(expect, "ok", "{name}");
                    assert_eq!(hex(&b), need(row, "bytes"), "{name}");
                    assert_eq!(Stamp::decode(&b).expect(name), stamp, "{name}");
                    assert_eq!(stamp.counts(), need(row, "counts") == "1", "{name}");
                }
                Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
            }
        }
        "stamp_decode" => match Stamp::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "stamp_replace" => {
            let got = Stamp::may_replace(&stamp_of(row, "old_"), &stamp_of(row, "new_"));
            assert_eq!(if got { "yes" } else { "no" }, expect, "{name}");
        }
        "usage_encode" => {
            let usage = usage_of(row, "");
            let b = usage.encode();
            assert_eq!(expect, "ok", "{name}");
            assert_eq!(hex(&b), need(row, "bytes"), "{name}");
            assert_eq!(GrantUsage::decode(&b).expect(name), usage, "{name}");
        }
        "usage_decode" => match GrantUsage::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "usage_replace" => {
            let got = GrantUsage::may_replace(&usage_of(row, "old_"), &usage_of(row, "new_"));
            assert_eq!(if got { "yes" } else { "no" }, expect, "{name}");
        }
        "window_encode" => {
            let ev = WindowEvent { score: need(row, "score").parse().expect("score") };
            let b = ev.encode();
            assert_eq!(expect, "ok", "{name}");
            assert_eq!(hex(&b), need(row, "bytes"), "{name}");
            assert_eq!(WindowEvent::decode(&b).expect(name), ev, "{name}");
        }
        "window_decode" => match WindowEvent::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "anchor_encode" => {
            let owners = owners_of(need(row, "owners"));
            if owners.is_empty() {
                assert_eq!(expect, "invalid", "{name}");
                assert!(matches!(AnchorLeaf::new(Vec::new()), Err(Error::Invalid { .. })), "{name}");
            } else {
                let leaf = AnchorLeaf::new(chain(&owners)).unwrap_or_else(|e| panic!("{name}: {e}"));
                let b = leaf.encode();
                assert_eq!(expect, "ok", "{name}");
                assert_eq!(hex(&b), need(row, "bytes"), "{name}");
                assert_eq!(hex(&leaf.tail().0), need(row, "tail"), "{name}");
                assert_eq!(AnchorLeaf::decode(&b).unwrap_or_else(|e| panic!("{name}: {e}")), leaf, "{name}");
            }
        }
        "anchor_decode" => match AnchorLeaf::decode(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "pointer_encode" => {
            let state = if need(row, "state").is_empty() { None } else { Some(hash_of(need(row, "state"))) };
            let roots = LocalRoots {
                checkpoints: hash_of(need(row, "checkpoints")),
                erased: hash_of(need(row, "erased")),
                imports: hash_of(need(row, "imports")),
            };
            let b = replay::encode_pointer(state.as_ref(), &roots);
            assert_eq!(hex(&b), need(row, "bytes"), "{name}");
            match replay::decode_pointer(&b) {
                Ok((got, got_roots)) => {
                    assert_eq!(expect, "ok", "{name}");
                    assert_eq!(got, state, "{name}");
                    assert_eq!(got_roots, roots, "{name}");
                }
                Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
            }
        }
        "pointer_decode" => match replay::decode_pointer(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "checkpoint_encode" => {
            let state = hash_of(need(row, "state"));
            let commit = hash_of(need(row, "commit"));
            let b = replay::encode_checkpoint(&state, &commit);
            assert_eq!(expect, "ok", "{name}");
            assert_eq!(hex(&b), need(row, "bytes"), "{name}");
            assert_eq!(replay::decode_checkpoint(&b).expect(name), (state, commit), "{name}");
        }
        "checkpoint_decode" => match replay::decode_checkpoint(&unhex(need(row, "bytes"))) {
            Ok(_) => assert_eq!(expect, "ok", "{name}"),
            Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
        },
        "walk" => {
            let repr = if row.get("repr").map(String::as_str) == Some("masked") { Repr::Masked } else { Repr::Full };
            let bytes = unhex(need(row, "bytes"));
            match j1_state::WALKER.children(ObjKind::PENDING, repr, &bytes) {
                Ok(v) => {
                    assert_eq!(expect, "ok", "{name}");
                    assert_eq!(v, children_of(need(row, "children")), "{name}");
                }
                Err(e) => assert_eq!(class(&e), expect, "{name}: {e}"),
            }
        }
        other => panic!("{name}: unknown op {other}"),
    }
}

#[test]
fn vectors_match_the_engine() {
    let rows = cases();
    assert!(rows.len() >= 40, "{}", rows.len());
    for row in &rows {
        check(row);
    }
    eprintln!("j1_state_vectors: {} cases", rows.len());
}

// ---------------------------------------------------------------- JSON (strings, objects, arrays; no escapes)

enum Json {
    Str(String),
    Obj(BTreeMap<String, Json>),
    Arr(Vec<Json>),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn bump(&mut self) -> u8 {
        assert!(self.i < self.b.len(), "truncated json");
        let c = self.b[self.i];
        self.i += 1;
        c
    }

    fn string(&mut self) -> String {
        assert_eq!(self.bump(), b'"');
        let start = self.i;
        while self.i < self.b.len() && self.b[self.i] != b'"' {
            assert_ne!(self.b[self.i], b'\\', "escapes are not used");
            self.i += 1;
        }
        let out = std::str::from_utf8(&self.b[start..self.i]).expect("utf-8").to_owned();
        assert_eq!(self.bump(), b'"');
        out
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'"' => Json::Str(self.string()),
            b'{' => {
                self.i += 1;
                let mut out = BTreeMap::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(out);
                    }
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        self.ws();
                    }
                    let k = self.string();
                    self.ws();
                    assert_eq!(self.bump(), b':');
                    out.insert(k, self.value());
                }
            }
            b'[' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b']' {
                        self.i += 1;
                        return Json::Arr(out);
                    }
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        self.ws();
                    }
                    out.push(self.value());
                }
            }
            other => panic!("json value {other}"),
        }
    }
}

fn cases() -> Vec<BTreeMap<String, String>> {
    let mut p = Parser { b: VECTORS.as_bytes(), i: 0 };
    let Json::Obj(top) = p.value() else { panic!("top") };
    let Json::Arr(items) = top.get("cases").expect("cases") else { panic!("cases") };
    items
        .iter()
        .map(|item| {
            let Json::Obj(obj) = item else { panic!("case") };
            obj.iter()
                .map(|(k, v)| {
                    let Json::Str(s) = v else { panic!("field {k}") };
                    (k.clone(), s.clone())
                })
                .collect()
        })
        .collect()
}
