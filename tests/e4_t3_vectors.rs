// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Cross-checks the engine against `tests/ref_py/e4t3_vectors.json`, vector by
//! vector. The reference (`tests/ref_py/e4t3_ref.py`, `design` model) uses
//! integer keys and ids; here each vector is rebuilt with real test keys
//! (key `k` is the fixed test seed `[k; 32]`), real claim ids, batch roots,
//! and signed seals, and the engine's reasons, batch and carry coverage,
//! and `check_batch` results must equal the vector's. Every key here is test
//! only.
//!
//! Integer stand-ins: a number `n` that is not a claim or batch of the
//! vector becomes the hash whose first 8 bytes are `n` big-endian (zero for
//! 0); claims other than `retract` and `purge` get a body field `n` so that
//! two claims with the same content keep apart ids. Vectors the engine
//! cannot express are listed in [`MODEL_ONLY`].

#![cfg(feature = "build")]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{
    ActorKey, AnchorStatement, Batch, Claim, Judge, NAMESPACE, PublicKey, Reason, Revocation, Revoked, Role, Scope, Seal,
    Sig, SignedClaim, Subject, Table, TrustView, verify_anchor_chain,
};
use e4_common::{public_key, seed, sshsig_sign};

const VECTORS: &str = include_str!("ref_py/e4t3_vectors.json");

/// Vectors only the integer model can state, and why.
const MODEL_ONLY: [(&str, &str); 3] = [
    ("duplicate-claim", "a table holds one claim per id"),
    ("canonical-false", "a stand-in for bytes that do not decode"),
    ("self-supersede-counts", "a claim id covers supersedes, so no claim names itself"),
];

// ---------------------------------------------------------------- minimal JSON reader (from rsa_vectors.rs)

#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Json {
        let mut p = Parser { b: text.as_bytes(), i: 0 };
        let v = p.value();
        p.ws();
        assert_eq!(p.i, p.b.len(), "json: trailing text");
        v
    }

    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn field(&self, key: &str) -> &Json {
        self.get(key).unwrap_or_else(|| panic!("json: no field {key}"))
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("json: not a string: {other:?}"),
        }
    }

    fn items(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("json: not an array: {other:?}"),
        }
    }

    fn int(&self) -> i64 {
        match self {
            Json::Num(n) => n.parse().expect("json: integer"),
            other => panic!("json: not a number: {other:?}"),
        }
    }

    fn entries(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(m) => m,
            other => panic!("json: not an object: {other:?}"),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.ws();
        *self.b.get(self.i).expect("json: unexpected end")
    }

    fn eat(&mut self, c: u8) {
        assert_eq!(self.peek(), c, "json: expected {} at {}", c as char, self.i);
        self.i += 1;
    }

    fn lit(&mut self, word: &str, v: Json) -> Json {
        assert!(self.b[self.i..].starts_with(word.as_bytes()), "json: bad literal at {}", self.i);
        self.i += word.len();
        v
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                if self.peek() == b'}' {
                    self.i += 1;
                    return Json::Obj(out);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    out.push((k, self.value()));
                    match self.peek() {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(out);
                        }
                        c => panic!("json: unexpected {} at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut out = Vec::new();
                if self.peek() == b']' {
                    self.i += 1;
                    return Json::Arr(out);
                }
                loop {
                    out.push(self.value());
                    match self.peek() {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(out);
                        }
                        c => panic!("json: unexpected {} at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            _ => {
                let start = self.i;
                while matches!(self.b.get(self.i), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.i += 1;
                }
                assert!(self.i > start, "json: unexpected byte at {start}");
                Json::Num(String::from_utf8(self.b[start..self.i].to_vec()).expect("ascii"))
            }
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("json: utf-8"),
                b'\\' => {
                    let e = self.b[self.i];
                    self.i += 1;
                    out.push(match e {
                        b'"' => b'"',
                        b'\\' => b'\\',
                        b'/' => b'/',
                        b'n' => b'\n',
                        _ => panic!("json: escape not used by the vectors at {}", self.i),
                    });
                }
                _ => {
                    assert!(c >= 0x20, "json: control byte in string");
                    out.push(c);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- keys and views

fn key(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

fn key_no(j: &Json) -> u8 {
    u8::try_from(j.int()).expect("key number")
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| key(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement, signers: &[u8]) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    let mut sigs: Vec<Sig> = signers.iter().map(|s| sig_over(*s, &msg)).collect();
    sigs.sort_by_key(|g| g.key().bytes());
    a.sigs = sigs;
    a
}

fn list(raw: Option<&Json>, name: &str, default: &[u8]) -> Vec<u8> {
    match raw {
        None => default.to_vec(),
        Some(o) => o.get(name).map_or_else(Vec::new, |v| v.items().iter().map(key_no).collect()),
    }
}

/// The vector's anchor (default owners 1, revoked owner 5, maintainer 4,
/// automation 9) and `_actors` (default ada 2, revoked 7; bob 6).
fn view_of(v: &Json) -> TrustView {
    let a = v.get("anchor");
    let owners = list(a, "owners", &[1]);
    let owner_revoked = list(a, "owner_revoked", &[5]);
    let maint = list(a, "maintainers", &[4]);
    let maint_revoked = list(a, "maintainer_revoked", &[]);
    let auto = list(a, "automation", &[9]);
    assert!(list(a, "automation_revoked", &[]).is_empty(), "not used by the vectors");
    let owners0 = [owners.clone(), owner_revoked.clone()].concat();
    let s0 = sign_anchor(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&owners0),
            maintainer_keys: keys(&[maint.clone(), maint_revoked.clone()].concat()),
            release_keys: vec![],
            automation_keys: keys(&auto),
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        &owners0,
    );
    let id0 = s0.id().expect("id");
    let mut chain = vec![s0.clone()];
    let revoked: Vec<Revoked> = owner_revoked
        .iter()
        .map(|s| (s, Role::Owner))
        .chain(maint_revoked.iter().map(|s| (s, Role::Maintainer)))
        .map(|(s, role)| Revoked {
            key: key(*s),
            role,
            kind: Revocation::Retired,
            cut: None,
        })
        .collect();
    if !revoked.is_empty() {
        let mut s1 = s0;
        s1.seq = 1;
        s1.prev = Some(id0);
        s1.owner_keys = keys(&owners);
        s1.maintainer_keys = keys(&maint);
        s1.revoked = revoked;
        chain.push(sign_anchor(s1, &owners[..1]));
    }
    let anchor = verify_anchor_chain(&chain, &id0, None).expect("chain").latest();
    let mut actors = Vec::new();
    let default_actors = Json::parse(
        r#"[{"name": "ada", "keys": [2], "revoked": [7]}, {"name": "bob", "keys": [6], "revoked": []}]"#,
    );
    for row in v.get("actors").unwrap_or(&default_actors).items() {
        let name = row.field("name").str();
        for (field, revoked) in [("keys", false), ("revoked", true)] {
            for k in row.get(field).map(Json::items).unwrap_or_default() {
                actors.push(ActorKey {
                    actor: name.to_owned(),
                    key: key(key_no(k)),
                    revoked,
                });
            }
        }
    }
    TrustView::new(anchor, &actors, Hash([0x77; 32]))
}

// ---------------------------------------------------------------- vectors to records

fn hn(n: i64) -> Hash {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&n.to_be_bytes());
    Hash(b)
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn body_value(j: &Json) -> Value {
    match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Num(_) => Value::Int(j.int()),
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(items) => match items.as_slice() {
            [Json::Str(tag), Json::Str(hex)] if tag == "bytes" => Value::Bytes(hex_bytes(hex)),
            _ => Value::List(items.iter().map(body_value).collect()),
        },
        Json::Obj(_) => panic!("object in a claim body"),
    }
}

struct Built {
    claims: Vec<(i64, SignedClaim, Hash)>,
    first_seen: Vec<(Hash, i64)>,
    ids: BTreeMap<i64, Hash>,
    batches: Vec<(i64, Batch)>,
    seals: Vec<(i64, Seal)>,
    reverts: Vec<Hash>,
}

fn build(v: &Json) -> Built {
    let raw_claims = v.get("claims").map(Json::items).unwrap_or_default();
    let all: BTreeSet<i64> = raw_claims.iter().map(|c| c.field("n").int()).collect();
    let mut ids: BTreeMap<i64, Hash> = BTreeMap::new();
    let refer = |ids: &BTreeMap<i64, Hash>, n: i64| match ids.get(&n) {
        Some(h) => *h,
        None => {
            assert!(!all.contains(&n), "claim {n} is named before it is built");
            hn(n)
        }
    };
    let mut claims = Vec::new();
    let mut first_seen = Vec::new();
    for c in raw_claims {
        let n = c.field("n").int();
        let kind = c.field("kind").str().to_owned();
        let subject = match c.get("subject") {
            None => Subject::Version {
                table: "notes".into(),
                id: "n1".into(),
                content_hash: hn(11),
            },
            Some(s) => {
                let s = s.items();
                match s[0].str() {
                    "version" => Subject::Version {
                        table: s[1].str().into(),
                        id: s[2].str().into(),
                        content_hash: hn(s[3].int()),
                    },
                    "key" => Subject::Key {
                        ns: s[1].str().into(),
                        key: s[2].str().into(),
                    },
                    "claim" => Subject::Claim(refer(&ids, s[1].int())),
                    "batch" => Subject::Batch(hn(s[1].int())),
                    "change" => Subject::Change(hn(s[1].int())),
                    other => panic!("subject {other}"),
                }
            }
        };
        let mut body: Vec<(String, Value)> = match c.get("body") {
            None if kind == "confirm" => vec![("expires_ms".into(), Value::Int(1_000_000_000_000))],
            None => vec![],
            Some(b) => b
                .entries()
                .iter()
                .map(|(name, val)| {
                    let value = if name == "targets" {
                        Value::List(
                            val.items()
                                .iter()
                                .map(|t| {
                                    let t = t.items();
                                    Value::List(vec![
                                        Value::Str(t[0].str().into()),
                                        Value::Str(t[1].str().into()),
                                        Value::Bytes(hn(t[2].int()).0.to_vec()),
                                    ])
                                })
                                .collect(),
                        )
                    } else {
                        body_value(val)
                    };
                    (name.clone(), value)
                })
                .collect(),
        };
        if kind != "retract" && kind != "purge" {
            body.push(("n".into(), Value::Int(n)));
        }
        body.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let claim = Claim {
            kind,
            subject,
            actor: c.field("actor").str().into(),
            valid_ms: c.get("valid_ms").map_or(1_000, Json::int),
            body,
            session: hn(c.get("session").map_or(3, Json::int)),
            supersedes: match c.get("supersedes") {
                None | Some(Json::Null) => None,
                Some(s) => Some(refer(&ids, s.int())),
            },
        };
        let sig = c.field("sig").items();
        let sig = match sig[0].str() {
            "none" => None,
            "ok" => Some(sig_over(key_no(&sig[1]), &claim.signing_message().expect("msg"))),
            "bad" => Some(sig_over(key_no(&sig[1]), b"another message")),
            other => panic!("sig {other}"),
        };
        let sc = SignedClaim { claim, sig };
        let id = sc.claim.id().expect("id");
        assert!(ids.insert(n, id).is_none(), "claim {n} twice");
        match c.get("first_seen_ms") {
            None => first_seen.push((id, 1_000)),
            Some(Json::Null) => {}
            Some(f) => first_seen.push((id, f.int())),
        }
        let record_hash = hn(c.get("record_hash").map_or(n, Json::int));
        claims.push((n, sc, record_hash));
    }
    let mut batches = Vec::new();
    let mut roots: BTreeMap<i64, Hash> = BTreeMap::new();
    for b in v.get("batches").map(Json::items).unwrap_or_default() {
        let n = b.field("n").int();
        let ns = |f: &str| b.get(f).map(Json::items).unwrap_or_default().iter().map(Json::int).collect::<Vec<_>>();
        let items = b
            .get("items")
            .map(Json::items)
            .unwrap_or_default()
            .iter()
            .map(|i| {
                let table = i.field("table").str().to_owned();
                let row = i.field("row").int();
                let id = if table == "_claims" { refer(&ids, row) } else { hn(row) };
                (table, id.to_hex(), hn(i.field("hash").int()))
            })
            .collect();
        let batch = Batch::sorted(
            b.field("actor").str(),
            items,
            ns("claims").into_iter().map(|c| refer(&ids, c)).collect(),
            ns("sessions").into_iter().map(hn).collect(),
        );
        roots.insert(n, batch.root().expect("root"));
        batches.push((n, batch));
    }
    let mut seals = Vec::new();
    for s in v.get("seals").map(Json::items).unwrap_or_default() {
        assert!(s.get("bad_scope").is_none(), "not used by the vectors");
        let release = matches!(s.get("chain_release"), Some(Json::Bool(true)));
        let root_n = s.field("root").int();
        let mut x = Seal {
            scope: match s.field("scope").str() {
                "batch" => Scope::Batch,
                "carry" => Scope::Carry,
                "release" => Scope::Release,
                "snapshot" => Scope::Snapshot,
                other => panic!("scope {other}"),
            },
            root: roots.get(&root_n).copied().unwrap_or_else(|| hn(root_n)),
            state: None,
            chain: if release { "release".into() } else { String::new() },
            prev: s.get("prev").filter(|p| !matches!(p, Json::Null)).map(|p| hn(p.int())),
            seq: s.get("seq").map_or(0, |q| u64::try_from(q.int()).expect("seq")),
            actor: s.field("actor").str().into(),
            time_ms: 1_000,
            sig: sig_over(1, b"placeholder"),
        };
        let raw = s.get("sig").map(Json::items);
        let (how, by) = match raw {
            None => ("ok", 1),
            Some(r) => (r[0].str(), key_no(&r[1])),
        };
        x.sig = Sig::ed25519(public_key(&seed(by)), [0; 64]);
        let msg = x.signing_message().expect("msg");
        x.sig = sig_over(by, if how == "ok" { &msg[..] } else { &b"another message"[..] });
        seals.push((s.field("n").int(), x));
    }
    let reverts = v.get("reverts").map(Json::items).unwrap_or_default().iter().map(|r| hn(r.int())).collect();
    Built {
        claims,
        first_seen,
        ids,
        batches,
        seals,
        reverts,
    }
}

fn numbers(set: &BTreeSet<Hash>, ids: &BTreeMap<i64, Hash>) -> Vec<i64> {
    ids.iter().filter(|(_, h)| set.contains(*h)).map(|(n, _)| *n).collect()
}

fn ns_of(j: &Json) -> Vec<i64> {
    let mut v: Vec<i64> = j.items().iter().map(Json::int).collect();
    v.sort_unstable();
    v
}

#[test]
fn engine_matches_the_reference_vectors() {
    let doc = Json::parse(VECTORS);
    assert_eq!(doc.field("prefix").str(), "cretula");
    let mut compared = 0;
    let mut skipped = Vec::new();
    let mut failures = Vec::new();
    for v in doc.field("vectors").items() {
        let name = v.field("name").str();
        if MODEL_ONLY.iter().any(|(n, _)| *n == name) {
            skipped.push(name);
            continue;
        }
        let expect = v.field("expect");
        let view = view_of(v);
        let b = build(v);
        let verified: Vec<_> = b.seals.iter().filter_map(|(_, x)| x.verified().ok()).collect();
        let mut t = Table::new();
        for (_, c, rh) in &b.claims {
            t.claim(c, *rh).expect("id");
        }
        for (_, batch) in &b.batches {
            t.batch(batch).expect("root");
        }
        for x in &verified {
            t.seal(x);
        }
        for r in &b.reverts {
            t.revert(*r);
        }
        for (id, ms) in &b.first_seen {
            t.first_seen(*id, *ms);
        }
        let as_of = v.get("as_of_ms").map_or(5_000, Json::int);
        let j = Judge::new(&view, &t);
        let mut check = |what: &str, got: String, want: String| {
            if got != want {
                failures.push(format!("{name} {what}: engine {got}, reference {want}"));
            }
        };
        if let Some(reasons) = expect.get("reason") {
            for (n, want) in reasons.entries() {
                let n: i64 = n.parse().expect("claim number");
                let got = j.status(&b.ids[&n], as_of).map(Reason::code);
                let want = match want {
                    Json::Null => None,
                    w => Some(w.str()),
                };
                check(&format!("claim {n}"), format!("{got:?}"), format!("{want:?}"));
            }
        }
        if let Some(w) = expect.get("batch_covers") {
            check("batch covers", format!("{:?}", numbers(j.batch_covered(), &b.ids)), format!("{:?}", ns_of(w)));
        }
        if let Some(w) = expect.get("carry_covers") {
            check("carry covers", format!("{:?}", numbers(j.carried(), &b.ids)), format!("{:?}", ns_of(w)));
        }
        if let Some(w) = expect.get("check_batch") {
            for (n, want) in w.entries() {
                let n: i64 = n.parse().expect("seal number");
                let (_, x) = b.seals.iter().find(|(m, _)| *m == n).expect("seal");
                let got = match b.batches.iter().find(|(_, batch)| batch.root().ok() == Some(x.root)) {
                    None => "bad-scope",
                    Some((_, batch)) => match x.check_batch(batch, |id| t.get(id).map(|c| &c.claim)) {
                        Ok(()) => "ok",
                        Err(f) => f.code(),
                    },
                };
                check(&format!("check_batch {n}"), got.to_owned(), want.str().to_owned());
            }
        }
        compared += 1;
    }
    eprintln!("e4t3_vectors.json: {compared} compared, model only: {skipped:?}");
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(skipped.len(), MODEL_ONLY.len());
    assert!(compared >= 60, "{compared} vectors");
}
