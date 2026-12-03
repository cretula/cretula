// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! system table layouts, session headers and their ids, the synthetic
//! `unattributed` header, opening a session, the publish check for session
//! headers, deletion reasons, named references, and `local-archive/`.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::base64;
use cretula::ce::{self, Value};
use cretula::commit::{self, AttribEntry, Attribution, Commit, DbRoot, GitSource, RefKind};
use cretula::evidence::{PublicKey, Sig};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Nonce, Record};
use cretula::refs;
use cretula::session::{self, Deletion, Session, SessionKind, SessionReasons};
use cretula::sshsig;
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, BackendTxn, Durability, Head, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::{
    self, Adopt, AdoptKind, Grant, GrantLimits, Report, Revert, ScopeRule, SignedGrant, Suspension, SystemRecord,
};
use cretula::trash::{self, NoReasons, TrashFilter};

mod t4b_common;

type Res<T> = cretula::Result<T>;

fn code<T>(r: Res<T>) -> Result<T, &'static str> {
    r.map_err(|e| e.code())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic nonces for tests.
fn nonces(seed: u64) -> impl FnMut() -> Res<Nonce> {
    let mut n = seed << 32;
    move || {
        n += 1;
        let d = sha256(&n.to_be_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Ok(out)
    }
}

fn manual_id(domain: &[u8], fields: Vec<(&str, Value)>) -> Hash {
    let map = Value::Map(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
    let mut bytes = domain.to_vec();
    bytes.extend(ce::encode(&map).expect("ce"));
    Hash(sha256(&bytes))
}

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn bytes(x: &Hash) -> Value {
    Value::Bytes(x.0.to_vec())
}

fn s(x: &str) -> Value {
    Value::Str(x.to_owned())
}

fn sample() -> Session {
    Session {
        actor: "agent-a".into(),
        parent: Some(h(1)),
        kind: SessionKind::Migration,
        grant: Some(h(2)),
        instruction_ref: "T-17".into(),
        instruction_hash: h(3),
        tool: "tool 1.0".into(),
        proposal_hash: Some(h(4)),
        scope: Some("table:note".into()),
        touched: vec![("card".into(), "1".into()), ("note".into(), "a".into())],
        deletes: vec![Deletion {
            table: "note".into(),
            id: "b".into(),
            reason: "duplicate".into(),
        }],
        started_ms: 1_700_000_000_000,
    }
}

fn plain(actor: &str) -> Session {
    Session {
        actor: actor.into(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: format!("ref-{actor}"),
        instruction_hash: Hash(sha256(actor.as_bytes())),
        tool: "test".into(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1,
    }
}

fn round_trip<T: SystemRecord + PartialEq + std::fmt::Debug>(v: &T, seed: u64) -> Record {
    let rec = v.to_record(&mut nonces(seed)).expect("to record");
    assert_eq!(rec.table, T::TABLE);
    assert_eq!(rec.id, v.id().expect("id").to_hex());
    let back = Record::decode(&rec.encode().expect("encode")).expect("decode");
    assert_eq!(&T::from_record(&back).expect("from record"), v);
    rec
}

fn fields_of(rec: &Record) -> Vec<(String, Value)> {
    rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect()
}

/// A record of `T`'s table with `fields` and id `id`.
fn raw(table: &str, id: &str, fields: Vec<(String, Value)>) -> Record {
    let mut r = Record::new(table, id);
    let mut n = nonces(99);
    for (name, value) in fields {
        r.fields.push(Field {
            name,
            nonce: n().expect("nonce"),
            value,
        });
    }
    r
}

// ---------------------------------------------------------------- session header

#[test]
fn session_header_round_trip_and_id() {
    let s1 = sample();
    let rec = round_trip(&s1, 1);
    let names: Vec<&str> = rec.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "actor",
            "parent",
            "kind",
            "grant",
            "instruction_ref",
            "instruction_hash",
            "tool",
            "proposal_hash",
            "scope",
            "touched",
            "deletes",
            "started_ms"
        ]
    );
    let want = manual_id(
        b"cretula/v1/session\0",
        vec![
            ("actor", s("agent-a")),
            ("parent", bytes(&h(1))),
            ("kind", s("migration")),
            ("grant", bytes(&h(2))),
            ("instruction_ref", s("T-17")),
            ("instruction_hash", bytes(&h(3))),
            ("tool", s("tool 1.0")),
            ("proposal_hash", bytes(&h(4))),
            ("scope", s("table:note")),
            ("touched", Value::List(vec![Value::List(vec![s("card"), s("1")]), Value::List(vec![s("note"), s("a")])])),
            ("deletes", Value::List(vec![Value::List(vec![s("note"), s("b"), s("duplicate")])])),
            ("started_ms", Value::Int(1_700_000_000_000)),
        ],
    );
    assert_eq!(s1.id().expect("id"), want, "id = SHA256(domain || CE(twelve fields))");
    // Nonces are not in the id.
    let other = s1.to_record(&mut nonces(2)).expect("record");
    assert_ne!(other.hash().expect("hash"), rec.hash().expect("hash"));
    assert_eq!(other.id, rec.id);
    // Absent options are null fields, and round-trip.
    let p = plain("x");
    let prec = round_trip(&p, 3);
    assert_eq!(prec.fields[1].value, Value::Null);
    assert_eq!(prec.fields[8].value, Value::Null);
    for kind in [SessionKind::Work, SessionKind::Migration, SessionKind::Revert, SessionKind::Maintenance] {
        round_trip(&Session { kind, ..sample() }, 4);
    }
    assert_eq!(s1.reason_for("note", "b"), Some("duplicate"));
    assert_eq!(s1.reason_for("note", "a"), None);
}

#[test]
fn session_id_covers_every_field() {
    let base = sample();
    let edits: [fn(&mut Session); 12] = [
        |s| s.actor = "agent-b".into(),
        |s| s.parent = None,
        |s| s.kind = SessionKind::Work,
        |s| s.grant = None,
        |s| s.instruction_ref = "T-18".into(),
        |s| s.instruction_hash = h(5),
        |s| s.tool = "tool 1.1".into(),
        |s| s.proposal_hash = None,
        |s| s.scope = None,
        |s| {
            s.touched.pop();
        },
        |s| s.deletes[0].reason = "other".into(),
        |s| s.started_ms += 1,
    ];
    let mut ids = BTreeSet::new();
    ids.insert(base.id().expect("id"));
    for (i, e) in edits.iter().enumerate() {
        let mut v = base.clone();
        e(&mut v);
        assert!(ids.insert(v.id().expect("id")), "field {i} is not in the id");
        round_trip(&v, 10 + i as u64);
    }
    assert_eq!(ids.len(), 13);
}

#[test]
fn session_header_rules() {
    let bad: Vec<(&str, Session)> = vec![
        ("empty actor", Session { actor: String::new(), ..sample() }),
        ("zero instruction hash", Session { instruction_hash: Hash::ZERO, ..sample() }),
        ("zero parent", Session { parent: Some(Hash::ZERO), ..sample() }),
        ("zero grant", Session { grant: Some(Hash::ZERO), ..sample() }),
        ("zero proposal", Session { proposal_hash: Some(Hash::ZERO), ..sample() }),
        ("start 0", Session { started_ms: 0, ..sample() }),
        (
            "touched unsorted",
            Session { touched: vec![("note".into(), "a".into()), ("card".into(), "1".into())], ..sample() },
        ),
        (
            "touched repeated",
            Session { touched: vec![("note".into(), "a".into()), ("note".into(), "a".into())], ..sample() },
        ),
        ("touched empty table", Session { touched: vec![(String::new(), "a".into())], ..sample() }),
        ("touched NUL id", Session { touched: vec![("note".into(), "a\0".into())], ..sample() }),
        (
            "deletes unsorted",
            Session {
                deletes: vec![
                    Deletion { table: "note".into(), id: "b".into(), reason: "x".into() },
                    Deletion { table: "note".into(), id: "a".into(), reason: "y".into() },
                ],
                ..sample()
            },
        ),
        (
            "deletes repeated",
            Session {
                deletes: vec![
                    Deletion { table: "note".into(), id: "a".into(), reason: "x".into() },
                    Deletion { table: "note".into(), id: "a".into(), reason: "y".into() },
                ],
                ..sample()
            },
        ),
    ];
    for (what, v) in &bad {
        assert_eq!(code(v.id()), Err("Invalid"), "{what}");
        assert_eq!(code(v.to_record(&mut nonces(1))), Err("Invalid"), "{what}");
    }
    // Records that are not the canonical layout are refused.
    let good = sample().to_record(&mut nonces(1)).expect("record");
    let mut f = fields_of(&good);
    let id = good.id.clone();
    let tbl = session::SESSIONS_TABLE;
    let mut swapped = f.clone();
    swapped.swap(0, 1);
    let mut extra = f.clone();
    extra.push(("note".into(), Value::Null));
    let mut missing = f.clone();
    missing.pop();
    let mut kind_int = f.clone();
    kind_int[2].1 = Value::Int(1);
    let mut kind_other = f.clone();
    kind_other[2].1 = s("other");
    let mut short_hash = f.clone();
    short_hash[5].1 = Value::Bytes(vec![3; 31]);
    let mut bad_pair = f.clone();
    bad_pair[9].1 = Value::List(vec![Value::List(vec![s("note")])]);
    let mut renamed = f.clone();
    renamed[6].0 = "tools".into();
    for (what, fields) in [
        ("swapped", swapped),
        ("extra", extra),
        ("missing", missing),
        ("kind int", kind_int),
        ("kind other", kind_other),
        ("short hash", short_hash),
        ("bad pair", bad_pair),
        ("renamed", renamed),
    ] {
        assert_eq!(code(Session::from_record(&raw(tbl, &id, fields))), Err("Invalid"), "{what}");
    }
    // A header whose record id is not its id, or in another table.
    let other_id = plain("y").id().expect("id").to_hex();
    assert_eq!(code(Session::from_record(&raw(tbl, &other_id, f.clone()))), Err("Invalid"), "wrong id");
    assert_eq!(code(Session::from_record(&raw("_reverts", &id, f.clone()))), Err("Invalid"), "wrong table");
    // Changing a value without changing the id is caught.
    f[0].1 = s("agent-z");
    assert_eq!(code(Session::from_record(&raw(tbl, &id, f))), Err("Invalid"), "edited value");
}

#[test]
fn unattributed_header_is_fixed() {
    let fixed_hash = sha256(b"cretula/v1/unattributed\0");
    let pair = |t: &str, i: &str| (t.to_owned(), i.to_owned());
    let u = Session::unattributed(
        vec![pair("note", "b"), pair("card", "z"), pair("note", "a"), pair("note", "b")],
        vec![pair("note", "c"), pair("card", "d")],
        42,
    )
    .expect("unattributed");
    assert_eq!(u.actor, "unattributed");
    assert_eq!(u.parent, None);
    assert_eq!(u.kind, SessionKind::Work);
    assert_eq!(u.grant, None);
    assert_eq!(u.instruction_ref, "git-replay", "no git commit id in the header");
    assert_eq!(u.instruction_hash, Hash(fixed_hash));
    assert_eq!(u.tool, "load_git");
    assert_eq!(u.proposal_hash, None);
    assert_eq!(u.scope, None);
    assert_eq!(u.touched, vec![pair("card", "z"), pair("note", "a"), pair("note", "b")]);
    let del = |t: &str, i: &str| Deletion { table: t.into(), id: i.into(), reason: "undeclared".into() };
    assert_eq!(u.deletes, vec![del("card", "d"), del("note", "c")]);
    assert_eq!(u.started_ms, 42);
    assert!(u.is_unattributed());
    let want = manual_id(
        b"cretula/v1/session\0",
        vec![
            ("actor", s("unattributed")),
            ("parent", Value::Null),
            ("kind", s("work")),
            ("grant", Value::Null),
            ("instruction_ref", s("git-replay")),
            ("instruction_hash", Value::Bytes(fixed_hash.to_vec())),
            ("tool", s("load_git")),
            ("proposal_hash", Value::Null),
            ("scope", Value::Null),
            (
                "touched",
                Value::List(vec![
                    Value::List(vec![s("card"), s("z")]),
                    Value::List(vec![s("note"), s("a")]),
                    Value::List(vec![s("note"), s("b")]),
                ]),
            ),
            (
                "deletes",
                Value::List(vec![
                    Value::List(vec![s("card"), s("d"), s("undeclared")]),
                    Value::List(vec![s("note"), s("c"), s("undeclared")]),
                ]),
            ),
            ("started_ms", Value::Int(42)),
        ],
    );
    assert_eq!(u.id().expect("id"), want);
    // Any input order gives the same header, the same record, byte for byte.
    let again = Session::unattributed(
        vec![pair("note", "a"), pair("note", "b"), pair("card", "z")],
        vec![pair("card", "d"), pair("note", "c"), pair("card", "d")],
        42,
    )
    .expect("again");
    assert_eq!(again, u);
    let r1 = u.unattributed_record().expect("record");
    let r2 = again.unattributed_record().expect("record");
    assert_eq!(r1.encode().expect("encode"), r2.encode().expect("encode"));
    assert_eq!(Session::from_record(&r1).expect("decode"), u);
    let id = u.id().expect("id");
    for (i, f) in r1.fields.iter().enumerate() {
        let mut input = b"cretula/v1/session-nonce\0".to_vec();
        input.extend_from_slice(&id.0);
        input.push(i as u8);
        assert_eq!(f.nonce[..], sha256(&input)[..16], "nonce of field {i}");
    }
    // Limits.
    assert_eq!(code(Session::unattributed(Vec::new(), Vec::new(), 0)), Err("Invalid"));
    assert_eq!(code(Session::unattributed(vec![pair("", "a")], Vec::new(), 1)), Err("Invalid"));
    assert_eq!(code(sample().unattributed_record()), Err("Invalid"), "random headers take random nonces");
    // Another engine time or other records is another session.
    let later = Session::unattributed(u.touched.clone(), vec![pair("card", "d"), pair("note", "c")], 43).expect("later");
    assert_ne!(later.id().expect("id"), id);
    let fewer = Session::unattributed(vec![pair("card", "z")], vec![pair("card", "d"), pair("note", "c")], 42).expect("fewer");
    assert_ne!(fewer.id().expect("id"), id);
}

/// `unattributed` is a reserved actor: only the header rebuilt from its own
/// fields, with the derived nonces, is accepted, and only through
/// `unattributed_record`.
#[test]
fn forged_unattributed_headers_are_refused() {
    let pair = |t: &str, i: &str| (t.to_owned(), i.to_owned());
    let u = Session::unattributed(vec![pair("note", "a")], vec![pair("note", "b")], 7).expect("unattributed");
    let forged: Vec<(&str, Session)> = vec![
        ("git id in the ref", Session { instruction_ref: "git:not-a-hash".into(), instruction_hash: h(9), ..u.clone() }),
        ("old style ref", Session { instruction_ref: format!("git:{}", hex(&[1; 20])), ..u.clone() }),
        ("other instruction hash", Session { instruction_hash: Hash(sha256(&[1; 20])), ..u.clone() }),
        ("other tool", Session { tool: "load".into(), ..u.clone() }),
        ("a parent", Session { parent: Some(h(1)), ..u.clone() }),
        ("a grant", Session { grant: Some(h(2)), ..u.clone() }),
        ("a proposal", Session { proposal_hash: Some(h(4)), ..u.clone() }),
        ("a scope", Session { scope: Some("x".into()), ..u.clone() }),
        ("kind", Session { kind: SessionKind::Revert, ..u.clone() }),
        (
            "declared reason",
            Session { deletes: vec![Deletion { table: "note".into(), id: "b".into(), reason: "dup".into() }], ..u.clone() },
        ),
        ("unsorted touched", Session { touched: vec![pair("note", "b"), pair("note", "a")], ..u.clone() }),
        ("repeated touched", Session { touched: vec![pair("note", "a"), pair("note", "a")], ..u.clone() }),
    ];
    for (what, f) in &forged {
        assert!(!f.is_unattributed(), "{what}");
        assert_eq!(code(f.id()), Err("Invalid"), "{what}: reserved actor");
        assert_eq!(code(f.unattributed_record()), Err("Invalid"), "{what}: no derived nonces");
        assert_eq!(code(f.to_record(&mut nonces(1))), Err("Invalid"), "{what}: no record at all");
    }
    // The real one has exactly one record form.
    assert!(u.is_unattributed());
    assert_eq!(code(u.to_record(&mut nonces(1))), Err("Invalid"), "random nonces refused");
    let rec = u.unattributed_record().expect("derived");
    assert_eq!(Session::from_record(&rec).expect("decode"), u);
    let mut random = rec.clone();
    random.fields[3].nonce = [0xee; 16];
    assert_eq!(code(Session::from_record(&random)), Err("Invalid"), "one nonce differs");
    // A forged record whose id matches its forged content is still refused.
    let f = &forged[0].1;
    let mut fields = fields_of(&rec);
    fields[4].1 = s("git:not-a-hash");
    fields[5].1 = bytes(&h(9));
    let fid = manual_id(b"cretula/v1/session\0", fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect());
    assert_eq!(code(Session::from_record(&raw(session::SESSIONS_TABLE, &fid.to_hex(), fields))), Err("Invalid"));
    assert_eq!(f.actor, "unattributed");
}

// ---------------------------------------------------------------- other system tables

fn sig_blob() -> Vec<u8> {
    base64::decode(
        b"U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgP20UWaKIduAFWyrcbvR2pCK2maJfOZShfqAYcpw7H4EAAAAHY3JldHVsYQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAjrhOJMilx+Dqar6oHd9E8Oysku+59hJ2m3AxOmzZgnDScWJ75YzJgX6/EEvBqe2UqCTlcNVxRJEWMgENCCwkB",
    )
    .expect("base64")
}

fn grant() -> SignedGrant {
    SignedGrant {
        grant: Grant {
            actor: "agent-a".into(),
            scope: "table:note".into(),
            tables: vec!["card".into(), "note".into()],
            limits: GrantLimits { insert: 50, modify: 20, delete: 3 },
            max_level_touched: 2,
            max_loss_weight: 50,
            expires_ms: 1_800_000_000_000,
            instruction_ref: "T-17".into(),
            instruction_hash: h(3),
            issued_by: "maintainer-1".into(),
        },
        sigs: vec![sig_blob()],
    }
}

#[test]
fn system_tables_round_trip() {
    let rv = Revert { session: h(1), by_session: h(2), reason: "bad-batch".into() };
    round_trip(&rv, 1);
    assert_eq!(
        rv.id().expect("id"),
        manual_id(
            b"cretula/v1/revert\0",
            vec![("session", bytes(&h(1))), ("by_session", bytes(&h(2))), ("reason", s("bad-batch"))]
        )
    );
    assert_ne!(Revert { reason: "other".into(), ..rv.clone() }.id().expect("id"), rv.id().expect("id"));
    assert_eq!(code(Revert { session: Hash::ZERO, ..rv.clone() }.id()), Err("Invalid"));

    let sus = Suspension::Suspend { session: h(1), by: "maintainer-1".into(), reason: "runaway".into() };
    round_trip(&sus, 2);
    let sus_id = sus.id().expect("id");
    assert_eq!(
        sus_id,
        manual_id(
            b"cretula/v1/suspend\0",
            vec![("kind", s("suspend")), ("session", bytes(&h(1))), ("by", s("maintainer-1")), ("reason", s("runaway"))]
        )
    );
    let lift = Suspension::Lift { suspend: sus_id, by: "owner".into() };
    round_trip(&lift, 3);
    assert_eq!(
        lift.id().expect("id"),
        manual_id(b"cretula/v1/suspend\0", vec![("kind", s("lift")), ("suspend", bytes(&sus_id)), ("by", s("owner"))])
    );
    assert_eq!(code(Suspension::Lift { suspend: sus_id, by: String::new() }.id()), Err("Invalid"));
    let mut lf = fields_of(&lift.to_record(&mut nonces(3)).expect("record"));
    lf[0].1 = s("unlift");
    assert_eq!(
        code(Suspension::from_record(&raw(systables::SUSPENDS_TABLE, &lift.id().expect("id").to_hex(), lf))),
        Err("Invalid")
    );

    let g = grant();
    let grec = round_trip(&g, 4);
    assert_eq!(grec.fields.last().map(|f| f.name.as_str()), Some("sigs"));
    // Signatures are not in the id.
    let unsigned = SignedGrant { sigs: Vec::new(), ..g.clone() };
    assert_eq!(unsigned.id().expect("id"), g.id().expect("id"));
    round_trip(&unsigned, 5);
    let mut ids = BTreeSet::new();
    ids.insert(g.id().expect("id"));
    let edits: [fn(&mut Grant); 12] = [
        |g| g.actor = "agent-b".into(),
        |g| g.scope = "table:card".into(),
        |g| {
            g.tables.pop();
        },
        |g| g.limits.insert += 1,
        |g| g.limits.modify += 1,
        |g| g.limits.delete += 1,
        |g| g.max_level_touched += 1,
        |g| g.max_loss_weight += 1,
        |g| g.expires_ms += 1,
        |g| g.instruction_ref = "T-18".into(),
        |g| g.instruction_hash = h(9),
        |g| g.issued_by = "owner".into(),
    ];
    for (i, e) in edits.iter().enumerate() {
        let mut v = g.clone();
        e(&mut v.grant);
        assert!(ids.insert(v.id().expect("id")), "grant field {i} is not in the id");
    }
    let mut bad = g.clone();
    bad.grant.tables = vec!["note".into(), "card".into()];
    assert_eq!(code(bad.id()), Err("Invalid"), "tables unsorted");
    let mut bad = g.clone();
    bad.sigs = vec![b"not a signature".to_vec()];
    assert_eq!(code(bad.to_record(&mut nonces(1))), Err("Invalid"), "bad signature blob");
    let mut gf = fields_of(&grec);
    gf[4].1 = Value::Int(256);
    assert_eq!(
        code(SignedGrant::from_record(&raw(systables::GRANTS_TABLE, &grec.id, gf))),
        Err("Invalid"),
        "level above u8"
    );

    let rep = Report { hash: h(8), body: b"report body".to_vec() };
    let rrec = rep.to_record(&mut nonces(6)).expect("record");
    assert_eq!(rrec.table, "_reports");
    assert_eq!(rrec.id, h(8).to_hex());
    assert_eq!(Report::from_record(&Record::decode(&rrec.encode().expect("encode")).expect("decode")).expect("report"), rep);
    assert_eq!(code(Report::from_record(&raw("_reports", "XYZ", fields_of(&rrec)))), Err("Invalid"));
    assert_eq!(code(Report::from_record(&raw("_reports", &h(0xab).to_hex().to_uppercase(), fields_of(&rrec)))), Err("Invalid"));
    assert_eq!(code(Report::from_record(&raw("_reports", &Hash::ZERO.to_hex(), fields_of(&rrec)))), Err("Invalid"));
    assert_eq!(code(Report::from_record(&raw("_reverts", &h(8).to_hex(), fields_of(&rrec)))), Err("Invalid"));
    assert_eq!(systables::parse_hex(&h(0xab).to_hex()), Some(h(0xab)));
}

/// An SSHSIG blob with every field given (the engine's own writer only
/// makes the one form).
fn frame(key_blob: &[u8], ns: &[u8], reserved: &[u8], hash: &[u8], ty: &[u8], sig: &[u8]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&u32::try_from(b.len()).expect("len").to_be_bytes());
        out.extend_from_slice(b);
    }
    let mut sg = Vec::new();
    put(&mut sg, ty);
    put(&mut sg, sig);
    let mut out = b"SSHSIG".to_vec();
    out.extend_from_slice(&1u32.to_be_bytes());
    for part in [key_blob, ns, reserved, hash, sg.as_slice()] {
        put(&mut out, part);
    }
    out
}

/// `_grants.sigs` holds Ed25519 and RSA-4096 frames, each in
/// its one form, 0 to 8 of them, strictly ascending by bytes, on encode and
/// on decode; the id does not cover them.
#[test]
fn grant_sigs_take_rsa_frames_in_one_form_and_order() {
    let owner = PublicKey::from_openssh_line(include_bytes!("data/token_rsa/owner-1.pub")).expect("owner-1 key");
    assert!(owner.is_rsa());
    let kb = owner.ssh_blob();
    let rsa = Sig::new(owner.clone(), &[0x5a; 512]).expect("rsa").blob();
    // The RSA frame: the token's 535-byte key blob, rsa-sha2-512, 512 bytes.
    let f = sshsig::parse_frame(&rsa).expect("frame");
    assert_eq!((f.key_blob.len(), f.namespace.as_slice(), f.reserved.len()), (535, b"cretula".as_slice(), 0));
    assert_eq!((f.hash_algorithm.as_slice(), f.sig_type.as_slice(), f.sig.len()), (b"sha512".as_slice(), b"rsa-sha2-512".as_slice(), 512));
    assert_eq!(f.key_blob, kb);
    assert_eq!(frame(&kb, b"cretula", b"", b"sha512", b"rsa-sha2-512", &[0x5a; 512]), rsa);
    assert_eq!(systables::grant_sig(&rsa).expect("rsa").key(), &owner);
    let ed = sig_blob();
    let ed_key = Sig::framed_key(&ed).expect("ed key");
    assert_eq!(systables::grant_sig(&ed).expect("ed").key(), &ed_key);

    let mut both = vec![rsa.clone(), ed.clone()];
    both.sort();
    let g = SignedGrant { sigs: both.clone(), ..grant() };
    let rec = round_trip(&g, 7);
    assert_eq!(g.id().expect("id"), grant().id().expect("id"), "sigs are not in the id");
    let keys: Vec<PublicKey> = g.signatures().expect("sigs").iter().map(|s| s.key().clone()).collect();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&owner) && keys.contains(&ed_key));

    // The token's own test signature is framed in its test namespace.
    let token = sshsig::dearmor(include_bytes!("data/token_rsa/probe-owner-1.txt.sig")).expect("token blob");
    assert_eq!(code(systables::grant_sig(&token)), Err("Invalid"), "token namespace");
    // Every other form of an RSA or Ed25519 frame.
    let ed_f = sshsig::parse_frame(&ed).expect("ed frame");
    let mut trailing = rsa.clone();
    trailing.push(0);
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("rsa-sha2-256", frame(&kb, b"cretula", b"", b"sha512", b"rsa-sha2-256", &[0x5a; 512])),
        ("ssh-rsa signature type", frame(&kb, b"cretula", b"", b"sha512", b"ssh-rsa", &[0x5a; 512])),
        ("511-byte RSA signature", frame(&kb, b"cretula", b"", b"sha512", b"rsa-sha2-512", &[0x5a; 511])),
        ("RSA namespace", frame(&kb, b"other-app", b"", b"sha512", b"rsa-sha2-512", &[0x5a; 512])),
        ("RSA reserved", frame(&kb, b"cretula", b"x", b"sha512", b"rsa-sha2-512", &[0x5a; 512])),
        ("RSA sha256", frame(&kb, b"cretula", b"", b"sha256", b"rsa-sha2-512", &[0x5a; 512])),
        ("RSA key blob cut", frame(&kb[..534], b"cretula", b"", b"sha512", b"rsa-sha2-512", &[0x5a; 512])),
        ("RSA trailing byte", trailing),
        ("Ed25519 reserved", frame(&ed_f.key_blob, b"cretula", b"r", b"sha512", b"ssh-ed25519", &ed_f.sig)),
        ("Ed25519 under an RSA type", frame(&ed_f.key_blob, b"cretula", b"", b"sha512", b"rsa-sha2-512", &ed_f.sig)),
    ];
    for (what, blob) in &bad {
        assert_eq!(code(systables::grant_sig(blob)), Err("Invalid"), "{what}");
        let gb = SignedGrant { sigs: vec![blob.clone()], ..grant() };
        assert_eq!(code(gb.to_record(&mut nonces(1))), Err("Invalid"), "{what}: encode");
        let mut gf = fields_of(&rec);
        gf[10].1 = Value::List(vec![Value::Bytes(blob.clone())]);
        assert_eq!(code(SignedGrant::from_record(&raw(systables::GRANTS_TABLE, &rec.id, gf))), Err("Invalid"), "{what}: decode");
    }

    // Order: descending and repeated lists are refused both ways.
    let down: Vec<Vec<u8>> = both.iter().rev().cloned().collect();
    for (what, sigs) in [("descending", down), ("repeated", vec![ed.clone(), ed.clone()])] {
        assert_eq!(code(SignedGrant { sigs: sigs.clone(), ..grant() }.to_record(&mut nonces(1))), Err("Invalid"), "{what}");
        let mut gf = fields_of(&rec);
        gf[10].1 = Value::List(sigs.into_iter().map(Value::Bytes).collect());
        assert_eq!(code(SignedGrant::from_record(&raw(systables::GRANTS_TABLE, &rec.id, gf))), Err("Invalid"), "{what}: decode");
    }
    // Count: 8 is the most.
    let mut many: Vec<Vec<u8>> = (0u8..9).map(|i| Sig::new(ed_key.clone(), &[i; 64]).expect("sig").blob()).collect();
    many.sort();
    round_trip(&SignedGrant { sigs: many[..8].to_vec(), ..grant() }, 8);
    assert_eq!(code(SignedGrant { sigs: many.clone(), ..grant() }.to_record(&mut nonces(1))), Err("Invalid"), "nine");
    let mut gf = fields_of(&rec);
    gf[10].1 = Value::List(many.into_iter().map(Value::Bytes).collect());
    assert_eq!(code(SignedGrant::from_record(&raw(systables::GRANTS_TABLE, &rec.id, gf))), Err("Invalid"), "nine: decode");
    assert_eq!(systables::MAX_GRANT_SIGS, 8);
}

// ---------------------------------------------------------------- store helpers

fn backend(seed: u8) -> MemBackend {
    MemBackend::new(history::engine_config([seed; 16], Hash::ZERO)).expect("backend")
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(64 << 20)
}

/// Runs `f` in one transaction and commits when it succeeds.
fn land<T>(b: &mut MemBackend, f: impl FnOnce(&mut dyn BackendTxn) -> Res<T>) -> Res<T> {
    let mut txn = b.begin(WriteClass::Normal, budget())?;
    let out = f(&mut *txn)?;
    let head = txn.head();
    txn.commit(head, Durability::Full)?;
    Ok(out)
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return DbRoot::default();
    }
    let c = commit::read_commit(r, &head.commit).expect("commit");
    commit::read_db(r, &c.db_root).expect("db")
}

fn put(txn: &mut dyn BackendTxn, rec: &Record) -> Hash {
    txn.put_object(ObjKind::RECORD, &rec.encode().expect("encode")).expect("put")
}

fn note(table: &str, id: &str, text: &str) -> Record {
    let mut r = Record::new(table, id);
    let d = sha256(format!("{table}/{id}/{text}").as_bytes());
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&d[..16]);
    r.fields.push(Field { name: "text".into(), nonce, value: s(text) });
    r
}

type Edit = (String, String, Option<Hash>);

/// One commit on the head with `edits` (`None` deletes), stepped.
fn write(txn: &mut dyn BackendTxn, edits: &[Edit], session: Hash, attribution: Option<&Attribution>, time: i64) -> Res<Head> {
    write_with(txn, edits, session, attribution, None, time)
}

/// [`write`] with a Git source.
fn write_with(
    txn: &mut dyn BackendTxn,
    edits: &[Edit],
    session: Hash,
    attribution: Option<&Attribution>,
    git: Option<GitSource>,
    time: i64,
) -> Res<Head> {
    let db = head_db(&*txn);
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    let mut per: BTreeMap<&str, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, v) in edits {
        per.entry(t.as_str()).or_default().insert(id.as_bytes().to_vec(), *v);
    }
    for (t, e) in per {
        let root = tables.get(t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e)?;
        write_nodes(txn, &up.nodes)?;
        tables.insert(t.to_owned(), up.root);
    }
    let pairs: Vec<(&str, Hash)> =
        tables.iter().filter(|(_, h)| **h != prolly::empty_root()).map(|(n, h)| (n.as_str(), *h)).collect();
    let db_root = commit::write_db(txn, &pairs)?;
    let attribution = match attribution {
        Some(a) => Some(commit::write_attribution(txn, a)?),
        None => None,
    };
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: time,
        session,
        attribution,
        proposal: None,
        impact: None,
        git,
    };
    let h = commit::write_commit(txn, &c)?;
    history::step(txn, h)?;
    Ok(h)
}

fn edit(t: &str, id: &str, v: Option<Hash>) -> Edit {
    (t.to_owned(), id.to_owned(), v)
}

fn open(b: &mut MemBackend, s: &Session, now: i64, seed: u64) -> Res<(Hash, Head)> {
    land(b, |txn| session::open_session(txn, s, now, &mut nonces(seed)))
}

// ---------------------------------------------------------------- open_session

#[test]
fn open_session_writes_the_header() {
    let mut b = backend(1);
    let s1 = plain("first");
    let (id1, h1) = open(&mut b, &s1, 1_000, 1).expect("open");
    assert_eq!(id1, s1.id().expect("id"));
    {
        let snap = b.snapshot().expect("snapshot");
        let c = commit::read_commit(&*snap, &h1.commit).expect("commit");
        assert_eq!(c.session, id1, "the opening commit belongs to the session");
        assert!(c.parents.is_empty() && c.time_ms == 1_000);
        assert_eq!(session::read_header(&*snap, &h1.commit, &id1).expect("read"), Some(s1.clone()));
        session::verify_headers(&*snap, &c).expect("strict check");
        let hist = history::history(&*snap, session::SESSIONS_TABLE, &id1.to_hex()).expect("history");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].session, id1);
    }
    assert_eq!(code(open(&mut b, &s1, 2_000, 2)), Err("Invalid"), "already open");
    // A delegated session needs its parent's header.
    let child = Session { parent: Some(id1), ..plain("child") };
    let (id2, h2) = open(&mut b, &child, 500, 3).expect("child");
    assert!(h2.time_ms > h1.time_ms, "time moves past the parent commit");
    let orphan = Session { parent: Some(h(9)), ..plain("orphan") };
    assert_eq!(code(open(&mut b, &orphan, 3_000, 4)), Err("Invalid"), "parent not open");
    // A session under a grant needs the grant in _grants.
    let g = grant();
    let gid = g.id().expect("grant id");
    let worker = Session { grant: Some(gid), ..plain("worker") };
    assert_eq!(code(open(&mut b, &worker, 3_000, 5)), Err("Invalid"), "grant not stored");
    assert!(b.snapshot().expect("snapshot").head().same_commit(&h2), "refusals write nothing");
    land(&mut b, |txn| {
        let v = put(txn, &g.to_record(&mut nonces(6))?);
        write(txn, &[edit(systables::GRANTS_TABLE, &gid.to_hex(), Some(v))], id2, None, 4_000)
    })
    .expect("grant");
    let (id3, h3) = open(&mut b, &worker, 5_000, 7).expect("worker");
    let snap = b.snapshot().expect("snapshot");
    let got = systables::read_system::<SignedGrant>(&*snap, &head_db(&*snap), &gid).expect("read grant");
    assert_eq!(got, Some(g));
    assert_eq!(session::read_header(&*snap, &h3.commit, &id3).expect("read"), Some(worker));
    // Every opened header is still in the head's root.
    for id in [id1, id2, id3] {
        assert!(session::read_header(&*snap, &h3.commit, &id).expect("read").is_some());
    }
    // The header of a missing session in an older root is None.
    assert_eq!(session::read_header(&*snap, &h1.commit, &id3).expect("read"), None);
}

// ---------------------------------------------------------------- publish check

#[test]
fn publishing_needs_every_session_header() {
    let mut b = backend(2);
    let (sid, _) = open(&mut b, &plain("s"), 1_000, 1).expect("open s");
    let (uid, _) = open(&mut b, &plain("u"), 1_100, 2).expect("open u");
    let unknown = h(0x77);
    let a = note("note", "a", "1");
    let bb = note("note", "b", "1");
    land(&mut b, |txn| {
        let (va, vb) = (put(txn, &a), put(txn, &bb));
        write(txn, &[edit("note", "a", Some(va)), edit("note", "b", Some(vb))], sid, None, 2_000)
    })
    .expect("by s");
    let before = b.snapshot().expect("snapshot").head();
    let a2 = note("note", "a", "2");
    let b2 = note("note", "b", "2");
    // The commit's own session is not open.
    let r = land(&mut b, |txn| {
        let v = put(txn, &a2);
        write(txn, &[edit("note", "a", Some(v))], unknown, None, 3_000)
    });
    assert_eq!(code(r), Err("Invalid"), "commit session without a header");
    // A session in the attribution is not open.
    let to = |sess: Hash| Attribution::new(vec![AttribEntry { table: "note".into(), id: "b".into(), field: String::new(), session: sess }]).expect("attribution");
    let r = land(&mut b, |txn| {
        let (va, vb) = (put(txn, &a2), put(txn, &b2));
        write(txn, &[edit("note", "a", Some(va)), edit("note", "b", Some(vb))], sid, Some(&to(unknown)), 3_000)
    });
    assert_eq!(code(r), Err("Invalid"), "attribution session without a header");
    // A commit that drops its own session's header.
    let r = land(&mut b, |txn| {
        let v = put(txn, &a2);
        write(txn, &[edit("note", "a", Some(v)), edit(session::SESSIONS_TABLE, &sid.to_hex(), None)], sid, None, 3_000)
    });
    assert_eq!(code(r), Err("Invalid"), "header only in the parent's root");
    assert!(b.snapshot().expect("snapshot").head().same_commit(&before), "nothing was written");
    // With both headers it lands.
    land(&mut b, |txn| {
        let (va, vb) = (put(txn, &a2), put(txn, &b2));
        write(txn, &[edit("note", "a", Some(va)), edit("note", "b", Some(vb))], sid, Some(&to(uid)), 3_000)
    })
    .expect("both open");
    {
        let snap = b.snapshot().expect("snapshot");
        let c = commit::read_commit(&*snap, &snap.head().commit).expect("commit");
        session::verify_headers(&*snap, &c).expect("strict");
    }
    // Records in _sessions that are not valid headers: one field only, and
    // a real header's fields under another id. Storing them is a write to a
    // table; naming them as a session is refused.
    let fake = h(0x55);
    let dummy = raw(session::SESSIONS_TABLE, &fake.to_hex(), vec![("actor".into(), s("fake"))]);
    let moved = h(0x56);
    let wrong_id = raw(session::SESSIONS_TABLE, &moved.to_hex(), fields_of(&plain("v").to_record(&mut nonces(5)).expect("v")));
    land(&mut b, |txn| {
        let (v1, v2) = (put(txn, &dummy), put(txn, &wrong_id));
        write(
            txn,
            &[edit(session::SESSIONS_TABLE, &fake.to_hex(), Some(v1)), edit(session::SESSIONS_TABLE, &moved.to_hex(), Some(v2))],
            uid,
            None,
            4_000,
        )
    })
    .expect("bad records stored");
    let before = b.snapshot().expect("snapshot").head();
    let a3 = note("note", "a", "3");
    for (what, by, attrib) in [("one-field header", fake, None), ("id differs", moved, None), ("attributed", sid, Some(to(fake)))] {
        let r = land(&mut b, |txn| {
            let (va, vb) = (put(txn, &a3), put(txn, &note("note", "b", "3")));
            write(txn, &[edit("note", "a", Some(va)), edit("note", "b", Some(vb))], by, attrib.as_ref(), 5_000)
        });
        assert_eq!(code(r), Err("Invalid"), "{what}");
    }
    assert!(b.snapshot().expect("snapshot").head().same_commit(&before), "nothing was written");
    // The synthetic header is accepted with its derived nonces only.
    let u = Session::unattributed(vec![("note".into(), "a".into())], Vec::new(), 5_000).expect("u");
    let un = u.id().expect("id");
    let derived = u.unattributed_record().expect("derived");
    let mut random = derived.clone();
    random.fields[0].nonce = [0xee; 16];
    let r = land(&mut b, |txn| {
        let (va, vh) = (put(txn, &a3), put(txn, &random));
        write(txn, &[edit("note", "a", Some(va)), edit(session::SESSIONS_TABLE, &un.to_hex(), Some(vh))], un, None, 5_000)
    });
    assert_eq!(code(r), Err("Invalid"), "synthetic header with other nonces");
    land(&mut b, |txn| {
        let (va, vh) = (put(txn, &a3), put(txn, &derived));
        write(txn, &[edit("note", "a", Some(va)), edit(session::SESSIONS_TABLE, &un.to_hex(), Some(vh))], un, None, 5_000)
    })
    .expect("synthetic header");
    // A masked header still passes: its hash binds the values.
    let s_rec_hash = {
        let snap = b.snapshot().expect("snapshot");
        let db = head_db(&*snap);
        let root = db.get(session::SESSIONS_TABLE).expect("sessions");
        prolly::get(&StoreNodes(&*snap), &root, sid.to_hex().as_bytes()).expect("get").expect("s header")
    };
    land(&mut b, |txn| {
        let masked = {
            let o = txn.object(&s_rec_hash)?.expect("header object");
            cretula::record::mask_bytes(&o.bytes)?
        };
        txn.mask_object(&s_rec_hash, &masked)?;
        let v = put(txn, &note("note", "a", "4"));
        write(txn, &[edit("note", "a", Some(v))], sid, None, 6_000)
    })
    .expect("masked header");
    let snap = b.snapshot().expect("snapshot");
    let c = commit::read_commit(&*snap, &snap.head().commit).expect("commit");
    commit::verify_commit(&*snap, &c, false).expect("full check with a masked header");
    session::verify_headers(&*snap, &c).expect("strict");
}

/// Two replays of the same changes from different Git commits: the
/// synthetic header, its nonces, and the root are the same; only the
/// commit (its `git` field) differs.
#[test]
fn synthetic_header_does_not_depend_on_the_git_commit() {
    let mut out = Vec::new();
    for (seed, git_id) in [(8u8, [0x11u8; 20]), (9, [0x22; 20])] {
        let mut b = backend(seed);
        let (wid, _) = open(&mut b, &plain("w"), 1_000, 1).expect("open");
        land(&mut b, |txn| {
            let v = put(txn, &note("note", "a", "1"));
            write(txn, &[edit("note", "a", Some(v))], wid, None, 2_000)
        })
        .expect("w");
        let u = Session::unattributed(vec![("note".into(), "a".into())], Vec::new(), 3_000).expect("u");
        let rec = u.unattributed_record().expect("record");
        let head = land(&mut b, |txn| {
            let (va, vh) = (put(txn, &note("note", "a", "2")), put(txn, &rec));
            let git = GitSource { commit: git_id.to_vec(), parents: Vec::new() };
            write_with(
                txn,
                &[edit("note", "a", Some(va)), edit(session::SESSIONS_TABLE, &u.id()?.to_hex(), Some(vh))],
                u.id()?,
                None,
                Some(git),
                3_000,
            )
        })
        .expect("replayed");
        out.push((u.id().expect("id"), rec.encode().expect("encode"), head.db_root, head.commit));
    }
    assert_eq!(out[0].0, out[1].0, "same header id");
    assert_eq!(out[0].1, out[1].1, "same record, same nonces");
    assert_eq!(out[0].2, out[1].2, "same root");
    assert_ne!(out[0].3, out[1].3, "the commits differ by their git field");
}

// ---------------------------------------------------------------- reason codes

/// `rec` with field `at` set to `v`, under its new content id, so only the
/// value rules can refuse it.
fn with_field(rec: &Record, domain: &[u8], at: usize, v: Value) -> Record {
    let mut f = fields_of(rec);
    f[at].1 = v;
    let id = manual_id(domain, f.iter().map(|(k, v)| (k.as_str(), v.clone())).collect());
    raw(&rec.table, &id.to_hex(), f)
}

/// Deletion reasons in headers, `_adopts`, `_reverts`, and `_suspends` are
/// codes: 1 to 32 bytes of `a`-`z` words joined by single `-`. Encoding,
/// the id, and decoding all check.
#[test]
fn reasons_are_codes() {
    let longest = "a".repeat(32);
    let longest_dashed = format!("{}-{}", "a".repeat(15), "b".repeat(16));
    for ok in ["a", "a-b", "undeclared", "bad-batch", "same-as-other", longest.as_str(), longest_dashed.as_str()] {
        systables::reason_code(ok, "reason").expect(ok);
    }
    assert_eq!(systables::MAX_REASON_CODE_LEN, 32);
    let too_long = "a".repeat(33);
    let bad = [
        "",
        too_long.as_str(),
        "bad batch",
        "Duplicate",
        "dup1",
        "bad_batch",
        "caf\u{e9}",
        "a\0",
        "a\n",
        "2026-11-28",
        "x:y",
        "-",
        "--",
        "-dup",
        "dup-",
        "bad--batch",
    ];
    for b in bad {
        assert_eq!(code(systables::reason_code(b, "reason")), Err("Invalid"), "{b:?}");
    }

    let del = |r: &str| Deletion { table: "note".into(), id: "b".into(), reason: r.into() };
    let session_rec = sample().to_record(&mut nonces(1)).expect("record");
    let revert = Revert { session: h(1), by_session: h(2), reason: "undo".into() };
    let revert_rec = revert.to_record(&mut nonces(2)).expect("record");
    let adopt_rec = adopt_delete().to_record(&mut nonces(3)).expect("record");
    let suspend = Suspension::Suspend { session: h(1), by: "owner".into(), reason: "runaway".into() };
    let suspend_rec = suspend.to_record(&mut nonces(7)).expect("record");
    let suspend_dom: &[u8] = b"cretula/v1/suspend\0";
    Suspension::from_record(&with_field(&suspend_rec, suspend_dom, 3, s("merged"))).expect("suspend code");
    let deletes = |r: &str| Value::List(vec![Value::List(vec![s("note"), s("b"), s(r)])]);
    // The decoding cases only fail on the reason: the same edit with a code
    // decodes.
    let session_dom: &[u8] = b"cretula/v1/session\0";
    let revert_dom: &[u8] = b"cretula/v1/revert\0";
    let adopt_dom: &[u8] = b"cretula/v1/adopt\0";
    Session::from_record(&with_field(&session_rec, session_dom, 10, deletes("merged"))).expect("session code");
    Revert::from_record(&with_field(&revert_rec, revert_dom, 2, s("merged"))).expect("revert code");
    Adopt::from_record(&with_field(&adopt_rec, adopt_dom, 7, s("merged"))).expect("adopt code");
    for b in bad {
        let sess = Session { deletes: vec![del(b)], ..sample() };
        let rv = Revert { reason: b.into(), ..revert.clone() };
        let ad = Adopt { reason: Some(b.into()), ..adopt_delete() };
        assert_eq!(code(sess.id()), Err("Invalid"), "session id {b:?}");
        assert_eq!(code(sess.to_record(&mut nonces(4))), Err("Invalid"), "session record {b:?}");
        assert_eq!(code(rv.id()), Err("Invalid"), "revert id {b:?}");
        assert_eq!(code(rv.to_record(&mut nonces(5))), Err("Invalid"), "revert record {b:?}");
        assert_eq!(code(ad.id()), Err("Invalid"), "adopt id {b:?}");
        assert_eq!(code(ad.to_record(&mut nonces(6))), Err("Invalid"), "adopt record {b:?}");
        let r = with_field(&session_rec, session_dom, 10, deletes(b));
        assert_eq!(code(Session::from_record(&r)), Err("Invalid"), "session decode {b:?}");
        let r = with_field(&revert_rec, revert_dom, 2, s(b));
        assert_eq!(code(Revert::from_record(&r)), Err("Invalid"), "revert decode {b:?}");
        let r = with_field(&adopt_rec, adopt_dom, 7, s(b));
        assert_eq!(code(Adopt::from_record(&r)), Err("Invalid"), "adopt decode {b:?}");
        let sus = Suspension::Suspend { session: h(1), by: "owner".into(), reason: b.into() };
        assert_eq!(code(sus.id()), Err("Invalid"), "suspend id {b:?}");
        assert_eq!(code(sus.to_record(&mut nonces(8))), Err("Invalid"), "suspend record {b:?}");
        let r = with_field(&suspend_rec, suspend_dom, 3, s(b));
        assert_eq!(code(Suspension::from_record(&r)), Err("Invalid"), "suspend decode {b:?}");
    }
    // Every deletion of a header is checked, not only the first.
    let two = Session {
        deletes: vec![
            Deletion { table: "note".into(), id: "a".into(), reason: "dup".into() },
            Deletion { table: "note".into(), id: "b".into(), reason: "Dup".into() },
        ],
        ..sample()
    };
    assert_eq!(code(two.id()), Err("Invalid"), "second deletion");
    // The synthetic header's `undeclared` is a code.
    let pair = |t: &str, i: &str| (t.to_owned(), i.to_owned());
    let u = Session::unattributed(Vec::new(), vec![pair("note", "b")], 9).expect("unattributed");
    assert_eq!(u.reason_for("note", "b"), Some(session::UNDECLARED_REASON));
    assert_eq!(Session::from_record(&u.unattributed_record().expect("record")).expect("decode"), u);
    // A lift has no reason.
    round_trip(&Suspension::Lift { suspend: suspend.id().expect("id"), by: "owner".into() }, 9);
}

// ---------------------------------------------------------------- undelete and reasons

#[test]
fn undelete_writes_a_new_revert_header() {
    let mut b = backend(3);
    let (sid, _) = open(&mut b, &plain("s"), 1_000, 1).expect("open");
    let a = note("note", "a", "1");
    land(&mut b, |txn| {
        let v = put(txn, &a);
        write(txn, &[edit("note", "a", Some(v))], sid, None, 2_000)
    })
    .expect("put");
    land(&mut b, |txn| write(txn, &[edit("note", "a", None)], sid, None, 3_000)).expect("delete");
    let req = t4b_common::request("note", "a", None, 4_000);
    let rep = t4b_common::preview(&b, &req).expect("preview");
    let before = b.snapshot().expect("snapshot").head();
    let mut bad = req.clone();
    bad.header = plain("work").to_record(&mut nonces(9)).expect("wrong header");
    assert!(t4b_common::preview(&b, &bad).is_err());
    assert_eq!(b.snapshot().expect("snapshot").head(), before);
    let receipt = t4b_common::apply(&mut b, &req, &t4b_common::intent(&rep), 6_000).expect("apply").receipt;
    let rid = rep.gate.report.session;
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(commit::read_commit(&*snap, &receipt.head.commit).expect("commit").session, rid);
    assert!(trash::tombstone(&*snap, "note", "a").expect("tomb").is_none());
}

#[test]
fn delete_reasons_come_from_the_deleting_commit() {
    let mut b = backend(4);
    let (wid, _) = open(&mut b, &plain("w"), 1_000, 1).expect("open w");
    let recs = [note("note", "a", "1"), note("note", "b", "1"), note("note", "c", "1"), note("card", "x", "1")];
    land(&mut b, |txn| {
        let edits: Vec<Edit> = recs.iter().map(|r| (r.table.clone(), r.id.clone(), Some(put(txn, r)))).collect();
        write(txn, &edits, wid, None, 2_000)
    })
    .expect("writes");
    // One commit by D opens D and E and deletes three records: note/a with
    // a declared reason, note/b undeclared, card/x attributed to E.
    let d = Session {
        deletes: vec![Deletion { table: "note".into(), id: "a".into(), reason: "duplicate".into() }],
        ..plain("d")
    };
    let e = Session {
        deletes: vec![Deletion { table: "card".into(), id: "x".into(), reason: "expired".into() }],
        ..plain("e")
    };
    let (did, eid) = (d.id().expect("d"), e.id().expect("e"));
    let attrib =
        Attribution::new(vec![AttribEntry { table: "card".into(), id: "x".into(), field: String::new(), session: eid }])
            .expect("attribution");
    land(&mut b, |txn| {
        let (_, dv) = session::stage_header(txn, &d, &mut nonces(2))?;
        let (_, ev) = session::stage_header(txn, &e, &mut nonces(3))?;
        let edits = [
            edit(session::SESSIONS_TABLE, &did.to_hex(), Some(dv)),
            edit(session::SESSIONS_TABLE, &eid.to_hex(), Some(ev)),
            edit("note", "a", None),
            edit("note", "b", None),
            edit("card", "x", None),
        ];
        write(txn, &edits, did, Some(&attrib), 3_000)
    })
    .expect("deletions");
    // A later commit drops D's header: the reason still comes from the
    // deleting commit's root.
    land(&mut b, |txn| write(txn, &[edit(session::SESSIONS_TABLE, &did.to_hex(), None)], wid, None, 4_000))
        .expect("drop header");
    let snap = b.snapshot().expect("snapshot");
    let listed = trash::trash_with(&*snap, &TrashFilter::default(), &SessionReasons::new()).expect("trash");
    let got: Vec<(String, String, Hash, Option<String>)> =
        listed.iter().map(|t| (t.table.clone(), t.id.clone(), t.session, t.reason.clone())).collect();
    // The dropped header is itself a deleted record, by W, without a reason.
    assert_eq!(
        got,
        vec![
            (session::SESSIONS_TABLE.into(), did.to_hex(), wid, None),
            ("card".into(), "x".into(), eid, Some("expired".into())),
            ("note".into(), "a".into(), did, Some("duplicate".into())),
            ("note".into(), "b".into(), did, None),
        ]
    );
    let plain_list = trash::trash_with(&*snap, &TrashFilter::default(), &NoReasons).expect("trash");
    assert!(plain_list.iter().all(|t| t.reason.is_none()));
    // Undelete note/a and delete it again by W, which declares nothing: the
    // reason follows the newest deletion.
    drop(snap);
    let req = t4b_common::request("note", "a", None, 4_000);
    let rep = t4b_common::preview(&b, &req).expect("preview");
    t4b_common::apply(&mut b, &req, &t4b_common::intent(&rep), 5_000).expect("undelete");
    land(&mut b, |txn| write(txn, &[edit("note", "a", None)], wid, None, 6_000)).expect("delete again");
    let snap = b.snapshot().expect("snapshot");
    let again = trash::trash_with(
        &*snap,
        &TrashFilter { table: Some("note".into()), ..TrashFilter::default() },
        &SessionReasons::new(),
    )
    .expect("trash");
    let got: Vec<(String, Option<String>)> = again.iter().map(|t| (t.id.clone(), t.reason.clone())).collect();
    assert_eq!(got, vec![("a".into(), None), ("b".into(), None)]);
}

// ---------------------------------------------------------------- references

fn head_of(r: &dyn BackendRead, commit_hash: &Hash) -> Head {
    let c = commit::read_commit(r, commit_hash).expect("commit");
    Head { txn: 0, commit: *commit_hash, db_root: c.db_root, time_ms: c.time_ms }
}

#[test]
fn references_and_local_archive() {
    let mut b = backend(5);
    let (sid, h1) = open(&mut b, &plain("s"), 1_000, 1).expect("open");
    let a = note("note", "a", "1");
    let h2 = land(&mut b, |txn| {
        let v = put(txn, &a);
        write(txn, &[edit("note", "a", Some(v))], sid, None, 2_000)
    })
    .expect("put");
    land(&mut b, |txn| {
        commit::set_ref(txn, "main", h2.commit)?;
        commit::set_ref(txn, "proposal/x", h1.commit)?;
        commit::set_ref(txn, "tag/v1", h2.commit)?;
        Ok(())
    })
    .expect("refs");
    {
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(refs::get_ref(&*snap, "main").expect("main"), Some(h2.commit));
        assert_eq!(refs::get_ref(&*snap, "proposal/y").expect("missing"), None);
        assert_eq!(code(refs::get_ref(&*snap, "branch/x")), Err("Invalid"));
        assert_eq!(refs::list_refs(&*snap, None).expect("all").len(), 3);
        assert_eq!(refs::list_refs(&*snap, Some(RefKind::Tag)).expect("tags"), vec![("tag/v1".to_owned(), h2.commit)]);
    }
    // Set the head aside: a side line off h1 becomes the head, the old head
    // is kept under local-archive/<time>.
    let (side, name1, name2) = land(&mut b, |txn| {
        let c = Commit {
            parents: vec![h1.commit],
            db_root: h1.db_root,
            level_roots: Vec::new(),
            time_ms: 1_500,
            session: sid,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let side = commit::write_commit(txn, &c)?;
        let current = head_of(&*txn, &h2.commit);
        assert_eq!(code(refs::set_aside(txn, current, 5_000)), Err("Invalid"), "already the head");
        let name1 = refs::set_aside(txn, side, 5_000)?.expect("archived");
        assert!(txn.head().same_commit(&side));
        let tip = history::tip(&*txn)?.expect("tip");
        assert_eq!((tip.seq, tip.commit), (2, side.commit), "derived tables follow the new head");
        // Back again in the same millisecond: the name takes -2.
        let back = head_of(&*txn, &h2.commit);
        let name2 = refs::set_aside(txn, back, 5_000)?.expect("archived");
        assert_eq!(code(refs::delete_ref(txn, &name1)), Err("Invalid"), "archives are kept");
        assert_eq!(refs::delete_ref(txn, "proposal/x")?, RefKind::Proposal);
        assert_eq!(code(refs::delete_ref(txn, "proposal/x")), Err("NotFound"));
        assert_eq!(code(refs::delete_ref(txn, "nope")), Err("Invalid"));
        Ok((side, name1, name2))
    })
    .expect("set aside");
    assert_eq!(name1, "local-archive/19700101T000005.000Z");
    assert_eq!(name2, "local-archive/19700101T000005.000Z-2");
    let snap = b.snapshot().expect("snapshot");
    assert!(snap.head().same_commit(&h2));
    assert_eq!(
        refs::list_refs(&*snap, Some(RefKind::Archive)).expect("archives"),
        vec![(name1.clone(), h2.commit), (name2.clone(), side.commit)]
    );
    assert_eq!(refs::get_ref(&*snap, "proposal/x").expect("gone"), None);
    assert_eq!(refs::get_ref(&*snap, "main").expect("main"), Some(h2.commit), "main does not move");
    let tip = history::tip(&*snap).expect("tip").expect("some");
    assert_eq!((tip.seq, tip.commit), (2, h2.commit));
    drop(snap);
    // A store with no head sets nothing aside.
    let mut fresh = backend(6);
    let first = land(&mut fresh, |txn| {
        let s0 = plain("s");
        let (id, v) = session::stage_header(txn, &s0, &mut nonces(1))?;
        let edits: BTreeMap<Vec<u8>, Option<Hash>> = [(id.to_hex().into_bytes(), Some(v))].into();
        let up = prolly::apply(&StoreNodes(&*txn), &prolly::empty_root(), &edits)?;
        write_nodes(txn, &up.nodes)?;
        let db_root = commit::write_db(txn, &[(session::SESSIONS_TABLE, up.root)])?;
        let c = Commit {
            parents: Vec::new(),
            db_root,
            level_roots: Vec::new(),
            time_ms: 1_000,
            session: id,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(txn, &c)?;
        assert_eq!(refs::set_aside(txn, head, 2_000)?, None);
        assert!(txn.head().same_commit(&head));
        Ok(head)
    })
    .expect("fresh");
    let snap = fresh.snapshot().expect("snapshot");
    assert!(snap.head().same_commit(&first));
    assert!(refs::list_refs(&*snap, None).expect("refs").is_empty());
}

// ---------------------------------------------------------------- _adopts

fn adopt_write() -> Adopt {
    Adopt {
        from: h(0x11),
        kind: AdoptKind::Write,
        table: "note".into(),
        id: "a-1".into(),
        field: Some("text".into()),
        to: h(0x22),
        by: h(0x33),
        reason: None,
        supersedes: Some(h(0x44)),
    }
}

fn adopt_delete() -> Adopt {
    Adopt {
        from: h(0x11),
        kind: AdoptKind::Delete,
        table: "note".into(),
        id: "b".into(),
        field: None,
        to: h(0x22),
        by: h(0x33),
        reason: Some("duplicate".into()),
        supersedes: None,
    }
}

fn adopt_fields(a: &Adopt) -> Vec<(&'static str, Value)> {
    let kind = match a.kind {
        AdoptKind::Write => "write",
        AdoptKind::Delete => "delete",
    };
    vec![
        ("from", bytes(&a.from)),
        ("kind", s(kind)),
        ("table", s(&a.table)),
        ("id", s(&a.id)),
        ("field", a.field.as_deref().map_or(Value::Null, s)),
        ("to", bytes(&a.to)),
        ("by", bytes(&a.by)),
        ("reason", a.reason.as_deref().map_or(Value::Null, s)),
        ("supersedes", a.supersedes.as_ref().map_or(Value::Null, bytes)),
    ]
}

/// The record of `fields` under its own content id, so only the layout
/// rules can refuse it.
fn adopt_raw(fields: Vec<(String, Value)>) -> Record {
    let map = fields.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    raw(systables::ADOPTS_TABLE, &manual_id(b"cretula/v1/adopt\0", map).to_hex(), fields)
}

#[test]
fn adopt_round_trip_and_id() {
    for (a, golden, seed) in [
        (adopt_write(), "9491e2e22b69be117eb6abff11831ed899665d2fac8c7e69eb879a1722eee053", 1),
        (adopt_delete(), "d6e5b72538bb74adaeb0223ac74934add6fed26045a45e3ed2986bf2a523723e", 2),
    ] {
        let rec = round_trip(&a, seed);
        assert_eq!(rec.table, "_adopts");
        let names: Vec<&str> = rec.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["from", "kind", "table", "id", "field", "to", "by", "reason", "supersedes"]);
        let id = a.id().expect("id");
        assert_eq!(id, manual_id(b"cretula/v1/adopt\0", adopt_fields(&a)));
        // Recomputed independently in Python (CE by hand, SHA-256).
        assert_eq!(id.to_hex(), golden);
        // Nonces are not in the id.
        assert_eq!(a.to_record(&mut nonces(seed + 100)).expect("record").id, rec.id);
    }
    assert_eq!(systables::DOMAIN_ADOPT, b"cretula/v1/adopt\0");
}

#[test]
fn adopt_id_covers_every_field() {
    let w = adopt_write();
    let d = adopt_delete();
    let mut ids = BTreeSet::new();
    ids.insert(w.id().expect("id"));
    ids.insert(d.id().expect("id"));
    let edits: [fn(&mut Adopt); 9] = [
        |a| a.from = h(0x55),
        |a| a.table = "card".into(),
        |a| a.id = "a-2".into(),
        |a| a.field = None,
        |a| a.field = Some("title".into()),
        |a| a.to = h(0x66),
        |a| a.by = h(0x77),
        |a| a.supersedes = None,
        |a| a.supersedes = Some(h(0x88)),
    ];
    for (i, e) in edits.iter().enumerate() {
        let mut v = w.clone();
        e(&mut v);
        assert!(ids.insert(v.id().expect("id")), "adopt edit {i} is not in the id");
        round_trip(&v, 20 + i as u64);
    }
    // kind and reason: a deletion with another reason, and the same target
    // as a write.
    let other = Adopt { reason: Some("merged".into()), ..d.clone() };
    assert!(ids.insert(other.id().expect("id")), "reason is not in the id");
    let as_write = Adopt { kind: AdoptKind::Write, reason: None, ..d.clone() };
    assert!(ids.insert(as_write.id().expect("id")), "kind is not in the id");
    assert_eq!(ids.len(), 13);
}

#[test]
fn adopt_rules() {
    let bad: Vec<(&str, Adopt)> = vec![
        ("zero from", Adopt { from: Hash::ZERO, ..adopt_write() }),
        ("zero to", Adopt { to: Hash::ZERO, ..adopt_write() }),
        ("zero by", Adopt { by: Hash::ZERO, ..adopt_write() }),
        ("zero supersedes", Adopt { supersedes: Some(Hash::ZERO), ..adopt_write() }),
        ("write with a reason", Adopt { reason: Some("why".into()), ..adopt_write() }),
        ("delete without a reason", Adopt { reason: None, ..adopt_delete() }),
        ("delete with an empty reason", Adopt { reason: Some(String::new()), ..adopt_delete() }),
        ("delete with a text reason", Adopt { reason: Some("same as b-2".into()), ..adopt_delete() }),
        ("delete of one field", Adopt { field: Some("text".into()), ..adopt_delete() }),
        ("empty field", Adopt { field: Some(String::new()), ..adopt_write() }),
        ("element key as field", Adopt { field: Some("_k".into()), ..adopt_write() }),
        ("NUL in field", Adopt { field: Some("a\0b".into()), ..adopt_write() }),
        ("long field", Adopt { field: Some("f".repeat(256)), ..adopt_write() }),
        ("empty table", Adopt { table: String::new(), ..adopt_write() }),
        ("long table", Adopt { table: "t".repeat(129), ..adopt_write() }),
        ("empty id", Adopt { id: String::new(), ..adopt_write() }),
        ("NUL in id", Adopt { id: "a\0".into(), ..adopt_write() }),
    ];
    for (what, a) in bad {
        assert_eq!(code(a.id()), Err("Invalid"), "{what}");
        assert_eq!(code(a.to_record(&mut nonces(1))), Err("Invalid"), "{what}");
    }
    // The longest field name and id are fine.
    round_trip(&Adopt { field: Some("f".repeat(255)), id: "i".repeat(512), ..adopt_write() }, 3);

    // Decoding: only the canonical layout under its content id.
    let good = fields_of(&adopt_write().to_record(&mut nonces(4)).expect("record"));
    assert_eq!(Adopt::from_record(&adopt_raw(good.clone())).expect("good"), adopt_write());
    let mut cases: Vec<(&str, Vec<(String, Value)>)> = Vec::new();
    let mut f = good.clone();
    f[1].1 = s("rename");
    cases.push(("unknown kind", f));
    let mut f = good.clone();
    f[1].1 = s("delete");
    cases.push(("delete without a reason", f));
    let mut f = good.clone();
    f[7].1 = s("why");
    cases.push(("write with a reason", f));
    let mut f = good.clone();
    f[4].1 = Value::Int(1);
    cases.push(("field not a str", f));
    let mut f = good.clone();
    f[8].1 = Value::Bytes(vec![1; 31]);
    cases.push(("short supersedes", f));
    let mut f = good.clone();
    f.swap(5, 6);
    cases.push(("to and by swapped", f));
    let mut f = good.clone();
    f.pop();
    cases.push(("no supersedes field", f));
    let mut f = good.clone();
    f.push(("note".into(), Value::Null));
    cases.push(("extra field", f));
    let mut f = good.clone();
    f[1].1 = Value::Str("Write".into());
    cases.push(("kind in upper case", f));
    for (what, fields) in cases {
        assert_eq!(code(Adopt::from_record(&adopt_raw(fields))), Err("Invalid"), "{what}");
    }
    let id = adopt_write().id().expect("id").to_hex();
    assert_eq!(code(Adopt::from_record(&raw("_adopts", &adopt_delete().id().expect("id").to_hex(), good.clone()))), Err("Invalid"), "other id");
    assert_eq!(code(Adopt::from_record(&raw("_reverts", &id, good.clone()))), Err("Invalid"), "other table");
    assert_eq!(code(Adopt::from_record(&raw("_adopts", &id.to_uppercase(), good))), Err("Invalid"), "upper-case id");
}

#[test]
fn adopt_supersedes_chain_is_readable() {
    let mut b = backend(7);
    let (sid, _) = open(&mut b, &plain("adopter"), 1_000, 1).expect("open");
    let first = Adopt { to: h(0x22), supersedes: None, ..adopt_write() };
    let first_id = first.id().expect("id");
    let second = Adopt { to: sid, by: sid, supersedes: Some(first_id), ..adopt_write() };
    let second_id = second.id().expect("id");
    let third = Adopt { to: h(0x66), by: sid, supersedes: Some(second_id), ..adopt_write() };
    let third_id = third.id().expect("id");
    let del = adopt_delete();
    let del_id = del.id().expect("id");
    land(&mut b, |txn| {
        let mut n = nonces(8);
        let mut edits = Vec::new();
        for a in [&first, &second, &third, &del] {
            let rec = a.to_record(&mut n)?;
            edits.push(edit(systables::ADOPTS_TABLE, &rec.id, Some(put(txn, &rec))));
        }
        write(txn, &edits, sid, None, 2_000)
    })
    .expect("adopts");
    let snap = b.snapshot().expect("snapshot");
    let db = head_db(&*snap);
    // Follow the chain from the newest back to the first.
    let mut chain = Vec::new();
    let mut at = Some(third_id);
    while let Some(id) = at {
        let a = systables::read_system::<Adopt>(&*snap, &db, &id).expect("read").expect("stored");
        assert_eq!(a.id().expect("id"), id);
        at = a.supersedes;
        chain.push(a);
    }
    assert_eq!(chain, vec![third, second, first]);
    assert_eq!(systables::read_system::<Adopt>(&*snap, &db, &del_id).expect("read"), Some(del));
    assert_eq!(systables::read_system::<Adopt>(&*snap, &db, &h(0x99)).expect("read"), None);
    // Reads look in the record type's own table only.
    assert_eq!(systables::read_system::<Revert>(&*snap, &db, &del_id).expect("read"), None);
}

#[test]
fn append_only_tables_and_scopes() {
    assert_eq!(
        systables::APPEND_ONLY_TABLES,
        ["_sessions", "_claims", "_batches", "_seals", "_grants", "_suspends", "_reports", "_adopts"]
    );
    for t in systables::APPEND_ONLY_TABLES {
        assert!(systables::is_append_only(t));
    }
    for t in ["_reverts", "_actors", "_schema", "note", "_adopt"] {
        assert!(!systables::is_append_only(t), "{t}");
    }
    assert_eq!(systables::scope_rule("_sessions"), Some(ScopeRule::Month));
    for t in ["_grants", "_reverts", "_suspends", "_reports", "_adopts", "_batches", "_seals"] {
        assert_eq!(systables::scope_rule(t), Some(ScopeRule::IdPrefix), "{t}");
    }
    assert_eq!(systables::scope_rule("_claims"), Some(ScopeRule::Session));
    for t in ["_actors", "_schema", "note", ""] {
        assert_eq!(systables::scope_rule(t), None, "{t}");
    }

    let id = adopt_write().id().expect("id").to_hex();
    assert_eq!(systables::id_scope("_adopts", &id).expect("scope"), "94");
    assert_eq!(systables::id_scope("_reports", &h(0xab).to_hex()).expect("scope"), "ab");
    assert_eq!(systables::id_scope("_grants", &h(0x01).to_hex()).expect("scope"), "01");
    for (t, i) in [
        ("_sessions", id.clone()),
        ("_claims", id.clone()),
        ("note", id.clone()),
        ("_adopts", id.to_uppercase()),
        ("_adopts", id[..63].to_owned()),
        ("_adopts", format!("{id}0")),
        ("_adopts", "zz".repeat(32)),
    ] {
        assert_eq!(code(systables::id_scope(t, &i)), Err("Invalid"), "{t} {i}");
    }

    for (ms, month) in [
        (1, "1970-01"),
        (1_700_000_000_000, "2023-11"),
        (946_684_799_999, "1999-12"),
        (946_684_800_000, "2000-01"),
        (1_709_251_199_999, "2024-02"),
        (1_709_251_200_000, "2024-03"),
        (253_402_300_799_999, "9999-12"),
        (253_402_300_800_000, "10000-01"),
    ] {
        assert_eq!(systables::month_scope(ms), month, "{ms}");
    }
    assert_eq!(systables::month_scope(sample().started_ms), "2023-11");
}
