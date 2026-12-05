// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Level roots, the grade stamp, rows, tags, the verification cache,
//! the publish ticket, and grading from a dump. Every key is made here from a
//! fixed test seed and is test only.

#![cfg(feature = "store")]

mod e4_common;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, State};
use cretula::evidence::{
    AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SigCache, SignedClaim, Subject, sig_cache_key,
};
use cretula::grade::{
    self, AnchorInput, Body, DumpGrade, GradeState, Options, Row, RowGrade, Snap, Status, tag_prefix,
};
use cretula::hashing::{self, StoreNodes, write_nodes};
use cretula::history;
use cretula::proof::{self, AnchorSpec, Reveal, SliceSpec, StoreRecords, TableSpec, Tree};
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay::{self, Options as ReplayOptions};
use cretula::rules::{Bound, ClaimCond, Cond, Level, Outcome, Policy};
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, ReadStore, BackendRead, BackendTxn, Durability, Head, Kv, ObjKind, SpaceBudget, WriteClass,
};
use cretula::systables::SystemRecord;
use e4_common::{public_key, seed, sshsig_sign};
use replay_common::{Fake, T0, at, edit, edits, file, header, header_file, hex};

const OWN: u8 = 1;
const ADA: u8 = 2;
const MNT: u8 = 4;
const BOB: u8 = 6;
const AUTO: u8 = 9;
const DAY: i64 = 24 * 60 * 60 * 1000;
const NOW: i64 = 1_700_000_000_000;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn key(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

fn anchor() -> AnchorInput {
    static A: OnceLock<AnchorInput> = OnceLock::new();
    A.get_or_init(|| {
        let mut s0 = AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: vec![key(OWN)],
            maintainer_keys: vec![key(MNT)],
            release_keys: vec![],
            automation_keys: vec![key(AUTO)],
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        };
        let msg = s0.signing_message().expect("msg");
        s0.sigs = vec![sig_over(OWN, &msg)];
        AnchorInput {
            genesis: s0.id().expect("id"),
            statements: vec![s0.encode().expect("encode")],
        }
    })
    .clone()
}

fn nonce(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&cretula::hash::sha256::sha256(tag.as_bytes())[..16]);
    n
}

fn record(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, v)| Field {
                name: n.to_owned(),
                nonce: nonce(&format!("{table}/{id}/{n}/{v:?}")),
                value: v,
            })
            .collect(),
    }
}

fn sv(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn claim_cond(kind: &str, n: u32) -> Cond {
    Cond::Claim(ClaimCond {
        kind: kind.to_owned(),
        bound: Bound::Content,
        eq: vec![],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: n,
        distinct_families: None,
    })
}

/// D0; D1 one audit; D2 two audits and no stale pin; D3 a claim nobody makes.
fn policy() -> Policy {
    let lv = |id: u8, require: Option<Cond>| Level {
        id,
        name: format!("D{id}"),
        require,
    };
    Policy::build(
        vec![
            lv(0, None),
            lv(1, Some(claim_cond("audit", 1))),
            lv(2, Some(Cond::All(vec![claim_cond("audit", 2), Cond::Not(Box::new(Cond::UpstreamStale))]))),
            lv(3, Some(claim_cond("never", 1))),
        ],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy")
}

fn one_level(c: Cond) -> Policy {
    Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(c) },
        ],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy")
}

fn policy_rec(p: &Policy) -> Record {
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

fn actor_rec(name: &str, k: u8, family: &str) -> Record {
    record(
        "_actors",
        name,
        vec![("family", sv(family)), ("keys", Value::List(vec![Value::Bytes(key(k).bytes())]))],
    )
}

fn content(r: &Record) -> Hash {
    r.content_hash(&|_| true).expect("content")
}

fn session_h() -> Hash {
    h(0x5e)
}

fn claim_of(kind: &str, subject: Subject, actor: &str, n: i64, body: Vec<(String, Value)>) -> Claim {
    let mut b = body;
    b.push(("n".to_owned(), Value::Int(n)));
    b.sort_by(|x, y| x.0.cmp(&y.0));
    Claim {
        kind: kind.to_owned(),
        subject,
        actor: actor.to_owned(),
        valid_ms: 1_000 + n,
        body: b,
        session: session_h(),
        supersedes: None,
    }
}

fn audit(target: &Record, actor: &str, by: u8, n: i64) -> SignedClaim {
    let c = claim_of(
        "audit",
        Subject::Version {
            table: target.table.clone(),
            id: target.id.clone(),
            content_hash: content(target),
        },
        actor,
        n,
        vec![("result".to_owned(), sv("pass"))],
    );
    signed(c, by)
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

fn claim_rec(c: &SignedClaim) -> Record {
    let mut i = 0u32;
    let tag = c.claim.id().expect("id").to_hex();
    c.to_record(&mut || {
        i += 1;
        Ok(nonce(&format!("claim/{tag}/{i}")))
    })
    .expect("claim record")
}

fn full(r: &Record) -> (String, String, Row) {
    (
        r.table.clone(),
        r.id.clone(),
        Row {
            hash: r.hash().expect("hash"),
            body: Body::Full(Arc::new(r.clone())),
        },
    )
}

fn masked(r: &Record) -> (String, String, Row) {
    (
        r.table.clone(),
        r.id.clone(),
        Row {
            hash: r.hash().expect("hash"),
            body: Body::Masked,
        },
    )
}

fn snap(recs: &[Record], hidden: &[Record]) -> Snap {
    Snap::from_rows(recs.iter().map(full).chain(hidden.iter().map(masked))).expect("snap")
}

fn graded(sn: &Snap, holds: &BTreeSet<Hash>, seen: &BTreeMap<Hash, i64>, as_of: i64, threads: usize) -> GradeState {
    let view = grade::trust_view(sn, Some(&anchor()));
    grade::grade_snapshot_with(sn, view.as_ref(), holds, seen, as_of, &Options { threads, warm: None }).expect("grade")
}

fn none() -> (BTreeSet<Hash>, BTreeMap<Hash, i64>) {
    (BTreeSet::new(), BTreeMap::new())
}

fn level_of(g: &GradeState, table: &str, id: &str) -> Option<u8> {
    match g.rows.get(&(table.to_owned(), id.to_owned()))? {
        RowGrade::Graded { level, .. } => Some(*level),
        RowGrade::Unreadable { .. } => None,
    }
}

fn has_tag(g: &GradeState, tag: &str, table: &str, id: &str) -> bool {
    let mut k = tag_prefix(tag);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    g.tags.contains_key(&k)
}

/// An independent level root: the db root of the `(table, id → hash)` sets.
fn level_root(entries: &[(&str, &Record)]) -> Hash {
    let mut per: BTreeMap<&str, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for (t, r) in entries {
        per.entry(*t).or_default().push((r.id.as_bytes().to_vec(), r.hash().expect("hash")));
    }
    let mut tables = Vec::new();
    for (t, mut e) in per {
        e.sort();
        tables.push((t, prolly::build(&e).expect("build").root));
    }
    hashing::db_root(&tables).expect("db root")
}

struct World {
    recs: Vec<Record>,
    n1: Record,
    n2: Record,
    n3: Record,
}

fn world() -> World {
    let n1 = record("notes", "n1", vec![("text", sv("one"))]);
    let n2 = record("notes", "n2", vec![("text", sv("two"))]);
    let n3 = record("notes", "n3", vec![("text", sv("three"))]);
    let a1 = audit(&n1, "ada", ADA, 1);
    let b1 = audit(&n1, "bob", BOB, 2);
    let a2 = audit(&n2, "ada", ADA, 3);
    let recs = vec![
        policy_rec(&policy()),
        actor_rec("ada", ADA, "ed"),
        actor_rec("bob", BOB, "other"),
        n1.clone(),
        n2.clone(),
        n3.clone(),
        claim_rec(&a1),
        claim_rec(&b1),
        claim_rec(&a2),
    ];
    World { recs, n1, n2, n3 }
}

// ---------------------------------------------------------------- constants

#[test]
fn empty_constants() {
    assert_eq!(
        hashing::db_root(&[]).expect("root").to_hex(),
        "f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7"
    );
    assert_eq!(
        grade::holds_digest(&BTreeSet::new()).to_hex(),
        "07d4685168560338a5d1862f0dc9966793b5fd83b4fbe9b19c87677c76a84bfe"
    );
    assert_eq!(
        grade::seen_digest(&BTreeMap::new()).to_hex(),
        "0dc0fe0c0ef85c6020712edb995c0afcb26f7f319b1af851aee52933c4a2fac5"
    );
}

// ---------------------------------------------------------------- the snapshot

#[test]
fn levels_roots_and_rows() {
    let w = world();
    let hidden = record("notes", "n4", vec![("text", sv("secret"))]);
    let sn = snap(&w.recs, std::slice::from_ref(&hidden));
    let (holds, seen) = none();
    let g = graded(&sn, &holds, &seen, NOW, 1);
    assert_eq!(g.stamp.status, Status::Ready);
    assert_eq!(level_of(&g, "notes", "n1"), Some(2));
    assert_eq!(level_of(&g, "notes", "n2"), Some(1));
    assert_eq!(level_of(&g, "notes", "n3"), Some(0));
    assert_eq!(level_of(&g, "notes", "n4"), None, "masked: unreadable row");
    assert!(matches!(g.rows[&("notes".to_owned(), "n4".to_owned())], RowGrade::Unreadable { .. }));
    // Every policy level, empty ones included; the empty one is the empty db root.
    let ids: Vec<u8> = g.stamp.levels.iter().map(|(l, _)| *l).collect();
    assert_eq!(ids, vec![0, 1, 2, 3]);
    let lr = |l: u8| g.stamp.levels.iter().find(|(x, _)| *x == l).map(|(_, r)| *r).expect("level");
    assert_eq!(lr(0), level_root(&[("notes", &w.n1), ("notes", &w.n2), ("notes", &w.n3)]));
    assert_eq!(lr(1), level_root(&[("notes", &w.n1), ("notes", &w.n2)]));
    assert_eq!(lr(2), level_root(&[("notes", &w.n1)]));
    assert_eq!(lr(3), hashing::db_root(&[]).expect("empty"));
    assert_ne!(lr(3), prolly::empty_root());
    // Only business tables are in a level tree.
    assert_eq!(g.level(0).expect("l0").db.tables.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), vec!["notes"]);
    assert_eq!(
        g.stamp.state_hash,
        State {
            db_root: g.stamp.db_root,
            level_roots: g.stamp.levels.clone()
        }
        .hash()
        .expect("state")
    );
    assert_eq!(g.stamp.db_root, sn.db_root().expect("db"));
    // Tags.
    assert!(has_tag(&g, "grade=2", "notes", "n1"));
    for l in 0..=2 {
        assert!(has_tag(&g, &format!("grade_ge={l}"), "notes", "n1"));
    }
    assert!(!has_tag(&g, "grade_ge=3", "notes", "n1"));
    assert!(has_tag(&g, "_claim:audit", "notes", "n1"));
    assert!(has_tag(&g, "_claim:audit:pass", "notes", "n1"));
    assert!(has_tag(&g, "_attester_family:audit:ed", "notes", "n1"));
    assert!(!g.tags.keys().any(|k| k.ends_with(b"\0notes\0n4")), "no tag on a masked record");
    // The cache is the three claim signatures.
    assert_eq!(g.cache.len(), 3);
    assert_eq!(g.verifications, 3);
    // Stamp bytes round trip.
    assert_eq!(grade::Stamp::decode(&g.stamp.encode()).expect("decode"), g.stamp);
    // why recomputes the same digest.
    let view = grade::trust_view(&sn, Some(&anchor()));
    let o = grade::why(&sn, view.as_ref(), &holds, &seen, NOW, "notes", "n1").expect("why").expect("some");
    match g.rows[&("notes".to_owned(), "n1".to_owned())] {
        RowGrade::Graded { why, .. } => assert_eq!(why, grade::why_digest(&o)),
        RowGrade::Unreadable { .. } => panic!("graded"),
    }
}

#[test]
fn threads_do_not_change_bytes() {
    let w = world();
    let mut recs = w.recs.clone();
    for i in 0..300 {
        recs.push(record("bulk", &format!("b{i:04}"), vec![("v", Value::Int(i))]));
    }
    let sn = snap(&recs, &[]);
    let (holds, seen) = none();
    let one = graded(&sn, &holds, &seen, NOW, 1);
    let eight = graded(&sn, &holds, &seen, NOW, 8);
    assert_eq!(one.entries(), eight.entries());
    assert_eq!(one.stamp, eight.stamp);
}

#[test]
fn held_version_leaves_every_tree_with_the_same_db_root() {
    let w = world();
    let sn = snap(&w.recs, &[]);
    let (_, seen) = none();
    let before = graded(&sn, &BTreeSet::new(), &seen, NOW, 1);
    let holds: BTreeSet<Hash> = [w.n2.hash().expect("hash")].into();
    let after = graded(&sn, &holds, &seen, NOW, 1);
    assert_eq!(before.stamp.db_root, after.stamp.db_root, "same root, other representation");
    assert_eq!(level_of(&after, "notes", "n2"), None);
    assert!(!after.tags.keys().any(|k| k.ends_with(b"\0notes\0n2")));
    assert_ne!(before.stamp.levels, after.stamp.levels);
    assert_eq!(
        after.stamp.levels[0].1,
        level_root(&[("notes", &w.n1), ("notes", &w.n3)]),
        "the held record is not in level 0"
    );
    assert_ne!(before.stamp.holds_digest, after.stamp.holds_digest);
    // The same version masked in the snapshot gives the same rows.
    let recs: Vec<Record> = w.recs.iter().filter(|r| r.id != "n2").cloned().collect();
    let masked_snap = snap(&recs, std::slice::from_ref(&w.n2));
    let m = graded(&masked_snap, &BTreeSet::new(), &seen, NOW, 1);
    assert_eq!(m.rows, after.rows);
    assert_eq!(m.stamp.levels, after.stamp.levels);
}

#[test]
fn off_invalid_and_trust_unavailable() {
    let w = world();
    let (holds, seen) = none();
    // No policy.
    let recs: Vec<Record> = w.recs.iter().filter(|r| r.table != "_policy").cloned().collect();
    let off = graded(&snap(&recs, &[]), &holds, &seen, NOW, 1);
    assert_eq!(off.stamp.status, Status::Off);
    assert_eq!(off.entries().len(), 1);
    assert!(off.rows.is_empty() && off.cache.is_empty() && off.stamp.levels.is_empty());
    assert_eq!(off.state().expect("state").level_roots, Vec::new());
    // Two policies.
    let mut two = w.recs.clone();
    two.push(record("_policy", "other", vec![("policy", Value::Bytes(policy().encode()))]));
    let inv = graded(&snap(&two, &[]), &holds, &seen, NOW, 1);
    assert_eq!(inv.stamp.status, Status::PolicyInvalid);
    assert_eq!(inv.entries().len(), 1);
    assert_eq!(inv.stamp.policy_spec_hash, Hash::ZERO);
    // Policy bytes that do not decode.
    let mut bad = w.recs.clone();
    bad[0] = record("_policy", "main", vec![("policy", Value::Bytes(vec![9, 9]))]);
    assert_eq!(graded(&snap(&bad, &[]), &holds, &seen, NOW, 1).stamp.status, Status::PolicyInvalid);
    // No trust view.
    let sn = snap(&w.recs, &[]);
    let tu = grade::grade_snapshot(&sn, None, &holds, &seen, NOW).expect("grade");
    assert_eq!(tu.stamp.status, Status::TrustUnavailable);
    assert_eq!(tu.stamp.view_id, Hash::ZERO);
    assert_eq!(tu.entries().len(), 1);
    // A broken anchor is no view.
    let mut a = anchor();
    a.statements[0].push(0);
    assert!(grade::trust_view(&sn, Some(&a)).is_none());
}

#[test]
fn unreadable_claim_blocks_a_negative_condition() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let p = one_level(Cond::NotClaim { kind: "flag".to_owned() });
    let base = vec![policy_rec(&p), actor_rec("ada", ADA, "ed"), n.clone()];
    let (holds, seen) = none();
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1));
    // A masked claim of unknown kind and subject: the negative condition is unknown.
    let hidden = claim_rec(&audit(&n, "ada", ADA, 7));
    assert_eq!(level_of(&graded(&snap(&base, std::slice::from_ref(&hidden)), &holds, &seen, NOW, 1), "notes", "n1"), Some(0));
    // The same claim held instead of masked.
    let mut with = base.clone();
    with.push(hidden.clone());
    let held: BTreeSet<Hash> = [hidden.hash().expect("hash")].into();
    assert_eq!(level_of(&graded(&snap(&with, &[]), &held, &seen, NOW, 1), "notes", "n1"), Some(0));
}

fn auto_confirm(target: &Record, expires: i64) -> SignedClaim {
    let c = claim_of(
        "confirm",
        Subject::Version {
            table: target.table.clone(),
            id: target.id.clone(),
            content_hash: content(target),
        },
        "automation",
        1,
        vec![("expires_ms".to_owned(), Value::Int(expires))],
    );
    signed(c, AUTO)
}

#[test]
fn automation_confirm_needs_first_seen_and_expires() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let first = NOW;
    let expires = NOW + 10 * DAY;
    let c = auto_confirm(&n, expires);
    let cid = c.claim.id().expect("id");
    let recs = vec![policy_rec(&one_level(claim_cond("confirm", 1))), n.clone(), claim_rec(&c)];
    let sn = snap(&recs, &[]);
    let holds = BTreeSet::new();
    // No first event time: malformed, does not count; the digest is the empty one.
    let g0 = graded(&sn, &holds, &BTreeMap::new(), NOW + DAY, 1);
    assert_eq!(level_of(&g0, "notes", "n1"), Some(0));
    assert_eq!((g0.seen_missing, g0.timed), (1, 1));
    assert_eq!(g0.stamp.seen_digest, grade::seen_digest(&BTreeMap::new()));
    // valid_ms is not a first event time.
    let wrong: BTreeMap<Hash, i64> = [(cid, c.claim.valid_ms)].into();
    assert_eq!(level_of(&graded(&sn, &holds, &wrong, NOW + DAY, 1), "notes", "n1"), Some(0));
    // With it, it counts until it expires.
    let seen: BTreeMap<Hash, i64> = [(cid, first)].into();
    let g1 = graded(&sn, &holds, &seen, NOW + DAY, 1);
    assert_eq!(level_of(&g1, "notes", "n1"), Some(1));
    assert_eq!(g1.seen_missing, 0);
    assert_eq!(g1.stamp.next_due_ms, expires);
    assert_eq!(g1.stamp.seen_digest, grade::seen_digest(&seen));
    let just_before = graded(&sn, &holds, &seen, expires - 1, 1);
    assert_eq!(level_of(&just_before, "notes", "n1"), Some(1));
    let at = graded(&sn, &holds, &seen, expires, 1);
    assert_eq!(level_of(&at, "notes", "n1"), Some(0));
    assert_eq!(at.stamp.next_due_ms, i64::MAX);
    // Extra entries are ignored.
    let mut more = seen.clone();
    more.insert(h(0x99), 5);
    assert_eq!(graded(&sn, &holds, &more, NOW + DAY, 1).entries(), g1.entries());
}

#[test]
fn ref_status_keeps_the_latest_and_long_tags_hash() {
    let long = "k".repeat(400);
    let refs = Value::Map(vec![("src".to_owned(), Value::List(vec![sv("k1"), sv(&long)]))]);
    let n = record("notes", "n1", vec![("_refs", refs), ("text", sv("x"))]);
    let key_claim = |k: &str, result: &str, n: i64| {
        signed(
            claim_of(
                "src_check",
                Subject::Key {
                    ns: "src".to_owned(),
                    key: k.to_owned(),
                },
                "ada",
                n,
                vec![("result".to_owned(), sv(result))],
            ),
            ADA,
        )
    };
    let ok = key_claim("k1", "ok", 1);
    let dead = key_claim("k1", "dead", 2);
    let recs = vec![
        policy_rec(&policy()),
        actor_rec("ada", ADA, "ed"),
        n.clone(),
        claim_rec(&ok),
        claim_rec(&dead),
    ];
    let (holds, seen) = none();
    let g = graded(&snap(&recs, &[]), &holds, &seen, NOW, 1);
    assert!(has_tag(&g, "_ref:src:k1", "notes", "n1"));
    assert!(has_tag(&g, "_ref_status:src:dead", "notes", "n1"));
    assert!(!has_tag(&g, "_ref_status:src:ok", "notes", "n1"), "one status per key");
    let long_tag = format!("_ref:src:{long}");
    assert!(long_tag.len() > 380);
    assert_eq!(tag_prefix(&long_tag)[1], 0, "hashed segment");
    assert!(has_tag(&g, &long_tag, "notes", "n1"));
    // Drop the newest: the older status comes back.
    let recs2: Vec<Record> = recs.iter().filter(|r| r.id != dead.claim.id().expect("id").to_hex()).cloned().collect();
    let g2 = graded(&snap(&recs2, &[]), &holds, &seen, NOW, 1);
    assert!(has_tag(&g2, "_ref_status:src:ok", "notes", "n1"));
    assert!(!has_tag(&g2, "_ref_status:src:dead", "notes", "n1"));
}

#[test]
fn upstream_pin_and_suspends() {
    let w = world();
    let pin = |hh: Hash| {
        Value::List(vec![Value::List(vec![sv("notes"), sv("n3"), Value::Bytes(hh.0.to_vec())])])
    };
    let mut recs = w.recs.clone();
    let n1_pinned = record("notes", "n1", vec![("_pins", pin(content(&w.n3))), ("text", sv("one"))]);
    // Re-audit the pinned version so it keeps its two audits.
    let a = audit(&n1_pinned, "ada", ADA, 11);
    let b = audit(&n1_pinned, "bob", BOB, 12);
    recs.retain(|r| r.id != "n1");
    recs.extend([n1_pinned.clone(), claim_rec(&a), claim_rec(&b)]);
    let (holds, seen) = none();
    let fresh = graded(&snap(&recs, &[]), &holds, &seen, NOW, 1);
    assert_eq!(level_of(&fresh, "notes", "n1"), Some(2));
    assert!(!has_tag(&fresh, "_upstream_stale", "notes", "n1"));
    // The upstream changes: the pin is stale.
    let n3b = record("notes", "n3", vec![("text", sv("three, edited"))]);
    let mut stale_recs: Vec<Record> = recs.iter().filter(|r| r.id != "n3").cloned().collect();
    stale_recs.push(n3b);
    let stale = graded(&snap(&stale_recs, &[]), &holds, &seen, NOW, 1);
    assert_eq!(level_of(&stale, "notes", "n1"), Some(1));
    assert!(has_tag(&stale, "_upstream_stale", "notes", "n1"));
    // A suspension is not a grading input.
    let mut sus = recs.clone();
    sus.push(record("_suspends", &"ab".repeat(32), vec![("session", Value::Bytes(session_h().0.to_vec()))]));
    let g = graded(&snap(&sus, &[]), &holds, &seen, NOW, 1);
    assert_eq!(g.rows, fresh.rows);
    assert_eq!(g.stamp.levels, fresh.stamp.levels);
}

#[test]
fn verification_cache_keys() {
    let msg = b"message".to_vec();
    let sg = sig_over(ADA, &msg);
    let k = sig_cache_key(&sg, &msg);
    // The key, rebuilt here byte by byte: alg, then each part with its LEB length.
    let mut pre = b"cretula/v1/sig-ok\0".to_vec();
    pre.push(1);
    for part in [sg.key().bytes(), msg.clone(), sg.sig().to_vec()] {
        let mut n = part.len() as u64;
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                pre.push(byte);
                break;
            }
            pre.push(byte | 0x80);
        }
        pre.extend_from_slice(&part);
    }
    assert_eq!(k, Hash(cretula::hash::sha256::sha256(&pre)));
    assert_ne!(k, sig_cache_key(&sg, b"messagf"));
    // Moving a byte between the message and nothing changes the key (length prefixes).
    assert_ne!(sig_cache_key(&sg, b"messag"), k);
    // `SigCache::install` is crate-only ; callers reach a
    // cache only through `Options::warm`, which saves arithmetic in a grade.
    sg.verify(&msg).expect("verify");
    assert!(sg.verify(b"other").is_err());
    // A warm cache skips the arithmetic in a grade.
    let w = world();
    let sn = snap(&w.recs, &[]);
    let (holds, seen) = none();
    let cold = graded(&sn, &holds, &seen, NOW, 1);
    let view = grade::trust_view(&sn, Some(&anchor()));
    let warm = Arc::new(SigCache::with(cold.cache.iter().copied()));
    let hot = grade::grade_snapshot_with(&sn, view.as_ref(), &holds, &seen, NOW, &Options { threads: 1, warm: Some(warm) })
        .expect("grade");
    assert_eq!(hot.verifications, 0);
    assert_eq!(hot.entries(), cold.entries());
}

// ---------------------------------------------------------------- from a dump

fn write_dump(dir: &std::path::Path, recs: &[Record]) {
    let mut per: BTreeMap<(String, String), Vec<Record>> = BTreeMap::new();
    for r in recs {
        let scope = match r.table.as_str() {
            "_claims" => {
                let sc = SignedClaim::from_record(r).expect("claim");
                sc.claim.session.to_hex()[..2].to_owned()
            }
            _ => "_".to_owned(),
        };
        per.entry((r.table.clone(), scope)).or_default().push(r.clone());
    }
    for ((t, scope), mut rs) in per {
        rs.sort_by(|a, b| a.id.cmp(&b.id));
        let path = if t == "_claims" {
            dir.join(format!("db/_claims/{scope}/{}.vtx", &session_h().to_hex()[..12]))
        } else {
            dir.join(format!("db/{t}.vtx"))
        };
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, file(&t, &scope, &rs)).expect("write");
    }
}

#[test]
fn from_dump_and_anchor_alone() {
    let w = world();
    let dir = std::env::temp_dir().join(format!("e4t5-dump-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    write_dump(&dir, &w.recs);
    let (holds, seen) = none();
    let lib = graded(&snap(&w.recs, &[]), &holds, &seen, NOW, 1);
    let DumpGrade::Graded(g) = grade::grade_from_dump(&dir, &anchor(), &seen, NOW, Some(&lib.stamp.db_root), &holds).expect("dump")
    else {
        panic!("graded");
    };
    assert_eq!((g.seen_missing, g.timed), (0, 0), "independent of seen and as_of");
    assert_eq!(g.entries(), lib.entries());
    assert_eq!(g.stamp.state_hash, lib.stamp.state_hash);
    // A missing table file is not the same as a table the root says is empty.
    std::fs::remove_file(dir.join("db/_actors.vtx")).expect("rm");
    match grade::grade_from_dump(&dir, &anchor(), &seen, NOW, Some(&lib.stamp.db_root), &holds).expect("dump") {
        DumpGrade::Insufficient(_) => {}
        DumpGrade::Graded(_) => panic!("a missing file is insufficient material"),
    }
    let recs: Vec<Record> = w.recs.iter().filter(|r| r.table != "_actors").cloned().collect();
    let root = snap(&recs, &[]).db_root().expect("root");
    match grade::grade_from_dump(&dir, &anchor(), &seen, NOW, Some(&root), &holds).expect("dump") {
        DumpGrade::Graded(g) => assert_eq!(g.stamp.status, Status::Ready),
        DumpGrade::Insufficient(e) => panic!("the root says _actors is empty: {e}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- the store

/// The warm grade base and `last_maintained` are per process: store tests
/// take this lock.
fn locked() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Git time of the commit that brings the test anchor into a store: before
/// every local commit of these tests.
const ANCHOR_SECS: i64 = T0 - 100_000;

/// A store pinned to the test anchor's genesis whose effective chain is the
/// test anchor: one replayed Git commit holding `trust/anchor.vtx`.
fn mem() -> MemBackend {
    replay_common::anchored(replay::engine_config([5; 16], anchor().genesis), &anchor().statements, ANCHOR_SECS)
}

/// A store pinned to the test anchor's genesis with nothing in it.
fn mem_empty() -> MemBackend {
    MemBackend::new(replay::engine_config([5; 16], anchor().genesis)).expect("backend")
}

/// The test anchor after one more statement: the owner adds `BOB` as a
/// maintainer.
fn anchor2() -> Vec<Vec<u8>> {
    let s0 = AnchorStatement::decode(&anchor().statements[0]).expect("statement 0");
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = vec![key(MNT), key(BOB)];
    s1.maintainer_keys.sort_by_key(PublicKey::bytes);
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![sig_over(OWN, &msg)];
    vec![anchor().statements[0].clone(), s1.encode().expect("encode")]
}

fn session_rec() -> Record {
    let hd = header("ada", &[], &[]);
    let mut i = 0u32;
    hd.to_record(&mut || {
        i += 1;
        Ok(nonce(&format!("hdr/{i}")))
    })
    .expect("header")
}

fn head_db(r: &dyn BackendRead) -> commit::DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return commit::DbRoot::default();
    }
    commit::read_db(r, &hd.db_root).expect("db")
}

/// One commit of `recs` (puts) and `dels` on the head, stepped.
fn step(txn: &mut dyn BackendTxn, recs: &[Record], dels: &[(&str, &str)], time: i64) -> Head {
    let db = head_db(&*txn);
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for r in recs {
        let v = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
        per.entry(r.table.clone()).or_default().insert(r.id.as_bytes().to_vec(), Some(v));
    }
    for (t, id) in dels {
        per.entry((*t).to_owned()).or_default().insert(id.as_bytes().to_vec(), None);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    txn.put_object(ObjKind::NODE, &[0]).expect("empty node");
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(txn, &up.nodes).expect("nodes");
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> =
        tables.iter().filter(|(_, hh)| **hh != prolly::empty_root()).map(|(n, hh)| (n.as_str(), *hh)).collect();
    let db_root = commit::write_db(txn, &pairs).expect("db");
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: time,
        session: header("ada", &[], &[]).id().expect("sid"),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    history::write_step(txn, &c).expect("step").0
}

fn begin(b: &mut MemBackend) -> Box<dyn BackendTxn + '_> {
    b.begin(WriteClass::Normal, SpaceBudget::new(256 << 20)).expect("begin")
}

fn rebuilt(b: &MemBackend) -> Vec<(Vec<u8>, Vec<u8>)> {
    let cfg = replay::engine_config([5; 16], anchor().genesis);
    let s = b.snapshot().expect("snap");
    let mut out = Vec::new();
    cfg.derived
        .expect("builder")
        .rebuild(&*s, &mut |kv, k, v| {
            if kv == Kv::Upper(grade::GRADE_UPPER_ID) {
                out.push((k.to_vec(), v.to_vec()));
            }
            Ok(())
        })
        .expect("rebuild");
    out.sort();
    out
}

#[test]
fn store_maintains_masks_and_rebuilds() {
    let _g = locked();
    let w = world();
    let mut b = mem();
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &recs, &[], NOW);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("snap");
    let stored = grade::stored_entries(&*s).expect("stored");
    let now = grade::grade_head(&*s).expect("grade");
    assert_eq!(now.stamp.status, Status::Ready);
    assert_eq!(stored, now.entries());
    assert_eq!(stored, rebuilt(&b), "a rebuild writes the same bytes");
    assert_eq!(grade::ids(&*s, "grade=2").expect("ids"), vec![("notes".to_owned(), "n1".to_owned())]);
    assert_eq!(
        grade::ids(&*s, "grade_ge=1").expect("ids"),
        vec![("notes".to_owned(), "n1".to_owned()), ("notes".to_owned(), "n2".to_owned())]
    );
    assert_eq!(grade::last_maintained().expect("ran").status, Status::Ready);
    drop(s);
    // Mask n2 after the step in the same transaction: the last maintain counts.
    let n2h = w.n2.hash().expect("hash");
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &[record("notes", "n5", vec![("text", sv("five"))])], &[], NOW + 1000);
        txn.mask_object(&n2h, &w.n2.mask().expect("mask").encode().expect("enc")).expect("mask");
        assert!(!grade::is_unreadable(&*txn, "notes", "n2").expect("row"), "sync ran before the mask");
        grade::maintain(&mut *txn).expect("maintain");
        assert!(grade::is_unreadable(&*txn, "notes", "n2").expect("row"));
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("snap");
    let g = grade::grade_head(&*s).expect("grade");
    assert_eq!(grade::stored_entries(&*s).expect("stored"), g.entries());
    assert!(!grade::ids(&*s, "grade_ge=0").expect("ids").contains(&("notes".to_owned(), "n2".to_owned())));
    assert_eq!(grade::stored_entries(&*s).expect("stored"), rebuilt(&b));
    drop(s);
}

#[test]
fn store_without_anchor_is_trust_unavailable() {
    let _g = locked();
    let w = world();
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    // A chain brought for another genesis than the store's pin is refused:
    // the file does not verify, nothing becomes effective, 21 opens.
    let mut b = replay_common::anchored(replay::engine_config([6; 16], h(0x42)), &anchor().statements, ANCHOR_SECS);
    assert_eq!(replay_common::open_kind(&*b.snapshot().expect("snap"), "TrustBroken"), vec![vec!["anchor".to_owned()]]);
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &recs, &[], NOW);
        let st = grade::read_stamp(&*txn).expect("stamp").expect("some");
        assert_eq!(st.status, Status::TrustUnavailable);
        assert_eq!(grade::stored_entries(&*txn).expect("entries").len(), 1);
    }
    // No chain at all.
    let mut b2 = mem_empty();
    let mut txn = begin(&mut b2);
    step(&mut *txn, &recs, &[], NOW);
    assert_eq!(grade::read_stamp(&*txn).expect("stamp").expect("some").status, Status::TrustUnavailable);
}

/// A verification cache row written into the store file by someone who can
/// edit it (here through the backend, which writes the frame and its CRC
/// as an edit with a recomputed CRC would) does not make a forged signature
/// count after a reopen, and the next full recompute drops the row.
#[test]
fn a_planted_cache_row_does_not_pass_a_forged_signature() {
    let _g = locked();
    let w = world();
    // Bob's audit of n2 with a signature that does not verify: n2 stays at D1.
    let mut forged = audit(&w.n2, "bob", BOB, 40);
    let mut bad = forged.sig.as_ref().expect("sig").sig().to_vec();
    bad[0] ^= 1;
    forged.sig = Some(Sig::new(key(BOB), &bad).expect("sig"));
    let msg = forged.claim.signing_message().expect("msg");
    let planted = sig_cache_key(forged.sig.as_ref().expect("sig"), &msg);
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    recs.push(claim_rec(&forged));
    let dir = std::env::temp_dir().join(format!("e4t5-planted-{}", std::process::id()));
    let reopen = || {
        cretula::storage::log::LogBackend::open(
            cretula::storage::vfs::OsVfs,
            &dir,
            "p",
            replay::engine_config([5; 16], anchor().genesis),
        )
        .expect("reopen")
    };
    let n1 = vec![("notes".to_owned(), "n1".to_owned())];
    {
        let mut b = s1(&dir, "p");
        let mut txn = begin_dyn(&mut b);
        step(&mut *txn, &recs, &[], NOW);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
        assert_eq!(grade::ids(&*b.snapshot().expect("snap"), "grade=2").expect("ids"), n1);
    }
    {
        let mut b = reopen();
        let mut txn = begin_dyn(&mut b);
        let mut k = vec![grade::KEY_CACHE];
        k.extend_from_slice(&planted.0);
        txn.kv_put(Kv::Upper(grade::GRADE_UPPER_ID), &k, &[0x01]).expect("plant");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    {
        let mut b = reopen();
        let mut txn = begin_dyn(&mut b);
        // A delete is not an incremental step: the whole head is recomputed.
        step(&mut *txn, &[], &[("notes", "n3")], NOW + 1000);
        assert!(grade::last_maintained().expect("ran").full());
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
        let s = b.snapshot().expect("snap");
        assert_eq!(grade::ids(&*s, "grade=2").expect("ids"), n1, "the planted row made the forged audit count");
        assert_eq!(grade::stored_entries(&*s).expect("stored"), grade::grade_head(&*s).expect("grade").entries());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// H7b: an incremental step finds the records a key claim names from the
/// grades this process holds, not from the file's `_ref:` tags: a tag
/// someone dropped from the file does not hide the record from the step.
#[test]
fn an_incremental_key_claim_does_not_read_the_files_ref_tags() {
    let _g = locked();
    let refs = Value::Map(vec![("src".to_owned(), Value::List(vec![sv("k1")]))]);
    let n = record("notes", "n1", vec![("_refs", refs), ("text", sv("x"))]);
    let mut b = mem();
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &[session_rec(), policy_rec(&policy()), actor_rec("ada", ADA, "ed"), n], &[], NOW);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let tag = "_ref:src:k1";
    let n1 = vec![("notes".to_owned(), "n1".to_owned())];
    assert_eq!(grade::ids(&*b.snapshot().expect("snap"), tag).expect("ids"), n1);
    let dead = signed(
        claim_of("src_check", Subject::Key { ns: "src".to_owned(), key: "k1".to_owned() }, "ada", 2, vec![("result".to_owned(), sv("dead"))]),
        ADA,
    );
    {
        let mut txn = begin(&mut b);
        // The table as the step reads it has lost the tag (a separate commit
        // would also end the incremental base, so it is dropped here).
        let mut k = tag_prefix(tag);
        k.extend_from_slice(b"notes\0n1");
        txn.kv_del(Kv::Upper(grade::GRADE_UPPER_ID), &k).expect("drop the tag");
        assert!(grade::ids(&*txn, tag).expect("ids").is_empty(), "the table lost the tag");
        step(&mut *txn, &[claim_rec(&dead)], &[], NOW + 1000);
        let m = grade::last_maintained().expect("ran");
        assert!(!m.full(), "an incremental step: {:?}", m.path);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("snap");
    assert!(has_tag(&grade::grade_head(&*s).expect("grade"), "_ref_status:src:dead", "notes", "n1"));
    assert_eq!(grade::ids(&*s, "_ref_status:src:dead").expect("ids"), n1, "the step regraded n1");
}

// ---------------------------------------------------------------- publish ticket

fn rec_of(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    record(table, id, fields)
}

/// A Git history whose first commit holds `n1`, ada, the test anchor file,
/// and with `with_policy` the policy. Load it into [`mem_empty`].
fn repo(with_policy: bool) -> (Fake, Vec<u8>) {
    repo_with(with_policy, true)
}

fn repo_with(with_policy: bool, with_anchor: bool) -> (Fake, Vec<u8>) {
    let mut src = Fake::new(20);
    let mut touched = vec![("_actors", "ada"), ("notes", "n1")];
    if with_policy {
        touched.push(("_policy", "main"));
    }
    let hd = header("ada", &touched, &[]);
    let mut e = vec![
        edit(header_file(&hd)),
        edit(at("notes", "_", &[rec_of("notes", "n1", vec![("text", sv("one"))])])),
        edit(at("_actors", "_", &[actor_rec("ada", ADA, "ed")])),
    ];
    if with_policy {
        e.push(edit(at("_policy", "_", &[policy_rec(&policy())])));
    }
    if with_anchor {
        e.push(edit(replay_common::anchor_file(&anchor().statements)));
    }
    let c1 = src.child(None, T0, &edits(&e));
    (src, c1)
}

/// E8's answers stand in as yes: the `_actors` and `_policy` rows of
/// these histories take effect, so no `GuardUnconfirmed` blocks a ticket.
struct ReleaseAll;

impl cretula::j1_step::StepPolicy for ReleaseAll {
    fn first_verdict(
        &self,
        _: Option<&cretula::evidence::TrustView>,
        _: cretula::j1_state::ObjectCode,
        _: &Hash,
        _: &Record,
    ) -> Option<&'static str> {
        None
    }

    fn need_second(&self, _: &cretula::systables::SignedGrant) -> bool {
        false
    }

    fn release(&self, _: &cretula::j1_step::ControlChange) -> bool {
        true
    }
}

static RELEASE_ALL: ReleaseAll = ReleaseAll;

fn load(b: &mut MemBackend, src: &mut Fake, c: &[u8]) {
    let o = ReplayOptions {
        step: Some(cretula::replay::StepRule::custom(&RELEASE_ALL)),
        policy: Hash([0x5d; 32]),
        ..ReplayOptions::new(T0 * 1000)
    };
    replay::load_git(b, src, &hex(c), &o).expect("load");
}

#[test]
fn ticket_off_and_stale_stamp() {
    let _g = locked();
    let (mut src, c1) = repo(false);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    let s = b.snapshot().expect("snap");
    let t = replay::check_publish(&*s).expect("ticket");
    assert!(t.state().level_roots.is_empty(), "no policy: db root only");
    assert_eq!(t.state().db_root, s.head().db_root);
    assert_eq!(grade::state_for_check(&t, &*s).expect("state"), *t.state());
    drop(s);
    // A newer head: the old ticket does not describe it.
    let h2 = header("bob", &[("notes", "n1")], &[]);
    let c2 = src.child(
        Some(&c1),
        T0 + 10,
        &edits(&[edit(header_file(&h2)), edit(at("notes", "_", &[rec_of("notes", "n1", vec![("text", sv("two"))])]))]),
    );
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("snap");
    assert!(grade::state_for_check(&t, &*s).is_err(), "ticket of head A used for head B");
    let t2 = replay::check_publish(&*s).expect("ticket");
    assert_ne!(t2.head(), t.head());
    drop(s);
    // A stamp that differs from the recomputation is refused.
    {
        let mut txn = begin(&mut b);
        let mut st = grade::read_stamp(&*txn).expect("stamp").expect("some");
        st.as_of_ms += 1;
        txn.kv_put(Kv::Upper(grade::GRADE_UPPER_ID), &[1], &st.encode()).expect("put");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("snap");
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Invalid { .. })));
}

#[test]
fn ticket_ready_member_and_slices() {
    let _g = locked();
    let (mut src, c1) = repo(true);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    let s = b.snapshot().expect("snap");
    let t = replay::check_publish(&*s).expect("ticket");
    assert_eq!(t.state().level_roots.iter().map(|(l, _)| *l).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    let g = grade::grade_head(&*s).expect("grade");
    assert_eq!(g.state().as_ref(), Some(t.state()));
    let root = t.state().hash().expect("state hash");
    // Member: n1 is in the level-0 tree.
    let p = grade::prove_member(&g, &StoreRecords(&*s), 0, "notes", "n1", &Reveal::Hash).expect("member");
    proof::verify_proof(&p, &root).expect("verifies");
    assert!(proof::verify_proof(&p, &h(1)).is_err());
    let mut bytes = p.clone();
    if let Some(n) = bytes.nodes.first_mut()
        && let Some(x) = n.last_mut()
    {
        *x ^= 1;
    }
    assert!(proof::verify_proof(&bytes, &root).is_err(), "one byte changed");
    assert!(grade::prove_member(&g, &StoreRecords(&*s), 1, "notes", "n1", &Reveal::Hash).is_err(), "not at level 1");
    // Slices of the level tree.
    let (db0, nodes0) = grade::level_source(&g, 0).expect("source");
    let spec = SliceSpec {
        tables: vec![TableSpec {
            name: "notes".to_owned(),
            ..TableSpec::default()
        }],
    };
    let st = t.state().clone();
    let sl = proof::make_slice(&nodes0, &StoreRecords(&*s), &db0, &AnchorSpec::State { state: &st, tree: Tree::Level(0) }, &spec)
        .expect("slice");
    proof::verify_slice(&sl, &root).expect("slice verifies");
    // The wrong level, and the commit's level roots (empty), are not the signed tree.
    assert!(proof::make_slice(&nodes0, &StoreRecords(&*s), &db0, &AnchorSpec::State { state: &st, tree: Tree::Level(1) }, &spec).is_err());
    let c = commit::read_commit(&*s, &s.head().commit).expect("commit");
    assert!(c.level_roots.is_empty());
    let empty_state = State {
        db_root: c.db_root,
        level_roots: c.level_roots.clone(),
    };
    assert!(proof::make_slice(&nodes0, &StoreRecords(&*s), &db0, &AnchorSpec::State { state: &empty_state, tree: Tree::Level(0) }, &spec).is_err());
    drop(s);
    // The same history without the anchor file: the gate refuses.
    let (mut bare, c1) = repo_with(true, false);
    let mut b = mem_empty();
    load(&mut b, &mut bare, &c1);
    let s = b.snapshot().expect("snap");
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Tampered { .. })));
}

// ---------------------------------------------------------------- speed (release, `--ignored`)

/// mean, and the one-sided 95% upper bound of the mean (Student t).
fn judge16(name: &str, v: &[f64], limit: Option<f64>) {
    let n = v.len() as f64;
    let mean = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0);
    // t(0.95, n-1) for n = 30.
    let t = if v.len() == 30 { 1.699 } else { 1.833 };
    let upper = mean + t * (var / n).sqrt();
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let verdict = match limit {
        Some(l) if mean < l && upper < l => format!("PASS (< {l} ms)"),
        Some(l) if mean >= l && upper >= l => format!("FAIL (>= {l} ms)"),
        Some(l) => format!("INSUFFICIENT EVIDENCE (limit {l} ms)"),
        None => "recorded".to_owned(),
    };
    println!(
        "BENCH {name}: n={} mean={mean:.3}ms upper95={upper:.3}ms min={:.3} median={:.3} max={:.3} -> {verdict}",
        v.len(),
        s[0],
        s[s.len() / 2],
        s[s.len() - 1]
    );
}

fn ms(t: std::time::Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn bulk(n: usize) -> Vec<Record> {
    (0..n).map(|i| record("bulk", &format!("b{i:06}"), vec![("v", Value::Int(i as i64))])).collect()
}

/// 200 unsigned audits by `ada` of `targets`, the batch listing them, and
/// ada's batch seal.
fn batch_of_200(targets: &[Record], tag: i64) -> Vec<Record> {
    let mut out = Vec::new();
    let mut ids = Vec::new();
    for (i, t) in targets.iter().take(200).enumerate() {
        let c = claim_of(
            "audit",
            Subject::Version {
                table: t.table.clone(),
                id: t.id.clone(),
                content_hash: content(t),
            },
            "ada",
            tag * 1000 + i as i64,
            vec![("result".to_owned(), sv("pass"))],
        );
        let sc = SignedClaim { claim: c, sig: None };
        ids.push(sc.claim.id().expect("id"));
        out.push(claim_rec(&sc));
    }
    out.extend(batch_seal("ada", ADA, ids, &format!("bench{tag}")));
    out
}

fn begin_dyn(b: &mut dyn Backend) -> Box<dyn BackendTxn + '_> {
    b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin")
}

/// A log-backend store on disk (S1), pinned to the test anchor.
fn s1(dir: &std::path::Path, name: &str) -> cretula::storage::log::LogBackend<cretula::storage::vfs::OsVfs> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("dir");
    let mut b = cretula::storage::log::LogBackend::create(
        cretula::storage::vfs::OsVfs,
        dir,
        name,
        replay::engine_config([5; 16], anchor().genesis),
    )
    .expect("log backend");
    replay_common::load_anchor(&mut b, &anchor().statements, ANCHOR_SECS);
    b
}

#[test]
#[ignore = "speed: run in release with --ignored --nocapture"]
fn bench_e4_speed() {
    fn median(v: &[f64]) -> f64 {
        let mut s = v.to_vec();
        s.sort_by(f64::total_cmp);
        s[s.len() / 2]
    }
    /// The target is printed only; it never fails the bench.
    fn target(name: &str, v: &[f64], goal: f64) {
        let n = v.len() as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0);
        let t = if v.len() == 30 { 1.699 } else { 1.833 };
        let upper = mean + t * (var / n).sqrt();
        let met = if mean < goal && upper < goal { "met" } else { "not met" };
        println!("BENCH {name}: target < {goal} ms (recorded only): {met}");
    }
    /// p50 of the last 10 steps over p50 of the first 10; recorded, not judged.
    fn growth(name: &str, v: &[f64]) {
        let r = median(&v[v.len() - 10..]) / median(&v[..10]);
        let flag = if r > 1.5 { " -> OVER 1.5x, explain in the closing record" } else { "" };
        println!("BENCH {name}: growth p50(last 10) / p50(first 10) = {r:.3}{flag}");
    }
    let _g = locked();
    let w = world();
    let (holds, seen) = none();
    let root = std::env::temp_dir().join(format!("e4t5-bench-{}", std::process::id()));
    // Full recompute of 100,000 rows, signatures already checked (pure).
    let mut recs = w.recs.clone();
    recs.extend(bulk(100_000));
    let sn = snap(&recs, &[]);
    let view = grade::trust_view(&sn, Some(&anchor()));
    let cold = graded(&sn, &holds, &seen, NOW, 1);
    let warm = Arc::new(SigCache::with(cold.cache.iter().copied()));
    for threads in [1usize, 8] {
        let mut v = Vec::new();
        for _ in 0..10 {
            let t = std::time::Instant::now();
            let g = grade::grade_snapshot_with(&sn, view.as_ref(), &holds, &seen, NOW, &Options { threads, warm: Some(Arc::clone(&warm)) })
                .expect("grade");
            v.push(ms(t));
            assert_eq!(g.rows.len(), 100_003);
        }
        judge16(&format!("full-100k pure, threads={threads}"), &v, (threads == 8).then_some(1000.0));
    }
    // S1: the same rows in a log store on disk; read + grade, and the provenance query.
    let mut b = s1(&root.join("full"), "g");
    let mut all = vec![session_rec()];
    all.extend(recs.iter().cloned());
    {
        let mut txn = begin_dyn(&mut b);
        let t = std::time::Instant::now();
        step(&mut *txn, &all, &[], NOW);
        println!(
            "BENCH S1 first commit 100k (write + sync index + maintain, cold verify {}): {:.2}ms",
            grade::last_maintained().expect("m").verifications,
            ms(t)
        );
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    {
        let s = b.snapshot().expect("snap");
        let mut v = Vec::new();
        for _ in 0..10 {
            let t = std::time::Instant::now();
            let got = grade::ids(&*s, "grade_ge=0").expect("ids");
            v.push(ms(t));
            assert_eq!(got.len(), 100_003);
        }
        judge16("S1 provenance query 100k ids(grade_ge=0), std posting (hard limit waits for E3)", &v, None);
        let mut v = Vec::new();
        for _ in 0..10 {
            let t = std::time::Instant::now();
            let _ = grade::grade_head(&*s).expect("grade");
            v.push(ms(t));
        }
        judge16("S1 grade_head 100k (read + grade, cold verify of 3, default threads)", &v, Some(1000.0));
    }
    // (a) 200 claims + 1 batch seal of one actor: the step's compute time
    // (write, history sync, incremental maintain), no sync_all.
    let targets = bulk(200);
    for (bg, label) in [(true, "background 100k"), (false, "empty background")] {
        let mut b2 = s1(&root.join(format!("a{bg}")), "a");
        let mut base = vec![session_rec()];
        base.extend(w.recs.iter().cloned());
        if bg {
            base.extend(bulk(100_000));
        } else {
            base.extend(targets.iter().cloned());
        }
        {
            let mut txn = begin_dyn(&mut b2);
            step(&mut *txn, &base, &[], NOW);
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
        let mut v = Vec::new();
        let mut vm = Vec::new();
        let mut paths = BTreeMap::<String, usize>::new();
        let mut verif = BTreeSet::new();
        for k in 0..30 {
            let add = batch_of_200(&targets, 10 + k);
            let mut txn = begin_dyn(&mut b2);
            let t = std::time::Instant::now();
            step(&mut *txn, &add, &[], NOW + 1000 * (k + 1));
            v.push(ms(t));
            let m = grade::last_maintained().expect("m");
            *paths.entry(if m.full() { format!("{:?}", m.path) } else { "incremental".to_owned() }).or_default() += 1;
            verif.insert(m.verifications);
            // The maintain alone, again on the same head (idempotent).
            let t = std::time::Instant::now();
            grade::maintain(&mut *txn).expect("maintain");
            vm.push(ms(t));
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
        judge16(&format!("(a2) S1 {label}: 200 claims + batch seal, whole step, paths {paths:?}, verifications {verif:?}"), &v, Some(40.0));
        target(&format!("(a2) S1 {label}"), &v, 25.0);
        judge16(&format!("(a) S1 {label}: maintain alone on that head"), &vm, None);
        // The same steps on a store without the grade table: what the step
        // costs before grading.
        let d0 = root.join(format!("a0{bg}"));
        let _ = std::fs::remove_dir_all(&d0);
        std::fs::create_dir_all(&d0).expect("dir");
        let mut b0 = cretula::storage::log::LogBackend::create(
            cretula::storage::vfs::OsVfs,
            &d0,
            "a0",
            history::engine_config([5; 16], anchor().genesis),
        )
        .expect("log backend");
        commit_on(&mut b0, &base, NOW);
        let mut v0 = Vec::new();
        for k in 0..30 {
            let add = batch_of_200(&targets, 10 + k);
            let mut txn = begin_dyn(&mut b0);
            let t = std::time::Instant::now();
            step(&mut *txn, &add, &[], NOW + 1000 * (k + 1));
            v0.push(ms(t));
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
        judge16(&format!("(a0) S1 {label}: the same step without a grade table (recorded, aim < 15 ms)"), &v0, None);
        // step k with the grade table minus step k without it.
        let d: Vec<f64> = v.iter().zip(&v0).map(|(x, y)| x - y).collect();
        let role = if bg { "main verdict" } else { "must pass the hard limit too" };
        judge16(&format!("(a1) S1 {label} ({role}): grade increment, paired difference per step"), &d, Some(15.0));
        target(&format!("(a1) S1 {label}"), &d, 8.0);
        growth(&format!("(a2) S1 {label}"), &v);
        growth(&format!("(a1) S1 {label}"), &d);
    }
    // (b) 200 single-signed claims, verification excluded (warm cache), one thread.
    let signed200: Vec<SignedClaim> = targets.iter().enumerate().map(|(i, t)| audit(t, "ada", ADA, 50_000 + i as i64)).collect();
    let mut small = w.recs.clone();
    small.extend(targets.iter().cloned());
    small.extend(signed200.iter().map(claim_rec));
    let ssn = snap(&small, &[]);
    let sview = grade::trust_view(&ssn, Some(&anchor()));
    let scold = graded(&ssn, &holds, &seen, NOW, 1);
    let swarm = Arc::new(SigCache::with(scold.cache.iter().copied()));
    let mut v = Vec::new();
    for _ in 0..30 {
        let t = std::time::Instant::now();
        let _ = grade::grade_snapshot_with(&ssn, sview.as_ref(), &holds, &seen, NOW, &Options { threads: 1, warm: Some(Arc::clone(&swarm)) })
            .expect("grade");
        v.push(ms(t));
    }
    judge16("(b) 200 single-signed claims, warm cache, 1 thread (whole snapshot grade)", &v, Some(8.0));
    // (c) 200 fresh single signatures: the arithmetic alone, as the grade
    // runs it (one chunk per thread), and the whole cold grade.
    let jobs: Vec<(Sig, Vec<u8>)> = signed200
        .iter()
        .map(|c| (c.sig.clone().expect("sig"), c.claim.signing_message().expect("msg")))
        .collect();
    for threads in [1usize, 4] {
        let mut v = Vec::new();
        for _ in 0..30 {
            let t = std::time::Instant::now();
            let size = jobs.len().div_ceil(threads);
            std::thread::scope(|sc| {
                let hs: Vec<_> = jobs
                    .chunks(size)
                    .map(|ch| sc.spawn(move || ch.iter().all(|(s, m)| s.verify(m).is_ok())))
                    .collect();
                for hh in hs {
                    assert!(hh.join().expect("join"));
                }
            });
            v.push(ms(t));
        }
        judge16(&format!("(c) 200 fresh signatures verified, threads={threads}"), &v, (threads == 4).then_some(10.0));
        let mut v = Vec::new();
        for _ in 0..30 {
            let t = std::time::Instant::now();
            let g = grade::grade_snapshot_with(&ssn, sview.as_ref(), &holds, &seen, NOW, &Options { threads, warm: None }).expect("grade");
            v.push(ms(t));
            assert_eq!(g.verifications, 203);
        }
        judge16(&format!("(c') whole cold grade with 200 fresh signatures, threads={threads}"), &v, None);
    }
    // Replay of 1,000 commits: with a policy against without.
    for with_policy in [false, true] {
        let mut src = Fake::new(20);
        let mut touched = vec![("_actors", "ada"), ("notes", "n1")];
        if with_policy {
            touched.push(("_policy", "main"));
        }
        let hd = header("ada", &touched, &[]);
        let mut e = vec![
            edit(header_file(&hd)),
            edit(at("notes", "_", &[rec_of("notes", "n1", vec![("text", sv("0"))])])),
            edit(at("_actors", "_", &[actor_rec("ada", ADA, "ed")])),
        ];
        if with_policy {
            e.push(edit(at("_policy", "_", &[policy_rec(&policy())])));
        }
        e.push(edit(replay_common::anchor_file(&anchor().statements)));
        let mut c = src.child(None, T0, &edits(&e));
        for i in 1..1000i64 {
            let id = format!("n{}", i % 50);
            let hh = header(&format!("w{i}"), &[("notes", id.as_str())], &[]);
            let rec = rec_of("notes", &id, vec![("text", sv(&i.to_string()))]);
            c = src.child(Some(&c), T0 + i, &edits(&[edit(header_file(&hh)), edit(at("notes", &format!("s{}", i % 50), &[rec]))]));
        }
        let mut b3 = mem_empty();
        let t = std::time::Instant::now();
        replay::load_git(&mut b3, &mut src, &hex(&c), &ReplayOptions::new((T0 + 2000) * 1000)).expect("load");
        let s = b3.snapshot().expect("snap");
        let st = grade::read_stamp(&*s).expect("stamp").expect("some").status;
        println!("BENCH replay 1000 commits, policy={with_policy} (status {st:?}): {:.2}ms", ms(t));
    }
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------- fail closed, and paths that need their own coverage

fn sys_rec<T: SystemRecord>(v: &T, tag: &str) -> Record {
    let mut i = 0u32;
    v.to_record(&mut || {
        i += 1;
        Ok(nonce(&format!("sys/{tag}/{i}")))
    })
    .expect("system record")
}

fn revert_of(session: Hash) -> Record {
    sys_rec(
        &cretula::systables::Revert {
            session,
            by_session: h(0x77),
            reason: "bad".to_owned(),
        },
        "revert",
    )
}

/// A batch of `claims` by `actor` and its batch seal signed with `signer`.
fn batch_seal(actor: &str, signer: u8, claims: Vec<Hash>, tag: &str) -> Vec<Record> {
    use cretula::evidence::{Batch, Scope, Seal};
    let batch = Batch::sorted(actor, vec![], claims, vec![]);
    let mut seal = Seal {
        scope: Scope::Batch,
        root: batch.root().expect("root"),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: actor.to_owned(),
        time_ms: 1,
        sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
    };
    let msg = seal.signing_message().expect("msg");
    seal.sig = sig_over(signer, &msg);
    vec![sys_rec(&batch, &format!("b/{tag}")), sys_rec(&seal, &format!("s/{tag}"))]
}

#[test]
fn revert_counts_and_an_unreadable_revert_fails_closed() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let a = audit(&n, "ada", ADA, 1);
    let base = vec![policy_rec(&one_level(claim_cond("audit", 1))), actor_rec("ada", ADA, "ed"), n.clone(), claim_rec(&a)];
    let (holds, seen) = none();
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1));
    let rv = revert_of(session_h());
    let mut with = base.clone();
    with.push(rv.clone());
    assert_eq!(level_of(&graded(&snap(&with, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(0), "reverted");
    // A purge holding the revert row must not bring the claim back.
    let held: BTreeSet<Hash> = [rv.hash().expect("hash")].into();
    assert_eq!(level_of(&graded(&snap(&with, &[]), &held, &seen, NOW, 1), "notes", "n1"), Some(0), "held revert");
    assert_eq!(level_of(&graded(&snap(&base, std::slice::from_ref(&rv)), &holds, &seen, NOW, 1), "notes", "n1"), Some(0), "masked revert");
}

#[test]
fn a_claim_row_that_does_not_decode_is_unreadable() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let base = vec![policy_rec(&one_level(Cond::NotClaim { kind: "flag".to_owned() })), n.clone()];
    let (holds, seen) = none();
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1));
    let mut junk = base.clone();
    junk.push(record("_claims", &"cd".repeat(32), vec![("kind", sv("flag")), ("weird", Value::Int(1))]));
    assert_eq!(level_of(&graded(&snap(&junk, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(0));
}

fn no_open() -> Cond {
    Cond::NoOpen(cretula::rules::OpenCond {
        open: "finding".to_owned(),
        close: "finding_close".to_owned(),
        close_roles: vec!["maintainer".to_owned()],
        severity_in: vec![sv("major")],
    })
}

fn finding(n: &Record) -> Claim {
    claim_of(
        "finding",
        Subject::Version {
            table: n.table.clone(),
            id: n.id.clone(),
            content_hash: content(n),
        },
        "ada",
        5,
        vec![("severity".to_owned(), sv("major"))],
    )
}

#[test]
fn an_unreadable_batch_or_seal_fails_closed() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let f = SignedClaim { claim: finding(&n), sig: None };
    let fid = f.claim.id().expect("id");
    let cover = batch_seal("ada", ADA, vec![fid], "f");
    let base = vec![policy_rec(&one_level(no_open())), actor_rec("ada", ADA, "ed"), n.clone(), claim_rec(&f)];
    let (holds, seen) = none();
    // Unsigned and uncovered: it does not count; nothing is open.
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1));
    // Covered: the open finding counts.
    let mut covered = base.clone();
    covered.extend(cover.iter().cloned());
    assert_eq!(level_of(&graded(&snap(&covered, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(0));
    // The batch or the seal cannot be read: the finding may count, so not level 1.
    for hidden in &cover {
        let held: BTreeSet<Hash> = [hidden.hash().expect("hash")].into();
        assert_eq!(level_of(&graded(&snap(&covered, &[]), &held, &seen, NOW, 1), "notes", "n1"), Some(0));
    }
}

/// an unreadable batch or seal may hide a
/// superseding or retracting claim, or a batch a `not_in_batch_with` must
/// see, so even a claim that counts by its own signature is read as hidden.
#[test]
fn an_unreadable_batch_hides_even_self_signed_claims() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let a = audit(&n, "ada", ADA, 1);
    let other = SignedClaim { claim: finding(&n), sig: None };
    let cover = batch_seal("ada", ADA, vec![other.claim.id().expect("id")], "o");
    let mut base = vec![policy_rec(&one_level(claim_cond("audit", 1))), actor_rec("ada", ADA, "ed"), n.clone(), claim_rec(&a)];
    base.extend(cover.iter().cloned());
    let (holds, seen) = none();
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1));
    for hidden in &cover {
        let held: BTreeSet<Hash> = [hidden.hash().expect("hash")].into();
        assert_eq!(level_of(&graded(&snap(&base, &[]), &held, &seen, NOW, 1), "notes", "n1"), Some(0));
    }
}

#[test]
fn a_close_reaches_the_pool_through_its_finding() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let f = signed(finding(&n), ADA);
    let fid = f.claim.id().expect("id");
    let close = signed(claim_of("finding_close", Subject::Claim(fid), "maintainer", 6, vec![]), MNT);
    let base = vec![policy_rec(&one_level(no_open())), actor_rec("ada", ADA, "ed"), n.clone(), claim_rec(&f)];
    let (holds, seen) = none();
    assert_eq!(level_of(&graded(&snap(&base, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(0), "open");
    let mut closed = base.clone();
    closed.push(claim_rec(&close));
    assert_eq!(level_of(&graded(&snap(&closed, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(1), "closed");
}

#[test]
fn seen_covers_automation_confirms_only() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let c = signed(
        claim_of(
            "confirm",
            Subject::Version {
                table: "notes".into(),
                id: "n1".into(),
                content_hash: content(&n),
            },
            "maintainer",
            1,
            vec![("expires_ms".to_owned(), Value::Int(NOW + 10 * DAY))],
        ),
        MNT,
    );
    let recs = vec![policy_rec(&one_level(claim_cond("confirm", 1))), n.clone(), claim_rec(&c)];
    let seen: BTreeMap<Hash, i64> = [(c.claim.id().expect("id"), NOW)].into();
    let g = graded(&snap(&recs, &[]), &BTreeSet::new(), &seen, NOW + DAY, 1);
    assert_eq!(level_of(&g, "notes", "n1"), Some(1), "a maintainer confirm needs no first event time");
    assert_eq!(g.stamp.seen_digest, grade::seen_digest(&BTreeMap::new()), "only automation confirms enter seen");
    assert_eq!((g.seen_missing, g.timed), (0, 1));
}

#[test]
fn a_reverted_session_is_not_a_writer() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let s = header("bob", &[("notes", "n1")], &[]);
    let sid = s.id().expect("sid");
    let base = vec![policy_rec(&policy()), actor_rec("ada", ADA, "ed"), actor_rec("bob", BOB, "other"), n.clone(), sys_rec(&s, "bob")];
    let (holds, seen) = none();
    let g = graded(&snap(&base, &[]), &holds, &seen, NOW, 1);
    assert!(has_tag(&g, "_touched_by:bob", "notes", "n1"));
    assert!(has_tag(&g, "_touched_family:other", "notes", "n1"));
    assert!(has_tag(&g, &format!("_session:{}", sid.to_hex()), "notes", "n1"));
    let names: Vec<&str> = g.level(0).expect("l0").db.tables.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(names, vec!["notes"], "no system table in a level tree");
    let mut rv = base.clone();
    rv.push(revert_of(sid));
    let g = graded(&snap(&rv, &[]), &holds, &seen, NOW, 1);
    assert!(!has_tag(&g, "_touched_by:bob", "notes", "n1"));
    assert!(!has_tag(&g, &format!("_session:{}", sid.to_hex()), "notes", "n1"));
    assert!(has_tag(&g, "_session_revoked", "notes", "n1"));
}

type Tamper<'a> = (&'a str, &'a dyn Fn(&mut grade::Stamp));

#[test]
fn state_for_seal_compares_every_digest() {
    let _g = locked();
    let (mut src, c1) = repo(false);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    let t = {
        let s = b.snapshot().expect("snap");
        replay::check_publish(&*s).expect("ticket")
    };
    let good = {
        let s = b.snapshot().expect("snap");
        grade::read_stamp(&*s).expect("stamp").expect("some")
    };
    let tamper = |b: &mut MemBackend, f: &dyn Fn(&mut grade::Stamp)| {
        let mut st = good.clone();
        f(&mut st);
        let mut txn = begin(b);
        txn.kv_put(Kv::Upper(grade::GRADE_UPPER_ID), &[1], &st.encode()).expect("put");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    };
    let cases: [Tamper<'_>; 3] = [
        ("as_of", &|s: &mut grade::Stamp| s.as_of_ms += 1),
        ("seen", &|s: &mut grade::Stamp| s.seen_digest = h(3)),
        ("holds", &|s: &mut grade::Stamp| s.holds_digest = h(4)),
    ];
    for (name, f) in cases {
        tamper(&mut b, f);
        let s = b.snapshot().expect("snap");
        assert!(grade::state_for_check(&t, &*s).is_err(), "{name}");
    }
    tamper(&mut b, &|_| {});
    let s = b.snapshot().expect("snap");
    assert!(grade::state_for_check(&t, &*s).is_ok());
}

#[test]
fn load_git_grades_after_its_last_hold() {
    let _g = locked();
    let (mut src, c1) = repo(true);
    let n1 = rec_of("notes", "n1", vec![("text", sv("one"))]);
    let n1h = n1.hash().expect("hash");
    let recognize = move |r: &Record| (r.table == "purges").then(|| vec![n1h]);
    let recognize: &replay::PurgeRecognizer<'_> = &recognize;
    let opts = ReplayOptions {
        purge: Some(recognize),
        policy: h(0x91),
        ..ReplayOptions::new(T0 * 1000)
    };
    let mut b = mem_empty();
    replay::load_git(&mut b, &mut src, &hex(&c1), &opts).expect("load");
    {
        let s = b.snapshot().expect("snap");
        assert!(!grade::is_unreadable(&*s, "notes", "n1").expect("row"));
    }
    let hd = header("bob", &[("purges", "p1")], &[]);
    let c2 = src.child(
        Some(&c1),
        T0 + 10,
        &edits(&[edit(header_file(&hd)), edit(at("purges", "_", &[rec_of("purges", "p1", vec![("why", sv("x"))])]))]),
    );
    replay::load_git(&mut b, &mut src, &hex(&c2), &opts).expect("load");
    let s = b.snapshot().expect("snap");
    assert!(grade::is_unreadable(&*s, "notes", "n1").expect("row"), "held in the last step");
    assert_eq!(grade::stored_entries(&*s).expect("stored"), grade::grade_head(&*s).expect("grade").entries());
}

// ---------------------------------------------------------------- incremental = full

fn note_rec(id: &str, text: u64, keys: &[u64], pin: Option<(&str, Hash)>) -> Record {
    let mut f = Vec::new();
    if let Some((t, hh)) = pin {
        f.push(("_pins", Value::List(vec![Value::List(vec![sv("notes"), sv(t), Value::Bytes(hh.0.to_vec())])])));
    }
    let ks: Vec<Value> = keys.iter().map(|k| sv(&format!("k{k}"))).collect();
    f.push(("_refs", Value::Map(vec![("src".to_owned(), Value::List(ks))])));
    f.push(("text", Value::Int(text as i64)));
    record("notes", id, f)
}

/// The first key where two tables differ, with both values, in hex.
fn first_diff(a: &[(Vec<u8>, Vec<u8>)], b: &[(Vec<u8>, Vec<u8>)]) -> Option<String> {
    let x = |v: &[u8]| hex(v);
    let am: BTreeMap<&Vec<u8>, &Vec<u8>> = a.iter().map(|(k, v)| (k, v)).collect();
    let bm: BTreeMap<&Vec<u8>, &Vec<u8>> = b.iter().map(|(k, v)| (k, v)).collect();
    let keys: BTreeSet<&Vec<u8>> = am.keys().chain(bm.keys()).copied().collect();
    keys.into_iter().find(|k| am.get(k) != bm.get(k)).map(|k| {
        format!(
            "key {} stored {:?} full {:?}",
            x(k),
            am.get(k).map(|v| x(v)),
            bm.get(k).map(|v| x(v))
        )
    })
}

/// What the random driver expects of one step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Want {
    Incremental,
    Full,
}

#[test]
fn incremental_equals_full() {
    use cretula::rand::SplitMix64;
    let steps: u64 = std::env::var("E4T5_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let _g = locked();
    let mut b = mem();
    let mut rng = SplitMix64::new(0x00e4_7500);
    let mut notes: BTreeMap<String, Record> = BTreeMap::new();
    for i in 0..12u64 {
        let id = format!("n{i:02}");
        notes.insert(id.clone(), note_rec(&id, i, &[i % 4], None));
    }
    let alt = one_level(claim_cond("audit", 1));
    let main_policy = policy();
    let mut policy_main = true;
    let mut base = vec![session_rec(), policy_rec(&policy()), actor_rec("ada", ADA, "ed"), actor_rec("bob", BOB, "other")];
    base.extend(notes.values().cloned());
    let mut time = NOW;
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &base, &[], time);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut claims: Vec<(Hash, String)> = Vec::new();
    let mut pending: BTreeMap<&'static str, Vec<Hash>> = BTreeMap::new();
    let mut counter = 0i64;
    let mut seen_full = BTreeMap::<&'static str, usize>::new();
    let mut inc_steps = 0usize;
    let mut sessions = 0u64;
    let mut masked_versions: BTreeSet<Hash> = BTreeSet::new();
    let mut deferred: Vec<Record> = Vec::new();
    let mut claim_recs: BTreeMap<String, Record> = BTreeMap::new();
    let mut last_adopt: BTreeMap<(String, Option<String>), Hash> = BTreeMap::new();
    let mut adopts_n = 0u64;
    let from = header("ada", &[], &[]).id().expect("sid");
    for n in 0..steps {
        time += 1000;
        counter += 1;
        let op = if claims.len() > 250 { 9 } else { rng.next_below(17) };
        let pick = |rng: &mut SplitMix64, notes: &BTreeMap<String, Record>| -> Option<String> {
            if notes.is_empty() {
                return None;
            }
            let i = rng.next_below(notes.len() as u64) as usize;
            notes.keys().nth(i).cloned()
        };
        let mut puts: Vec<Record> = Vec::new();
        if op != 9 && !deferred.is_empty() && rng.next_below(3) == 0 {
            puts.push(deferred.remove(0));
        }
        let mut dels: Vec<(String, String)> = Vec::new();
        let mut mask: Option<Record> = None;
        let mut must_reach: Option<(String, String)> = None;
        let want = match op {
            0 | 1 => {
                // Unsigned audits, counted later by a batch.
                let actor = if rng.next_below(2) == 0 { "ada" } else { "bob" };
                if let Some(id) = pick(&mut rng, &notes) {
                    let c = claim_of(
                        "audit",
                        Subject::Version {
                            table: "notes".into(),
                            id: id.clone(),
                            content_hash: content(&notes[&id]),
                        },
                        actor,
                        counter,
                        vec![("result".to_owned(), sv("pass"))],
                    );
                    let sc = SignedClaim { claim: c, sig: None };
                    let cid = sc.claim.id().expect("id");
                    pending.entry(actor).or_default().push(cid);
                    let r = claim_rec(&sc);
                    claims.push((cid, r.id.clone()));
                    puts.push(r);
                    must_reach = Some(("notes".to_owned(), id));
                }
                Want::Incremental
            }
            2 => {
                let actor = if rng.next_below(2) == 0 { "ada" } else { "bob" };
                let list = pending.remove(actor).unwrap_or_default();
                let list: Vec<Hash> = list.into_iter().filter(|c| claims.iter().any(|(x, _)| x == c)).collect();
                if !list.is_empty() {
                    let signer = if actor == "ada" { ADA } else { BOB };
                    let mut bs = batch_seal(actor, signer, list, &format!("{n}"));
                    // Half the time the seal comes in a later step than its batch.
                    if rng.next_below(2) == 0 {
                        deferred.push(bs.pop().expect("seal"));
                    }
                    puts.extend(bs);
                }
                Want::Incremental
            }
            3 | 4 => {
                if let Some(id) = pick(&mut rng, &notes) {
                    let k = rng.next_below(4);
                    let pin = if rng.next_below(3) == 0 { pick(&mut rng, &notes).filter(|p| *p != id) } else { None };
                    let pin_h = pin.as_ref().map(|p| (p.as_str(), content(&notes[p])));
                    let r = note_rec(&id, rng.next_u64() % 1000, &[k], pin_h);
                    notes.insert(id.clone(), r.clone());
                    puts.push(r);
                }
                Want::Incremental
            }
            5 => {
                let id = format!("x{n}");
                let r = note_rec(&id, n, &[rng.next_below(4)], None);
                notes.insert(id, r.clone());
                puts.push(r);
                Want::Incremental
            }
            6 => {
                if notes.len() > 4
                    && let Some(id) = pick(&mut rng, &notes)
                {
                    notes.remove(&id);
                    dels.push(("notes".to_owned(), id));
                }
                Want::Incremental
            }
            7 => {
                let k = rng.next_below(4);
                let result = if rng.next_below(2) == 0 { "ok" } else { "dead" };
                let c = claim_of(
                    "src_check",
                    Subject::Key {
                        ns: "src".into(),
                        key: format!("k{k}"),
                    },
                    "ada",
                    counter,
                    vec![("result".to_owned(), sv(result))],
                );
                let sc = SignedClaim { claim: c, sig: None };
                let cid = sc.claim.id().expect("id");
                pending.entry("ada").or_default().push(cid);
                let r = claim_rec(&sc);
                claims.push((cid, r.id.clone()));
                puts.push(r);
                Want::Incremental
            }
            8 => {
                // A retraction of an earlier claim by its actor.
                if !claims.is_empty() {
                    let (t, _) = claims[rng.next_below(claims.len() as u64) as usize];
                    let mut c = claim_of("retract", Subject::Claim(t), "ada", counter, vec![]);
                    c.body = vec![("reason".to_owned(), sv("noise"))];
                    c.supersedes = Some(t);
                    let sc = SignedClaim { claim: c, sig: None };
                    let cid = sc.claim.id().expect("id");
                    pending.entry("ada").or_default().push(cid);
                    let r = claim_rec(&sc);
                    claims.push((cid, r.id.clone()));
                    puts.push(r);
                }
                Want::Incremental
            }
            9 => {
                // Claims leave: a full recompute.
                let k = claims.len().min(1 + rng.next_below(40) as usize);
                for (_, rid) in claims.drain(..k) {
                    dels.push(("_claims".to_owned(), rid));
                }
                if k == 0 {
                    Want::Incremental
                } else {
                    Want::Full
                }
            }
            10 => {
                sessions += 1;
                if let Some(id) = pick(&mut rng, &notes) {
                    let mut s = header("bob", &[("notes", id.as_str())], &[]);
                    s.started_ms = 1 + sessions as i64;
                    puts.push(sys_rec(&s, &format!("sess{sessions}")));
                }
                Want::Incremental
            }
            11 => {
                if let Some(id) = pick(&mut rng, &notes) {
                    mask = Some(notes[&id].clone());
                }
                // Masking a version already masked changes nothing.
                match &mask {
                    Some(m) if masked_versions.insert(m.hash().expect("hash")) => Want::Full,
                    _ => Want::Incremental,
                }
            }
            12 => {
                policy_main = !policy_main;
                puts.push(policy_rec(if policy_main { &main_policy } else { &alt }));
                Want::Full
            }
            13 => {
                // A snapshot seal: not a grading input.
                let st = State {
                    db_root: h((n % 200) as u8 + 1),
                    level_roots: vec![],
                };
                let mut seal = cretula::evidence::Seal {
                    scope: cretula::evidence::Scope::Snapshot,
                    root: st.hash().expect("state"),
                    state: Some(st),
                    chain: String::new(),
                    prev: None,
                    seq: 0,
                    actor: "maintainer".to_owned(),
                    time_ms: 1 + n as i64,
                    sig: Sig::ed25519(public_key(&seed(MNT)), [0; 64]),
                };
                let msg = seal.signing_message().expect("msg");
                seal.sig = sig_over(MNT, &msg);
                puts.push(sys_rec(&seal, &format!("snap{n}")));
                Want::Incremental
            }
            15 => {
                // An adoption (a full recompute) to a session that comes in
                // a later step, sometimes superseding the last one of its
                // target: the session's arrival changes the writers.
                adopts_n += 1;
                let id = pick(&mut rng, &notes).expect("notes");
                let mut to = header("cy", &[], &[]);
                to.started_ms = 10_000 + adopts_n as i64;
                let to_id = to.id().expect("sid");
                let field = (rng.next_below(2) == 0).then(|| "text".to_owned());
                let sup = rng.next_below(2) == 0;
                let supersedes = last_adopt.get(&(id.clone(), field.clone())).copied().filter(|_| sup);
                let a = cretula::systables::Adopt {
                    from,
                    kind: cretula::systables::AdoptKind::Write,
                    table: "notes".to_owned(),
                    id: id.clone(),
                    field: field.clone(),
                    to: to_id,
                    by: to_id,
                    reason: None,
                    supersedes,
                };
                last_adopt.insert((id, field), a.id().expect("adopt id"));
                puts.push(sys_rec(&a, &format!("adopt{adopts_n}")));
                deferred.push(sys_rec(&to, &format!("cy{adopts_n}")));
                Want::Full
            }
            16 => {
                // A claim row masked (a full recompute); while it is there,
                // later steps stay incremental. It goes first in line to be
                // deleted.
                if claims.is_empty() {
                    Want::Incremental
                } else {
                    let i = rng.next_below(claims.len() as u64) as usize;
                    let item = claims.remove(i);
                    mask = Some(claim_recs[&item.1].clone());
                    claims.insert(0, item);
                    match &mask {
                        Some(m) if masked_versions.insert(m.hash().expect("hash")) => Want::Full,
                        _ => Want::Incremental,
                    }
                }
            }
            _ => {
                // Time only.
                time += 1000 * rng.next_below(1000) as i64;
                Want::Incremental
            }
        };
        for p in &puts {
            if p.table == "_claims" {
                claim_recs.insert(p.id.clone(), p.clone());
            }
        }
        let dref: Vec<(&str, &str)> = dels.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect();
        let mut txn = begin(&mut b);
        step(&mut *txn, &puts, &dref, time);
        if let Some(m) = &mask {
            let hh = m.hash().expect("hash");
            txn.mask_object(&hh, &m.mask().expect("mask").encode().expect("enc")).expect("mask");
            grade::maintain(&mut *txn).expect("maintain");
        }
        let got = grade::last_maintained().expect("maintained");
        let stored = grade::stored_entries(&*txn).expect("stored");
        let full = grade::grade_head(&*txn).expect("full");
        if let Some(d) = first_diff(&stored, &full.entries()) {
            panic!("step {n} op {op}: incremental differs from full ({:?}): {d}", got.path);
        }
        match (&got.path, want) {
            (grade::Path::Incremental(set), Want::Incremental) => {
                inc_steps += 1;
                if let Some(k) = &must_reach {
                    assert!(set.contains(k), "step {n}: the audited record was not recomputed");
                }
            }
            (grade::Path::Full(why), Want::Full) => *seen_full.entry(*why).or_default() += 1,
            (grade::Path::Full(why), Want::Incremental) => {
                assert!(
                    matches!(*why, "next-due" | "stamp-not-ready"),
                    "step {n} op {op}: expected incremental, got full ({why})"
                );
                *seen_full.entry(*why).or_default() += 1;
            }
            (grade::Path::Incremental(_), Want::Full) => panic!("step {n} op {op}: expected a full recompute"),
        }
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    println!("E4T5 incremental steps {inc_steps} of {steps}; full by reason {seen_full:?}");
    assert!(inc_steps * 2 > steps as usize, "most steps are incremental");
}

#[test]
fn expiry_between_commits_is_a_full_recompute() {
    let _g = locked();
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let c = signed(
        claim_of(
            "confirm",
            Subject::Version {
                table: "notes".into(),
                id: "n1".into(),
                content_hash: content(&n),
            },
            "maintainer",
            1,
            vec![("expires_ms".to_owned(), Value::Int(NOW + 5_000))],
        ),
        MNT,
    );
    let mut b = mem();
    let recs = vec![session_rec(), policy_rec(&one_level(claim_cond("confirm", 1))), n.clone(), claim_rec(&c)];
    for (i, (puts, time)) in [(recs, NOW), (vec![record("other", "o1", vec![("v", Value::Int(1))])], NOW + 6_000)]
        .into_iter()
        .enumerate()
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &puts, &[], time);
        let m = grade::last_maintained().expect("m");
        if i == 1 {
            assert_eq!(m.path, grade::Path::Full("next-due"));
        }
        assert_eq!(grade::stored_entries(&*txn).expect("stored"), grade::grade_head(&*txn).expect("full").entries());
        let want = if i == 0 { Some(1) } else { Some(0) };
        let rows = grade::stored_rows(&*txn).expect("rows");
        let got = match rows.get(&("notes".to_owned(), "n1".to_owned())) {
            Some(RowGrade::Graded { level, .. }) => Some(*level),
            _ => None,
        };
        assert_eq!(got, want, "commit {i}");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
}

/// A fixed dump with real signatures: a batch-covered audit, a single-signed
/// audit, an owner carry, a confirmation with an expiry, and a pin.
fn vector_records() -> Vec<Record> {
    use cretula::evidence::{Batch, Scope, Seal};
    let n2 = record("notes", "n2", vec![("text", sv("two"))]);
    let n1 = note_pin("n1", &n2);
    let a1 = SignedClaim {
        claim: claim_of(
            "audit",
            Subject::Version {
                table: "notes".into(),
                id: "n1".into(),
                content_hash: content(&n1),
            },
            "ada",
            1,
            vec![("result".to_owned(), sv("pass"))],
        ),
        sig: None,
    };
    let a1r = claim_rec(&a1);
    let b1 = audit(&n1, "bob", BOB, 2);
    let conf = signed(
        claim_of(
            "confirm",
            Subject::Version {
                table: "notes".into(),
                id: "n2".into(),
                content_hash: content(&n2),
            },
            "maintainer",
            3,
            vec![("expires_ms".to_owned(), Value::Int(NOW + 5_000))],
        ),
        MNT,
    );
    let carry_batch = Batch::sorted("owner", vec![("_claims".to_owned(), a1r.id.clone(), a1r.hash().expect("hash"))], vec![], vec![]);
    let mut carry = Seal {
        scope: Scope::Carry,
        root: carry_batch.root().expect("root"),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "owner".to_owned(),
        time_ms: 1,
        sig: Sig::ed25519(public_key(&seed(OWN)), [0; 64]),
    };
    let msg = carry.signing_message().expect("msg");
    carry.sig = sig_over(OWN, &msg);
    let mut recs = vec![
        policy_rec(&policy()),
        actor_rec("ada", ADA, "ed"),
        actor_rec("bob", BOB, "other"),
        n1,
        n2,
        a1r,
        claim_rec(&b1),
        claim_rec(&conf),
        sys_rec(&carry_batch, "carry-batch"),
        sys_rec(&carry, "carry"),
    ];
    recs.extend(batch_seal("ada", ADA, vec![a1.claim.id().expect("id")], "vec"));
    recs
}

fn note_pin(id: &str, target: &Record) -> Record {
    record(
        "notes",
        id,
        vec![
            ("_pins", Value::List(vec![Value::List(vec![sv("notes"), sv(&target.id), Value::Bytes(content(target).0.to_vec())])])),
            ("text", sv("one")),
        ],
    )
}

#[test]
fn fixed_dump_vector_with_real_signatures() {
    let recs = vector_records();
    let dir = std::env::temp_dir().join(format!("e4t5-vector-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut plain: Vec<Record> = Vec::new();
    let mut sys: Vec<Record> = Vec::new();
    for r in &recs {
        if matches!(r.table.as_str(), "_batches" | "_seals") {
            sys.push(r.clone());
        } else {
            plain.push(r.clone());
        }
    }
    write_dump(&dir, &plain);
    for r in &sys {
        let scope = r.id[..2].to_owned();
        let p = dir.join(format!("db/{}/{scope}/{}.vtx", r.table, &r.id[..12]));
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, file(&r.table, &scope, std::slice::from_ref(r))).expect("write");
    }
    let sn = snap(&recs, &[]);
    let root = sn.db_root().expect("root");
    let (holds, seen) = none();
    let mut out = Vec::new();
    for as_of in [NOW, NOW + 5_000] {
        let DumpGrade::Graded(g) = grade::grade_from_dump(&dir, &anchor(), &seen, as_of, Some(&root), &holds).expect("dump") else {
            panic!("graded");
        };
        assert_eq!(g.entries(), graded(&sn, &holds, &seen, as_of, 1).entries(), "dump and snapshot agree");
        assert_eq!(level_of(&g, "notes", "n1"), Some(2), "batch-covered and signed audits, pin fresh");
        assert_eq!(level_of(&g, "notes", "n2"), Some(0));
        assert_eq!((g.seen_missing, g.timed), (0, 1));
        out.push(g);
    }
    assert_eq!(out[0].stamp.next_due_ms, NOW + 5_000);
    assert_eq!(out[1].stamp.next_due_ms, i64::MAX, "at the expiry the date is past");
    assert_eq!(out[0].stamp.levels, out[1].stamp.levels);
    let g = &out[0];
    // Independent roots: the level trees rebuilt here from the records.
    let n1 = recs.iter().find(|r| r.id == "n1").expect("n1");
    let n2 = recs.iter().find(|r| r.id == "n2").expect("n2");
    assert_eq!(g.stamp.levels[0].1, level_root(&[("notes", n1), ("notes", n2)]));
    assert_eq!(g.stamp.levels[2].1, level_root(&[("notes", n1)]));
    assert_eq!(g.stamp.db_root, root);
    let why_n1 = match g.rows[&("notes".to_owned(), "n1".to_owned())] {
        RowGrade::Graded { why, .. } => why,
        RowGrade::Unreadable { .. } => Hash::ZERO,
    };
    let got = format!(
        "db_root={} l0={} l1={} l2={} l3={} state={} why_n1={}",
        g.stamp.db_root, g.stamp.levels[0].1, g.stamp.levels[1].1, g.stamp.levels[2].1, g.stamp.levels[3].1, g.stamp.state_hash, why_n1
    );
    println!("VECTOR {got}");
    let want = std::env::var("E4T5_VECTOR").unwrap_or_else(|_| VECTOR.to_owned());
    assert_eq!(got, want, "fixed vector");
    let _ = std::fs::remove_dir_all(&dir);
}

const VECTOR: &str = "db_root=1f17c27888a50c4c71a13ba0a877226898f9f2e6cc4fa30a2fd033dd8c0f3f17 l0=8f029dc48007e28f49637510828b39f5602aa98ce7cf721039ee40374568cb23 l1=c0f8d6731d29392a4d2c6274367d8e96840aa5cb2b2e7a30d33f8f7ba6aae629 l2=c0f8d6731d29392a4d2c6274367d8e96840aa5cb2b2e7a30d33f8f7ba6aae629 l3=f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7 state=f110f608c139c61bcd7bd14f342c37679acae9ca945c60761d27cc2559830191 why_n1=3ec4582f3633ded5d77e2be1d19103b98301b44686b127c1a9009abd59b26615";

#[test]
fn outcome_off_without_policy() {
    let w = world();
    let recs: Vec<Record> = w.recs.iter().filter(|r| r.table != "_policy").cloned().collect();
    let sn = snap(&recs, &[]);
    let (holds, seen) = none();
    let o = grade::why(&sn, None, &holds, &seen, NOW, "notes", "n1").expect("why");
    assert_eq!(o, Some(Outcome::Off));
    let _ = w.n3;
}

// ----------------------------------------------------------------

/// One committed step on any backend; the head commit.
fn commit_on(b: &mut dyn Backend, recs: &[Record], time: i64) -> Hash {
    let mut txn = begin_dyn(b);
    step(&mut *txn, recs, &[], time);
    let hd = txn.head();
    let c = hd.commit;
    txn.commit(hd, Durability::Full).expect("commit");
    c
}

/// an unreadable claim may be a retraction by the
/// owner or a correction of any other claim, so while one is there no
/// other claim counts toward a pass.
#[test]
fn an_unreadable_claim_keeps_every_other_claim_from_passing() {
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let a = audit(&n, "ada", ADA, 1);
    let base = vec![policy_rec(&one_level(claim_cond("audit", 1))), actor_rec("ada", ADA, "ed"), n.clone(), claim_rec(&a)];
    let (holds, seen) = none();
    let g = graded(&snap(&base, &[]), &holds, &seen, NOW, 1);
    assert_eq!(level_of(&g, "notes", "n1"), Some(1));
    assert!(has_tag(&g, "_claim:audit", "notes", "n1"));
    let aid = a.claim.id().expect("id");
    let mut rc = claim_of("retract", Subject::Claim(aid), "ada", 2, vec![]);
    rc.body = vec![("reason".to_owned(), sv("noise"))];
    rc.supersedes = Some(aid);
    let retract = claim_rec(&signed(rc, ADA));
    let mut readable = base.clone();
    readable.push(retract.clone());
    assert_eq!(level_of(&graded(&snap(&readable, &[]), &holds, &seen, NOW, 1), "notes", "n1"), Some(0), "retracted");
    // The same retraction masked or held: the audit may be retracted.
    let masked = graded(&snap(&base, std::slice::from_ref(&retract)), &holds, &seen, NOW, 1);
    assert_eq!(level_of(&masked, "notes", "n1"), Some(0), "masked retraction");
    assert!(!has_tag(&masked, "_claim:audit", "notes", "n1"));
    let held: BTreeSet<Hash> = [retract.hash().expect("hash")].into();
    assert_eq!(level_of(&graded(&snap(&readable, &[]), &held, &seen, NOW, 1), "notes", "n1"), Some(0), "held retraction");
    // Any unreadable claim: its kind and subject are unknown.
    let other = claim_rec(&audit(&record("notes", "n9", vec![("text", sv("nine"))]), "ada", ADA, 3));
    assert_eq!(level_of(&graded(&snap(&base, std::slice::from_ref(&other)), &holds, &seen, NOW, 1), "notes", "n1"), Some(0));
    // More audits change nothing while it is there.
    let mut two = base.clone();
    two.push(claim_rec(&audit(&n, "ada", ADA, 4)));
    assert_eq!(level_of(&graded(&snap(&two, std::slice::from_ref(&retract)), &holds, &seen, NOW, 1), "notes", "n1"), Some(0));
}

fn adopt_of(
    to: &cretula::session::Session,
    by: &cretula::session::Session,
    id: &str,
    field: Option<&str>,
    kind: cretula::systables::AdoptKind,
    supersedes: Option<Hash>,
) -> cretula::systables::Adopt {
    let delete = kind == cretula::systables::AdoptKind::Delete;
    cretula::systables::Adopt {
        from: header("ada", &[], &[]).id().expect("sid"),
        kind,
        table: "notes".to_owned(),
        id: id.to_owned(),
        field: field.map(str::to_owned),
        to: to.id().expect("sid"),
        by: by.id().expect("sid"),
        reason: delete.then(|| "cleanup".to_owned()),
        supersedes,
    }
}

/// Every adoption of a record names
/// its `to` as a writer, whatever its kind, field, or `supersedes` (a
/// superset; which adoption stands is replay's question, E8).
#[test]
fn adoptions_name_every_to_as_a_writer() {
    use cretula::systables::AdoptKind::{Delete, Write};
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let from = header("ada", &[], &[]);
    let bob = header("bob", &[], &[]);
    let cat = header("cat", &[], &[]);
    let base = vec![
        policy_rec(&policy()),
        actor_rec("ada", ADA, "ed"),
        actor_rec("bob", BOB, "other"),
        actor_rec("cat", 7, "third"),
        n.clone(),
        sys_rec(&from, "from"),
        sys_rec(&bob, "bob"),
        sys_rec(&cat, "cat"),
    ];
    let (holds, seen) = none();
    let g_of = |extra: &[Record]| {
        let mut r = base.clone();
        r.extend(extra.iter().cloned());
        graded(&snap(&r, &[]), &holds, &seen, NOW, 1)
    };
    let writers = |g: &GradeState| (has_tag(g, "_touched_by:bob", "notes", "n1"), has_tag(g, "_touched_by:cat", "notes", "n1"));
    let to_bob = adopt_of(&bob, &bob, "n1", None, Write, None);
    let a1 = sys_rec(&to_bob, "a1");
    let bob_id = to_bob.id().expect("adopt id");
    assert_eq!(writers(&g_of(std::slice::from_ref(&a1))), (true, false));
    // A standing adoption that supersedes it removes no writer.
    let to_cat = sys_rec(&adopt_of(&cat, &cat, "n1", None, Write, Some(bob_id)), "a2");
    let g = g_of(&[a1.clone(), to_cat]);
    assert_eq!(writers(&g), (true, true), "superseded, still a writer");
    assert!(has_tag(&g, "_touched_family:other", "notes", "n1"));
    assert!(has_tag(&g, "_touched_family:third", "notes", "n1"));
    // A field adoption names a writer of the record.
    let field_only = sys_rec(&adopt_of(&cat, &cat, "n1", Some("text"), Write, None), "a5");
    assert_eq!(writers(&g_of(&[field_only])), (false, true));
    // So does a deletion adoption.
    let del = sys_rec(&adopt_of(&bob, &bob, "n1", None, Delete, None), "a6");
    assert_eq!(writers(&g_of(&[del])), (true, false), "deletion");
    // An adoption of another record changes nothing here.
    let elsewhere = sys_rec(&adopt_of(&bob, &bob, "n2", None, Write, None), "a7");
    assert_eq!(writers(&g_of(&[elsewhere])), (false, false), "another record");
}

/// A rebuild grades with the store's own chain only when it verifies from the
/// rebuilt store's genesis anchor.
#[test]
fn a_rebuild_grades_with_the_anchor_of_its_own_genesis_only() {
    let _g = locked();
    let w = world();
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    let other = h(0x42);
    assert_ne!(other, anchor().genesis);
    let mut b = mem();
    commit_on(&mut b, &recs, NOW);
    let status_of = |genesis: Hash| -> Status {
        let cfg = replay::engine_config([6; 16], genesis);
        let s = b.snapshot().expect("snap");
        let mut st = None;
        cfg.derived
            .expect("builder")
            .rebuild(&*s, &mut |kv, k, v| {
                if kv == Kv::Upper(grade::GRADE_UPPER_ID) && k.len() == 1 && k[0] == 1 {
                    st = Some(grade::Stamp::decode(v).expect("stamp").status);
                }
                Ok(())
            })
            .expect("rebuild");
        st.expect("stamp")
    };
    assert_eq!(status_of(other), Status::TrustUnavailable, "the store's chain is another genesis's");
    assert_eq!(status_of(anchor().genesis), Status::Ready, "the same rows under the store's genesis");
}

/// J1: a new effective chain between steps is never graded from the
/// warm base or the stamp of the old one; a bad file keeps the chain.
#[test]
fn a_new_effective_chain_is_a_full_recompute() {
    let _g = locked();
    let (mut src, c1) = repo(true);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    let stamp = |b: &MemBackend| grade::read_stamp(&*b.snapshot().expect("snap")).expect("stamp").expect("some");
    let first = stamp(&b);
    assert_eq!(first.status, Status::Ready);
    // The owner extends the chain.
    let c2 = src.child(Some(&c1), T0 + 10, &edits(&[edit(replay_common::anchor_file(&anchor2()))]));
    load(&mut b, &mut src, &c2);
    let second = stamp(&b);
    assert_eq!(second.status, Status::Ready);
    assert_ne!(second.view_id, first.view_id, "graded under the new chain");
    {
        let s = b.snapshot().expect("snap");
        if let Some(d) = first_diff(&grade::stored_entries(&*s).expect("stored"), &grade::grade_head(&*s).expect("full").entries()) {
            panic!("{d}");
        }
        assert!(replay_common::open_kind(&*s, "TrustBroken").is_empty());
    }
    // A shorter file: 21 opens; the chain and the view stay.
    let c3 = src.child(Some(&c2), T0 + 20, &edits(&[edit(replay_common::anchor_file(&anchor().statements))]));
    load(&mut b, &mut src, &c3);
    let third = stamp(&b);
    assert_eq!((third.status, third.view_id), (Status::Ready, second.view_id));
    let s = b.snapshot().expect("snap");
    assert_eq!(replay_common::open_kind(&*s, "TrustBroken").len(), 1);
    assert_eq!(grade::stored_entries(&*s).expect("stored"), grade::grade_head(&*s).expect("full").entries());
}

/// the strict loader refuses an
/// `_actors` or `_policy` row grading cannot read.
#[test]
fn import_refuses_trust_and_rule_rows_grading_cannot_read() {
    use cretula::dump::{self, BadReason};
    let load = |r: &Record| {
        let (p, bytes) = at(&r.table, dump::SINGLE_SCOPE, std::slice::from_ref(r));
        dump::classify(&p, &bytes).map(|_| ())
    };
    let refused = |r: &Record| matches!(load(r), Err(BadReason::SystemRecord { .. }));
    assert_eq!(load(&actor_rec("ada", ADA, "ed")), Ok(()));
    assert_eq!(load(&record("_actors", "kim", vec![("role", sv("maintainer"))])), Ok(()), "no keys reads");
    for bad in [
        record("_actors", "eve", vec![("keys", Value::List(vec![Value::Bytes(vec![1, 2, 3])]))]),
        record("_actors", "eve", vec![("keys", Value::Bytes(key(ADA).bytes()))]),
        record("_actors", "eve", vec![("revoked", Value::List(vec![Value::Int(1)]))]),
        record("_actors", "eve", vec![("family", Value::Int(1))]),
        record("_actors", "eve", vec![("role", Value::List(vec![]))]),
    ] {
        assert!(refused(&bad), "{bad:?}");
    }
    assert_eq!(load(&policy_rec(&policy())), Ok(()));
    assert!(refused(&record("_policy", "main", vec![("policy", Value::Bytes(vec![9, 9]))])));
    assert!(refused(&record("_policy", "main", vec![("policy", sv("x"))])));
    // One policy row at most, in db/_policy.vtx only: a
    // second row would make the whole store PolicyInvalid.
    let two = file("_policy", dump::SINGLE_SCOPE, &[policy_rec(&policy()), record("_policy", "p", vec![("max", Value::Int(10))])]);
    assert!(matches!(dump::classify("db/_policy.vtx", &two), Err(BadReason::SystemRecord { .. })), "a second row");
    let elsewhere = file("_policy", "x", &[record("_policy", "p", vec![("policy", Value::Bytes(policy().encode()))])]);
    assert!(matches!(dump::classify("db/_policy/x.vtx", &elsewhere), Err(BadReason::SystemRecord { .. })), "another file");
}

/// a second `_policy`
/// row from Git never reaches the store; the policy and the grade stay.
#[test]
fn a_second_policy_row_from_git_is_refused() {
    let _g = locked();
    let (mut src, c1) = repo(true);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    let status = |b: &MemBackend| grade::read_stamp(&*b.snapshot().expect("snap")).expect("stamp").expect("some").status;
    assert_eq!(status(&b), Status::Ready);
    let two = at("_policy", "_", &[policy_rec(&policy()), record("_policy", "p", vec![("max", Value::Int(10))])]);
    let c2 = src.child(Some(&c1), T0 + 10, &edits(&[edit(two)]));
    load(&mut b, &mut src, &c2);
    assert_eq!(status(&b), Status::Ready, "the second row did not get in");
    assert_eq!(bad_reasons(&b), vec!["system-record".to_owned()]);
    let other = (
        "db/_policy/x.vtx".to_owned(),
        file("_policy", "x", &[record("_policy", "p", vec![("policy", Value::Bytes(policy().encode()))])]),
    );
    let c3 = src.child(Some(&c2), T0 + 20, &edits(&[edit(other)]));
    load(&mut b, &mut src, &c3);
    assert_eq!(status(&b), Status::Ready, "nor a row in another file");
}

fn masked_bytes(r: &Record, scope: &str) -> Vec<u8> {
    use cretula::vtx;
    let m = r.mask().expect("mask");
    vtx::write(&vtx::Dump {
        table: r.table.clone(),
        scope: scope.to_owned(),
        records: vec![vtx::Record::Masked {
            id: r.id.clone(),
            record_hash: m.hash().to_hex(),
            leaves: m.fields.iter().map(|(name, hh)| vtx::Leaf { name: name.clone(), hash: hh.to_hex() }).collect(),
        }],
    })
    .expect("write")
    .into_bytes()
}

fn bad_reasons(b: &MemBackend) -> Vec<String> {
    let s = b.snapshot().expect("snap");
    replay::open_pending(&*s)
        .expect("pending")
        .into_iter()
        .filter(|p| p.kind == replay::PendingKind::Unparseable)
        .map(|p| String::from_utf8_lossy(p.detail.get(1).map_or(&[][..], Vec::as_slice)).into_owned())
        .collect()
}

/// replay takes a masked trust, rule,
/// or evidence row only for a version the store already holds.
#[test]
fn replay_refuses_a_new_masked_evidence_row() {
    let _g = locked();
    let n = record("notes", "n1", vec![("text", sv("one"))]);
    let a = claim_rec(&audit(&n, "ada", ADA, 1));
    let (scope, file_name) = (session_h().to_hex()[..2].to_owned(), session_h().to_hex()[..12].to_owned());
    let path = format!("db/_claims/{scope}/{file_name}.vtx");
    let has_claim = |b: &MemBackend| {
        let s = b.snapshot().expect("snap");
        replay_common::db_of(&*s).contains_key(&("_claims".to_owned(), a.id.clone()))
    };
    // New, masked: refused, nothing loaded.
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[(path.as_str(), Some(masked_bytes(&a, &scope)))]);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    assert_eq!(bad_reasons(&b), vec!["masked-system".to_owned()]);
    assert!(!has_claim(&b));
    // Masked after it came in full: it stands for a version the store holds.
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[(path.as_str(), Some(file("_claims", &scope, std::slice::from_ref(&a))))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[(path.as_str(), Some(masked_bytes(&a, &scope)))]);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c2);
    assert!(bad_reasons(&b).is_empty());
    assert!(has_claim(&b));
    // The same for every guarded table; a masked business row is not guarded.
    for r in [actor_rec("ada", ADA, "ed"), policy_rec(&policy())] {
        let mut src = Fake::new(20);
        let (p, _) = at(&r.table, "_", std::slice::from_ref(&r));
        let c1 = src.child(None, T0, &[(p.as_str(), Some(masked_bytes(&r, "_")))]);
        let mut b = mem_empty();
        load(&mut b, &mut src, &c1);
        assert_eq!(bad_reasons(&b), vec!["masked-system".to_owned()], "{}", r.table);
    }
    // A batch and its seal.
    let f = SignedClaim { claim: finding(&n), sig: None };
    for r in batch_seal("ada", ADA, vec![f.claim.id().expect("id")], "masked") {
        let mut src = Fake::new(20);
        let scope = r.id[..2].to_owned();
        let p = format!("db/{}/{scope}/{}.vtx", r.table, &r.id[..12]);
        let c1 = src.child(None, T0, &[(p.as_str(), Some(masked_bytes(&r, &scope)))]);
        let mut b = mem_empty();
        load(&mut b, &mut src, &c1);
        assert_eq!(bad_reasons(&b), vec!["masked-system".to_owned()], "{}", r.table);
    }
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/notes.vtx", Some(masked_bytes(&n, "_")))]);
    let mut b = mem_empty();
    load(&mut b, &mut src, &c1);
    assert!(bad_reasons(&b).is_empty(), "business rows are not guarded");
}

/// a crash at any event boundary of an incremental and
/// of a full maintenance leaves, after reopening, a `0x0E5D` equal to a full
/// recompute of the head that landed, and the next step agrees too.
#[test]
fn crash_at_every_boundary_keeps_the_grade_table_whole() {
    use cretula::storage::crash::CrashVfs;
    use cretula::storage::log::LogBackend;
    let _g = locked();
    let dir = std::path::Path::new("/e4t5-crash");
    let cfg = replay::engine_config([5; 16], anchor().genesis);
    let vfs = CrashVfs::new(dir);
    let mut b = LogBackend::create(vfs.clone(), dir, "g", cfg.clone()).expect("create");
    replay_common::load_anchor(&mut b, &anchor().statements, ANCHOR_SECS);
    let w = world();
    let mut base = vec![session_rec()];
    base.extend(w.recs.iter().cloned());
    let mut heads = vec![commit_on(&mut b, &base, NOW)];
    let from = vfs.boundaries();
    // Incremental: three unsigned audits of n3 by ada and her batch seal.
    let mut ids = Vec::new();
    let mut adds = Vec::new();
    for i in 0..3 {
        let c = SignedClaim {
            claim: claim_of(
                "audit",
                Subject::Version {
                    table: "notes".into(),
                    id: "n3".into(),
                    content_hash: content(&w.n3),
                },
                "ada",
                100 + i,
                vec![("result".to_owned(), sv("pass"))],
            ),
            sig: None,
        };
        ids.push(c.claim.id().expect("id"));
        adds.push(claim_rec(&c));
    }
    adds.extend(batch_seal("ada", ADA, ids, "crash"));
    heads.push(commit_on(&mut b, &adds, NOW + 1000));
    assert!(!grade::last_maintained().expect("m").full(), "an incremental step");
    // Full: a version masked in the transaction.
    {
        let n2h = w.n2.hash().expect("hash");
        let mut txn = begin_dyn(&mut b);
        step(&mut *txn, &[record("notes", "n5", vec![("text", sv("five"))])], &[], NOW + 2000);
        txn.mask_object(&n2h, &w.n2.mask().expect("mask").encode().expect("enc")).expect("mask");
        grade::maintain(&mut *txn).expect("maintain");
        assert!(grade::last_maintained().expect("m").full(), "a full recompute");
        let hd = txn.head();
        heads.push(hd.commit);
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let to = vfs.boundaries();
    drop(b);
    let mut landed = BTreeSet::new();
    for at in from..to {
        let cp = vfs.crash_at(at);
        for plan in [cp.keep_all(), cp.lose_all()] {
            let rv = cp.recover(&plan).expect("recover");
            let mut b = LogBackend::open(rv, dir, "g", cfg.clone()).expect("reopen");
            {
                let s = b.snapshot().expect("snap");
                let hd = s.head().commit;
                assert!(heads.contains(&hd), "boundary {at}: a head that was committed");
                landed.insert(hd);
                assert_eq!(
                    grade::stored_entries(&*s).expect("stored"),
                    grade::grade_head(&*s).expect("full").entries(),
                    "boundary {at}"
                );
            }
            commit_on(&mut b, &[record("notes", "n8", vec![("text", sv(&format!("{at}")))])], NOW + 9000);
            let s = b.snapshot().expect("snap");
            assert_eq!(
                grade::stored_entries(&*s).expect("stored"),
                grade::grade_head(&*s).expect("full").entries(),
                "boundary {at}: the step after"
            );
        }
    }
    assert_eq!(landed.len(), 3, "each of the three heads after the first lands at some boundary");
}

/// stays after: while a session row cannot be
/// read, every step is a full recompute.
#[test]
fn an_unreadable_session_row_is_a_full_recompute() {
    let _g = locked();
    let w = world();
    let mut b = mem();
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    commit_on(&mut b, &recs, NOW);
    let r2 = sys_rec(&header("bob", &[("notes", "n1")], &[]), "bob");
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, std::slice::from_ref(&r2), &[], NOW + 1000);
        txn.mask_object(&r2.hash().expect("hash"), &r2.mask().expect("mask").encode().expect("enc")).expect("mask");
        grade::maintain(&mut *txn).expect("maintain");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut txn = begin(&mut b);
    step(&mut *txn, &[record("notes", "n6", vec![("text", sv("six"))])], &[], NOW + 2000);
    assert_eq!(grade::last_maintained().expect("m").path, grade::Path::Full("unreadable-system-row"));
    assert_eq!(grade::stored_entries(&*txn).expect("stored"), grade::grade_head(&*txn).expect("full").entries());
}
/// a claim already there can change when its target comes. A
/// correction by another actor counts while its target is absent and is
/// malformed once the target arrives; the incremental step reaches it
/// through what points at the new claim.
#[test]
fn a_target_that_arrives_later_is_judged_with_what_points_at_it() {
    let _g = locked();
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let mut b = mem();
    let base = vec![
        session_rec(),
        policy_rec(&one_level(claim_cond("audit", 2))),
        actor_rec("ada", ADA, "ed"),
        actor_rec("bob", BOB, "other"),
        n.clone(),
    ];
    commit_on(&mut b, &base, NOW);
    let t = audit(&n, "ada", ADA, 1);
    let mut e = audit(&n, "bob", BOB, 2).claim;
    e.supersedes = Some(t.claim.id().expect("id"));
    let e = signed(e, BOB);
    let level = |b: &MemBackend| {
        let s = b.snapshot().expect("snap");
        if let Some(d) = first_diff(&grade::stored_entries(&*s).expect("stored"), &grade::grade_head(&*s).expect("full").entries()) {
            panic!("{d}");
        }
        match grade::stored_rows(&*s).expect("rows").get(&("notes".to_owned(), "n1".to_owned())) {
            Some(RowGrade::Graded { level, .. }) => Some(*level),
            _ => None,
        }
    };
    commit_on(&mut b, &[claim_rec(&e)], NOW + 1000);
    assert!(!grade::last_maintained().expect("m").full());
    assert_eq!(level(&b), Some(0), "one audit");
    commit_on(&mut b, &[claim_rec(&t)], NOW + 2000);
    assert!(!grade::last_maintained().expect("m").full());
    assert_eq!(level(&b), Some(0), "the correction is malformed once its target is here");
}
/// a step at exactly `next_due_ms` is a full recompute:
/// the confirmation has expired at that time.
#[test]
fn a_step_at_the_exact_due_time_is_a_full_recompute() {
    let _g = locked();
    let n = record("notes", "n1", vec![("text", sv("x"))]);
    let c = signed(
        claim_of(
            "confirm",
            Subject::Version {
                table: "notes".into(),
                id: "n1".into(),
                content_hash: content(&n),
            },
            "maintainer",
            1,
            vec![("expires_ms".to_owned(), Value::Int(NOW + 5_000))],
        ),
        MNT,
    );
    let mut b = mem();
    commit_on(&mut b, &[session_rec(), policy_rec(&one_level(claim_cond("confirm", 1))), n.clone(), claim_rec(&c)], NOW);
    let mut txn = begin(&mut b);
    step(&mut *txn, &[record("other", "o1", vec![("v", Value::Int(1))])], &[], NOW + 5_000);
    assert_eq!(grade::last_maintained().expect("m").path, grade::Path::Full("next-due"));
    assert_eq!(grade::stored_entries(&*txn).expect("stored"), grade::grade_head(&*txn).expect("full").entries());
    assert!(matches!(
        grade::stored_rows(&*txn).expect("rows").get(&("notes".to_owned(), "n1".to_owned())),
        Some(RowGrade::Graded { level: 0, .. })
    ));
}

/// a stamp of another evaluator generation is never a
/// base for an incremental step.
#[test]
fn a_stamp_of_another_rule_version_is_a_full_recompute() {
    let _g = locked();
    let w = world();
    let mut b = mem();
    let mut recs = vec![session_rec()];
    recs.extend(w.recs.iter().cloned());
    commit_on(&mut b, &recs, NOW);
    {
        let mut txn = begin(&mut b);
        let mut st = grade::read_stamp(&*txn).expect("stamp").expect("some");
        assert_eq!(st.rule_version, grade::RULE_VERSION);
        st.rule_version = 1;
        txn.kv_put(Kv::Upper(grade::GRADE_UPPER_ID), &[1], &st.encode()).expect("put");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut txn = begin(&mut b);
    step(&mut *txn, &[record("notes", "n7", vec![("text", sv("seven"))])], &[], NOW + 1000);
    assert_eq!(grade::last_maintained().expect("m").path, grade::Path::Full("rule-version"));
    assert_eq!(grade::stored_entries(&*txn).expect("stored"), grade::grade_head(&*txn).expect("full").entries());
}

/// Records for the warm base tests: one audit of n1, and `extra`, a claim
/// that one store masks.
fn two_stores_base(policy: &Policy, extra: &Record) -> Vec<Record> {
    let n1 = record("notes", "n1", vec![("text", sv("one"))]);
    vec![
        session_rec(),
        policy_rec(policy),
        actor_rec("ada", ADA, "ed"),
        n1.clone(),
        record("notes", "n2", vec![("text", sv("two"))]),
        claim_rec(&audit(&n1, "ada", ADA, 1)),
        extra.clone(),
    ]
}

fn mask_in(txn: &mut dyn BackendTxn, r: &Record) {
    txn.mask_object(&r.hash().expect("hash"), &r.mask().expect("mask").encode().expect("enc")).expect("mask");
}

/// After store `b` has its next step (an audit of n2), its table must be
/// what a full recompute gives, from a full recompute.
fn next_step_is_whole(b: &mut MemBackend) {
    let n2 = record("notes", "n2", vec![("text", sv("two"))]);
    let mut txn = begin(b);
    step(&mut *txn, &[claim_rec(&audit(&n2, "ada", ADA, 2))], &[], NOW + 2000);
    let path = grade::last_maintained().expect("m").path;
    if let Some(d) = first_diff(&grade::stored_entries(&*txn).expect("stored"), &grade::grade_head(&*txn).expect("full").entries()) {
        panic!("{path:?}: {d}");
    }
    assert!(matches!(path, grade::Path::Full(_)), "{path:?}");
}

/// store `b`
/// masked a claim row; store `a`, the same content in full, made the warm
/// base last. `b`'s next step does not start from it.
#[test]
fn a_warm_base_never_crosses_stores() {
    let _g = locked();
    let extra = claim_rec(&audit(&record("notes", "n9", vec![("text", sv("nine"))]), "ada", ADA, 71));
    let base = two_stores_base(&one_level(claim_cond("audit", 1)), &extra);
    let mut b = mem();
    commit_on(&mut b, &base, NOW);
    {
        let mut txn = begin(&mut b);
        mask_in(&mut *txn, &extra);
        grade::maintain(&mut *txn).expect("maintain");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut a = mem();
    commit_on(&mut a, &base, NOW);
    next_step_is_whole(&mut b);
}

/// The same with equal stamps (no level differs), the mask in the same
/// transaction as the rows: only the record of masked versions tells.
#[test]
fn a_warm_base_never_crosses_stores_with_equal_stamps() {
    let _g = locked();
    let extra = claim_rec(&audit(&record("notes", "n9", vec![("text", sv("nine"))]), "ada", ADA, 72));
    let base = two_stores_base(&one_level(claim_cond("never", 1)), &extra);
    let mut b = mem();
    {
        let mut txn = begin(&mut b);
        step(&mut *txn, &base, &[], NOW);
        mask_in(&mut *txn, &extra);
        grade::maintain(&mut *txn).expect("maintain");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut a = mem();
    commit_on(&mut a, &base, NOW);
    assert_eq!(
        grade::read_stamp(&*a.snapshot().expect("a")).expect("stamp"),
        grade::read_stamp(&*b.snapshot().expect("b")).expect("stamp"),
        "the stamps are equal"
    );
    next_step_is_whole(&mut b);
}

/// The same with equal stamps and a mask this process never saw (another
/// writer, no maintenance): only the commit log tells.
#[test]
fn a_warm_base_never_crosses_stores_after_an_unseen_mask() {
    let _g = locked();
    let extra = claim_rec(&audit(&record("notes", "n9", vec![("text", sv("nine"))]), "ada", ADA, 73));
    let base = two_stores_base(&one_level(claim_cond("never", 1)), &extra);
    let mut b = mem();
    commit_on(&mut b, &base, NOW);
    {
        let mut txn = begin(&mut b);
        mask_in(&mut *txn, &extra);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let mut a = mem();
    commit_on(&mut a, &base, NOW);
    next_step_is_whole(&mut b);
}
/// the step-cost work changes no byte. The engine commit of every
/// step (with and without the grade table, puts and deletes), the stored
/// grade rows, and the replay ids of a git load hash to what they were at
/// 2205193, before the work.
#[test]
fn step_cost_work_keeps_commits_rows_and_replay_ids() {
    let _g = locked();
    let w = world();
    let targets = bulk(60);
    let mut out: Vec<u8> = Vec::new();
    let mut rows: Vec<u8> = Vec::new();
    for graded in [true, false] {
        let mut b = if graded {
            mem()
        } else {
            MemBackend::new(history::engine_config([5; 16], anchor().genesis)).expect("backend")
        };
        let mut base = vec![session_rec()];
        base.extend(w.recs.iter().cloned());
        base.extend(targets.iter().cloned());
        out.extend_from_slice(&commit_on(&mut b, &base, NOW).0);
        let mut last: Vec<Record> = Vec::new();
        for k in 0..24i64 {
            let mut add = batch_of_200(&targets, 10 + k);
            // Every third step a second actor audits the same targets, and
            // a target changes so its old audits go stale.
            if k % 3 == 1 {
                let c = claim_of(
                    "audit",
                    Subject::Version {
                        table: targets[k as usize].table.clone(),
                        id: targets[k as usize].id.clone(),
                        content_hash: content(&targets[k as usize]),
                    },
                    "bob",
                    90_000 + k,
                    vec![("result".to_owned(), sv("pass"))],
                );
                add.push(claim_rec(&SignedClaim { claim: c, sig: None }));
                add.push(record("bulk", &targets[(k as usize + 7) % 60].id, vec![("v", Value::Int(1000 + k))]));
            }
            let dels: Vec<(String, String)> = if k % 4 == 3 {
                last.iter().filter(|r| r.table == "_claims").take(25).map(|r| (r.table.clone(), r.id.clone())).collect()
            } else {
                Vec::new()
            };
            let dels: Vec<(&str, &str)> = dels.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect();
            let mut txn = begin_dyn(&mut b);
            let hd = step(&mut *txn, &add, &dels, NOW + 1000 * (k + 1));
            out.extend_from_slice(&hd.commit.0);
            out.extend_from_slice(&hd.db_root.0);
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
            last = add;
        }
        if graded {
            let s = b.snapshot().expect("snap");
            for (k, v) in grade::stored_entries(&*s).expect("rows") {
                let mut one = Vec::new();
                one.extend_from_slice(&(k.len() as u32).to_be_bytes());
                one.extend_from_slice(&k);
                one.extend_from_slice(&(v.len() as u32).to_be_bytes());
                one.extend_from_slice(&v);
                out.extend_from_slice(&one);
                if k.first() != Some(&grade::KEY_STAMP) {
                    rows.extend_from_slice(&one);
                }
            }
        }
    }
    // The grade rows without the stamp: the anchor now comes from a
    // replayed commit, so the graded heads and the stamp that binds
    // them moved, but every row, tag, and cache entry is what it was.
    let row_hash = Hash(cretula::hash::sha256::sha256(&rows)).to_hex();
    println!("N79D_GRADE_ROWS {row_hash}");
    assert_eq!(row_hash, N79D_GRADE_ROWS, "a stored grade row changed");
    // Replay: a git line with the grade policy, loaded at once.
    let (mut src, c1) = repo(true);
    let mut tip = c1.clone();
    for i in 0..10u32 {
        let id = format!("n{}", i % 4 + 1);
        let who = if i % 2 == 0 { "bob" } else { "ada" };
        let hd = header(who, &[("notes", id.as_str())], &[]);
        tip = src.child(
            Some(&tip),
            T0 + 10 * (i as i64 + 1),
            &edits(&[edit(header_file(&hd)), edit(at("notes", "_", &[rec_of("notes", &id, vec![("text", sv(&format!("v{i}")))])]))]),
        );
    }
    let mut b = mem_empty();
    let rep = replay::load_git(&mut b, &mut src, &hex(&tip), &ReplayOptions::new(T0 * 1000)).expect("load");
    assert_eq!(rep.steps.len(), 11);
    for s in &rep.steps {
        out.extend_from_slice(&s.replay_id.0);
        out.extend_from_slice(&s.commit.0);
    }
    let got = Hash(cretula::hash::sha256::sha256(&out)).to_hex();
    println!("parity {got}");
    assert_eq!(got, N79D_PARITY, "a commit, grade row, or replay id changed");
}

/// The state (`0x04`, six roots) changes every replay id, and the graded
/// store gets its anchor from a replayed commit, which becomes the parent
/// of its local commits. The previous value was
/// `01230195d0c0bcc9baab8df7d6846eb8e15360a1954c16df8f20d645fa665d40`.
/// Recomputed when the line's first commit writes `_actors` and `_policy`
/// and replays without a step policy, so those rows stay out of force and
/// `GuardUnconfirmed` opens: every replay id from that step on
/// changes; the commits and the grade rows do not
/// ([`N79D_GRADE_ROWS`]). The previous value was
/// `aa9f41a049c610197c830905ca5fcb54997094713dc0e57eeecd9ab8c1892922`.
const N79D_PARITY: &str = "4f61975f1bafd840c8fe465181000eb4b7aa0b8084334f74984e941e4a616d5f";

/// The stored grade rows of the graded store without its stamp row (key
/// `0x01`). Only the stamp differs from the earlier bytes: it binds the
/// graded head's `State`, and those heads now sit on the replayed anchor
/// commit. With the stamp the hash was
/// `1e1103753d250605c7a8761ee73bab96aa469ab6d3cb2e59fbf02b3f0dc919e0`
/// and is
/// `bf557f989261fb3bb351565e06ee7803bcd212b483b385b765e98d3d5ffb3c87`.
const N79D_GRADE_ROWS: &str = "ea9da620aa71cdd1c2eae079ef36b40f76e166a52418c88a07ef8975681faedb";
