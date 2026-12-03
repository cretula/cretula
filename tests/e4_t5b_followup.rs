// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Incremental grading follow-ups.
//!
//! A warm base whose commit-log record has the same step id and a different
//! digest is not a base: that step is graded from scratch (`no-warm-base`).
//! Ten fixed seeds of 1,200 random steps each keep the incremental grade
//! table byte-identical to a full recompute. The steps exercise the
//! operations covered: batch and carry
//! seals, a bad signature, an actor-key revocation before a carry, an
//! automation batch, a `Subject::Batch` ban, findings and closes,
//! corrections (including a target that arrives later), and a policy with
//! `family_not_writer`, `not_in_batch_with`, `PerRef`, `NoOpen`, and
//! `NotClaim`.

#![cfg(feature = "store")]

mod e4_common;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, State};
use cretula::evidence::{Batch, Claim, NAMESPACE, Scope, Seal, Sig, SignedClaim, Subject, AUTOMATION};
use cretula::grade::{self, AnchorInput};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{Field, Record};
use cretula::rules::{Bound, ClaimCond, Cond, Level, OpenCond, PerRefCond, Policy};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, BackendTxn, Durability, Head, ObjKind, ScanStep, SpaceBudget, StepId, WriteClass};
use cretula::systables::{Adopt, AdoptKind, SystemRecord};
use e4_common::{public_key, seed, sshsig_sign};
use replay_common::header;

const ADA: u8 = 2;
const MNT: u8 = 4;
const BOB: u8 = 6;
const AUTO: u8 = 9;
const OWN: u8 = 1;
const DAY: i64 = 24 * 60 * 60 * 1000;
const NOW: i64 = 1_700_000_000_000;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn key(s: u8) -> cretula::evidence::PublicKey {
    cretula::evidence::PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

fn anchor() -> AnchorInput {
    use std::sync::OnceLock;
    static A: OnceLock<AnchorInput> = OnceLock::new();
    A.get_or_init(|| {
        let mut s0 = cretula::evidence::AnchorStatement {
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

fn claim_cond(kind: &str, n: u32, family_not_writer: bool, not_in_batch_with: Option<&str>) -> ClaimCond {
    ClaimCond {
        kind: kind.to_owned(),
        bound: Bound::Content,
        eq: vec![],
        spec_eq: None,
        family_not_writer,
        not_in_batch_with: not_in_batch_with.map(str::to_owned),
        count_ge: n,
        distinct_families: None,
    }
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

/// The five condition forms the stock driver does not grade.
fn rich_policy() -> Policy {
    let audit = Cond::Claim(claim_cond("audit", 1, true, Some("cover")));
    let per = Cond::PerRef(PerRefCond {
        ns: "src".to_owned(),
        kind: "src_check".to_owned(),
        result: sv("ok"),
        eq: vec![],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
    });
    let open = Cond::NoOpen(OpenCond {
        open: "finding".to_owned(),
        close: "finding_close".to_owned(),
        close_roles: vec!["maintainer".to_owned()],
        severity_in: vec![sv("major")],
    });
    Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level {
                id: 1,
                name: "D1".into(),
                require: Some(Cond::All(vec![
                    audit,
                    Cond::NotClaim { kind: "block".to_owned() },
                    open,
                    per,
                    Cond::Not(Box::new(Cond::UpstreamStale)),
                ])),
            },
        ],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy")
}

fn policy_rec(p: &Policy) -> Record {
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

fn actor_rec(name: &str, k: u8, family: &str, revoked: bool) -> Record {
    let bytes = Value::Bytes(key(k).bytes());
    let (keys, gone) = if revoked {
        (Value::List(vec![]), Value::List(vec![bytes]))
    } else {
        (Value::List(vec![bytes]), Value::List(vec![]))
    };
    record("_actors", name, vec![("family", sv(family)), ("keys", keys), ("revoked", gone)])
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

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim { sig: Some(sig_over(by, &msg)), claim: c }
}

fn signed_bad(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    let mut bad = msg;
    bad.push(0xff);
    SignedClaim { sig: Some(sig_over(by, &bad)), claim: c }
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

fn sys_rec<T: SystemRecord>(v: &T, tag: &str) -> Record {
    let mut i = 0u32;
    v.to_record(&mut || {
        i += 1;
        Ok(nonce(&format!("sys/{tag}/{i}")))
    })
    .expect("system record")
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

fn version_of(r: &Record) -> Subject {
    Subject::Version {
        table: r.table.clone(),
        id: r.id.clone(),
        content_hash: content(r),
    }
}

fn audit(target: &Record, actor: &str, by: u8, n: i64) -> SignedClaim {
    signed(claim_of("audit", version_of(target), actor, n, vec![("result".to_owned(), sv("pass"))]), by)
}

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

fn batch_and_seal(actor: &str, signer: u8, claims: Vec<Hash>, tag: &str) -> (Hash, Vec<Record>) {
    let batch = Batch::sorted(actor, vec![], claims, vec![]);
    let root = batch.root().expect("root");
    let mut seal = Seal {
        scope: Scope::Batch,
        root,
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
    (root, vec![sys_rec(&batch, &format!("b/{tag}")), sys_rec(&seal, &format!("s/{tag}"))])
}

fn carry_of(note: &Record, tag: &str) -> Vec<Record> {
    let batch = Batch::sorted(
        "owner",
        vec![("notes".to_owned(), note.id.clone(), note.hash().expect("hash"))],
        vec![],
        vec![],
    );
    let mut seal = Seal {
        scope: Scope::Carry,
        root: batch.root().expect("root"),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "owner".to_owned(),
        time_ms: 1,
        sig: Sig::ed25519(public_key(&seed(OWN)), [0; 64]),
    };
    let msg = seal.signing_message().expect("msg");
    seal.sig = sig_over(OWN, &msg);
    vec![sys_rec(&batch, &format!("cb/{tag}")), sys_rec(&seal, &format!("cs/{tag}"))]
}

fn locked() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A store pinned to the test anchor's genesis whose effective chain is the
/// test anchor: one replayed Git commit holding `trust/anchor.vtx`, before
/// every local commit here.
fn mem() -> MemBackend {
    replay_common::anchored(cretula::replay::engine_config([5; 16], anchor().genesis), &anchor().statements, NOW / 1000 - 100_000)
}

fn head_db(r: &dyn BackendRead) -> commit::DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return commit::DbRoot::default();
    }
    commit::read_db(r, &hd.db_root).expect("db")
}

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
    let hh = commit::write_commit(txn, &c).expect("commit");
    history::step(txn, hh).expect("step");
    hh
}

fn begin(b: &mut MemBackend) -> Box<dyn BackendTxn + '_> {
    b.begin(WriteClass::Normal, SpaceBudget::new(256 << 20)).expect("begin")
}

fn commit_edits(b: &mut MemBackend, puts: &[Record], dels: &[(&str, &str)], time: i64) {
    let mut txn = begin(b);
    step(&mut *txn, puts, dels, time);
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

fn published(r: &dyn BackendRead) -> Vec<(StepId, Hash)> {
    let mut out = Vec::new();
    r.log_scan(StepId::default(), &mut |rec| {
        if rec.digest != Hash::ZERO {
            out.push((rec.id, rec.digest));
        }
        ScanStep::Continue
    })
    .expect("log");
    out
}

fn mismatch_at(stored: &[(Vec<u8>, Vec<u8>)], full: &[(Vec<u8>, Vec<u8>)]) -> String {
    match stored.iter().zip(full.iter()).enumerate().find(|(_, (a, b))| *a != *b) {
        Some((i, ((k, a), (_, b)))) => format!("index {i} key-len {} stored {} full {}", k.len(), a.len(), b.len()),
        None => format!("len {} vs {}", stored.len(), full.len()),
    }
}

fn same_bytes(r: &dyn BackendRead, where_: &str) {
    let stored = grade::stored_entries(r).expect("stored");
    let full = grade::grade_head(r).expect("full").entries();
    assert!(stored == full, "{where_}: incremental bytes differ ({})", mismatch_at(&stored, &full));
}

/// `log_follows` compares the base record's digest, not only
/// its step id. Store B's second transaction deletes `o2`; store A's deletes
/// `o1`. The heads match, so the stamps match, and the publish records share
/// a step id, but the digests differ because the histories stored different
/// objects. The warm base was made on A. B's next step must recompute.
#[test]
fn base_digest_mismatch_recomputes_the_whole_grade() {
    let _g = locked();
    let n1 = record("notes", "n1", vec![("text", sv("one"))]);
    let n2 = record("notes", "n2", vec![("text", sv("two"))]);
    let shared = vec![
        session_rec(),
        policy_rec(&one_level(Cond::Claim(claim_cond("audit", 1, false, None)))),
        actor_rec("ada", ADA, "ed", false),
        n1.clone(),
        n2.clone(),
        claim_rec(&audit(&n1, "ada", ADA, 1)),
    ];
    let o1 = record("other", "o1", vec![("v", Value::Int(1))]);
    let o2 = record("other", "o2", vec![("v", Value::Int(2))]);

    let mut b = mem();
    let mut b1 = shared.clone();
    b1.push(o2);
    commit_edits(&mut b, &b1, &[], NOW);
    commit_edits(&mut b, &[], &[("other", "o2")], NOW + 1_000);

    let mut a = mem();
    let mut a1 = shared;
    a1.push(o1);
    commit_edits(&mut a, &a1, &[], NOW);
    commit_edits(&mut a, &[], &[("other", "o1")], NOW + 1_000);

    {
        let snap_a = a.snapshot().expect("a");
        let snap_b = b.snapshot().expect("b");
        let sa = grade::read_stamp(&*snap_a).expect("stamp");
        let sb = grade::read_stamp(&*snap_b).expect("stamp");
        assert_eq!(sa, sb, "the two heads are the same stamp");
        let pa = published(&*snap_a);
        let pb = published(&*snap_b);
        let (id_a, dig_a) = pa.last().copied().expect("A published a record");
        let (id_b, dig_b) = pb.last().copied().expect("B published a record");
        assert_eq!(id_a, id_b, "the publish records share a step id");
        assert_ne!(dig_a, dig_b, "the publish records do not share a digest");
    }

    let mut txn = begin(&mut b);
    step(&mut *txn, &[claim_rec(&audit(&n2, "ada", ADA, 2))], &[], NOW + 2_000);
    let path = grade::last_maintained().expect("maintained").path;
    assert_eq!(path, grade::Path::Full("no-warm-base"), "a different base digest is not a warm base");
    same_bytes(&*txn, "digest mismatch");
}

struct Drive {
    rng: SplitMix64,
    notes: BTreeMap<String, Record>,
    claims: Vec<(Hash, String)>,
    claim_recs: BTreeMap<String, Record>,
    pending: BTreeMap<&'static str, Vec<Hash>>,
    auto_pending: Vec<Hash>,
    deferred: Vec<Record>,
    batches: Vec<Hash>,
    masked: BTreeSet<Hash>,
    ada_revoked: bool,
    counter: i64,
    sessions: u64,
    adopts: u64,
    last_adopt: BTreeMap<(String, Option<String>), Hash>,
    from: Hash,
}

fn remember(d: &mut Drive, rec: &Record, id: Hash) {
    d.claims.push((id, rec.id.clone()));
    d.claim_recs.insert(rec.id.clone(), rec.clone());
}

fn push_claim(d: &mut Drive, sc: &SignedClaim, into: &mut Vec<Record>) {
    let id = sc.claim.id().expect("id");
    let rec = claim_rec(sc);
    remember(d, &rec, id);
    into.push(rec);
}

fn pick_note(d: &mut Drive) -> Option<String> {
    if d.notes.is_empty() {
        return None;
    }
    let i = d.rng.next_below(d.notes.len() as u64) as usize;
    d.notes.keys().nth(i).cloned()
}

fn actor_pair(d: &mut Drive) -> (&'static str, u8) {
    if d.rng.next_below(2) == 0 { ("ada", ADA) } else { ("bob", BOB) }
}

/// One random edit. Empty means a time-only step, which is still graded.
#[allow(clippy::too_many_lines)]
fn mutate(d: &mut Drive, op: u64, n: u64) -> (Vec<Record>, Vec<(String, String)>, Option<Record>) {
    let mut puts = Vec::new();
    let mut dels = Vec::new();
    let mut mask = None;
    if op != 8 && !d.deferred.is_empty() && d.rng.next_below(3) == 0 {
        puts.push(d.deferred.remove(0));
    }
    match op {
        0 | 1 | 17 => {
            let (actor, by) = actor_pair(d);
            if let Some(id) = pick_note(d) {
                let note = d.notes[&id].clone();
                let c = claim_of("audit", version_of(&note), actor, d.counter, vec![("result".to_owned(), sv("pass"))]);
                let sc = if op == 17 { signed_bad(c, by) } else { signed(c, by) };
                let cid = sc.claim.id().expect("id");
                d.pending.entry(actor).or_default().push(cid);
                push_claim(d, &sc, &mut puts);
            }
        }
        2 => {
            let (actor, by) = actor_pair(d);
            let list = d.pending.remove(actor).unwrap_or_default();
            let list: Vec<Hash> = list.into_iter().filter(|c| d.claims.iter().any(|(x, _)| x == c)).collect();
            if !list.is_empty() {
                let (root, mut rows) = batch_and_seal(actor, by, list, &format!("{n}"));
                d.batches.push(root);
                if d.rng.next_below(2) == 0 {
                    d.deferred.push(rows.pop().expect("seal"));
                }
                puts.extend(rows);
            }
        }
        3 | 4 => {
            if let Some(id) = pick_note(d) {
                let k = d.rng.next_below(4);
                let pin = if d.rng.next_below(3) == 0 { pick_note(d).filter(|p| *p != id) } else { None };
                let pin_h = pin.as_ref().map(|p| (p.as_str(), content(&d.notes[p])));
                let r = note_rec(&id, d.rng.next_u64() % 1000, &[k], pin_h);
                d.notes.insert(id, r.clone());
                puts.push(r);
            }
        }
        5 => {
            let id = format!("x{n}");
            let r = note_rec(&id, n, &[d.rng.next_below(4)], None);
            d.notes.insert(id, r.clone());
            puts.push(r);
        }
        6 => {
            if d.notes.len() > 4
                && let Some(id) = pick_note(d)
            {
                d.notes.remove(&id);
                dels.push(("notes".to_owned(), id));
            }
        }
        7 => {
            let k = d.rng.next_below(4);
            let result = if d.rng.next_below(2) == 0 { "ok" } else { "dead" };
            let c = claim_of(
                "src_check",
                Subject::Key { ns: "src".to_owned(), key: format!("k{k}") },
                "ada",
                d.counter,
                vec![("result".to_owned(), sv(result))],
            );
            let sc = signed(c, ADA);
            let cid = sc.claim.id().expect("id");
            d.pending.entry("ada").or_default().push(cid);
            push_claim(d, &sc, &mut puts);
        }
        8 => {
            // A correction, or a retraction. Sometimes the claim it names is
            // not in the store yet.
            if d.rng.next_below(2) == 0 && let Some(id) = pick_note(d) {
                let note = d.notes[&id].clone();
                let original = signed(claim_of("audit", version_of(&note), "bob", d.counter, vec![("result".to_owned(), sv("pass"))]), BOB);
                let oid = original.claim.id().expect("id");
                let mut corr = claim_of("correct", version_of(&note), "ada", d.counter + 1, vec![("result".to_owned(), sv("pass"))]);
                corr.supersedes = Some(oid);
                let sc = signed(corr, ADA);
                push_claim(d, &sc, &mut puts);
                let late = claim_rec(&original);
                remember(d, &late, oid);
                d.deferred.push(late);
                d.counter += 1;
            } else if !d.claims.is_empty() {
                let (t, _) = d.claims[d.rng.next_below(d.claims.len() as u64) as usize];
                let c = Claim {
                    kind: "retract".to_owned(),
                    subject: Subject::Claim(t),
                    actor: "ada".to_owned(),
                    valid_ms: 1_000 + d.counter,
                    body: vec![("reason".to_owned(), sv("noise"))],
                    session: session_h(),
                    supersedes: Some(t),
                };
                let sc = signed(c, ADA);
                push_claim(d, &sc, &mut puts);
            }
        }
        9 => {
            let k = d.claims.len().min(1 + d.rng.next_below(8) as usize);
            for (_, rid) in d.claims.drain(..k.min(d.claims.len())) {
                if d.claim_recs.contains_key(&rid) {
                    dels.push(("_claims".to_owned(), rid));
                }
            }
        }
        10 => {
            d.sessions += 1;
            if let Some(id) = pick_note(d) {
                let mut s = header("bob", &[("notes", id.as_str())], &[]);
                s.started_ms = 1 + d.sessions as i64;
                puts.push(sys_rec(&s, &format!("sess{}", d.sessions)));
            }
        }
        11 => {
            if let Some(id) = pick_note(d) {
                let m = d.notes[&id].clone();
                if d.masked.insert(m.hash().expect("hash")) {
                    mask = Some(m);
                }
            }
        }
        12 => {
            // Revoke ada's key once, before any later carry of her notes.
            if !d.ada_revoked {
                d.ada_revoked = true;
                puts.push(actor_rec("ada", ADA, "ed", true));
            } else if let Some(id) = pick_note(d) {
                puts.extend(carry_of(&d.notes[&id], &format!("c{n}")));
            }
        }
        13 => {
            if let Some(id) = pick_note(d) {
                let note = d.notes[&id].clone();
                let c = claim_of(
                    "confirm",
                    version_of(&note),
                    AUTOMATION,
                    d.counter,
                    vec![("expires_ms".to_owned(), Value::Int(NOW + 20 * DAY))],
                );
                let sc = signed(c, AUTO);
                let cid = sc.claim.id().expect("id");
                d.auto_pending.push(cid);
                push_claim(d, &sc, &mut puts);
            }
            if d.auto_pending.len() >= 2 && d.rng.next_below(2) == 0 {
                let list = std::mem::take(&mut d.auto_pending);
                let (root, rows) = batch_and_seal(AUTOMATION, AUTO, list, &format!("auto{n}"));
                d.batches.push(root);
                puts.extend(rows);
            }
        }
        14 => {
            // A counting claim about a batch. Adding it is a full recompute;
            // later steps still grade `not_in_batch_with`.
            if let Some(root) = d.batches.last().copied() {
                let c = claim_of("cover", Subject::Batch(root), "ada", d.counter, vec![]);
                push_claim(d, &signed(c, ADA), &mut puts);
            }
        }
        15 => {
            if let Some(id) = pick_note(d) {
                let note = d.notes[&id].clone();
                let c = claim_of("finding", version_of(&note), "ada", d.counter, vec![("severity".to_owned(), sv("major"))]);
                let sc = signed(c, ADA);
                let fid = sc.claim.id().expect("id");
                push_claim(d, &sc, &mut puts);
                if d.rng.next_below(2) == 0 {
                    let close = signed(claim_of("finding_close", Subject::Claim(fid), "maintainer", d.counter + 1, vec![]), MNT);
                    push_claim(d, &close, &mut puts);
                    d.counter += 1;
                }
            }
        }
        16 => {
            if let Some(id) = pick_note(d) {
                let c = claim_of("block", version_of(&d.notes[&id]), "bob", d.counter, vec![]);
                push_claim(d, &signed(c, BOB), &mut puts);
            }
        }
        18 => {
            d.adopts += 1;
            if let Some(id) = pick_note(d) {
                let mut to = header("cy", &[], &[]);
                to.started_ms = 10_000 + d.adopts as i64;
                let to_id = to.id().expect("sid");
                let field = (d.rng.next_below(2) == 0).then(|| "text".to_owned());
                let delete = d.rng.next_below(4) == 0;
                let (kind, field, reason) = if delete {
                    (AdoptKind::Delete, None, Some("cleanup".to_owned()))
                } else {
                    (AdoptKind::Write, field, None)
                };
                let sup = d.last_adopt.get(&(id.clone(), field.clone())).copied().filter(|_| d.rng.next_below(2) == 0);
                let a = Adopt {
                    from: d.from,
                    kind,
                    table: "notes".to_owned(),
                    id: id.clone(),
                    field: field.clone(),
                    to: to_id,
                    by: to_id,
                    reason,
                    supersedes: sup,
                };
                d.last_adopt.insert((id, field), a.id().expect("adopt id"));
                puts.push(sys_rec(&a, &format!("adopt{}", d.adopts)));
                d.deferred.push(sys_rec(&to, &format!("cy{}", d.adopts)));
            }
        }
        _ => {
            let st = State { db_root: h((n % 200) as u8 + 1), level_roots: vec![] };
            let mut seal = Seal {
                scope: Scope::Snapshot,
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
        }
    }
    (puts, dels, mask)
}

fn count_of(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// Ten seeds, 1,200 steps. `E4T5B_SEEDS` and `E4T5B_STEPS`
/// shorten a local probe; the defaults are the comparison itself.
/// About an hour in release, so it runs only on request (`--ignored`).
#[test]
#[ignore = "about an hour in release; run with --ignored"]
#[allow(clippy::too_many_lines)]
fn ten_seeds_match_full_grade_byte_for_byte() {
    let _g = locked();
    let seeds = count_of("E4T5B_SEEDS", 10);
    let steps = count_of("E4T5B_STEPS", 1_200);
    let mut inc_steps = 0usize;
    let mut total = 0usize;
    for s in 0..seeds {
        let mut d = Drive {
            rng: SplitMix64::new(0xE45B_F011 ^ s.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            notes: BTreeMap::new(),
            claims: Vec::new(),
            claim_recs: BTreeMap::new(),
            pending: BTreeMap::new(),
            auto_pending: Vec::new(),
            deferred: Vec::new(),
            batches: Vec::new(),
            masked: BTreeSet::new(),
            ada_revoked: false,
            counter: 0,
            sessions: 0,
            adopts: 0,
            last_adopt: BTreeMap::new(),
            from: header("ada", &[], &[]).id().expect("sid"),
        };
        for i in 0..8u64 {
            let id = format!("n{i}");
            let pin = (i > 0).then(|| {
                let prev = format!("n{}", i - 1);
                let h = content(&d.notes[&prev]);
                (prev, h)
            });
            let pin_ref = pin.as_ref().map(|(p, hh)| (p.as_str(), *hh));
            let r = note_rec(&id, i, &[i % 4], pin_ref);
            d.notes.insert(id, r);
        }
        let mut base = vec![session_rec(), policy_rec(&rich_policy()), actor_rec("ada", ADA, "ed", false), actor_rec("bob", BOB, "other", false)];
        base.extend(d.notes.values().cloned());
        let mut b = mem();
        commit_edits(&mut b, &base, &[], NOW);
        let mut time = NOW;
        eprintln!("E4T5B seed {s} start");
        let _ = std::io::stderr().flush();
        for n in 0..steps {
            if n % 200 == 0 {
                eprintln!("E4T5B seed {s} step {n}");
                let _ = std::io::stderr().flush();
            }
            time += 1_000;
            d.counter += 1;
            let op = if d.claims.len() > 250 { 9 } else { d.rng.next_below(20) };
            let (puts, dels, mask) = mutate(&mut d, op, n);
            let dref: Vec<(&str, &str)> = dels.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect();
            let mut txn = begin(&mut b);
            step(&mut *txn, &puts, &dref, time);
            if let Some(m) = &mask {
                let hh = m.hash().expect("hash");
                txn.mask_object(&hh, &m.mask().expect("mask").encode().expect("enc")).expect("mask");
                grade::maintain(&mut *txn).expect("maintain");
            }
            let got = grade::last_maintained().expect("maintained");
            same_bytes(&*txn, &format!("seed {s} step {n} op {op} path {:?}", got.path));
            if matches!(got.path, grade::Path::Incremental(_)) {
                inc_steps += 1;
            }
            total += 1;
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
    }
    println!("E4T5B rich incremental {inc_steps} of {total}");
    assert!(inc_steps * 2 > total, "most steps are incremental ({inc_steps}/{total})");
}
