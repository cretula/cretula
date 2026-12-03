// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Storage interface tests that do not depend on a backend.
//!
//! A backend's test file implements [`Fixture`] and calls each `pub fn`
//! here. Limits are set relative to the size of a fresh store, so backends
//! with fixed headers pass the same tests. The transcript sequences return their
//! transcript, so two backends can also be compared line by line.

// Each backend's test crate includes this module; not every crate calls
// every function.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cretula::rand::SplitMix64;
use cretula::storage::{
    Backend, BackendConfig, BackendRead, BackendSnap, ChangeSize, CommitDecoder, CommitIdentity,
    CommitInfo, DerivedBuilder, DigestHasher, Durability, EmitKv, Error, FullCause, Hash, Head, KeyRange,
    Kv, LocalChange, Maintenance, ObjKind, ObjectHasher, ObjectWalker, Repr, Result, RewritePlan,
    RewritePurpose, RewriteSource, RewriteState, ScanStep, SpaceBudget, SpaceLimits, StepId,
    StepKind, StoreIdentity, UpperKind, UpperTable, WriteClass, commit_landed, prefix_end,
    reachable,
};

/// Creates stores and opens handles on them.
pub trait Fixture {
    /// Creates an empty store and returns its id.
    fn create(&mut self, cfg: BackendConfig) -> usize;
    /// Opens a new handle on a store, as a separate process would.
    fn open(&mut self, store: usize) -> Result<Box<dyn Backend>>;
    /// Whether `needle` is anywhere in the store's stored bytes.
    fn raw_contains(&mut self, store: usize, needle: &[u8]) -> bool;
}

pub const DERIVED_UPPER: u16 = 1;
pub const AUTH_UPPER: u16 = 2;

pub fn config(limits: SpaceLimits) -> BackendConfig {
    let mut cfg = BackendConfig::new([7; 16], Hash([9; 32]));
    cfg.limits = limits;
    cfg.upper = vec![
        UpperTable {
            id: DERIVED_UPPER,
            name: "derived",
            kind: UpperKind::Derived,
        },
        UpperTable {
            id: AUTH_UPPER,
            name: "authoritative",
            kind: UpperKind::Authoritative,
        },
    ];
    cfg
}

/// Pending sets in these tests are a list of 32-byte hashes.
pub struct TestWalker;

impl ObjectWalker for TestWalker {
    fn children(&self, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<Vec<Hash>> {
        if kind != ObjKind::PENDING || repr != Repr::Full {
            return Ok(Vec::new());
        }
        Ok(bytes
            .chunks_exact(32)
            .map(|c| {
                let mut h = [0u8; 32];
                h.copy_from_slice(c);
                Hash(h)
            })
            .collect())
    }
}

/// Test commit format: `TC` ‖ parent count ‖ parents ‖ root ‖ time (LE).
pub struct TestCommits;

pub fn test_commit(parents: &[Hash], root: Hash, time_ms: i64) -> Vec<u8> {
    let mut b = b"TC".to_vec();
    b.push(parents.len() as u8);
    for p in parents {
        b.extend_from_slice(&p.0);
    }
    b.extend_from_slice(&root.0);
    b.extend_from_slice(&time_ms.to_le_bytes());
    b
}

impl CommitDecoder for TestCommits {
    fn decode(&self, bytes: &[u8]) -> Result<CommitInfo> {
        let bad = || Error::invalid("not a test commit");
        if bytes.get(..2) != Some(b"TC".as_slice()) {
            return Err(bad());
        }
        let n = *bytes.get(2).ok_or_else(bad)? as usize;
        if bytes.len() != 3 + 32 * n + 40 {
            return Err(bad());
        }
        let hash_at = |i: usize| {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[i..i + 32]);
            Hash(h)
        };
        let parents = (0..n).map(|i| hash_at(3 + 32 * i)).collect();
        let at = 3 + 32 * n;
        let mut t = [0u8; 8];
        t.copy_from_slice(&bytes[at + 32..at + 40]);
        Ok(CommitInfo {
            parents,
            db_root: hash_at(at),
            time_ms: i64::from_le_bytes(t),
        })
    }
}

/// Derives `SeqCommit` from the commit log: one entry per logical commit,
/// keyed by its position, valued by the commit hash.
pub struct SeqFromLog;

impl DerivedBuilder for SeqFromLog {
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()> {
        let mut seq = 0u64;
        let mut err = None;
        src.log_scan(StepId::default(), &mut |r| {
            if r.kind == StepKind::Publish {
                return ScanStep::Continue;
            }
            seq += 1;
            if let Err(e) = out(Kv::SeqCommit, &seq.to_be_bytes(), &r.head.commit.0) {
                err = Some(e);
                return ScanStep::Stop;
            }
            ScanStep::Continue
        })?;
        err.map_or(Ok(()), Err)
    }
}

fn ok<T>(r: Result<T>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {e}"),
    }
}

fn code<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

fn head(commit: Hash, time_ms: i64) -> Head {
    let mut root = [0u8; 32];
    root[..8].copy_from_slice(&time_ms.to_le_bytes());
    Head {
        txn: 0,
        commit,
        db_root: Hash(root),
        time_ms,
    }
}

fn big() -> SpaceBudget {
    SpaceBudget::new(1 << 20)
}

fn fresh_size(fx: &mut dyn Fixture) -> u64 {
    let probe = fx.create(config(SpaceLimits::default()));
    ok(ok(fx.open(probe), "open").space(), "space").file_bytes
}

fn scan<R: BackendRead + ?Sized>(r: &R, space: Kv, range: KeyRange<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    ok(
        r.kv_scan(space, range, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
            ScanStep::Continue
        }),
        "scan",
    );
    out
}

fn log_str<R: BackendRead + ?Sized>(r: &R) -> String {
    let mut items = Vec::new();
    ok(
        r.log_scan(StepId::default(), &mut |rec| {
            let k = match rec.kind {
                StepKind::Extend => 'E',
                StepKind::Switch => 'S',
                StepKind::Publish => 'P',
            };
            items.push(format!("{}{k}", rec.id.txn));
            ScanStep::Continue
        }),
        "log",
    );
    items.join(" ")
}

fn txt(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

fn opt_txt(v: Option<Vec<u8>>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| txt(&v))
}

fn pairs(v: &[(Vec<u8>, Vec<u8>)]) -> String {
    let items: Vec<String> = v.iter().map(|(k, v)| format!("{}={}", txt(k), txt(v))).collect();
    format!("[{}]", items.join(", "))
}

fn hex_keys(v: &[(Vec<u8>, Vec<u8>)]) -> String {
    let items: Vec<String> = v
        .iter()
        .map(|(k, _)| {
            if k.is_empty() {
                "''".to_owned()
            } else {
                k.iter().map(|b| format!("{b:02x}")).collect()
            }
        })
        .collect();
    items.join(" ")
}

fn repr<R: BackendRead + ?Sized>(r: &R, h: &Hash) -> String {
    match r.object(h) {
        Ok(Some(o)) => format!("{:?}", o.repr),
        Ok(None) => "-".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

fn obj_desc<R: BackendRead + ?Sized>(r: &R, h: &Hash) -> String {
    match r.object(h) {
        Ok(Some(o)) => format!("{:?}/{:?}/{}", o.kind, o.repr, o.bytes.len()),
        Ok(None) => "-".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

/// Everything a reader can see, for before/after comparisons.
fn dump<R: BackendRead + ?Sized>(r: &R, objs: &[Hash]) -> String {
    let h = r.head();
    let mut s = format!(
        "head txn={} t={} commit={} local={:?} local_hash={} log={}",
        h.txn,
        h.time_ms,
        h.commit.short(),
        r.local(),
        ok(r.local_hash(), "local hash").short(),
        log_str(r)
    );
    for space in [Kv::History, Kv::SeqCommit, Kv::Dict, Kv::Tombstones, Kv::Upper(DERIVED_UPPER)] {
        s.push_str(&format!(" {space:?}={}", pairs(&scan(r, space, KeyRange::all()))));
    }
    for o in objs {
        s.push_str(&format!(" {}={}", o.short(), obj_desc(r, o)));
    }
    s
}

fn identity<R: BackendRead + ?Sized>(b: &dyn Backend, r: &R) -> StoreIdentity {
    let m = b.meta();
    StoreIdentity {
        store_uuid: m.store_uuid,
        generation: m.generation,
        txn: r.head().txn,
    }
}

#[derive(Default)]
struct Transcript {
    lines: Vec<String>,
}

impl Transcript {
    fn check(&mut self, got: String, want: &str) {
        assert_eq!(got, want, "transcript line {}", self.lines.len() + 1);
        self.lines.push(got);
    }
}

// ---------------------------------------------------------------- normal sequence

/// Normal sequence: steps and the commit log, receipts, local state,
/// purge in one maintenance session (P1, rewrite), and a batch.
pub fn v07_normal(fx: &mut dyn Fixture) -> Vec<String> {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let mut t = Transcript::default();
    let rec_bytes: &[u8] = b"record one";
    let m1 = DigestHasher::mask(rec_bytes);

    t.check(format!("meta generation={}", a.meta().generation), "meta generation=0");
    {
        let s = ok(a.snapshot(), "snapshot");
        t.check(format!("empty head={}", s.head() == Head::EMPTY), "empty head=true");
        let l = s.local();
        t.check(
            format!(
                "empty refs={} pending={} upper={} cursor={} log={}",
                l.refs.len(),
                l.pending.is_some(),
                l.upper.len(),
                l.replay_cursor.is_some(),
                log_str(&*s)
            ),
            "empty refs=0 pending=false upper=0 cursor=false log=",
        );
        let lh = ok(s.local_hash(), "local hash");
        t.check(format!("local object={}", obj_desc(&*s, &lh)), "local object=ObjKind(4)/Full/10");
    }

    // txn 1: two logical commits in one transaction.
    let (r1, c1, c2) = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        t.check(format!("begin base={}", x.head().txn), "begin base=0");
        let r1 = ok(x.put_object(ObjKind::RECORD, rec_bytes), "put");
        let again = ok(x.put_object(ObjKind::RECORD, rec_bytes), "put again");
        t.check(format!("put twice same={}", r1 == again), "put twice same=true");
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"commit one"), "put c1");
        ok(x.kv_put(Kv::History, b"h/1", b"c1"), "kv");
        ok(x.kv_put(Kv::SeqCommit, &1u64.to_be_bytes(), b"c1"), "kv");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.step(head(c1, 1000)), "step 1");
        t.check(
            format!("step1 head txn={} t={}", x.head().txn, x.head().time_ms),
            "step1 head txn=1 t=1000",
        );
        let c2 = ok(x.put_object(ObjKind::COMMIT, b"commit two"), "put c2");
        ok(x.kv_put(Kv::History, b"h/2", b"c2"), "kv");
        ok(x.kv_put(Kv::SeqCommit, &2u64.to_be_bytes(), b"c2"), "kv");
        ok(x.step(head(c2, 1001)), "step 2");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c2 }), "ref");
        t.check(format!("own h/1={}", opt_txt(ok(x.kv_get(Kv::History, b"h/1"), "get"))), "own h/1=c1");
        t.check(
            format!("own history={}", pairs(&scan(&*x, Kv::History, KeyRange::all()))),
            "own history=[h/1=c1, h/2=c2]",
        );
        t.check(
            format!("own r1={} main=c2:{}", repr(&*x, &r1), x.local().refs.get("main") == Some(&c2)),
            "own r1=Full main=c2:true",
        );
        t.check(format!("own log={}", log_str(&*x)), "own log=1E 1E");
        let r = ok(x.commit(head(c2, 1001), Durability::Full), "commit");
        t.check(
            format!(
                "commit txn={} t={} derived={:?} head=c2:{}",
                r.txn,
                r.head.time_ms,
                r.derived,
                r.head.commit == c2
            ),
            "commit txn=1 t=1001 derived=Current head=c2:true",
        );
        (r1, c1, c2)
    };
    {
        let s = ok(a.snapshot(), "snapshot");
        t.check(
            format!(
                "snap txn={} main=c2:{} history={} seq={} log={}",
                s.head().txn,
                s.local().refs.get("main") == Some(&c2),
                pairs(&scan(&*s, Kv::History, KeyRange::all())),
                scan(&*s, Kv::SeqCommit, KeyRange::all()).len(),
                log_str(&*s)
            ),
            "snap txn=1 main=c2:true history=[h/1=c1, h/2=c2] seq=2 log=1E 1E 1P",
        );
    }

    // txn 2: local state only, head unchanged. The pending set keeps r1.
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let p1 = ok(x.put_object(ObjKind::PENDING, &r1.0), "pending");
        ok(x.set_local(LocalChange::SetRef { name: "proposal/a".into(), target: c1 }), "ref");
        ok(x.set_local(LocalChange::SetReplayCursor(Some(b"git:abc".to_vec()))), "cursor");
        ok(x.set_local(LocalChange::SetPending(Some(p1))), "pending");
        ok(
            x.set_local(LocalChange::PutUpper {
                table: AUTH_UPPER,
                key: b"k".to_vec(),
                value: b"v".to_vec(),
            }),
            "upper",
        );
        let h = x.head();
        let r = ok(x.commit(h, Durability::Full), "commit");
        t.check(
            format!("commit txn={} same head={}", r.txn, r.head.same_commit(&h)),
            "commit txn=2 same head=true",
        );
    }
    {
        let s = ok(a.snapshot(), "snapshot");
        let l = s.local();
        let names: Vec<&str> = l.refs.keys().map(String::as_str).collect();
        t.check(
            format!(
                "snap refs={} cursor={} pending={} upper={}",
                names.join(","),
                opt_txt(l.replay_cursor.clone()),
                l.pending.is_some(),
                l.upper.len()
            ),
            "snap refs=main,proposal/a cursor=git:abc pending=true upper=1",
        );
    }

    // Purge: P1 and the rewrite in one maintenance session.
    let base_meta = a.meta();
    let c3 = ok(DigestHasher.full(ObjKind::COMMIT, b"commit three"), "hash");
    let c4 = ok(DigestHasher.full(ObjKind::COMMIT, b"commit four"), "hash");
    {
        let mut m = ok(a.maintain(), "maintain");
        t.check(format!("open during maintenance={}", code(fx.open(id))), "open during maintenance=Busy");
        {
            let mut x = ok(m.begin(WriteClass::Remedy, SpaceBudget::new(4096)), "begin");
            t.check(format!("mask={}", code(x.mask_object(&r1, &m1))), "mask=ok");
            t.check(format!("own r1={}", repr(&*x, &r1)), "own r1=Masked");
            let again = ok(x.put_object(ObjKind::RECORD, rec_bytes), "re-put");
            t.check(
                format!("re-put same={} r1={}", again == r1, repr(&*x, &r1)),
                "re-put same=true r1=Masked",
            );
            t.check(format!("mask again={}", code(x.mask_object(&r1, &m1))), "mask again=ok");
            ok(
                x.set_local(LocalChange::SetRewrite(RewriteState::Masked {
                    purge_id: Hash([1; 32]),
                    plan_hash: Hash([2; 32]),
                })),
                "rewrite state",
            );
            ok(x.put_object(ObjKind::COMMIT, b"commit three"), "put c3");
            let r = ok(x.commit(head(c3, 1002), Durability::Full), "commit");
            t.check(format!("commit txn={}", r.txn), "commit txn=3");
        }
        {
            let s = ok(m.snapshot(), "snapshot");
            let bytes_ok = ok(s.object(&r1), "object").is_some_and(|o| *o.bytes == *m1);
            t.check(
                format!(
                    "snap r1={} masked bytes={} rewrite masked={}",
                    repr(&*s, &r1),
                    bytes_ok,
                    matches!(s.local().rewrite, RewriteState::Masked { .. })
                ),
                "snap r1=Masked masked bytes=true rewrite masked=true",
            );
        }
        t.check(format!("raw before rewrite={}", fx.raw_contains(id, rec_bytes)), "raw before rewrite=true");
        {
            let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
            ok(x.kv_del(Kv::History, b"h/1"), "del");
            t.check(format!("del missing={}", code(x.kv_del(Kv::History, b"h/404"))), "del missing=ok");
            ok(x.put_object(ObjKind::COMMIT, b"commit four"), "put c4");
            let r = ok(x.commit(head(c4, 1003), Durability::Full), "commit");
            t.check(format!("commit txn={}", r.txn), "commit txn=4");
        }
        let plan = {
            let s = ok(m.snapshot(), "snapshot");
            t.check(
                format!("snap history={}", pairs(&scan(&*s, Kv::History, KeyRange::all()))),
                "snap history=[h/2=c2]",
            );
            let keep = ok(reachable(&*s, &TestWalker), "reachable");
            t.check(format!("closure={}", keep.len()), "closure=5");
            RewritePlan {
                purpose: RewritePurpose::Purge { purge_id: Hash([1; 32]) },
                base: StoreIdentity {
                    store_uuid: base_meta.store_uuid,
                    generation: base_meta.generation,
                    txn: s.head().txn,
                },
                base_head: s.head(),
                base_local: ok(s.local_hash(), "local hash"),
                keep,
            }
        };
        let rep = ok(m.rewrite(&plan, &TestWalker), "rewrite");
        t.check(format!("rewrite generation={}", rep.generation), "rewrite generation=1");
        let s = ok(m.snapshot(), "snapshot");
        t.check(
            format!(
                "after rewrite c3={} c1={} r1={} history={} refs={} rewrite none={} txn={}",
                repr(&*s, &c3),
                repr(&*s, &c1),
                repr(&*s, &r1),
                pairs(&scan(&*s, Kv::History, KeyRange::all())),
                s.local().refs.len(),
                s.local().rewrite == RewriteState::None,
                s.head().txn
            ),
            "after rewrite c3=- c1=Full r1=Masked history=[h/2=c2] refs=2 rewrite none=true txn=5",
        );
    }
    t.check(format!("meta generation={}", a.meta().generation), "meta generation=1");
    t.check(format!("raw after rewrite={}", fx.raw_contains(id, rec_bytes)), "raw after rewrite=false");

    // txn 6: putting the original again does not bring it back.
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.put_object(ObjKind::RECORD, rec_bytes), "re-put");
        let h = x.head();
        let r = ok(x.commit(h, Durability::Full), "commit");
        t.check(format!("commit txn={}", r.txn), "commit txn=6");
    }
    {
        let s = ok(a.snapshot(), "snapshot");
        t.check(format!("after re-put r1={}", repr(&*s, &r1)), "after re-put r1=Masked");
    }
    t.check(format!("raw after re-put={}", fx.raw_contains(id, rec_bytes)), "raw after re-put=false");

    // txn 7: a batch of three steps published at once.
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for i in 0..3u64 {
            let c = ok(x.put_object(ObjKind::COMMIT, format!("batch {i}").as_bytes()), "put");
            ok(x.kv_put(Kv::SeqCommit, &(3 + i).to_be_bytes(), b"batch"), "kv");
            ok(x.step(head(c, 1004 + i as i64)), "step");
        }
        let h = x.head();
        let r = ok(x.commit(h, Durability::Batch), "commit");
        t.check(format!("batch commit txn={} t={}", r.txn, r.head.time_ms), "batch commit txn=7 t=1006");
    }
    {
        let s = ok(a.snapshot(), "snapshot");
        t.check(
            format!(
                "snap seq={} t={} log={}",
                scan(&*s, Kv::SeqCommit, KeyRange::all()).len(),
                s.head().time_ms,
                log_str(&*s)
            ),
            "snap seq=5 t=1006 log=1E 1E 1P 2P 3E 3P 4E 4P 5P 6P 7E 7E 7E 7P",
        );
    }
    t.lines
}

// ---------------------------------------------------------------- rejected sequence

/// Rejected sequence: every rejection leaves the store unchanged.
pub fn v07_rejected(fx: &mut dyn Fixture) -> Vec<String> {
    let fresh = fresh_size(fx);
    let limits = SpaceLimits {
        max_file_bytes: fresh + 10_000,
        warn_file_bytes: fresh + 5_000,
        reserve_percent: 10,
        emergency_bytes: 200,
    };
    let id = fx.create(config(limits));
    let mut a = ok(fx.open(id), "open");
    let mut b = ok(fx.open(id), "open");
    let mut t = Transcript::default();
    let small = SpaceBudget::new(100);
    let missing = Hash([3; 32]);

    let (rec, c1) = {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(2000)), "begin");
        let rec = ok(x.put_object(ObjKind::RECORD, b"secret"), "put");
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"c1"), "put");
        ok(x.kv_put(Kv::Dict, b"k", b"v"), "kv");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.commit(head(c1, 10), Durability::Full), "commit");
        (rec, c1)
    };
    let c2 = ok(DigestHasher.full(ObjKind::COMMIT, b"c2"), "hash");
    let objs = [rec, c1, c2, missing];
    let before = dump(&*ok(a.snapshot(), "snapshot"), &objs);

    // Writer competition.
    {
        let _x = ok(a.begin(WriteClass::Normal, small), "begin");
        t.check(format!("second writer={}", code(b.begin(WriteClass::Normal, small))), "second writer=Locked");
        t.check(format!("maintain while writing={}", code(b.maintain())), "maintain while writing=Busy");
    }
    t.check(format!("after release={}", code(b.begin(WriteClass::Normal, small))), "after release=ok");

    // Admission, relative to what the store reports.
    let r = ok(a.space(), "space");
    let begin = |a: &mut Box<dyn Backend>, class, budget| code(a.begin(class, budget));
    t.check(
        format!("normal emergency={}", begin(&mut a, WriteClass::Normal, SpaceBudget::emergency(1))),
        "normal emergency=Invalid",
    );
    t.check(
        format!("normal over={}", begin(&mut a, WriteClass::Normal, SpaceBudget::new(r.normal_available + 1))),
        "normal over=Full/Growth",
    );
    t.check(
        format!("remedy over={}", begin(&mut a, WriteClass::Remedy, SpaceBudget::new(r.remedy_available + 1))),
        "remedy over=Full/ReserveInsufficient",
    );
    t.check(
        format!(
            "emergency over={}",
            begin(&mut a, WriteClass::Remedy, SpaceBudget::emergency(r.emergency_available + 1))
        ),
        "emergency over=Full/ReserveInsufficient",
    );
    t.check(
        format!("emergency small={}", begin(&mut a, WriteClass::Remedy, SpaceBudget::emergency(100))),
        "emergency small=ok",
    );

    // A delete of a missing key writes nothing, so a zero budget is enough.
    {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(0)), "begin");
        t.check(format!("zero-budget missing del={}", code(x.kv_del(Kv::Dict, b"nope"))), "zero-budget missing del=ok");
        t.check(format!("zero-budget real del={}", code(x.kv_del(Kv::Dict, b"k"))), "zero-budget real del=Limit");
    }

    // Rejections inside one transaction; it stays usable.
    {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(1000)), "begin");
        let mut chk = |label: &str, got: String, want: &str| {
            t.check(format!("{label}={got}"), &format!("{label}={want}"));
        };
        chk("put local kind", code(x.put_object(ObjKind::LOCAL_STATE, b"x")), "Invalid");
        chk("put kind 0", code(x.put_object(ObjKind(0), b"x")), "Invalid");
        chk("mask missing", code(x.mask_object(&missing, &[0; 32])), "NotFound");
        chk("mask wrong bytes", code(x.mask_object(&rec, &[0; 32])), "Invalid");
        chk("mask commit", code(x.mask_object(&c1, &DigestHasher::mask(b"c1"))), "Invalid");
        let right = DigestHasher::mask(b"secret");
        chk("put masked over full", code(x.put_masked(ObjKind::RECORD, &right, &rec)), "Invalid");
        chk("put masked commit", code(x.put_masked(ObjKind::COMMIT, &[0; 32], &missing)), "Invalid");
        chk("put masked wrong hash", code(x.put_masked(ObjKind::RECORD, &[5; 32], &missing)), "Invalid");
        chk("put masked too big", code(x.put_masked(ObjKind::RECORD, &vec![0; (1 << 20) + 1], &missing)), "Limit");
        chk("put Loc", code(x.kv_put(Kv::Loc, b"k", b"v")), "Invalid");
        chk("del Loc", code(x.kv_del(Kv::Loc, b"k")), "Invalid");
        chk("put unregistered", code(x.kv_put(Kv::Upper(9), b"k", b"v")), "Invalid");
        chk("put authoritative", code(x.kv_put(Kv::Upper(AUTH_UPPER), b"k", b"v")), "Invalid");
        chk("get unregistered", code(x.kv_get(Kv::Upper(9), b"k")), "Invalid");
        chk("long key", code(x.kv_put(Kv::Dict, &[0; 1025], b"v")), "Limit");
        let mut calls = 0;
        chk(
            "reversed range",
            code(x.kv_scan(
                Kv::Dict,
                KeyRange::new(Some(b"b".as_slice()), Some(b"a".as_slice())),
                &mut |_, _| {
                    calls += 1;
                    ScanStep::Continue
                },
            )),
            "Invalid",
        );
        chk("reversed range calls", calls.to_string(), "0");
        let set_ref = |name: &str, target: Hash| LocalChange::SetRef { name: name.to_owned(), target };
        chk("ref missing", code(x.set_local(set_ref("main", missing))), "Invalid");
        chk("ref to record", code(x.set_local(set_ref("main", rec))), "Invalid");
        chk("ref empty name", code(x.set_local(set_ref("", c1))), "Invalid");
        chk("ref long name", code(x.set_local(set_ref(&"x".repeat(256), c1))), "Limit");
        chk("delete missing ref", code(x.set_local(LocalChange::DeleteRef { name: "nope".into() })), "NotFound");
        chk("pending missing", code(x.set_local(LocalChange::SetPending(Some(missing)))), "Invalid");
        chk("pending not pending kind", code(x.set_local(LocalChange::SetPending(Some(rec)))), "Invalid");
        let put_upper = |table: u16, key: Vec<u8>, len: usize| LocalChange::PutUpper {
            table,
            key,
            value: vec![7; len],
        };
        chk("upper derived", code(x.set_local(put_upper(DERIVED_UPPER, b"k".to_vec(), 1))), "Invalid");
        chk("upper unregistered", code(x.set_local(put_upper(9, b"k".to_vec(), 1))), "Invalid");
        chk("upper value too long", code(x.set_local(put_upper(AUTH_UPPER, b"k".to_vec(), 4097))), "Limit");
        chk(
            "delete missing upper",
            code(x.set_local(LocalChange::DeleteUpper { table: AUTH_UPPER, key: b"nope".to_vec() })),
            "NotFound",
        );
        let mut grown = 0;
        let full = loop {
            let r = x.set_local(put_upper(AUTH_UPPER, grown.to_string().into_bytes(), 4000));
            if r.is_err() {
                break code(r);
            }
            grown += 1;
        };
        chk("local state cap", full, "Limit");
        chk("local state cap entries", (x.local().upper.len() == grown).to_string(), "true");
        chk(
            "rewrite state outside maintenance",
            code(x.set_local(LocalChange::SetRewrite(RewriteState::Masked {
                purge_id: Hash([1; 32]),
                plan_hash: Hash([2; 32]),
            }))),
            "Invalid",
        );
        chk("bad limits", code(x.set_local(LocalChange::SetLimits(SpaceLimits { reserve_percent: 101, ..limits }))), "Invalid");
        chk("step same time", code(x.step(head(c1, 10))), "Invalid");
        chk("step missing commit", code(x.step(head(missing, 11))), "Invalid");
        chk("step to record", code(x.step(head(rec, 11))), "Invalid");
        chk("switch to record", code(x.switch_head(head(rec, 1), None)), "Invalid");
        chk("switch bad archive", code(x.switch_head(head(c1, 1), Some("draft"))), "Invalid");
        chk("switch bare archive", code(x.switch_head(head(c1, 1), Some("local-archive/"))), "Invalid");
        chk("over budget", code(x.put_object(ObjKind::BLOB, &[1; 2000])), "Limit");
        let still = format!(
            "{} refs={} head txn={} log={}",
            pairs(&scan(&*x, Kv::Dict, KeyRange::all())),
            x.local().refs.len(),
            x.head().txn,
            log_str(&*x)
        );
        chk("txn unchanged", still, "[k=v] refs=1 head txn=1 log=1E 1P");
        let c2b = ok(x.put_object(ObjKind::COMMIT, b"c2"), "put c2");
        chk("put after rejections", (c2b == c2).to_string(), "true");
        chk("commit backwards", code(x.commit(head(c2, 5), Durability::Full)), "Invalid");
    }
    let after = dump(&*ok(a.snapshot(), "snapshot"), &objs);
    t.check(format!("state unchanged={}", before == after), "state unchanged=true");
    t.check(format!("lock released={}", code(b.begin(WriteClass::Normal, small))), "lock released=ok");

    // An aborted transaction leaves nothing behind.
    {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(1000)), "begin");
        ok(x.kv_put(Kv::Dict, b"k2", b"v2"), "kv");
        ok(x.kv_del(Kv::Dict, b"k"), "kv");
        ok(x.put_object(ObjKind::COMMIT, b"c2"), "put");
        ok(x.mask_object(&rec, &DigestHasher::mask(b"secret")), "mask");
        ok(x.set_local(LocalChange::DeleteRef { name: "main".into() }), "ref");
        ok(x.step(head(c2, 20)), "step");
    }
    let after = dump(&*ok(a.snapshot(), "snapshot"), &objs);
    t.check(format!("abort unchanged={}", before == after), "abort unchanged=true");

    // Maintenance and rewrite rejections.
    t.check(format!("maintain with other handle={}", code(a.maintain())), "maintain with other handle=Busy");
    drop(b);
    let (plan, meta) = {
        let s = ok(a.snapshot(), "snapshot");
        let plan = RewritePlan {
            purpose: RewritePurpose::Compact,
            base: identity(&*a, &*s),
            base_head: s.head(),
            base_local: ok(s.local_hash(), "local hash"),
            keep: ok(reachable(&*s, &TestWalker), "reachable"),
        };
        (plan, a.meta())
    };
    {
        let mut m = ok(a.maintain(), "maintain");
        let mut chk = |label: &str, got: String, want: &str| {
            t.check(format!("{label}={got}"), &format!("{label}={want}"));
        };
        let mut p = plan.clone();
        p.base_local = Hash::ZERO;
        chk("rewrite stale local", code(m.rewrite(&p, &TestWalker)), "Stale");
        let mut p = plan.clone();
        p.base_head.time_ms += 1;
        chk("rewrite stale head", code(m.rewrite(&p, &TestWalker)), "Stale");
        let mut p = plan.clone();
        p.base.generation += 1;
        chk("rewrite stale generation", code(m.rewrite(&p, &TestWalker)), "Stale");
        let mut p = plan.clone();
        p.keep.remove(&c1);
        chk("rewrite drops reachable", code(m.rewrite(&p, &TestWalker)), "Stale");
        let mut p = plan.clone();
        p.keep.insert(rec);
        chk("rewrite keeps unreachable", code(m.rewrite(&p, &TestWalker)), "Stale");
        let mut p = plan.clone();
        p.purpose = RewritePurpose::Purge { purge_id: Hash([1; 32]) };
        chk("purge without P1", code(m.rewrite(&p, &TestWalker)), "Invalid");
        chk("rewrite ok", code(m.rewrite(&plan, &TestWalker)), "ok");
        chk("old plan after rewrite", code(m.rewrite(&plan, &TestWalker)), "Stale");
    }
    t.check(format!("generation={}", a.meta().generation - meta.generation), "generation=1");
    let after = dump(&*ok(a.snapshot(), "snapshot"), &[c1, c2, missing]);
    let before_kept = before.replace(&format!(" {}={}", rec.short(), "ObjKind(1)/Full/6"), "");
    t.check(format!("rewrite kept state={}", after == before_kept), "rewrite kept state=true");
    t.check(format!("unreachable dropped={}", fx.raw_contains(id, b"secret")), "unreachable dropped=false");
    t.lines
}

// ---------------------------------------------------------------- head switch and commit log

/// Replaying the shared history over a local draft: the draft is archived,
/// the head switches to the shared base, replayed commits may be older than
/// the draft, and everything is published at once.
pub fn head_switch_and_log(fx: &mut dyn Fixture) {
    let mut cfg = config(SpaceLimits::default());
    cfg.commits = Some(Arc::new(TestCommits));
    let id = fx.create(cfg);
    let mut a = ok(fx.open(id), "open");
    let root = |n: u8| Hash([n; 32]);
    let h_of = |bytes: &[u8], r: Hash, t: i64| Head {
        txn: 0,
        commit: ok(DigestHasher.full(ObjKind::COMMIT, bytes), "hash"),
        db_root: r,
        time_ms: t,
    };
    let base = test_commit(&[], root(1), 100);
    let hb = h_of(&base, root(1), 100);
    let draft1 = test_commit(&[hb.commit], root(2), 200);
    let hd1 = h_of(&draft1, root(2), 200);
    let draft2 = test_commit(&[hd1.commit], root(3), 201);
    let hd2 = h_of(&draft2, root(3), 201);
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for c in [&base, &draft1, &draft2] {
            ok(x.put_object(ObjKind::COMMIT, c), "put");
        }
        assert_eq!(code(x.step(Head { db_root: root(9), ..hb })), "Invalid", "root mismatch");
        assert_eq!(code(x.step(Head { time_ms: 99, ..hb })), "Invalid", "time mismatch");
        ok(x.step(hb), "base");
        ok(x.step(hd1), "draft 1");
        assert_eq!(code(x.step(hd1)), "Invalid", "same commit again");
        ok(x.step(hd2), "draft 2");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: hd2.commit }), "main");
        ok(x.commit(hd2, Durability::Full), "commit");
    }
    let c1 = test_commit(&[hb.commit], root(4), 150);
    let hc1 = h_of(&c1, root(4), 150);
    let c2 = test_commit(&[hc1.commit], root(5), 160);
    let hc2 = h_of(&c2, root(5), 160);
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.put_object(ObjKind::COMMIT, &c1), "put");
        ok(x.put_object(ObjKind::COMMIT, &c2), "put");
        assert_eq!(code(x.step(hc1)), "Invalid", "replay does not extend the draft");
        ok(x.switch_head(hb, Some("local-archive/draft")), "switch");
        assert_eq!(x.local().refs.get("local-archive/draft"), Some(&hd2.commit));
        ok(x.step(hc1), "replay 1, older than the draft");
        ok(x.step(hc2), "replay 2");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: hc2.commit }), "main");
        ok(x.set_local(LocalChange::SetReplayCursor(Some(b"git:c2".to_vec()))), "cursor");
        let other = ok(a_snapshot_head(&*x), "view");
        assert_eq!(other, hc2.commit);
        ok(x.commit(hc2, Durability::Batch), "commit");
    }
    let s = ok(a.snapshot(), "snapshot");
    assert_eq!(s.head().commit, hc2.commit);
    assert_eq!(s.local().refs.get("main"), Some(&hc2.commit));
    assert_eq!(s.local().refs.get("local-archive/draft"), Some(&hd2.commit));
    assert_eq!(log_str(&*s), "1E 1E 1E 1P 2S 2E 2E 2P");
    let mut heads = Vec::new();
    ok(
        s.log_scan(StepId { txn: 2, index: 0 }, &mut |r| {
            heads.push((r.kind, r.head.commit, r.head.time_ms));
            ScanStep::Continue
        }),
        "log",
    );
    assert_eq!(
        heads,
        vec![
            (StepKind::Switch, hb.commit, 100),
            (StepKind::Extend, hc1.commit, 150),
            (StepKind::Extend, hc2.commit, 160),
            (StepKind::Publish, hc2.commit, 160),
        ]
    );
    // The scan starts mid-transaction and stops when asked.
    let mut n = 0;
    ok(
        s.log_scan(StepId { txn: 1, index: 2 }, &mut |_| {
            n += 1;
            if n == 2 { ScanStep::Stop } else { ScanStep::Continue }
        }),
        "log",
    );
    assert_eq!(n, 2);
}

fn a_snapshot_head<R: BackendRead + ?Sized>(r: &R) -> Result<Hash> {
    Ok(r.head().commit)
}

/// `commit_landed` decides an uncertain commit from the commit log.
pub fn commit_identity(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let mut ids = Vec::new();
    for i in 0..3i64 {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let c = ok(x.put_object(ObjKind::COMMIT, format!("c{i}").as_bytes()), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c }), "ref");
        let local_hash = ok(x.local_hash(), "local hash");
        let r = ok(x.commit(head(c, 10 + i), Durability::Full), "commit");
        let m = a.meta();
        ids.push(CommitIdentity {
            store_uuid: m.store_uuid,
            generation: m.generation,
            txn: r.txn,
            head_commit: c,
            local_hash,
            digest: r.digest,
        });
    }
    let meta = a.meta();
    let s = ok(a.snapshot(), "snapshot");
    for cid in &ids {
        assert!(ok(commit_landed(&meta, &*s, cid), "landed"), "txn {}", cid.txn);
    }
    let mut wrong = ids[1];
    wrong.local_hash = Hash::ZERO;
    assert!(!ok(commit_landed(&meta, &*s, &wrong), "landed"));
    let mut future = ids[2];
    future.txn += 1;
    assert!(!ok(commit_landed(&meta, &*s, &future), "landed"));
    let mut other_digest = ids[1];
    other_digest.digest = Hash::ZERO;
    assert!(!ok(commit_landed(&meta, &*s, &other_digest), "landed"));
    let mut other = ids[0];
    other.store_uuid = [0; 16];
    assert_eq!(code(commit_landed(&meta, &*s, &other)), "Invalid");
    let mut digests = Vec::new();
    ok(
        s.log_scan(StepId::default(), &mut |rec| {
            digests.push((rec.id.txn, rec.digest));
            ScanStep::Continue
        }),
        "log",
    );
    for cid in &ids {
        assert!(digests.contains(&(cid.txn, cid.digest)), "publish record keeps the digest of txn {}", cid.txn);
    }
}

/// Two different transactions that get the same number, head, and local
/// state (as when an uncertain commit was lost and another writer committed
/// in its place) are told apart by the transaction digest. The two stores
/// share an id, so either identity is checked against the other's log.
pub fn commit_landed_tells_twin_transactions_apart(fx: &mut dyn Fixture) {
    let mut receipts = Vec::new();
    let mut stores = Vec::new();
    for value in [b"lost".as_slice(), b"kept".as_slice()] {
        let id = fx.create(config(SpaceLimits::default()));
        let mut a = ok(fx.open(id), "open");
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"k", value), "kv");
        let local_hash = ok(x.local_hash(), "local hash");
        let h = x.head();
        let r = ok(x.commit(h, Durability::Full), "commit");
        let m = a.meta();
        receipts.push(CommitIdentity {
            store_uuid: m.store_uuid,
            generation: m.generation,
            txn: r.txn,
            head_commit: r.head.commit,
            local_hash,
            digest: r.digest,
        });
        stores.push(a);
    }
    let (lost, kept) = (receipts[0], receipts[1]);
    assert_eq!((lost.txn, lost.head_commit, lost.local_hash), (kept.txn, kept.head_commit, kept.local_hash));
    assert_ne!(lost.digest, kept.digest);
    let b = &stores[1];
    let s = ok(b.snapshot(), "snapshot");
    assert!(ok(commit_landed(&b.meta(), &*s, &kept), "landed"));
    assert!(!ok(commit_landed(&b.meta(), &*s, &lost), "landed"), "another transaction with the same number, head, and local state");
}

/// The maintenance session: exclusivity and rewrite-state transitions.
pub fn maintenance_session(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let c1 = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"c1"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.commit(head(c1, 1), Durability::Full), "commit");
        c1
    };
    {
        let b = ok(fx.open(id), "open");
        assert_eq!(code(a.maintain()), "Busy");
        drop(b);
    }
    let meta = a.meta();
    let pid = Hash([1; 32]);
    let masked = RewriteState::Masked { purge_id: pid, plan_hash: Hash([2; 32]) };
    let rewriting = |txn: u64, purge_id: Hash| RewriteState::Rewriting {
        purge_id,
        pending_file: "store.rewrite-pending".into(),
        source: RewriteSource { store_uuid: meta.store_uuid, generation: meta.generation, txn },
    };
    {
        let mut m = ok(a.maintain(), "maintain");
        assert_eq!(code(fx.open(id)), "Busy");
        {
            let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
            assert_eq!(code(x.set_local(LocalChange::SetRewrite(rewriting(1, pid)))), "Invalid", "None to Rewriting");
            ok(x.set_local(LocalChange::SetRewrite(masked.clone())), "None to Masked");
            assert_eq!(code(x.set_local(LocalChange::SetRewrite(masked.clone()))), "Invalid", "Masked to Masked");
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit P1");
        }
        {
            let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
            assert_eq!(code(x.set_local(LocalChange::SetRewrite(rewriting(1, pid)))), "Invalid", "stale source");
            assert_eq!(code(x.set_local(LocalChange::SetRewrite(rewriting(2, Hash([8; 32]))))), "Invalid", "other purge");
            ok(x.set_local(LocalChange::SetRewrite(rewriting(2, pid))), "Masked to Rewriting");
            assert_eq!(code(x.set_local(LocalChange::SetRewrite(RewriteState::None))), "Invalid", "to None outside rewrite");
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit");
        }
        let p = plan_in(&*m, meta.generation, RewritePurpose::Compact);
        assert_eq!(code(m.rewrite(&p, &TestWalker)), "PurgePending", "compact during purge");
        let p = plan_in(&*m, meta.generation, RewritePurpose::Purge { purge_id: Hash([8; 32]) });
        assert_eq!(code(m.rewrite(&p, &TestWalker)), "Invalid", "other purge id");
        let p = plan_in(&*m, meta.generation, RewritePurpose::Purge { purge_id: pid });
        assert_eq!(code(m.rewrite(&p, &TestWalker)), "ok");
        let s = ok(m.snapshot(), "snapshot");
        assert_eq!(s.local().rewrite, RewriteState::None);
        assert_eq!(s.head().commit, c1);
    }
    assert_eq!(a.meta().generation, meta.generation + 1);
    assert_eq!(code(fx.open(id)), "ok", "lock released with the session");
}

fn plan_in(m: &dyn Maintenance, generation: u64, purpose: RewritePurpose) -> RewritePlan {
    let s = ok(m.snapshot(), "snapshot");
    RewritePlan {
        purpose,
        base: StoreIdentity { store_uuid: [7; 16], generation, txn: s.head().txn },
        base_head: s.head(),
        base_local: ok(s.local_hash(), "local hash"),
        keep: ok(reachable(&*s, &TestWalker), "reachable"),
    }
}

/// The derived-table builder: its output equals what the upper layer
/// wrote, and a rewrite rebuilds the tables from it.
pub fn derived_rebuild(fx: &mut dyn Fixture) {
    let mut cfg = config(SpaceLimits::default());
    cfg.derived = Some(Arc::new(SeqFromLog));
    let id = fx.create(cfg);
    let mut a = ok(fx.open(id), "open");
    let mut seq = 0u64;
    let mut last = Hash::ZERO;
    for txn in 0..3i64 {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for i in 0..2i64 {
            let c = ok(x.put_object(ObjKind::COMMIT, format!("c{txn}-{i}").as_bytes()), "put");
            seq += 1;
            ok(x.kv_put(Kv::SeqCommit, &seq.to_be_bytes(), &c.0), "kv");
            ok(x.step(head(c, 10 * txn + i + 1)), "step");
            last = c;
        }
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: last }), "ref");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    let built = |r: &dyn BackendRead| {
        let mut out = Vec::new();
        ok(
            SeqFromLog.rebuild(r, &mut |space, k, v| {
                out.push((space, k.to_vec(), v.to_vec()));
                Ok(())
            }),
            "rebuild",
        );
        out
    };
    let live = |r: &dyn BackendRead| -> Vec<(Kv, Vec<u8>, Vec<u8>)> {
        scan(r, Kv::SeqCommit, KeyRange::all())
            .into_iter()
            .map(|(k, v)| (Kv::SeqCommit, k, v))
            .collect()
    };
    {
        let s = ok(a.snapshot(), "snapshot");
        assert_eq!(built(&*s), live(&*s), "builder output equals the written table");
        assert_eq!(live(&*s).len(), 6);
    }
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::SeqCommit, b"junk", b"x"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    let plan = {
        let s = ok(a.snapshot(), "snapshot");
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: identity(&*a, &*s),
            base_head: s.head(),
            base_local: ok(s.local_hash(), "local hash"),
            keep: ok(reachable(&*s, &TestWalker), "reachable"),
        }
    };
    {
        let mut m = ok(a.maintain(), "maintain");
        ok(m.rewrite(&plan, &TestWalker), "rewrite");
    }
    let s = ok(a.snapshot(), "snapshot");
    assert_eq!(live(&*s), built(&*s), "rewrite rebuilt derived tables");
    assert_eq!(live(&*s).len(), 6, "junk written by hand is gone");
}

// ---------------------------------------------------------------- isolation and atomicity

/// A snapshot never sees later or uncommitted writes, masks included.
pub fn snapshot_isolation(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let a = ok(fx.open(id), "open");
    let mut b = ok(fx.open(id), "open");
    let (o1, c1) = {
        let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
        let o1 = ok(x.put_object(ObjKind::RECORD, b"v1"), "put");
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"c1"), "put");
        ok(x.kv_put(Kv::Dict, b"k1", b"v1"), "kv");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.commit(head(c1, 100), Durability::Full), "commit");
        (o1, c1)
    };
    let o2 = ok(DigestHasher.full(ObjKind::RECORD, b"v2"), "hash");
    let c2 = ok(DigestHasher.full(ObjKind::COMMIT, b"c2"), "hash");
    let objs = [o1, o2, c1, c2];
    let sa = ok(a.snapshot(), "snapshot");
    let at1 = dump(&*sa, &objs);
    assert_eq!(sa.head().txn, 1);
    {
        let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
        ok(x.put_object(ObjKind::RECORD, b"v2"), "put");
        ok(x.put_object(ObjKind::COMMIT, b"c2"), "put");
        ok(x.kv_put(Kv::Dict, b"k2", b"v2"), "kv");
        ok(x.kv_put(Kv::Dict, b"k1", b"changed"), "kv");
        ok(x.mask_object(&o1, &DigestHasher::mask(b"v1")), "mask");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c2 }), "ref");
        ok(x.step(head(c2, 101)), "step");
        let mid = ok(a.snapshot(), "snapshot");
        assert_eq!(dump(&*mid, &objs), at1, "uncommitted writes leaked");
        drop(mid);
        ok(x.commit(head(c2, 101), Durability::Full), "commit");
    }
    assert_eq!(dump(&*sa, &objs), at1, "old snapshot changed after commit");
    assert_eq!(repr(&*sa, &o1), "Full");
    assert_eq!(repr(&*sa, &o2), "-");
    let sn = ok(a.snapshot(), "snapshot");
    assert_eq!(sn.head().txn, 2);
    assert_eq!(sn.head().commit, c2);
    assert_eq!(repr(&*sn, &o1), "Masked");
    assert_eq!(repr(&*sn, &o2), "Full");
    assert_eq!(opt_txt(ok(sn.kv_get(Kv::Dict, b"k1"), "get")), "changed");
    assert_eq!(opt_txt(ok(sn.kv_get(Kv::Dict, b"k2"), "get")), "v2");
    assert_eq!(sn.local().refs.get("main"), Some(&c2));
    assert_eq!(log_str(&*sa), "1E 1P");
    assert_eq!(log_str(&*sn), "1E 1P 2E 2P");
    assert_eq!(dump(&*sa, &objs), at1, "old snapshot changed after new snapshot");
}

/// Commits publish everything or nothing.
pub fn atomicity(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let b = ok(fx.open(id), "open");
    let blobs: Vec<Vec<u8>> = (0..50).map(|i| format!("blob {i}").into_bytes()).collect();
    let hashes: Vec<Hash> = blobs.iter().map(|b| ok(DigestHasher.full(ObjKind::BLOB, b), "hash")).collect();
    let empty = dump(&*ok(b.snapshot(), "snapshot"), &hashes);
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for i in 0..200u32 {
            ok(x.kv_put(Kv::Dict, &i.to_be_bytes(), format!("v{i}").as_bytes()), "kv");
        }
        for (blob, h) in blobs.iter().zip(&hashes) {
            assert_eq!(ok(x.put_object(ObjKind::BLOB, blob), "put"), *h);
        }
        assert_eq!(dump(&*ok(b.snapshot(), "snapshot"), &hashes), empty);
        let c = ok(x.put_object(ObjKind::COMMIT, b"big"), "put");
        ok(x.commit(head(c, 1), Durability::Full), "commit");
    }
    {
        let s = ok(b.snapshot(), "snapshot");
        assert_eq!(scan(&*s, Kv::Dict, KeyRange::all()).len(), 200);
        for h in &hashes {
            assert_eq!(repr(&*s, h), "Full");
        }
    }
    let before = dump(&*ok(b.snapshot(), "snapshot"), &hashes);
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for i in 0..200u32 {
            ok(x.kv_del(Kv::Dict, &i.to_be_bytes()), "del");
        }
        ok(x.put_object(ObjKind::BLOB, b"never"), "put");
    }
    assert_eq!(dump(&*ok(b.snapshot(), "snapshot"), &hashes), before);
    assert_ne!(before, empty);
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for i in 0..3i64 {
            let c = ok(x.put_object(ObjKind::COMMIT, format!("step {i}").as_bytes()), "put");
            ok(x.kv_put(Kv::SeqCommit, &i.to_be_bytes(), b"s"), "kv");
            ok(x.step(head(c, 10 + i)), "step");
            assert_eq!(dump(&*ok(b.snapshot(), "snapshot"), &hashes), before);
        }
        let h = x.head();
        let r = ok(x.commit(h, Durability::Batch), "commit");
        assert_eq!(r.head.time_ms, 12);
    }
    let s = ok(b.snapshot(), "snapshot");
    assert_eq!(scan(&*s, Kv::SeqCommit, KeyRange::all()).len(), 3);
    assert_eq!(s.head().time_ms, 12);
    assert_eq!(s.head().txn, 2);
    assert_eq!(log_str(&*s), "1E 1P 2E 2E 2E 2P");
}

/// Masking: read normally, after P1, after a rewrite that failed and was
/// resumed in a new session, and importing a masked object into a store
/// that never had the full form.
pub fn mask_three_cases(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let secret: &[u8] = b"value that must be purged";
    let neighbor: &[u8] = b"innocent neighbor";
    let masked = DigestHasher::mask(secret);
    let (r, n, c1) = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let r = ok(x.put_object(ObjKind::RECORD, secret), "put");
        let n = ok(x.put_object(ObjKind::RECORD, neighbor), "put");
        let p = ok(x.put_object(ObjKind::PENDING, &[r.0, n.0].concat()), "pending");
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"c1"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.set_local(LocalChange::SetPending(Some(p))), "pending");
        ok(x.commit(head(c1, 1), Durability::Full), "commit");
        (r, n, c1)
    };

    // Case 1: ordinary reads around the mask, from another handle.
    {
        let reader = ok(fx.open(id), "open");
        let before = ok(reader.snapshot(), "snapshot");
        let mut x = ok(a.begin(WriteClass::Remedy, big()), "begin");
        ok(x.mask_object(&r, &masked), "mask");
        let o = ok(x.object(&r), "object").map(|o| (o.repr, o.bytes.into_owned()));
        assert_eq!(o, Some((Repr::Masked, masked.clone())));
        assert_eq!(ok(x.put_object(ObjKind::RECORD, secret), "re-put"), r);
        assert_eq!(repr(&*x, &r), "Masked");
        assert_eq!(code(x.mask_object(&r, &masked)), "ok");
        assert_eq!(code(x.mask_object(&r, &[0; 32])), "Invalid");
        assert_eq!(code(x.put_masked(ObjKind::RECORD, &masked, &r)), "ok", "same masked bytes");
        assert_eq!(repr(&*x, &n), "Full");
        assert_eq!(repr(&*before, &r), "Full");
        drop(x);
        assert_eq!(repr(&*ok(reader.snapshot(), "snapshot"), &r), "Full", "aborted mask");
    }

    // Case 2: P1 in a session that ends before its rewrite (as if the rewrite
    // failed); the state is durable and readable by others.
    let pid = Hash([5; 32]);
    let c2 = ok(DigestHasher.full(ObjKind::COMMIT, b"c2"), "hash");
    {
        let mut m = ok(a.maintain(), "maintain");
        let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
        ok(x.mask_object(&r, &masked), "mask");
        ok(
            x.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: pid, plan_hash: Hash([6; 32]) })),
            "state",
        );
        ok(x.put_object(ObjKind::COMMIT, b"c2"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c2 }), "ref");
        ok(x.commit(head(c2, 2), Durability::Full), "commit");
    }
    {
        let fresh = ok(fx.open(id), "open");
        let s = ok(fresh.snapshot(), "snapshot");
        assert_eq!(repr(&*s, &r), "Masked");
        assert_eq!(repr(&*s, &n), "Full");
        assert!(matches!(s.local().rewrite, RewriteState::Masked { .. }));
        assert!(fx.raw_contains(id, secret), "P1 must not claim the bytes are gone");
    }

    // Case 3: a new session resumes and finishes the purge.
    let gen0 = a.meta().generation;
    {
        let mut m = ok(a.maintain(), "maintain");
        let plan = {
            let s = ok(m.snapshot(), "snapshot");
            RewritePlan {
                purpose: RewritePurpose::Purge { purge_id: pid },
                base: StoreIdentity { store_uuid: [7; 16], generation: gen0, txn: s.head().txn },
                base_head: s.head(),
                base_local: ok(s.local_hash(), "local hash"),
                keep: ok(reachable(&*s, &TestWalker), "reachable"),
            }
        };
        assert!(plan.keep.contains(&r) && plan.keep.contains(&n) && plan.keep.contains(&c2));
        assert!(!plan.keep.contains(&c1), "c1 is no longer referenced");
        let rep = ok(m.rewrite(&plan, &TestWalker), "rewrite");
        assert_eq!(rep.generation, gen0 + 1);
    }
    assert!(!fx.raw_contains(id, secret), "rewrite left the original bytes");
    assert!(fx.raw_contains(id, neighbor), "rewrite dropped an innocent object");
    {
        let fresh = ok(fx.open(id), "open");
        assert_eq!(fresh.meta().generation, gen0 + 1);
        let s = ok(fresh.snapshot(), "snapshot");
        assert_eq!(repr(&*s, &r), "Masked");
        assert_eq!(repr(&*s, &n), "Full");
        assert_eq!(s.local().rewrite, RewriteState::None);
    }
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        assert_eq!(ok(x.put_object(ObjKind::RECORD, secret), "re-put"), r);
        assert_eq!(repr(&*x, &r), "Masked");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    assert!(!fx.raw_contains(id, secret), "re-put stored the original bytes again");

    // Import of a masked block into a store that never had the full form.
    let id2 = fx.create(config(SpaceLimits::default()));
    let mut b = ok(fx.open(id2), "open");
    {
        let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
        assert_eq!(code(x.mask_object(&r, &masked)), "NotFound");
        ok(x.put_masked(ObjKind::RECORD, &masked, &r), "import masked");
        assert_eq!(repr(&*x, &r), "Masked");
        assert_eq!(ok(x.put_object(ObjKind::RECORD, secret), "full after masked"), r);
        assert_eq!(repr(&*x, &r), "Masked");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    assert_eq!(repr(&*ok(b.snapshot(), "snapshot"), &r), "Masked");
    assert!(!fx.raw_contains(id2, secret));
}

/// Transactions read their own writes.
pub fn read_own_writes(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let b = ok(fx.open(id), "open");
    let c1 = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for (k, v) in [(b"a", b"1"), (b"b", b"2"), (b"c", b"3")] {
            ok(x.kv_put(Kv::Dict, k, v), "kv");
        }
        let c1 = ok(x.put_object(ObjKind::COMMIT, b"c1"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c1 }), "ref");
        ok(x.commit(head(c1, 1), Durability::Full), "commit");
        c1
    };
    let base = ok(b.snapshot(), "snapshot");
    let base_dump = dump(&*base, &[]);
    let base_local = ok(base.local_hash(), "local hash");
    let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
    assert_eq!(ok(x.local_hash(), "local hash"), base_local);
    ok(x.kv_put(Kv::Dict, b"b", b"20"), "kv");
    ok(x.kv_del(Kv::Dict, b"c"), "kv");
    ok(x.kv_put(Kv::Dict, b"d", b"4"), "kv");
    ok(x.kv_del(Kv::Dict, b"e"), "kv");
    ok(x.kv_put(Kv::Dict, b"e", b"5"), "kv");
    assert_eq!(opt_txt(ok(x.kv_get(Kv::Dict, b"a"), "get")), "1");
    assert_eq!(opt_txt(ok(x.kv_get(Kv::Dict, b"b"), "get")), "20");
    assert_eq!(opt_txt(ok(x.kv_get(Kv::Dict, b"c"), "get")), "-");
    assert_eq!(opt_txt(ok(x.kv_get(Kv::Dict, b"e"), "get")), "5");
    assert_eq!(pairs(&scan(&*x, Kv::Dict, KeyRange::all())), "[a=1, b=20, d=4, e=5]");
    assert_eq!(
        pairs(&scan(&*x, Kv::Dict, KeyRange::new(Some(b"b".as_slice()), Some(b"e".as_slice())))),
        "[b=20, d=4]"
    );
    let o = ok(x.put_object(ObjKind::BLOB, b"fresh"), "put");
    assert_eq!(repr(&*x, &o), "Full");
    let c2 = ok(x.put_object(ObjKind::COMMIT, b"c2"), "put");
    ok(x.set_local(LocalChange::SetRef { name: "proposal/x".into(), target: c2 }), "ref");
    assert_eq!(x.local().refs.get("proposal/x"), Some(&c2));
    assert_ne!(ok(x.local_hash(), "local hash"), base_local);
    ok(x.set_local(LocalChange::DeleteRef { name: "proposal/x".into() }), "ref");
    assert_eq!(ok(x.local_hash(), "local hash"), base_local, "same local state, same hash");
    ok(x.step(head(c2, 2)), "step");
    assert_eq!(x.head().commit, c2);
    assert_eq!(x.head().txn, 2);
    assert_eq!(log_str(&*x), "1E 1P 2E");
    assert_eq!(dump(&*base, &[]), base_dump);
    assert_eq!(repr(&*base, &o), "-");
    drop(x);
    assert_eq!(ok(b.snapshot(), "snapshot").head().commit, c1);
}

/// Ordered scans: unsigned byte order, half-open bounds, and stops.
pub fn scan_bounds(fx: &mut dyn Fixture) {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let keys: [&[u8]; 10] = [
        b"\xff\xff", b"\x01", b"", b"\x00\x01", b"\x80", b"\x00", b"\x01\xff", b"\x7f", b"\xff", b"\x00\x00",
    ];
    {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for (i, k) in keys.iter().enumerate() {
            ok(x.kv_put(Kv::Dict, k, i.to_string().as_bytes()), "kv");
        }
        let c = ok(x.put_object(ObjKind::COMMIT, b"c"), "put");
        ok(x.commit(head(c, 1), Durability::Full), "commit");
    }
    let s = ok(a.snapshot(), "snapshot");
    let r = |start: Option<&'static [u8]>, end: Option<&'static [u8]>| {
        hex_keys(&scan(&*s, Kv::Dict, KeyRange::new(start, end)))
    };
    assert_eq!(r(None, None), "'' 00 0000 0001 01 01ff 7f 80 ff ffff");
    assert_eq!(r(Some(b"\x00"), None), "00 0000 0001 01 01ff 7f 80 ff ffff");
    assert_eq!(r(None, Some(b"\x00")), "''");
    assert_eq!(r(None, Some(b"")), "");
    assert_eq!(r(Some(b""), Some(b"")), "");
    assert_eq!(r(Some(b"\x01"), Some(b"\x01")), "");
    assert_eq!(r(Some(b"\x00"), Some(b"\x01")), "00 0000 0001");
    assert_eq!(r(Some(b"\x7f"), Some(b"\x80")), "7f");
    assert_eq!(r(Some(b"\x00\x00\x00"), Some(b"\x01\xff")), "0001 01");
    assert_eq!(r(Some(b"\xff\xff\x00"), None), "");
    assert_eq!(prefix_end(b"\xff"), None);
    assert_eq!(prefix_end(b""), None);
    assert_eq!(prefix_end(b"\x00"), Some(vec![1]));
    assert_eq!(prefix_end(b"\x01\xff"), Some(vec![2]));
    let pe = prefix_end(b"\x01");
    assert_eq!(hex_keys(&scan(&*s, Kv::Dict, KeyRange::new(Some(b"\x01"), pe.as_deref()))), "01 01ff");
    assert_eq!(hex_keys(&scan(&*s, Kv::Dict, KeyRange::new(Some(b"\xff"), None))), "ff ffff");
    assert_eq!(hex_keys(&scan(&*s, Kv::History, KeyRange::all())), "");
    for limit in [1usize, 3, 10] {
        let mut seen = 0usize;
        ok(
            s.kv_scan(Kv::Dict, KeyRange::all(), &mut |_, _| {
                seen += 1;
                if seen == limit { ScanStep::Stop } else { ScanStep::Continue }
            }),
            "scan",
        );
        assert_eq!(seen, limit, "stop after {limit}");
    }
    let mut seen = 0;
    assert_eq!(
        code(s.kv_scan(Kv::Dict, KeyRange::new(Some(b"\x02"), Some(b"\x01")), &mut |_, _| {
            seen += 1;
            ScanStep::Continue
        })),
        "Invalid"
    );
    assert_eq!(seen, 0);
    drop(s);
    let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
    ok(x.kv_del(Kv::Dict, b"\x01"), "del");
    ok(x.kv_put(Kv::Dict, b"\x00\x00\x05", b"new"), "kv");
    ok(x.kv_put(Kv::Dict, b"\x7f", b"over"), "kv");
    let got = scan(&*x, Kv::Dict, KeyRange::new(Some(b"\x00"), Some(b"\x80")));
    assert_eq!(hex_keys(&got), "00 0000 000005 0001 01ff 7f");
    assert_eq!(got.last().map(|(_, v)| txt(v)), Some("over".to_owned()));
    let mut seen = Vec::new();
    ok(
        x.kv_scan(Kv::Dict, KeyRange::all(), &mut |k, _| {
            seen.push(k.to_vec());
            if seen.len() == 4 { ScanStep::Stop } else { ScanStep::Continue }
        }),
        "scan",
    );
    assert_eq!(seen, vec![b"".to_vec(), vec![0], vec![0, 0], vec![0, 0, 5]]);
}

/// Write classes, budgets, `Full` causes, estimates, and limits carried in
/// the local state. A backend's per-transaction overhead must stay under
/// 4 KiB.
pub fn space_budget(fx: &mut dyn Fixture) {
    let fresh = fresh_size(fx);
    let limits = SpaceLimits {
        max_file_bytes: fresh + 40_000,
        warn_file_bytes: fresh + 10_000,
        reserve_percent: 50,
        emergency_bytes: 4096,
    };
    let id = fx.create(config(limits));
    let mut a = ok(fx.open(id), "open");
    let r = ok(a.space(), "space");
    assert_eq!(r.file_bytes, fresh);
    assert_eq!(r.limit, fresh + 40_000);
    assert_eq!(r.reserve_bytes, (fresh + 40_000) / 2);
    assert_eq!(r.emergency_bytes, 4096);
    assert!(!r.warn);
    assert_eq!(r.cause, None);
    assert_eq!(r.normal_available, 40_000);
    assert_eq!(r.remedy_available, r.normal_available + r.reserve_bytes - 4096);
    assert_eq!(r.emergency_available, r.normal_available + r.reserve_bytes);

    let est = ok(
        a.estimate(&ChangeSize { objects: 2, object_bytes: 300, kv_entries: 1, kv_bytes: 20, steps: 1, local_changes: true }),
        "estimate",
    );
    assert!(est.write_bytes >= 320 && est.growth_bytes <= est.write_bytes && !est.emergency);

    let try_begin = |a: &mut Box<dyn Backend>, class, budget| code(a.begin(class, budget));
    assert_eq!(try_begin(&mut a, WriteClass::Normal, SpaceBudget::new(r.normal_available)), "ok");
    assert_eq!(try_begin(&mut a, WriteClass::Normal, SpaceBudget::new(r.normal_available + 1)), "Full/Growth");
    assert_eq!(try_begin(&mut a, WriteClass::Remedy, SpaceBudget::new(r.remedy_available)), "ok");
    assert_eq!(
        try_begin(&mut a, WriteClass::Remedy, SpaceBudget::new(r.remedy_available + 1)),
        "Full/ReserveInsufficient"
    );
    assert_eq!(try_begin(&mut a, WriteClass::Remedy, SpaceBudget::emergency(r.emergency_available)), "ok");
    assert_eq!(
        try_begin(&mut a, WriteClass::Remedy, SpaceBudget::emergency(r.emergency_available + 1)),
        "Full/ReserveInsufficient"
    );
    {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(100)), "begin");
        assert_eq!(code(x.put_object(ObjKind::BLOB, &[7; 101])), "Limit");
        assert_eq!(code(x.kv_put(Kv::Dict, b"k", &[7; 100])), "Limit");
        assert_eq!(code(x.put_object(ObjKind::BLOB, &[7; 50])), "ok");
    }

    // Limits from `_guard` take effect for the next transaction.
    {
        let mut x = ok(a.begin(WriteClass::Normal, SpaceBudget::new(4096)), "begin");
        let tighter = SpaceLimits { max_file_bytes: fresh + 20_000, ..limits };
        ok(x.set_local(LocalChange::SetLimits(tighter)), "limits");
        assert_eq!(ok(a_space_limit(&*x), "limit"), Some(fresh + 20_000));
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    let r = ok(a.space(), "space");
    assert_eq!(r.limit, fresh + 20_000);
    assert!(r.normal_available < 20_000);

    // An emergency write pushes the store past the remedy cap.
    {
        let mut x = ok(a.begin(WriteClass::Remedy, SpaceBudget::emergency(r.emergency_available)), "begin");
        let n = usize::try_from(r.remedy_available + 1).expect("size");
        ok(x.put_object(ObjKind::BLOB, &vec![9; n]), "put");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
    }
    let r2 = ok(a.space(), "space");
    assert!(r2.warn);
    assert!(matches!(r2.cause, Some(FullCause::Growth { .. })));
    assert_eq!(r2.normal_available, 0);
    assert_eq!(r2.remedy_available, 0);
    assert_eq!(try_begin(&mut a, WriteClass::Normal, SpaceBudget::new(0)), "Full/Growth");
    assert_eq!(try_begin(&mut a, WriteClass::Remedy, SpaceBudget::new(0)), "Full/ReserveExhausted");
    let em = if r2.emergency_available > 0 { "ok" } else { "Full/ReserveExhausted" };
    assert_eq!(try_begin(&mut a, WriteClass::Remedy, SpaceBudget::emergency(0)), em);
}

fn a_space_limit<R: BackendRead + ?Sized>(r: &R) -> Result<Option<u64>> {
    Ok(r.local().limits.map(|l| l.max_file_bytes))
}

// ---------------------------------------------------------------- random comparison

const SPACES: [Kv; 3] = [Kv::History, Kv::Dict, Kv::Upper(DERIVED_UPPER)];
const REFS: [&str; 4] = ["main", "proposal/a", "proposal/b", "tag/x"];
const KEY_BYTES: [u8; 5] = [0x00, 0x01, 0x7f, 0x80, 0xff];

/// Independent model of the visible state. Shares no code with any backend.
#[derive(Clone, Default)]
struct Model {
    objects: BTreeMap<Hash, (ObjKind, Repr, Vec<u8>)>,
    kv: BTreeMap<(Kv, Vec<u8>), Vec<u8>>,
    refs: BTreeMap<String, Hash>,
    cursor: Option<Vec<u8>>,
    head: Head,
    log: Vec<(u64, StepKind, Hash)>,
}

fn below(rng: &mut SplitMix64, n: usize) -> usize {
    rng.next_below(n as u64) as usize
}

fn rand_key(rng: &mut SplitMix64) -> Vec<u8> {
    let n = below(rng, 4);
    (0..n).map(|_| KEY_BYTES[below(rng, KEY_BYTES.len())]).collect()
}

fn rand_bound(rng: &mut SplitMix64) -> Option<Vec<u8>> {
    if below(rng, 3) == 0 { None } else { Some(rand_key(rng)) }
}

fn pick_known(rng: &mut SplitMix64, known: &BTreeMap<Hash, Vec<u8>>) -> Option<Hash> {
    if known.is_empty() {
        return None;
    }
    known.keys().nth(below(rng, known.len())).copied()
}

fn model_scan(m: &Model, space: Kv, start: Option<&[u8]>, end: Option<&[u8]>) -> Vec<(Vec<u8>, Vec<u8>)> {
    m.kv
        .iter()
        .filter(|((s, k), _)| {
            *s == space && start.is_none_or(|st| k.as_slice() >= st) && end.is_none_or(|e| k.as_slice() < e)
        })
        .map(|((_, k), v)| (k.clone(), v.clone()))
        .collect()
}

fn check_view<R: BackendRead + ?Sized>(r: &R, m: &Model, hashes: &[Hash], ctx: &str) {
    assert_eq!(r.head(), m.head, "{ctx}: head");
    assert_eq!(r.local().refs, m.refs, "{ctx}: refs");
    assert_eq!(r.local().replay_cursor, m.cursor, "{ctx}: cursor");
    for space in SPACES {
        assert_eq!(scan(r, space, KeyRange::all()), model_scan(m, space, None, None), "{ctx}: {space:?}");
    }
    let mut log = Vec::new();
    ok(
        r.log_scan(StepId::default(), &mut |rec| {
            log.push((rec.id.txn, rec.kind, rec.head.commit));
            ScanStep::Continue
        }),
        "log",
    );
    assert_eq!(log, m.log, "{ctx}: log");
    for h in hashes {
        let got = ok(r.object(h), "object").map(|o| (o.kind, o.repr, o.bytes.into_owned()));
        assert_eq!(got, m.objects.get(h).cloned(), "{ctx}: object {h:?}");
    }
}

fn sample(rng: &mut SplitMix64, known: &BTreeMap<Hash, Vec<u8>>, n: usize) -> Vec<Hash> {
    (0..n).filter_map(|_| pick_known(rng, known)).collect()
}

fn is_commit(m: &Model, h: &Hash) -> bool {
    matches!(m.objects.get(h), Some((k, Repr::Full, _)) if *k == ObjKind::COMMIT)
}

/// Runs `steps` random operations against a backend and an independent
/// model and compares every result. Returns the elapsed time.
pub fn random_vs_model(fx: &mut dyn Fixture, steps: usize, seed: u64) -> Duration {
    let id = fx.create(config(SpaceLimits::default()));
    let mut a = ok(fx.open(id), "open");
    let b = ok(fx.open(id), "open");
    let mut c = ok(fx.open(id), "open");
    let mut rng = SplitMix64::new(seed);
    let mut committed = Model::default();
    let mut known: BTreeMap<Hash, Vec<u8>> = BTreeMap::new();
    let mut commit_no = 0u64;
    let mut held: Option<(Box<dyn BackendSnap + '_>, Model)> = None;
    let start = Instant::now();
    let mut n = 0usize;
    let budget = SpaceBudget::new(1 << 30);

    while n < steps {
        n += 1;
        let r = below(&mut rng, 100);
        if r < 70 {
            let mut x = ok(a.begin(WriteClass::Normal, budget), "begin");
            let mut w = committed.clone();
            let txn = committed.head.txn + 1;
            loop {
                n += 1;
                let ctx = format!("seed {seed:#x} step {n}");
                match below(&mut rng, 100) {
                    0..=12 => {
                        let kind = if below(&mut rng, 2) == 0 { ObjKind::RECORD } else { ObjKind::BLOB };
                        let bytes = format!("obj-{}", below(&mut rng, 40)).into_bytes();
                        let want = ok(DigestHasher.full(kind, &bytes), "hash");
                        assert_eq!(ok(x.put_object(kind, &bytes), &ctx), want, "{ctx}: put");
                        w.objects.entry(want).or_insert((kind, Repr::Full, bytes.clone()));
                        known.insert(want, bytes);
                    }
                    13..=14 => {
                        let bytes = format!("obj-{}", below(&mut rng, 40)).into_bytes();
                        let h = ok(DigestHasher.full(ObjKind::RECORD, &bytes), "hash");
                        let right = DigestHasher::mask(&bytes);
                        let wrong = below(&mut rng, 4) == 0;
                        let expected = if wrong { Hash([0xdd; 32]) } else { h };
                        let want = match (wrong, w.objects.get(&h)) {
                            (true, _) => "Invalid",
                            (false, None) => "ok",
                            (false, Some((_, Repr::Masked, cur))) => {
                                if *cur == right { "ok" } else { "Invalid" }
                            }
                            (false, Some((_, Repr::Full, _))) => "Invalid",
                        };
                        assert_eq!(code(x.put_masked(ObjKind::RECORD, &right, &expected)), want, "{ctx}: put masked");
                        if want == "ok" {
                            w.objects.insert(h, (ObjKind::RECORD, Repr::Masked, right));
                            known.insert(h, bytes);
                        }
                    }
                    15..=21 => {
                        let Some(h) = pick_known(&mut rng, &known) else { continue };
                        let orig = known.get(&h).cloned().unwrap_or_default();
                        let right = DigestHasher::mask(&orig);
                        let masked = if below(&mut rng, 5) == 0 { vec![0u8; 32] } else { right.clone() };
                        let want = match w.objects.get(&h) {
                            None => "NotFound",
                            Some((_, Repr::Masked, cur)) => {
                                if *cur == masked { "ok" } else { "Invalid" }
                            }
                            Some((k, Repr::Full, _)) => {
                                if *k == ObjKind::RECORD && masked == right { "ok" } else { "Invalid" }
                            }
                        };
                        assert_eq!(code(x.mask_object(&h, &masked)), want, "{ctx}: mask");
                        if want == "ok"
                            && let Some(e) = w.objects.get_mut(&h)
                        {
                            e.1 = Repr::Masked;
                            e.2 = masked;
                        }
                    }
                    22..=39 => {
                        let space = SPACES[below(&mut rng, SPACES.len())];
                        let key = rand_key(&mut rng);
                        let val = format!("v{}", below(&mut rng, 1000)).into_bytes();
                        ok(x.kv_put(space, &key, &val), &ctx);
                        w.kv.insert((space, key), val);
                    }
                    40..=47 => {
                        let space = SPACES[below(&mut rng, SPACES.len())];
                        let key = rand_key(&mut rng);
                        ok(x.kv_del(space, &key), &ctx);
                        w.kv.remove(&(space, key));
                    }
                    48..=55 => {
                        let space = SPACES[below(&mut rng, SPACES.len())];
                        let key = rand_key(&mut rng);
                        assert_eq!(ok(x.kv_get(space, &key), &ctx), w.kv.get(&(space, key)).cloned(), "{ctx}: get");
                    }
                    56..=63 => {
                        let space = SPACES[below(&mut rng, SPACES.len())];
                        let (s, e) = (rand_bound(&mut rng), rand_bound(&mut rng));
                        let limit = below(&mut rng, 6);
                        let mut got = Vec::new();
                        let res = x.kv_scan(space, KeyRange::new(s.as_deref(), e.as_deref()), &mut |k, v| {
                            got.push((k.to_vec(), v.to_vec()));
                            if got.len() == limit { ScanStep::Stop } else { ScanStep::Continue }
                        });
                        if matches!((&s, &e), (Some(s), Some(e)) if s > e) {
                            assert_eq!(code(res), "Invalid", "{ctx}: reversed scan");
                            assert!(got.is_empty());
                        } else {
                            ok(res, &ctx);
                            let mut want = model_scan(&w, space, s.as_deref(), e.as_deref());
                            if limit > 0 {
                                want.truncate(limit);
                            }
                            assert_eq!(got, want, "{ctx}: scan");
                        }
                    }
                    64..=69 => {
                        let Some(h) = pick_known(&mut rng, &known) else { continue };
                        let got = ok(x.object(&h), &ctx).map(|o| (o.kind, o.repr, o.bytes.into_owned()));
                        assert_eq!(got, w.objects.get(&h).cloned(), "{ctx}: object");
                    }
                    70..=75 => {
                        let name = REFS[below(&mut rng, REFS.len())];
                        let target = if below(&mut rng, 10) < 7 {
                            pick_known(&mut rng, &known).unwrap_or(Hash([0xee; 32]))
                        } else {
                            Hash([0xee; 32])
                        };
                        let want = if w.objects.get(&target).map(|e| e.0) == Some(ObjKind::COMMIT) { "ok" } else { "Invalid" };
                        assert_eq!(code(x.set_local(LocalChange::SetRef { name: name.into(), target })), want, "{ctx}: set ref");
                        if want == "ok" {
                            w.refs.insert(name.to_owned(), target);
                        }
                    }
                    76..=78 => {
                        let name = REFS[below(&mut rng, REFS.len())];
                        let want = if w.refs.remove(name).is_some() { "ok" } else { "NotFound" };
                        assert_eq!(code(x.set_local(LocalChange::DeleteRef { name: name.into() })), want, "{ctx}: delete ref");
                    }
                    79 => {
                        let cursor = (below(&mut rng, 2) == 0).then(|| rand_key(&mut rng));
                        ok(x.set_local(LocalChange::SetReplayCursor(cursor.clone())), &ctx);
                        w.cursor = cursor;
                    }
                    80..=85 => {
                        commit_no += 1;
                        let bytes = format!("commit-{commit_no}").into_bytes();
                        let ch = ok(x.put_object(ObjKind::COMMIT, &bytes), &ctx);
                        w.objects.entry(ch).or_insert((ObjKind::COMMIT, Repr::Full, bytes.clone()));
                        known.insert(ch, bytes);
                        let dt = below(&mut rng, 3) as i64;
                        let target = if below(&mut rng, 10) == 0 { pick_known(&mut rng, &known).unwrap_or(ch) } else { ch };
                        let new = head(target, w.head.time_ms + dt);
                        let want = if dt > 0 && is_commit(&w, &target) { "ok" } else { "Invalid" };
                        assert_eq!(code(x.step(new)), want, "{ctx}: step");
                        if want == "ok" {
                            w.head = Head { txn, ..new };
                            w.log.push((txn, StepKind::Extend, target));
                        }
                        assert_eq!(x.head(), w.head, "{ctx}: head after step");
                    }
                    86 => {
                        let Some(target) = pick_known(&mut rng, &known) else { continue };
                        let archive = match below(&mut rng, 3) {
                            0 => None,
                            1 => Some("local-archive/x"),
                            _ => Some("archive"),
                        };
                        let new = head(target, below(&mut rng, 50) as i64);
                        let want = if !is_commit(&w, &target) || archive == Some("archive") { "Invalid" } else { "ok" };
                        assert_eq!(code(x.switch_head(new, archive)), want, "{ctx}: switch");
                        if want == "ok" {
                            if let Some(name) = archive
                                && w.head.commit != Hash::ZERO
                            {
                                w.refs.insert(name.to_owned(), w.head.commit);
                            }
                            w.head = Head { txn, ..new };
                            w.log.push((txn, StepKind::Switch, target));
                        }
                    }
                    87..=88 => {
                        assert_eq!(code(c.begin(WriteClass::Normal, SpaceBudget::new(1))), "Locked", "{ctx}: second writer");
                    }
                    89..=96 => {
                        let target = if below(&mut rng, 2) == 0 {
                            w.head
                        } else {
                            commit_no += 1;
                            let bytes = format!("commit-{commit_no}").into_bytes();
                            let ch = ok(x.put_object(ObjKind::COMMIT, &bytes), &ctx);
                            w.objects.entry(ch).or_insert((ObjKind::COMMIT, Repr::Full, bytes.clone()));
                            known.insert(ch, bytes);
                            head(ch, w.head.time_ms + below(&mut rng, 3) as i64)
                        };
                        let same = target.same_commit(&w.head);
                        let want_ok = same || target.time_ms > w.head.time_ms;
                        let res = x.commit(target, Durability::Full);
                        if want_ok {
                            let rc = ok(res, &ctx);
                            assert_eq!(rc.txn, txn, "{ctx}: receipt txn");
                            if !same {
                                w.log.push((txn, StepKind::Extend, target.commit));
                            }
                            w.head = Head { txn, ..target };
                            w.log.push((txn, StepKind::Publish, target.commit));
                            assert_eq!(rc.head, w.head, "{ctx}: receipt head");
                            committed = w;
                        } else {
                            assert_eq!(code(res), "Invalid", "{ctx}: commit");
                        }
                        if below(&mut rng, 4) == 0 {
                            let hs = sample(&mut rng, &known, 16);
                            check_view(&*ok(a.snapshot(), "snapshot"), &committed, &hs, &ctx);
                        }
                        break;
                    }
                    _ => {
                        drop(x);
                        break;
                    }
                }
                if n.is_multiple_of(64) {
                    let hs = sample(&mut rng, &known, 16);
                    check_view(&*x, &w, &hs, &ctx);
                }
                if n >= steps {
                    let h = x.head();
                    let rc = ok(x.commit(h, Durability::Full), &ctx);
                    w.head = Head { txn: rc.txn, ..h };
                    w.log.push((rc.txn, StepKind::Publish, h.commit));
                    committed = w;
                    break;
                }
            }
        } else if r < 82 {
            let s = ok(b.snapshot(), "snapshot");
            let hs = sample(&mut rng, &known, 16);
            check_view(&*s, &committed, &hs, "new snapshot");
            held = Some((s, committed.clone()));
        } else if r < 94 {
            if let Some((s, m)) = &held {
                let hs = sample(&mut rng, &known, 16);
                check_view(&**s, m, &hs, "held snapshot");
            }
        } else {
            held = None;
        }
    }
    let all: Vec<Hash> = known.keys().copied().collect();
    if let Some((s, m)) = &held {
        check_view(&**s, m, &all, "final held snapshot");
    }
    check_view(&*ok(a.snapshot(), "snapshot"), &committed, &all, "final");
    start.elapsed()
}
