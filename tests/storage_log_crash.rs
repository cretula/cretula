// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Crash-fault matrix of the append-log backend, judged against the
//! `CrashVfs` model.
//!
//! An external observer marks every acknowledged operation. After a crash
//! at any event boundary and any allowed fate of the unsynced writes, the
//! reopened store must show the last acknowledged state or the next one
//! (complete on disk, not yet acknowledged), never anything else; `verify`
//! must pass; no rewrite pending file may survive the reopen; and the store
//! must accept a new commit.

#![cfg(feature = "store")]

mod storage_suite;

use std::collections::BTreeMap;
use std::path::Path;

use cretula::rand::SplitMix64;
use cretula::storage::crash::{CrashPlan, CrashPoint, CrashVfs, WriteFate};
use cretula::storage::vfs::{Event, FaultOp};
use cretula::storage::{
    Backend, ReadStore, DigestHasher, Durability, Error, Hash, Head, KeyRange, Kv, LocalChange, LogBackend,
    ObjKind, Result, RewritePlan, RewritePurpose, RewriteState, ScanStep, SpaceBudget, SpaceLimits, StepId,
    StoreIdentity, VerifyLevel, WriteClass, commit_landed, reachable,
};

use storage_suite::{TestWalker, config};

const DIR: &str = "/crash";
const NAME: &str = "db";
/// Unsynced writes up to this count are enumerated exhaustively.
const ENUMERATE: usize = 8;

fn dir() -> &'static Path {
    Path::new(DIR)
}

fn ok<T>(r: Result<T>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {e}"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn open(vfs: &CrashVfs) -> Result<LogBackend<CrashVfs>> {
    LogBackend::open(vfs.clone(), dir(), NAME, config(SpaceLimits::default()))
}

/// Everything a reader sees, objects in `objs` included.
fn describe(b: &dyn Backend, objs: &[Hash]) -> String {
    let r = ok(b.snapshot(), "snapshot");
    let h = r.head();
    let mut s = format!(
        "txn={} head={} t={} local={:?} lh={} log=",
        h.txn,
        h.commit.short(),
        h.time_ms,
        r.local(),
        ok(r.local_hash(), "local hash").short()
    );
    let mut log = String::new();
    ok(
        r.log_scan(StepId::default(), &mut |rec| {
            log.push_str(&format!("{}.{}{:?}:{},", rec.id.txn, rec.id.index, rec.kind, rec.head.commit.short()));
            ScanStep::Continue
        }),
        "log",
    );
    s.push_str(&log);
    for space in [Kv::History, Kv::SeqCommit, Kv::Dict, Kv::Upper(storage_suite::DERIVED_UPPER)] {
        let mut items = Vec::new();
        ok(
            r.kv_scan(space, KeyRange::all(), &mut |k, v| {
                items.push(format!("{}={}", hex(k), hex(v)));
                ScanStep::Continue
            }),
            "scan",
        );
        s.push_str(&format!(" {space:?}=[{}]", items.join(",")));
    }
    for o in objs {
        let d = match r.object(o) {
            Ok(Some(x)) => format!("{:?}/{:?}/{}", x.kind, x.repr, hex(&x.bytes)),
            Ok(None) => "-".to_owned(),
            Err(e) => e.code().to_owned(),
        };
        s.push_str(&format!(" {}={d}", o.short()));
    }
    s
}

/// A workload with its acknowledged states.
struct Run {
    vfs: CrashVfs,
    states: Vec<(Vec<Hash>, String)>,
    objs: Vec<Hash>,
    time: i64,
    n: u64,
}

impl Run {
    fn new() -> (Run, LogBackend<CrashVfs>) {
        let vfs = CrashVfs::new(dir());
        let b = ok(LogBackend::create(vfs.clone(), dir(), NAME, config(SpaceLimits::default())), "create");
        let mut run = Run {
            vfs,
            states: Vec::new(),
            objs: Vec::new(),
            time: 0,
            n: 0,
        };
        run.ack(&b);
        (run, b)
    }

    fn ack(&mut self, b: &dyn Backend) {
        self.states.push((self.objs.clone(), describe(b, &self.objs)));
        self.vfs.mark("ack");
    }

    fn next_head(&mut self, c: Hash) -> Head {
        self.time += 1;
        Head {
            txn: 0,
            commit: c,
            db_root: Hash([self.time as u8; 32]),
            time_ms: self.time,
        }
    }

    /// A commit with `records` records of `size` bytes, some keys, a moved
    /// `main`, and `steps` logical commits.
    fn commit(&mut self, b: &mut LogBackend<CrashVfs>, records: usize, size: usize, steps: usize, d: Durability) {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)), "begin");
        for _ in 0..records {
            self.n += 1;
            let mut body = format!("record {} ", self.n).into_bytes();
            body.resize(size.max(body.len()), b'a' + (self.n % 26) as u8);
            let h = ok(x.put_object(ObjKind::RECORD, &body), "put");
            self.objs.push(h);
            ok(x.kv_put(Kv::History, format!("h/{}", self.n).as_bytes(), &h.0), "kv");
        }
        if self.n.is_multiple_of(3) {
            ok(x.kv_del(Kv::History, format!("h/{}", self.n - 1).as_bytes()), "del");
        }
        let mut last = x.head();
        for _ in 0..steps {
            self.n += 1;
            let c = ok(x.put_object(ObjKind::COMMIT, format!("commit {}", self.n).as_bytes()), "put");
            self.objs.push(c);
            last = self.next_head(c);
            ok(x.kv_put(Kv::SeqCommit, &self.n.to_be_bytes(), &c.0), "kv");
            ok(x.step(last), "step");
        }
        if steps > 0 {
            ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: last.commit }), "ref");
        }
        ok(x.commit(last, d), "commit");
        self.ack(b);
    }

    fn local_only(&mut self, b: &mut LogBackend<CrashVfs>) {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin");
        let cursor = format!("git:{}", self.n).into_bytes();
        ok(x.set_local(LocalChange::SetReplayCursor(Some(cursor))), "cursor");
        if let Some(main) = x.local().refs.get("main").copied() {
            ok(x.set_local(LocalChange::SetRef { name: format!("proposal/{}", self.n), target: main }), "ref");
        }
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
        self.ack(b);
    }

    fn plan(b: &dyn Backend, purpose: RewritePurpose) -> RewritePlan {
        let s = ok(b.snapshot(), "snapshot");
        let m = b.meta();
        RewritePlan {
            purpose,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: ok(s.local_hash(), "local hash"),
            keep: ok(reachable(&*s, &TestWalker), "reachable"),
        }
    }

    /// P1 (mask the first record, state Masked), acknowledged, then the
    /// purge rewrite, acknowledged.
    fn purge(&mut self, b: &mut LogBackend<CrashVfs>, purge_id: u8) {
        let target = self.objs.iter().copied().find(|h| {
            let s = ok(b.snapshot(), "snapshot");
            matches!(s.object(h), Ok(Some(o)) if o.kind == ObjKind::RECORD && o.repr == cretula::storage::Repr::Full)
        });
        let pid = Hash([purge_id; 32]);
        {
            let mut m = ok(b.maintain(), "maintain");
            {
                let mut x = ok(m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)), "begin");
                if let Some(t) = target {
                    let body = ok(x.object(&t), "object").map(|o| o.bytes.into_owned()).unwrap_or_default();
                    ok(x.mask_object(&t, &DigestHasher::mask(&body)), "mask");
                }
                ok(
                    x.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: pid, plan_hash: Hash([7; 32]) })),
                    "state",
                );
                let h = x.head();
                ok(x.commit(h, Durability::Full), "P1");
            }
            drop(m);
        }
        self.ack(b);
        let plan = Self::plan(b, RewritePurpose::Purge { purge_id: pid });
        {
            let mut m = ok(b.maintain(), "maintain");
            ok(m.rewrite(&plan, &TestWalker), "purge rewrite");
        }
        self.ack(b);
    }

    fn compact(&mut self, b: &mut LogBackend<CrashVfs>) {
        {
            let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin");
            let names: Vec<String> = x.local().refs.keys().filter(|n| n.starts_with("proposal/")).cloned().collect();
            for n in names {
                ok(x.set_local(LocalChange::DeleteRef { name: n }), "delete ref");
            }
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit");
        }
        self.ack(b);
        let plan = Self::plan(b, RewritePurpose::Compact);
        {
            let mut m = ok(b.maintain(), "maintain");
            ok(m.rewrite(&plan, &TestWalker), "compact");
        }
        self.ack(b);
    }
}

/// What the event just before a crash point was.
fn classify(events: &[Event]) -> Vec<&'static str> {
    let mut names: BTreeMap<usize, String> = BTreeMap::new();
    let mut last_slot: BTreeMap<usize, bool> = BTreeMap::new();
    let mut out = vec!["start"];
    for e in events {
        let kind = |names: &BTreeMap<usize, String>, node: &usize| -> &'static str {
            match names.get(node).map(String::as_str) {
                Some(n) if n.ends_with(".vlog-new") || n.ends_with(".vlog") => "vlog",
                Some(n) if n.ends_with(".rewrite-pending") => "pending",
                Some(n) if n.contains(".vidx") => "vidx",
                _ => "other",
            }
        };
        let c = match e {
            Event::Create { path, node } => {
                let n = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_owned();
                names.insert(*node, n);
                match kind(&names, node) {
                    "vlog" => "create vlog",
                    "pending" => "create pending",
                    "vidx" => "create vidx",
                    _ => "create lock",
                }
            }
            Event::Write { node, off, .. } => {
                let slot = *off < 8192;
                last_slot.insert(*node, slot);
                match (kind(&names, node), slot) {
                    ("vlog", true) => "vlog slot write",
                    ("vlog", false) => "vlog frames write",
                    ("pending", true) => "pending slot write",
                    ("pending", false) => "pending frames write",
                    ("vidx", _) => "vidx write",
                    _ => "other write",
                }
            }
            Event::SetLen { .. } => "set len",
            Event::Sync { node } => match (kind(&names, node), last_slot.get(node).copied().unwrap_or(false)) {
                ("vlog", true) => "vlog sync after slot (commit point)",
                ("vlog", false) => "vlog sync after frames",
                ("pending", _) => "pending sync",
                ("vidx", _) => "vidx sync",
                _ => "other sync",
            },
            Event::Rename { from, to } => {
                let (old, new) = (from.file_name(), to.file_name());
                for n in names.values_mut() {
                    if Some(std::ffi::OsStr::new(n.as_str())) == old {
                        *n = new.and_then(|x| x.to_str()).unwrap_or("").to_owned();
                    }
                }
                let f = from.to_string_lossy();
                if f.ends_with(".rewrite-pending") {
                    "rename pending over vlog"
                } else if f.ends_with(".vlog-new") {
                    "rename new vlog"
                } else {
                    "rename vidx"
                }
            }
            Event::Remove { .. } => "remove",
            Event::SyncDir { .. } => "sync dir",
            Event::Failed { .. } => "failed op",
            Event::Mark(_) => "ack",
        };
        out.push(c);
    }
    out
}

fn acked_before(events: &[Event], at: usize) -> usize {
    events.iter().take(at).filter(|e| matches!(e, Event::Mark(m) if m == "ack")).count()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Absent,
    Acked,
    Next,
}

/// Opens the recovered files and judges them. Returns the outcome.
fn judge(states: &[(Vec<Hash>, String)], rv: &CrashVfs, acked: usize, retry: bool, ctx: &str) -> Outcome {
    let mut b = match open(rv) {
        Ok(b) => b,
        Err(e) => {
            assert_eq!(acked, 0, "{ctx}: open failed after creation was acknowledged: {e}");
            assert!(matches!(e, Error::Io(_)), "{ctx}: an unacknowledged create may only be missing: {e}");
            return Outcome::Absent;
        }
    };
    let mut found = None;
    for (k, label) in [(acked.checked_sub(1), Outcome::Acked), (Some(acked), Outcome::Next)] {
        if let Some((objs, want)) = k.and_then(|k| states.get(k))
            && describe(&b, objs) == *want
        {
            found = Some(label);
            break;
        }
    }
    let Some(outcome) = found else {
        let (objs, _) = states.get(acked.min(states.len() - 1)).expect("state");
        panic!(
            "{ctx}: state after recovery is neither the acknowledged one nor the next\n got: {}\nwant: {}",
            describe(&b, objs),
            states.get(acked.saturating_sub(1)).map(|s| s.1.as_str()).unwrap_or("-")
        );
    };
    if let Err(e) = b.verify(VerifyLevel::Merkle) {
        panic!("{ctx}: verify after recovery: {e}");
    }
    assert!(
        !rv.paths().iter().any(|p| p.to_string_lossy().ends_with(".rewrite-pending")),
        "{ctx}: a rewrite pending file survived the reopen"
    );
    if retry {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin after recovery");
        ok(x.kv_put(Kv::Dict, b"after-crash", b"1"), "kv");
        let h = x.head();
        let r = ok(x.commit(h, Durability::Full), "commit after recovery");
        drop(b);
        let b2 = ok(open(rv), "reopen after recovery commit");
        let s = ok(b2.snapshot(), "snapshot");
        assert_eq!(s.head().txn, r.txn, "{ctx}");
        assert_eq!(ok(s.kv_get(Kv::Dict, b"after-crash"), "get"), Some(b"1".to_vec()), "{ctx}");
        drop(s);
        ok(b2.verify(VerifyLevel::Full), "verify after recovery commit");
    }
    outcome
}

type Tally = BTreeMap<&'static str, usize>;

fn plans_for(cp: &CrashPoint, rng: &mut SplitMix64) -> Vec<CrashPlan> {
    if let Some(all) = cp.all_plans(ENUMERATE) {
        return all;
    }
    // More unsynced writes than can be enumerated: stratified sample.
    let mut out = vec![cp.keep_all(), cp.lose_all()];
    for i in 0..48 {
        out.push(cp.random_plan(rng, if i % 2 == 0 { 512 } else { 4096 }));
    }
    out
}

/// The fixed workload: every operation kind the backend has.
fn fixed_workload() -> Run {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 2, 40, 1, Durability::Full);
    run.commit(&mut b, 3, 700, 3, Durability::Batch);
    run.local_only(&mut b);
    run.purge(&mut b, 1);
    run.commit(&mut b, 1, 5_000, 1, Durability::Full);
    run.compact(&mut b);
    run.commit(&mut b, 2, 10, 2, Durability::Full);
    drop(b);
    run
}

#[test]
fn every_event_boundary_of_the_fixed_workload() {
    let run = fixed_workload();
    let events = run.vfs.events();
    let classes = classify(&events);
    let total = run.vfs.boundaries();
    let mut rng = SplitMix64::new(0x0B0B);
    let mut tally = Tally::new();
    let mut outcomes: BTreeMap<&str, usize> = BTreeMap::new();
    let mut enumerated = 0usize;
    for (at, &class) in classes.iter().enumerate() {
        let cp = run.vfs.crash_at(at);
        let acked = acked_before(&events, at);
        let plans = plans_for(&cp, &mut rng);
        if cp.unsynced().len() <= ENUMERATE {
            enumerated += 1;
        }
        let n = plans.len();
        for (i, plan) in plans.iter().enumerate() {
            let rv = cp.recover(plan).expect("recover");
            let ctx = format!("boundary {at}/{total} ({class}) plan {i}");
            let o = judge(&run.states, &rv, acked, i == 0 || i + 1 == n, &ctx);
            *tally.entry(class).or_default() += 1;
            *outcomes.entry(if o == Outcome::Next { "next" } else if o == Outcome::Acked { "acked" } else { "absent" }).or_default() += 1;
        }
    }
    println!("boundaries {total}, enumerated {enumerated}, samples by class {tally:?}, outcomes {outcomes:?}");
    for class in [
        "vlog frames write",
        "vlog sync after frames",
        "vlog slot write",
        "vlog sync after slot (commit point)",
        "create vidx",
        "vidx write",
        "vidx sync",
        "rename vidx",
        "sync dir",
        "create pending",
        "pending frames write",
        "pending slot write",
        "pending sync",
        "rename pending over vlog",
        "rename new vlog",
        "ack",
    ] {
        assert!(tally.get(class).is_some_and(|n| *n > 0), "class {class} not reached");
    }
    assert!(outcomes.get("next").is_some_and(|n| *n > 0) && outcomes.get("acked").is_some_and(|n| *n > 0));
}

/// The four power-loss cases of one commit, each enumerated, with every
/// 512-byte and 4 KiB tearing of the slot write.
#[test]
fn the_four_power_loss_cases() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 2, 100, 1, Durability::Full);
    let before = run.vfs.boundaries();
    run.commit(&mut b, 2, 3_000, 2, Durability::Full);
    drop(b);
    let events = run.vfs.events();
    let classes = classify(&events);
    let find = |class: &str| (before..events.len()).find(|i| classes[i + 1] == class).expect(class);
    let frames = find("vlog frames write");
    let sync1 = find("vlog sync after frames");
    let slot = find("vlog slot write");
    let sync2 = find("vlog sync after slot (commit point)");
    assert!(frames < sync1 && sync1 < slot && slot < sync2);
    let old = run.states.len() - 2;
    let judge_at = |at: usize, plan: &CrashPlan, ctx: &str| -> bool {
        let rv = run.vfs.crash_at(at).recover(plan).expect("recover");
        let o = judge(&run.states, &rv, old + 1, false, ctx);
        o == Outcome::Next
    };
    let mut rng = SplitMix64::new(4);
    // 1. During the append: the old state, whatever reached the disk.
    let cp = run.vfs.crash_at(frames + 1);
    for (i, p) in plans_for(&cp, &mut rng).iter().enumerate() {
        assert!(!judge_at(frames + 1, p, &format!("case 1 plan {i}")), "case 1 must stay old");
    }
    let units = |op: usize, unit: u32, cp: &CrashPoint| -> usize {
        match cp.unsynced().get(op) {
            Some(cretula::storage::crash::PendingOp::Write { off, data, .. }) => {
                let u = u64::from(unit);
                ((off + data.len() as u64 - 1) / u - off / u + 1) as usize
            }
            _ => 0,
        }
    };
    let frames_op = cp.unsynced().len() - 1;
    let sectors = units(frames_op, 512, &cp).min(12);
    for mask in 0..(1u32 << sectors) {
        let mut plan = cp.lose_all();
        plan.fates[frames_op] = WriteFate::Torn { unit: 512, keep: (0..sectors).map(|j| (mask >> j) & 1 == 1).collect() };
        assert!(!judge_at(frames + 1, &plan, &format!("case 1 torn {mask:b}")));
    }
    // 2. After the first sync, before the slot: old.
    let cp = run.vfs.crash_at(sync1 + 1);
    for (i, p) in plans_for(&cp, &mut rng).iter().enumerate() {
        assert!(!judge_at(sync1 + 1, p, &format!("case 2 plan {i}")), "case 2 must stay old");
    }
    // 3. The slot write torn: new only if both header copies landed.
    let cp = run.vfs.crash_at(slot + 1);
    let slot_op = cp.unsynced().len() - 1;
    for unit in [512u32, 4096] {
        let n = units(slot_op, unit, &cp);
        for mask in 0..(1u32 << n) {
            let keep: Vec<bool> = (0..n).map(|j| (mask >> j) & 1 == 1).collect();
            let mut plan = cp.lose_all();
            plan.fates[slot_op] = WriteFate::Torn { unit, keep: keep.clone() };
            let complete = keep.first().copied().unwrap_or(false) && keep.last().copied().unwrap_or(false);
            assert_eq!(judge_at(slot + 1, &plan, &format!("case 3 unit {unit} keep {keep:?}")), complete);
        }
    }
    // 4. Slot written, second sync not done: kept is new, lost is old.
    let mut kept = cp.lose_all();
    kept.fates[slot_op] = WriteFate::Kept;
    assert!(judge_at(slot + 1, &kept, "case 4 kept"));
    assert!(!judge_at(slot + 1, &cp.lose_all(), "case 4 lost"));
    // After the commit point the new state never goes back.
    let cp = run.vfs.crash_at(sync2 + 1);
    for (i, p) in plans_for(&cp, &mut rng).iter().enumerate() {
        assert!(judge_at(sync2 + 1, p, &format!("after commit point plan {i}")), "acknowledged state went back");
    }
}

#[test]
fn uncertain_commit_after_a_crash_is_decided_by_commit_landed() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 1, 50, 1, Durability::Full);
    let old = describe(&b, &run.objs);
    run.vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let start = run.vfs.boundaries();
    let (res, c) = {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin");
        let c = ok(x.put_object(ObjKind::COMMIT, b"maybe"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c }), "ref");
        let h = run.next_head(c);
        (x.commit(h, Durability::Full), c)
    };
    let Err(Error::CommitUncertain { id }) = res else { panic!("want CommitUncertain") };
    run.objs.push(c);
    let new = describe(&b, &run.objs);
    drop(b);
    let mut rng = SplitMix64::new(9);
    let (mut landed, mut not) = (0, 0);
    for at in start..=run.vfs.boundaries() {
        let cp = run.vfs.crash_at(at);
        for plan in plans_for(&cp, &mut rng) {
            let rv = cp.recover(&plan).expect("recover");
            let b = ok(open(&rv), "open");
            let got = describe(&b, &run.objs);
            let s = ok(b.snapshot(), "snapshot");
            let l = ok(commit_landed(&b.meta(), &*s, &id), "landed");
            if l {
                assert_eq!(got, new, "boundary {at}");
                landed += 1;
            } else {
                let objs_old: Vec<Hash> = run.objs[..run.objs.len() - 1].to_vec();
                assert_eq!(describe(&b, &objs_old), old, "boundary {at}");
                not += 1;
            }
        }
    }
    assert!(landed > 0 && not > 0, "both outcomes reached ({landed}, {not})");
}

#[test]
fn interrupted_purge_rewrite_is_resumed_and_leaves_no_original_bytes() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 2, 64, 1, Durability::Full);
    let secret = {
        let s = ok(b.snapshot(), "snapshot");
        ok(s.object(&run.objs[0]), "object").expect("record").bytes.into_owned()
    };
    let p1_at = run.vfs.boundaries();
    run.purge(&mut b, 3);
    drop(b);
    let p1_state = run.states.len() - 2;
    let events = run.vfs.events();
    let mut rng = SplitMix64::new(17);
    let (mut resumed, mut finished) = (0, 0);
    let p1_ack = (p1_at..events.len()).find(|&i| matches!(&events[i], Event::Mark(_))).expect("P1 ack") + 1;
    for at in p1_ack..=run.vfs.boundaries() {
        let cp = run.vfs.crash_at(at);
        for plan in plans_for(&cp, &mut rng) {
            let rv = cp.recover(&plan).expect("recover");
            let o = judge(&run.states, &rv, p1_state + 1, false, &format!("purge boundary {at}"));
            let mut b = ok(open(&rv), "open");
            if o == Outcome::Acked {
                assert!(matches!(ok(b.snapshot(), "s").local().rewrite, RewriteState::Masked { .. }));
                let plan = Run::plan(&b, RewritePurpose::Purge { purge_id: Hash([3; 32]) });
                let mut m = ok(b.maintain(), "maintain");
                ok(m.rewrite(&plan, &TestWalker), "resume");
                drop(m);
                resumed += 1;
            } else {
                finished += 1;
            }
            assert_eq!(ok(b.snapshot(), "s").local().rewrite, RewriteState::None);
            drop(b);
            for p in rv.paths() {
                let data = rv.contents(&p).unwrap_or_default();
                assert!(!data.windows(secret.len()).any(|w| w == secret.as_slice()), "boundary {at}: {p:?} still holds the purged bytes");
            }
        }
    }
    assert!(resumed > 0 && finished > 0, "both resumed ({resumed}) and finished ({finished})");
}

/// A random workload; 2,000 crash points sampled by event class, each with
/// a random fate of the unsynced writes, tearing by 512 B or 4 KiB.
#[test]
fn random_crash_points_by_event_class() {
    let mut rng = SplitMix64::new(0x00C4_A5E5);
    let (mut run, mut b) = Run::new();
    for k in 0..24 {
        match rng.next_below(10) {
            _ if k == 8 || k == 20 => run.purge(&mut b, 10 + k as u8),
            _ if k == 14 => run.compact(&mut b),
            0 if k > 4 => run.purge(&mut b, 10 + k as u8),
            1 if k > 4 => run.compact(&mut b),
            2 => run.local_only(&mut b),
            3 => run.commit(&mut b, 1 + rng.next_below(3) as usize, 2_000 + rng.next_below(9_000) as usize, 2, Durability::Batch),
            _ => run.commit(&mut b, rng.next_below(4) as usize, 10 + rng.next_below(600) as usize, 1, Durability::Full),
        }
    }
    drop(b);
    let events = run.vfs.events();
    let classes = classify(&events);
    let mut by_class: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (at, &class) in classes.iter().enumerate() {
        by_class.entry(class).or_default().push(at);
    }
    let keys: Vec<&str> = by_class.keys().copied().collect();
    let high = ["vlog slot write", "vlog sync after slot (commit point)", "rename pending over vlog", "pending slot write"];
    let mut tally = Tally::new();
    for i in 0..2_000usize {
        let class = if i % 2 == 0 {
            high[(i / 2) % high.len()]
        } else {
            keys[rng.next_below(keys.len() as u64) as usize]
        };
        let Some(ats) = by_class.get(class) else { continue };
        let at = ats[rng.next_below(ats.len() as u64) as usize];
        let cp = run.vfs.crash_at(at);
        let plan = cp.random_plan(&mut rng, if i % 4 < 2 { 512 } else { 4096 });
        let rv = cp.recover(&plan).expect("recover");
        judge(&run.states, &rv, acked_before(&events, at), i % 50 == 0, &format!("sample {i} boundary {at} ({class})"));
        *tally.entry(class).or_default() += 1;
    }
    println!("random crash samples by class: {tally:?}");
    for class in high {
        assert!(tally.get(class).is_some_and(|n| *n >= 100), "{class}: {:?}", tally.get(class));
    }
}

/// A process writes a purge's new file, dies before syncing it (the bytes
/// are only in the cache), and a second process finishes the rewrite. Power
/// loss at any point of that second process leaves the masked state or the
/// finished purge, never a main file whose bytes were not durable.
#[test]
fn a_pending_file_left_in_the_cache_is_synced_before_it_is_published() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 2, 80, 1, Durability::Full);
    let pid = Hash([6; 32]);
    {
        let mut m = ok(b.maintain(), "maintain");
        let mut x = ok(m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)), "begin");
        let body = ok(x.object(&run.objs[0]), "object").map(|o| o.bytes.into_owned()).unwrap_or_default();
        ok(x.mask_object(&run.objs[0], &DigestHasher::mask(&body)), "mask");
        ok(
            x.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: pid, plan_hash: Hash([7; 32]) })),
            "state",
        );
        let h = x.head();
        ok(x.commit(h, Durability::Full), "P1");
    }
    run.ack(&b);
    let plan = Run::plan(&b, RewritePurpose::Purge { purge_id: pid });
    {
        let mut m = ok(b.maintain(), "maintain");
        // The pending file's sync fails and so does its removal: the first
        // process leaves an unsynced complete file behind and exits.
        run.vfs.fail_op(FaultOp::Sync, 0, std::io::ErrorKind::Other);
        run.vfs.fail_op(FaultOp::Remove, 0, std::io::ErrorKind::Other);
        assert!(m.rewrite(&plan, &TestWalker).is_err());
    }
    drop(b);
    assert!(run.vfs.paths().iter().any(|p| p.to_string_lossy().ends_with(".rewrite-pending")));
    let start = run.vfs.boundaries();
    let c = ok(open(&run.vfs), "second process finishes the rewrite");
    assert_eq!(c.meta().generation, 1);
    run.ack(&c);
    drop(c);
    let events = run.vfs.events();
    let mut rng = SplitMix64::new(21);
    let mut seen = BTreeMap::new();
    for at in start..=run.vfs.boundaries() {
        let cp = run.vfs.crash_at(at);
        for plan in plans_for(&cp, &mut rng) {
            let rv = cp.recover(&plan).expect("recover");
            let acked = acked_before(&events, at);
            let o = judge(&run.states, &rv, acked, false, &format!("resume boundary {at}"));
            *seen.entry(format!("{o:?}")).or_insert(0usize) += 1;
        }
    }
    assert!(seen.len() == 2, "both the masked and the finished state were reached: {seen:?}");
}

/// After an uncertain commit, what a freshly opened handle sees is durable:
/// `commit_landed` read through it does not change after a power loss.
#[test]
fn an_uncertain_commit_seen_by_a_reopen_stays() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 1, 50, 1, Durability::Full);
    run.vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let res = {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin");
        ok(x.kv_put(Kv::Dict, b"maybe", b"1"), "kv");
        let h = x.head();
        x.commit(h, Durability::Full)
    };
    let Err(Error::CommitUncertain { id }) = res else { panic!("want CommitUncertain") };
    drop(b);
    {
        let c = ok(open(&run.vfs), "reopen");
        let s = ok(c.snapshot(), "snapshot");
        assert!(ok(commit_landed(&c.meta(), &*s, &id), "landed"), "visible to the reopened handle");
    }
    run.vfs.mark("reopened and checked");
    let at = run.vfs.boundaries();
    let cp = run.vfs.crash_at(at);
    let mut rng = SplitMix64::new(5);
    for plan in plans_for(&cp, &mut rng) {
        let rv = cp.recover(&plan).expect("recover");
        let c = ok(open(&rv), "open");
        let s = ok(c.snapshot(), "snapshot");
        assert!(
            ok(commit_landed(&c.meta(), &*s, &id), "landed"),
            "the reopen had synced it; power loss must not undo what it reported"
        );
    }
}
