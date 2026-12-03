// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Local limits row enforcement on replay.
//!
//! - The backends' projection is an upper bound of the commit and the
//!   commit size is exact (the same layout the commit writes).
//! - A released `limits` leaf that fits the projection plus 16 MiB becomes
//!   the local row in the batch's transaction; without a step policy no leaf
//!   is released and the row stays.
//! - Equality and off by one, on the same-cursor retry under the writer
//!   lock: `file + 16 MiB == max` applies, one byte less does not; the
//!   read-only status only warns (unapplied) and writes nothing.
//! - A projection above the local max in force is `Full`: the whole batch
//!   lands nothing, though the backend would have taken the commit.
//!
//! - On the log backend: an underestimated projection (test-only
//!   `fault-injection`) keeps the batch's four columns and the
//!   batch lands; a true Full writes nothing; after a compact the
//!   writer-lock retry and a writable open apply the leaf.
//!
//! Every key here is made from a fixed test seed and is test only.

#![cfg(feature = "store")]

mod e4_common;
mod replay_common;

use std::path::Path;

use cretula::Hash;
use cretula::ce::Value;
use cretula::error::Error;
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Sig, TrustView};
use cretula::hash::sha256::sha256;
use cretula::j1_limits::{self, WarningKind};
use cretula::j1_state::ObjectCode;
use cretula::j1_step::{ControlChange, StepPolicy};
use cretula::record::{Field, Record};
use cretula::replay::{self, Options, Source};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::MemVfs;
use cretula::storage::{Backend, ReadStore, BackendConfig, Durability, Kv, LocalChange, ObjKind, SpaceBudget, SpaceLimits, WriteClass};
use cretula::systables::SignedGrant;
use e4_common::{public_key, seed, sshsig_sign};
use replay_common::{Fake, T0, anchor_file, at, edit, edits, header, header_file, hex};

const OWN: u8 = 0x22;
const MIB16: u64 = 16 << 20;

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn a0() -> AnchorStatement {
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    a
}

fn cfg() -> BackendConfig {
    replay::engine_config([0x73; 16], a0().id().expect("genesis"))
}

/// The configuration of a command that writes: its open retries the leaf.
fn writer_cfg() -> BackendConfig {
    replay::writer_config([0x73; 16], a0().id().expect("genesis"))
}

fn cfg_max(max: u64) -> BackendConfig {
    BackendConfig {
        limits: SpaceLimits {
            max_file_bytes: max,
            warn_file_bytes: 0,
            reserve_percent: 10,
            emergency_bytes: 0,
        },
        ..cfg()
    }
}

fn record(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, v)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}").as_bytes())[..16]);
                Field { name: n.to_owned(), nonce, value: v }
            })
            .collect(),
    }
}

fn leaf(max: u64) -> SpaceLimits {
    SpaceLimits {
        max_file_bytes: max,
        warn_file_bytes: 0,
        reserve_percent: 10,
        emergency_bytes: 0,
    }
}

fn limits_rec(l: SpaceLimits) -> Record {
    let int = |n: u64| Value::Int(i64::try_from(n).expect("fits"));
    record(
        "_guard",
        "limits",
        vec![
            ("emergency_bytes", int(l.emergency_bytes)),
            ("max_file_bytes", int(l.max_file_bytes)),
            ("reserve_percent", int(u64::from(l.reserve_percent))),
            ("warn_file_bytes", int(l.warn_file_bytes)),
        ],
    )
}

struct ReleaseAll;

impl StepPolicy for ReleaseAll {
    fn first_verdict(&self, _: Option<&TrustView>, _: ObjectCode, _: &Hash, _: &Record) -> Option<&'static str> {
        None
    }

    fn need_second(&self, _: &SignedGrant) -> bool {
        false
    }

    fn release(&self, _: &ControlChange) -> bool {
        true
    }
}

static RELEASE_ALL: ReleaseAll = ReleaseAll;

fn released(budget: u64) -> Options<'static> {
    Options {
        step: Some(cretula::replay::StepRule::custom(&RELEASE_ALL)),
        policy: Hash([0x5b; 32]),
        budget: SpaceBudget::new(budget),
        ..Options::new(1)
    }
}

/// One commit: the anchor, a header, a note, and (with `max`) a `limits`
/// leaf of that max.
fn history(max: Option<u64>) -> (Fake, String) {
    let mut g = Fake::new(20);
    let hd = header("ada", &[("notes", "n1")], &[]);
    let ce = vec![a0().encode().expect("encode")];
    let mut e = vec![
        edit(anchor_file(&ce)),
        edit(header_file(&hd)),
        edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("one".into()))])])),
    ];
    if let Some(m) = max {
        e.push(edit(at("_guard", "_", &[limits_rec(leaf(m))])));
    }
    let c = g.child(None, T0, &edits(&e));
    (g, hex(&c))
}

fn local_limits(b: &dyn Backend) -> Option<SpaceLimits> {
    b.snapshot().expect("snap").local().limits
}

fn file_bytes(b: &dyn Backend) -> u64 {
    b.space().expect("space").file_bytes
}

// ---------------------------------------------------------------- metering

fn meter(b: &mut dyn Backend) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let before = txn.file_bytes();
    let mut last = txn.projected_file_bytes();
    assert!(last >= before);
    for i in 0..50u32 {
        txn.put_object(ObjKind::BLOB, &vec![i as u8; 300 + 7 * i as usize]).expect("put");
        txn.kv_put(Kv::Upper(replay::INDEX_UPPER_ID), &i.to_be_bytes(), &[7; 40]).expect("kv");
        let p = txn.projected_file_bytes();
        assert!(p >= last, "the projection only grows");
        last = p;
    }
    txn.set_local(LocalChange::SetLimits(leaf(1 << 33))).expect("local");
    let exact = txn.commit_file_bytes().expect("exact");
    let projected = txn.projected_file_bytes();
    assert!(projected >= exact, "projection {projected} is below the commit {exact}");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    assert_eq!(file_bytes(b), exact, "the commit size is what the commit wrote");
}

#[test]
fn the_projection_is_an_upper_bound_and_the_commit_size_is_exact() {
    let mut m = MemBackend::new(cfg()).expect("mem");
    meter(&mut m);
    meter(&mut m);
    let vfs = MemVfs::new();
    let mut l = LogBackend::create(vfs.clone(), Path::new("/limits"), "lim", cfg()).expect("log");
    meter(&mut l);
    meter(&mut l);
}

// ---------------------------------------------------------------- the leaf

#[test]
fn a_released_leaf_that_fits_becomes_the_local_row_and_none_without_a_policy() {
    let (mut g, rev) = history(Some(1 << 33));
    let mut b = MemBackend::new(cfg()).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
    assert_eq!(local_limits(&b), Some(leaf(1 << 33)));
    let st = replay::limits_status(&b).expect("status").expect("a leaf");
    assert!(st.applied && st.warning.is_none(), "{st:?}");

    let (mut g, rev) = history(Some(1 << 33));
    let mut b = MemBackend::new(cfg()).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &Options::new(1)).expect("load");
    assert_eq!(local_limits(&b), None, "without a step policy no leaf is released");
    assert!(replay::limits_status(&b).expect("status").is_none());
}

/// The file size of a replay of `history(Some(max))` in a fresh store,
/// for a `max` that does not fit (the local row stays as it is).
fn size_after(max: u64) -> u64 {
    let (mut g, rev) = history(Some(max));
    let mut b = MemBackend::new(cfg()).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
    file_bytes(&b)
}

#[test]
fn equal_applies_one_byte_less_does_not_and_read_only_only_warns() {
    // Every max below is at least 2^24 and below 2^25: the same encoded
    // length, so the same file size.
    let f = size_after(16_777_300);
    for (max, applies) in [(f + MIB16, true), (f + MIB16 - 1, false)] {
        let (mut g, rev) = history(Some(max));
        let mut b = MemBackend::new(cfg()).expect("mem");
        replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
        assert_eq!(file_bytes(&b), f);
        // In the batch the projection is above the file: not applied.
        assert_eq!(local_limits(&b), None, "max {max}");
        let st = replay::limits_status(&b).expect("status").expect("leaf");
        assert!(!st.applied);
        let w = st.warning.expect("warning");
        assert!(w.text.contains(j1_limits::NOT_APPLIED), "{}", w.text);
        // The read-only status writes nothing.
        let local = b.snapshot().expect("snap").local_hash().expect("hash");
        replay::limits_status(&b).expect("status");
        assert_eq!(b.snapshot().expect("snap").local_hash().expect("hash"), local);
        // The same cursor retries under the writer lock.
        let head = b.snapshot().expect("snap").head();
        replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("retry");
        assert_eq!(b.snapshot().expect("snap").head().commit, head.commit, "a retry moves no head");
        if applies {
            assert_eq!(local_limits(&b), Some(leaf(max)), "file + 16 MiB == max applies");
            let st = replay::limits_status(&b).expect("status").expect("leaf");
            assert!(st.applied, "{st:?}");
        } else {
            assert_eq!(local_limits(&b), None, "one byte less does not");
            let st = replay::limits_status(&b).expect("status").expect("leaf");
            assert_eq!(st.warning.expect("warning").kind, WarningKind::DoesNotFit);
        }
    }
}

#[test]
fn a_projection_above_the_local_max_is_full_and_lands_nothing() {
    let f = size_after(16_777_300);
    // Room for the commit, not for its upper bound; the leaf does not fit
    // either, so the local max in force stays the configured one.
    let max = f + 1_000;
    let budget = f + 200;
    let (mut g, rev) = history(Some(16_777_300));
    let mut b = MemBackend::new(cfg_max(max)).expect("mem");
    let got = replay::load_git(&mut b, &mut g, &rev, &released(budget));
    // The refusal names the projection, above the max (not the size at
    // `begin`, which an admission refusal would name).
    assert!(matches!(got, Err(Error::Full { file_bytes, limit, .. }) if limit == max && file_bytes > max), "{got:?}");
    let s = b.snapshot().expect("snap");
    assert_eq!(s.head().commit, Hash::ZERO, "nothing landed");
    assert!(s.local().replay_cursor.is_none() && s.local().limits.is_none());
    drop(s);
    // Without a leaf the backend takes the same batch: the refusal above is
    // the projection's.
    let (mut g, rev) = history(None);
    let mut b = MemBackend::new(cfg_max(max)).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &released(budget)).expect("load");
    assert!(file_bytes(&b) <= max);
}

// ---------------------------------------------------------------- the real log backend

/// Two commits: the first as [`history`] with a leaf of `first`, the second
/// a new note and a leaf of `second`.
fn history2(first: u64, second: u64) -> (Fake, String, String) {
    let (mut g, rev1) = history(Some(first));
    let tip = g.resolve_rev(&rev1).expect("rev");
    let hd = header("bob", &[("notes", "n2")], &[]);
    let e = vec![
        edit(header_file(&hd)),
        edit(at("notes", "_", &[
            record("notes", "n1", vec![("t", Value::Str("one".into()))]),
            record("notes", "n2", vec![("t", Value::Str("two".into()))]),
        ])),
        edit(at("_guard", "_", &[limits_rec(leaf(second))])),
    ];
    let c = g.child(Some(&tip), T0 + 10, &edits(&e));
    (g, rev1, hex(&c))
}

fn log_store(vfs: &MemVfs, name: &str, cfg: BackendConfig) -> LogBackend<MemVfs> {
    LogBackend::create(vfs.clone(), Path::new("/log"), name, cfg).expect("log")
}

fn cursor_of(b: &dyn Backend) -> Option<Vec<u8>> {
    b.snapshot().expect("snap").local().replay_cursor.clone()
}

/// On the log backend with an underestimating projection (test-only
/// injection): the in-lock check finds the commit above the last
/// projection, every staged column goes back to the batch's own row, the
/// batch still lands and the cursor moves; the same cursor under the
/// writer lock then applies the leaf.
#[cfg(feature = "fault-injection")]
#[test]
fn log_an_underestimated_projection_keeps_the_batch_four_columns_and_the_batch_lands() {
    let a = 1u64 << 33;
    let bb = (1u64 << 33) + (1 << 20);
    let (mut g, rev1, rev2) = history2(a, bb);
    let vfs = MemVfs::new();
    let mut b = log_store(&vfs, "under", cfg());
    replay::load_git(&mut b, &mut g, &rev1, &released(1 << 30)).expect("first batch");
    assert_eq!(local_limits(&b), Some(leaf(a)), "the first leaf applies");
    cretula::storage::log::set_projection_short(u64::MAX);
    let got = replay::load_git(&mut b, &mut g, &rev2, &released(1 << 30));
    cretula::storage::log::set_projection_short(0);
    got.expect("the batch lands");
    assert_eq!(local_limits(&b), Some(leaf(a)), "the batch's own four columns, not the new leaf");
    assert_eq!(cursor_of(&b), Some(g.resolve_rev(&rev2).expect("rev")), "the cursor moved");
    // The same cursor retries under the writer lock.
    replay::load_git(&mut b, &mut g, &rev2, &released(1 << 30)).expect("retry");
    assert_eq!(local_limits(&b), Some(leaf(bb)));
}

/// The same history without the injection applies the second leaf in the
/// batch (the projection is an upper bound): the test above is the
/// injection's.
#[test]
fn log_an_upper_bound_projection_applies_the_new_leaf_in_the_batch() {
    let a = 1u64 << 33;
    let bb = (1u64 << 33) + (1 << 20);
    let (mut g, rev1, rev2) = history2(a, bb);
    let vfs = MemVfs::new();
    let mut b = log_store(&vfs, "bound", cfg());
    replay::load_git(&mut b, &mut g, &rev1, &released(1 << 30)).expect("first batch");
    replay::load_git(&mut b, &mut g, &rev2, &released(1 << 30)).expect("second batch");
    assert_eq!(local_limits(&b), Some(leaf(bb)));
}

/// A real `Full` on the log backend: nothing of the batch is written,
/// the file keeps its committed length, and the store opens at its old
/// head.
#[test]
fn log_a_true_full_writes_nothing_of_the_batch() {
    let vfs = MemVfs::new();
    // The size of this history on a log store, without a leaf.
    let f = {
        let (mut g, rev) = history(None);
        let mut b = log_store(&vfs, "size", cfg());
        replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
        file_bytes(&b)
    };
    let max = f + 1_000;
    let mut b = log_store(&vfs, "full", cfg_max(max));
    let before = file_bytes(&b);
    let txn = b.snapshot().expect("snap").head().txn;
    let (mut g, rev) = history(Some(16_777_300));
    let got = replay::load_git(&mut b, &mut g, &rev, &released(f + 200));
    assert!(matches!(got, Err(Error::Full { .. })), "{got:?}");
    assert_eq!(file_bytes(&b), before, "the committed length did not move");
    let s = b.snapshot().expect("snap");
    assert_eq!((s.head().commit, s.head().txn), (Hash::ZERO, txn));
    assert!(s.local().replay_cursor.is_none() && s.local().limits.is_none());
    drop(s);
    drop(b);
    let again = LogBackend::open(vfs.clone(), Path::new("/log"), "full", cfg_max(max)).expect("reopen");
    assert_eq!(file_bytes(&again), before);
    assert_eq!(again.snapshot().expect("snap").head().commit, Hash::ZERO);
}

fn compact(b: &mut LogBackend<MemVfs>) {
    use cretula::storage::{self, RewritePlan, RewritePurpose, StoreIdentity};
    let plan = {
        let s = b.snapshot().expect("s");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local"),
            keep: storage::reachable(&*s, &replay::WALKER).expect("reach"),
        }
    };
    b.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("rewrite");
}

/// A store whose file a leaf does not fit until a compact: the compact
/// frees the room, then `retry_limits` under the writer lock applies the
/// leaf (only the local row: head and cursor stay), and so does a writable
/// open of a store in the same state.
#[test]
fn after_a_compact_the_writer_lock_retry_and_a_writable_open_apply_the_leaf() {
    let max = 24u64 << 20;
    let vfs = MemVfs::new();
    for (name, by_open) in [("retry", false), ("reopen", true)] {
        let mut b = log_store(&vfs, name, cfg());
        // 20 MiB nobody refers to: a compact drops it.
        {
            let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
            txn.put_object(ObjKind::BLOB, &vec![7u8; 20 << 20]).expect("put");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }
        let (mut g, rev) = history(Some(max));
        replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
        assert_eq!(local_limits(&b), None, "{name}: 20 MiB + 16 MiB is over 24 MiB");
        let st = replay::limits_status(&b).expect("status").expect("leaf");
        assert_eq!(st.warning.expect("warning").kind, WarningKind::DoesNotFit);
        let head = b.snapshot().expect("snap").head();
        let cursor = cursor_of(&b);
        compact(&mut b);
        assert!(file_bytes(&b) < 1 << 20, "{name}: the compact freed the blob");
        if by_open {
            drop(b);
            // An open under the plain configuration (every
            // read and every command that does not write) never retries.
            b = LogBackend::open(vfs.clone(), Path::new("/log"), name, cfg()).expect("reopen");
            assert_eq!(local_limits(&b), None, "{name}: a plain open writes nothing");
            drop(b);
            b = LogBackend::open(vfs.clone(), Path::new("/log"), name, writer_cfg()).expect("reopen");
        } else {
            let d = replay::retry_limits(&mut b).expect("retry").expect("a leaf");
            assert!(d.applied, "{d:?}");
        }
        assert_eq!(local_limits(&b), Some(leaf(max)), "{name}");
        assert_eq!(b.snapshot().expect("snap").head().commit, head.commit, "{name}: no head moves");
        assert_eq!(cursor_of(&b), cursor, "{name}: nor the cursor");
        assert!(replay::limits_status(&b).expect("status").expect("leaf").applied);
    }
}

/// A store without a local row compares with the
/// limits it is configured with, not the defaults.
#[test]
fn limits_status_without_a_local_row_reads_the_configured_limits() {
    let (mut g, rev) = history(Some(1 << 33));
    let configured = SpaceLimits {
        max_file_bytes: 1 << 34,
        warn_file_bytes: 0,
        reserve_percent: 10,
        emergency_bytes: 0,
    };
    let mut b = MemBackend::new(BackendConfig { limits: configured, ..cfg() }).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &Options::new(1)).expect("load");
    assert!(replay::limits_status(&b).expect("status").is_none(), "no leaf without a policy");
    assert_eq!(b.configured_limits(), configured);
    let (mut g, rev) = history(Some(configured.max_file_bytes));
    let mut b = MemBackend::new(BackendConfig { limits: configured, ..cfg() }).expect("mem");
    replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
    // The leaf equals the configured limits: applied though no row was
    // written, and no explicit row appears.
    assert_eq!(local_limits(&b), None);
    let st = replay::limits_status(&b).expect("status").expect("leaf");
    assert!(st.applied && st.warning.is_none(), "{st:?}");
}

/// The last step's projection is taken after the
/// grade and `main` are written, so a batch whose grade write is large
/// still applies a leaf that fits (an upper bound of the commit).
#[test]
fn the_last_projection_covers_the_grade_and_main_written_after_the_steps() {
    let vfs = MemVfs::new();
    let mut b = log_store(&vfs, "grade", cfg());
    let (mut g, rev) = history(Some(1 << 33));
    let r = replay::load_git(&mut b, &mut g, &rev, &released(1 << 30)).expect("load");
    assert_eq!(r.steps.len(), 1);
    assert_eq!(local_limits(&b), Some(leaf(1 << 33)), "the in-lock check keeps it");
}
