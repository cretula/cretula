// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Six-root replay state (`0x04`) in every production path, the
//! effective anchor chain judged per step from Git, `TrustBroken` (21) in
//! the replay ledger, and grading from the graded snapshot's own chain.
//!
//! - Anchor chain transitions: G → A → short → fork → bad tail → deleted →
//!   repaired → broken again → repaired again: one 21 id per fault, the chain
//!   never moves back, a revocation stays.
//! - Legacy format refusal: a legacy five-root state, bare, behind a
//!   pointer, or behind a checkpoint, is refused by every read and by
//!   `load_git` with "rebuild it from Git"; the old store keeps its holds
//!   and objects, and `rebuild --from-git` produces the six-root state.
//! - Batch equivalence: one batch, one commit per load with reopen, a lost
//!   `.vidx`, and a named fixture checkpoint (no ticket) give the same
//!   `replay_id`s, six roots, ledger, and grade stamp.
//! - The walk from the pending set alone reaches the `gate` root, the
//!   anchor blob, an effective control version, and a checkpoint's commit,
//!   and a compaction keeps them.
//! - Grading reads the chain of the graded head: a checkpoint's for its
//!   commit, `main`'s under a local commit, none for a replayed commit with
//!   no state kept.
//!
//! Every key here is made from a fixed test seed and is test only.

#![cfg(feature = "store")]

mod e4_common;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit;
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Revocation, Revoked, Role, Sig};
use cretula::grade::{self, Stamp, Status};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::j1_anchor;
use cretula::j1_pending;
use cretula::j1_state::{self, AnchorLeaf, GateKey, J1State};
use cretula::prolly;
use cretula::rebuild::{self, RebuildOptions, RebuildOutcome};
use cretula::record::{Field, Record};
use cretula::refs;
use cretula::replay::{self, Options, PendingKind};
use cretula::rules::{Level, Policy};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    self, Backend, ReadStore, BackendConfig, BackendRead, Durability, Head, LocalChange, ObjKind, ObjectWalker, RewritePlan,
    RewritePurpose, SpaceBudget, StoreIdentity, WriteClass,
};
use cretula::varint;
use e4_common::{public_key, seed, sshsig_sign};
use replay_common::{ANCHOR_PATH, Fake, T0, anchor_file, at, edit, edits, header, header_file, hex};

// Test-only seeds.
const OWN: u8 = 0x22;
const MNT: u8 = 0x44;
const MNT2: u8 = 0x45;
const MNT3: u8 = 0x46;
const REL: u8 = 0x33;
const ADA: u8 = 0x51;

const NAME: &str = "store";

// ---------------------------------------------------------------- the chain

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign(mut a: AnchorStatement, signer: u8) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg))];
    a
}

fn a0() -> AnchorStatement {
    sign(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[OWN]),
            maintainer_keys: keys(&[MNT]),
            release_keys: keys(&[REL]),
            automation_keys: vec![],
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        OWN,
    )
}

fn after(prev: &AnchorStatement, f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut a = prev.clone();
    a.seq = prev.seq + 1;
    a.prev = Some(prev.id().expect("id"));
    f(&mut a);
    sign(a, OWN)
}

/// `[a0, a1 (adds MNT2), a2 (retires MNT)]`.
fn chain3() -> Vec<AnchorStatement> {
    let s0 = a0();
    let s1 = after(&s0, |a| a.maintainer_keys = keys(&[MNT, MNT2]));
    let s2 = after(&s1, |a| {
        a.maintainer_keys = keys(&[MNT2]);
        a.revoked.push(Revoked {
            key: epk(MNT),
            role: Role::Maintainer,
            kind: Revocation::Retired,
            cut: None,
        });
    });
    vec![s0, s1, s2]
}

fn genesis() -> Hash {
    a0().id().expect("genesis")
}

fn ce(s: &[AnchorStatement]) -> Vec<Vec<u8>> {
    s.iter().map(|x| x.encode().expect("encode")).collect()
}

fn anchor_edit(s: &[AnchorStatement]) -> (String, Option<Vec<u8>>) {
    edit(anchor_file(&ce(s)))
}

// ---------------------------------------------------------------- the store

fn cfg() -> BackendConfig {
    replay::engine_config([0x71; 16], genesis())
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn dir() -> &'static Path {
    Path::new("/state")
}

fn log_create(vfs: &MemVfs) -> LogBackend<MemVfs> {
    LogBackend::create(vfs.clone(), dir(), NAME, cfg()).expect("create")
}

fn log_open(vfs: &MemVfs) -> LogBackend<MemVfs> {
    LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open")
}

/// Stub step policy that approves every control row, so no `GuardUnconfirmed`
/// blocks a publish here.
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

fn opts() -> Options<'static> {
    Options {
        step: Some(cretula::replay::StepRule::custom(&RELEASE_ALL)),
        policy: Hash([0x5c; 32]),
        ..Options::new(1)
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
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}/{v:?}").as_bytes())[..16]);
                Field {
                    name: n.to_owned(),
                    nonce,
                    value: v,
                }
            })
            .collect(),
    }
}

fn policy_rec() -> Record {
    let p = Policy::build(
        vec![Level {
            id: 0,
            name: "D0".into(),
            require: None,
        }],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy");
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

fn actor_rec() -> Record {
    record(
        "_actors",
        "ada",
        vec![("family", Value::Str("ed".into())), ("keys", Value::List(vec![Value::Bytes(epk(ADA).bytes())]))],
    )
}

/// Anchor transition history, oldest first: `(name, Git commit)`.
struct AnchorHistory {
    g: Fake,
    chain: Vec<(&'static str, Vec<u8>)>,
}

impl AnchorHistory {
    fn at(&self, name: &str) -> &[u8] {
        &self.chain.iter().find(|(n, _)| *n == name).expect("step").1
    }

    fn rev(&self, name: &str) -> String {
        hex(self.at(name))
    }

    fn load(&mut self, b: &mut dyn Backend, name: &str) -> cretula::Result<replay::LoadReport> {
        let rev = self.rev(name);
        replay::load_git(b, &mut self.g, &rev, &opts())
    }

    fn tip(&self) -> String {
        hex(&self.chain.last().expect("tip").1)
    }
}

fn anchor_history() -> AnchorHistory {
    let c = chain3();
    let mut fork = vec![c[0].clone()];
    fork.push(after(&c[0], |a| a.maintainer_keys = keys(&[MNT, MNT3])));
    let mut bad_tail = c.clone();
    bad_tail[2] = sign(bad_tail[2].clone(), MNT);
    let mut g = Fake::new(20);
    let hd = header("ada", &[("_actors", "ada"), ("_policy", "main"), ("notes", "n1")], &[]);
    let note = record("notes", "n1", vec![("text", Value::Str("one".into()))]);
    let first = vec![
        edit(header_file(&hd)),
        edit(at("_actors", "_", &[actor_rec()])),
        edit(at("_policy", "_", &[policy_rec()])),
        edit(at("notes", "_", &[note])),
        anchor_edit(&c[..1]),
    ];
    let mut chain = Vec::new();
    let mut tip = g.child(None, T0, &edits(&first));
    chain.push(("G", tip.clone()));
    type Edit = (String, Option<Vec<u8>>);
    let steps: Vec<(&'static str, Edit)> = vec![
        ("A", anchor_edit(&c[..2])),
        ("short", anchor_edit(&c[..1])),
        ("fork", anchor_edit(&fork)),
        ("bad-tail", anchor_edit(&bad_tail)),
        ("deleted", (ANCHOR_PATH.to_owned(), None)),
        ("repaired", anchor_edit(&c)),
        ("broken-again", anchor_edit(&c[..2])),
        ("repaired-again", anchor_edit(&c)),
    ];
    for (i, (name, e)) in steps.into_iter().enumerate() {
        tip = g.child(Some(&tip), T0 + 10 * (i as i64 + 1), &edits(&[e]));
        chain.push((name, tip.clone()));
    }
    AnchorHistory { g, chain }
}

/// Open and closed `TrustBroken` entries: `(id, first_ms, detail)` and
/// `(id, closed_ms)`.
type Trust = (Vec<(Hash, i64, String)>, Vec<(Hash, i64)>);

fn trust_of(r: &dyn BackendRead) -> Trust {
    let open = replay::open_pending(r)
        .expect("open")
        .into_iter()
        .filter(|p| p.kind == PendingKind::TrustBroken)
        .map(|p| (p.id(), p.first_ms, String::from_utf8_lossy(&p.detail[0]).into_owned()))
        .collect();
    let closed = replay::closed_pending(r)
        .expect("closed")
        .into_iter()
        .filter(|(p, _)| p.kind == PendingKind::TrustBroken)
        .map(|(p, t)| (p.id(), t))
        .collect();
    (open, closed)
}

fn chain_len(b: &dyn Backend) -> Option<usize> {
    j1_anchor::read_at_head(b).expect("chain").chain().map(|c| c.len())
}

// ---------------------------------------------------------------- anchor chain transitions

#[test]
fn one_trust_broken_id_per_fault_and_the_chain_never_moves_back() {
    let mut h = anchor_history();
    let mut b = mem();
    let mut times = BTreeMap::new();
    let mut seen: Vec<(&str, Option<usize>, Trust)> = Vec::new();
    for (name, c) in h.chain.clone() {
        let rep = replay::load_git(&mut b, &mut h.g, &hex(&c), &opts()).expect(name);
        times.insert(name, rep.steps[0].time_ms);
        seen.push((name, chain_len(&b), trust_of(&*b.snapshot().expect("s"))));
    }
    let lens: Vec<Option<usize>> = seen.iter().map(|(_, l, _)| *l).collect();
    assert_eq!(lens, [Some(1), Some(2), Some(2), Some(2), Some(2), Some(2), Some(3), Some(3), Some(3)]);
    let id_at = |name: &str| j1_pending::pending_id(j1_pending::TRUST_BROKEN, times[name], times[name], &[j1_pending::ANCHOR_PART.to_vec()]);
    let (x, y) = (id_at("short"), id_at("broken-again"));
    assert_ne!(x, y, "a fault after a repair is a new id");
    let open_ids: Vec<Vec<Hash>> = seen.iter().map(|(_, _, (o, _))| o.iter().map(|e| e.0).collect()).collect();
    assert_eq!(
        open_ids,
        [vec![], vec![], vec![x], vec![x], vec![x], vec![x], vec![], vec![y], vec![]],
        "the same fault keeps its id through fork, bad tail, and deletion"
    );
    let codes: Vec<String> = seen.iter().filter_map(|(_, _, (o, _))| o.first().map(|e| e.2.clone())).collect();
    assert_eq!(codes[0], "anchor-behind");
    assert_eq!(codes[1], "anchor-mismatch");
    assert_eq!(codes[3], "anchor-absent");
    assert_eq!(codes[4], "anchor-behind");
    let mut closed = seen.last().expect("last").2.1.clone();
    closed.sort();
    let mut want = vec![(x, times["repaired"]), (y, times["repaired-again"])];
    want.sort();
    assert_eq!(closed, want, "each fault closed at its repair; the old id stays closed");
    // The revocation in statement 2 stays through the shorter file.
    let mut b2 = mem();
    h.load(&mut b2, "broken-again").expect("to broken-again");
    let e = j1_anchor::read_at_head(&b2).expect("chain");
    assert!(e.chain().expect("chain").latest().revocation(&epk(MNT)).is_some(), "a bad file never brings a revoked key back");
    // The anchor file never enters the data: no table, no `files` entry.
    let s = b2.snapshot().expect("s");
    let st = replay::state(&*s).expect("state").expect("replayed");
    assert!(prolly::get(&StoreNodes(&*s), &st.files, ANCHOR_PATH.as_bytes()).expect("files").is_none());
    assert!(replay_common::db_of(&*s).keys().all(|(t, _)| t != "anchor"));
    // 21 blocks the publish gate; the clean store at A does not.
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { .. })));
    let mut clean = mem();
    h.load(&mut clean, "A").expect("to A");
    replay::check_publish(&*clean.snapshot().expect("s")).expect("a clean store at A publishes");
}

#[test]
fn a_source_failure_mid_history_stops_the_batch() {
    let mut h = anchor_history();
    let mut b = mem();
    h.load(&mut b, "A").expect("to A");
    let before = b.snapshot().expect("s").local_hash().expect("local");
    h.g.fail_at = Some(h.at("short").to_vec());
    assert!(h.load(&mut b, "repaired-again").is_err());
    assert_eq!(b.snapshot().expect("s").local_hash().expect("local"), before, "nothing landed");
}

// ---------------------------------------------------------------- batch equivalence

/// Everything the four ways must agree on.
#[derive(Debug, PartialEq, Eq)]
struct Look {
    state: J1State,
    open: Vec<Hash>,
    closed: Vec<(Hash, i64)>,
    stamp: Option<Stamp>,
    chain: Option<usize>,
}

fn look(b: &dyn Backend) -> Look {
    let s = b.snapshot().expect("s");
    let mut open: Vec<Hash> = replay::open_pending(&*s).expect("open").iter().map(replay::Pending::id).collect();
    open.sort();
    let mut closed: Vec<(Hash, i64)> = replay::closed_pending(&*s).expect("closed").into_iter().map(|(p, t)| (p.id(), t)).collect();
    closed.sort();
    Look {
        state: replay::state(&*s).expect("state").expect("replayed"),
        open,
        closed,
        stamp: grade::read_stamp(&*s).expect("stamp"),
        chain: chain_len(b),
    }
}

fn ids(rep: &replay::LoadReport) -> Vec<Hash> {
    rep.steps.iter().map(|s| s.replay_id).collect()
}

#[test]
fn four_ways_give_the_same_six_roots_ledger_and_grade() {
    let mut h = anchor_history();
    let tip = h.tip();
    // A: one batch.
    let mut a = mem();
    let a_ids = ids(&replay::load_git(&mut a, &mut h.g, &tip, &opts()).expect("A"));
    let want = look(&a);
    assert_eq!(want.state.roots().len(), 6);
    assert_ne!(want.state.gate, prolly::empty_root(), "the anchor leaf is in the state");
    assert_eq!(want.stamp.as_ref().map(|s| s.status), Some(Status::Ready));
    assert_eq!(want.chain, Some(3));
    assert_eq!(want.closed.len(), 2);
    // B: one commit per load, reopening the log store each time.
    let vfs = MemVfs::new();
    drop(log_create(&vfs));
    let mut b_ids = Vec::new();
    for (_, c) in h.chain.clone() {
        let mut b = log_open(&vfs);
        b_ids.extend(ids(&replay::load_git(&mut b, &mut h.g, &hex(&c), &opts()).expect("B")));
    }
    assert_eq!(b_ids, a_ids, "B: every prefix has the same replay_id");
    assert_eq!(look(&log_open(&vfs)), want, "B");
    // C: half, delete the derived index, reopen, the rest.
    let vfs = MemVfs::new();
    let mut c = log_create(&vfs);
    let mid = h.chain.len() / 2;
    let mut c_ids = ids(&replay::load_git(&mut c, &mut h.g, &hex(&h.chain[mid].1), &opts()).expect("C half"));
    drop(c);
    vfs.remove(&dir().join(format!("{NAME}.vidx"))).expect("rm vidx");
    let mut c = log_open(&vfs);
    c_ids.extend(ids(&replay::load_git(&mut c, &mut h.g, &tip, &opts()).expect("C rest")));
    assert_eq!(c_ids, a_ids, "C");
    assert_eq!(look(&c), want, "C");
    drop(c);
    // D: a named fixture checkpoint (no ticket) while 21 is open, then
    // resumed into an isolated store with the trusted replay_id.
    let mut d = mem();
    let k = h.chain.iter().position(|(n, _)| *n == "fork").expect("fork");
    replay::load_git(&mut d, &mut h.g, &hex(&h.chain[k].1), &opts()).expect("to fork");
    let cp = rebuild::record_checkpoint(&mut d).expect("fixture checkpoint");
    assert_eq!(cp.replay_id, a_ids[k]);
    replay::load_git(&mut d, &mut h.g, &tip, &opts()).expect("D rest");
    let mut e = mem();
    let resumed = {
        let s = d.snapshot().expect("s");
        rebuild::resume_from_checkpoint(&mut e, &*s, &cp.commit, Some(&cp.replay_id), &mut h.g, &tip, &opts()).expect("resume")
    };
    assert_eq!(ids(&resumed)[..], a_ids[k + 1..], "D");
    assert_eq!(look(&e), want, "D");
    assert_eq!(look(&d), want, "the source store");
}

/// The same history on the formal path (guard step rule, no release-all):
/// one batch, one commit per load on a reopened log store (its writable
/// open runs the limits retry), and half then the rest give the same
/// `replay_id` at every step and the same six roots, ledger, and grade.
#[test]
fn formal_step_rule_one_batch_or_one_per_commit_gives_the_same_state() {
    let e8 = Options::e8(1);
    let mut h = anchor_history();
    let tip = h.tip();
    let mut a = mem();
    let a_ids = ids(&replay::load_git(&mut a, &mut h.g, &tip, &e8).expect("A"));
    let want = look(&a);
    assert_eq!(want.state.config, e8.config_digest());
    assert_ne!(want.state.config, opts().config_digest(), "a configuration of its own");
    let vfs = MemVfs::new();
    drop(log_create(&vfs));
    let mut b_ids = Vec::new();
    for (_, c) in h.chain.clone() {
        let mut b = log_open(&vfs);
        b_ids.extend(ids(&replay::load_git(&mut b, &mut h.g, &hex(&c), &e8).expect("B")));
    }
    assert_eq!(b_ids, a_ids, "B: every prefix has the same replay_id");
    assert_eq!(look(&log_open(&vfs)), want, "B");
    let mut c = mem();
    let mid = h.chain.len() / 2;
    let mut c_ids = ids(&replay::load_git(&mut c, &mut h.g, &hex(&h.chain[mid].1), &e8).expect("C half"));
    c_ids.extend(ids(&replay::load_git(&mut c, &mut h.g, &tip, &e8).expect("C rest")));
    assert_eq!(c_ids, a_ids, "C");
    assert_eq!(look(&c), want, "C");
}

// ---------------------------------------------------------------- legacy five-root state

/// The bytes of `st` encoded in the legacy five-root format (`0x01`).
fn legacy_bytes(st: &J1State) -> Vec<u8> {
    let mut out = vec![j1_state::LEGACY_STATE_FORMAT, st.id_len];
    out.extend_from_slice(&st.cursor);
    out.extend_from_slice(&st.commit.0);
    varint::encode_u64(st.rule_version, &mut out);
    for h in [st.config, st.files, st.paths, st.open, st.closed, st.purged] {
        out.extend_from_slice(&h.0);
    }
    out
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 30)
}

#[derive(Clone, Copy, Debug)]
enum Old {
    Bare,
    Pointer,
}

/// A store replayed to A whose pending set leads to the same state encoded
/// in the legacy five-root format.
fn old_store(b: &mut dyn Backend, h: &mut AnchorHistory, how: Old) -> J1State {
    h.load(b, "G").expect("to G");
    if matches!(how, Old::Pointer) {
        rebuild::record_checkpoint(b).expect("checkpoint");
    }
    h.load(b, "A").expect("to A");
    let st = replay::state(&*b.snapshot().expect("s")).expect("state").expect("replayed");
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("txn");
    let old = txn.put_object(ObjKind::PENDING, &legacy_bytes(&st)).expect("old state");
    let p = match how {
        Old::Bare => Some(old),
        Old::Pointer => {
            let (_, l) = rebuild::local_roots(&*txn).expect("roots");
            replay::pending_object(&mut *txn, Some(old), &l).expect("pointer")
        }
    };
    txn.set_local(LocalChange::SetPending(p)).expect("set");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
    st
}

fn rebuild_needed<T: std::fmt::Debug>(r: cretula::Result<T>, what: &str) {
    assert!(r.as_ref().is_err_and(j1_state::is_rebuild_from_git), "{what}: {r:?}");
}

#[test]
fn a_legacy_five_root_state_is_refused_by_every_read_and_rebuilt_from_git() {
    for how in [Old::Bare, Old::Pointer] {
        let mut h = anchor_history();
        let vfs = MemVfs::new();
        let mut b = log_create(&vfs);
        let st = old_store(&mut b, &mut h, how);
        {
            let s = b.snapshot().expect("s");
            rebuild_needed(replay::state(&*s), &format!("{how:?} state"));
            rebuild_needed(replay::open_pending(&*s), &format!("{how:?} open"));
            rebuild_needed(replay::closed_pending(&*s), &format!("{how:?} closed"));
            rebuild_needed(replay::check_publish(&*s), &format!("{how:?} publish gate"));
            rebuild_needed(j1_state::read_state(&*s), &format!("{how:?} state read"));
            // Maintenance still works on the old store: holds, the walk.
            replay::held_versions(&*s).expect("holds of the old store");
            let reach = storage::reachable(&*s, &replay::WALKER).expect("walk");
            for root in [st.files, st.paths, st.open, st.closed, st.purged] {
                assert!(reach.contains(&root), "{how:?}: the old roots stay walked");
            }
        }
        rebuild_needed(j1_anchor::read_at_head(&b), &format!("{how:?} anchor read"));
        rebuild_needed(rebuild::publish_tag(&mut b, "tag/old", None), &format!("{how:?} tag"));
        rebuild_needed(h.load(&mut b, "repaired-again"), &format!("{how:?} load_git"));
        drop(b);
        // Rebuilt from Git: the six-root state of a fresh replay.
        let ro = RebuildOptions::new(opts());
        let rev = h.rev("A");
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut h.g, &rev, &ro).expect("rebuild");
        assert!(matches!(out, RebuildOutcome::Published(_)), "{how:?}: rebuilt and published");
        let b = log_open(&vfs);
        let mut fresh = mem();
        h.load(&mut fresh, "A").expect("fresh");
        assert_eq!(look(&b).state, look(&fresh).state, "{how:?}");
        assert_eq!(chain_len(&b), Some(2));
    }
}

#[test]
fn a_checkpoint_of_a_legacy_five_root_state_is_refused() {
    let mut h = anchor_history();
    let mut b = mem();
    h.load(&mut b, "G").expect("to G");
    let g_state = replay::state(&*b.snapshot().expect("s")).expect("state").expect("replayed");
    h.load(&mut b, "A").expect("to A");
    {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("txn");
        let old = txn.put_object(ObjKind::PENDING, &legacy_bytes(&g_state)).expect("old");
        let (sh, mut l) = rebuild::local_roots(&*txn).expect("roots");
        let entry = txn.put_object(ObjKind::PENDING, &replay::encode_checkpoint(&old, &g_state.commit)).expect("entry");
        txn.put_object(ObjKind::NODE, &[0]).expect("empty");
        let mut e = BTreeMap::new();
        e.insert(g_state.commit.0.to_vec(), Some(entry));
        let up = prolly::apply(&StoreNodes(&*txn), &l.checkpoints, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        l.checkpoints = up.root;
        let p = replay::pending_object(&mut *txn, sh, &l).expect("pointer");
        txn.set_local(LocalChange::SetPending(p)).expect("set");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let tip = h.tip();
    let s = b.snapshot().expect("s");
    rebuild_needed(rebuild::checkpoints(&*s), "checkpoints");
    rebuild_needed(j1_anchor::read_at_commit(&b, &g_state.commit), "anchor of the old checkpoint");
    let mut e = mem();
    rebuild_needed(
        rebuild::resume_from_checkpoint(&mut e, &*s, &g_state.commit, None, &mut h.g, &tip, &opts()),
        "resume from it",
    );
    // The current state is still the six-root one.
    assert_eq!(replay::state(&*s).expect("state").expect("replayed").commit, s.head().commit);
}

#[test]
fn a_checkpoint_seeds_only_a_store_of_the_same_genesis() {
    let mut h = anchor_history();
    let mut b = mem();
    h.load(&mut b, "A").expect("to A");
    let cp = rebuild::record_checkpoint(&mut b).expect("checkpoint");
    let s = b.snapshot().expect("s");
    let mut same = mem();
    rebuild::seed_from_checkpoint(&mut same, &*s, &cp.commit, None).expect("same genesis seeds");
    let mut other = MemBackend::new(replay::engine_config([0x71; 16], Hash([0x5a; 32]))).expect("other");
    let r = rebuild::seed_from_checkpoint(&mut other, &*s, &cp.commit, None);
    assert!(
        matches!(r, Err(cretula::Error::Tampered { .. } | cretula::Error::Corrupt { .. })),
        "another store's anchor chain is refused: {r:?}"
    );
    assert_eq!(other.snapshot().expect("o").head().commit, Hash::ZERO, "nothing was written");
}

// ---------------------------------------------------------------- the walk

/// Every object reachable from `roots` through the replay walker only.
fn closure(r: &dyn BackendRead, roots: &[Hash]) -> BTreeSet<Hash> {
    let mut seen = BTreeSet::new();
    let mut stack = roots.to_vec();
    while let Some(h) = stack.pop() {
        if !seen.insert(h) {
            continue;
        }
        let o = r.object(&h).expect("read").expect("an object of the closure");
        stack.extend(replay::WALKER.children(o.kind, o.repr, &o.bytes).expect("children"));
    }
    seen
}

fn compact(b: &mut LogBackend<MemVfs>) {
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

#[test]
fn the_walk_from_the_pending_set_reaches_gate_leaves_and_checkpoint_commits() {
    let mut h = anchor_history();
    let vfs = MemVfs::new();
    let mut b = log_create(&vfs);
    h.load(&mut b, "G").expect("to G");
    let cp = rebuild::record_checkpoint(&mut b).expect("checkpoint");
    h.load(&mut b, "A").expect("to A");
    // An effective control version held only by the gate (the raw tree has
    // another one or none).
    let control = record("_guard", "limits", vec![("reserve_percent", Value::Int(10))]);
    let (state, anchor_blob, control_h) = {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("txn");
        let mut st = replay::state(&*txn).expect("state").expect("replayed");
        let leaf = AnchorLeaf::new(chain3()[..2].to_vec()).expect("leaf");
        let blob = txn.put_object(ObjKind::BLOB, &leaf.encode()).expect("blob");
        let ch = txn.put_object(ObjKind::RECORD, &control.encode().expect("record")).expect("control");
        let up = j1_state::build_gate(&[
            (GateKey::Anchor, blob),
            (
                GateKey::Control {
                    table: "_guard".into(),
                    id: "limits".into(),
                },
                ch,
            ),
        ])
        .expect("gate");
        txn.put_object(ObjKind::NODE, &[0]).expect("empty");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        st.gate = up.root;
        let sh = txn.put_object(ObjKind::PENDING, &st.encode().expect("state")).expect("state");
        replay::set_state_keeping_roots(&mut *txn, sh).expect("pending");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
        (st, blob, ch)
    };
    let check = |b: &LogBackend<MemVfs>, when: &str| {
        let s = b.snapshot().expect("s");
        let pending = s.local().pending.expect("pending");
        let reach = closure(&*s, &[pending]);
        for (h, what) in [
            (state.gate, "gate root"),
            (anchor_blob, "anchor blob"),
            (control_h, "effective control version"),
            (cp.commit, "checkpoint commit"),
            (cp.state, "checkpoint state"),
        ] {
            assert!(reach.contains(&h), "{when}: the {what} is reached from the pending set alone");
        }
        assert!(j1_state::gate_objects(&*s, &state.gate).expect("gate objects").contains(&control_h), "{when}");
    };
    check(&b, "before");
    compact(&mut b);
    drop(b);
    let b = log_open(&vfs);
    check(&b, "after compaction");
    assert_eq!(chain_len(&b), Some(2), "the anchor reads back after compaction");
    assert_eq!(j1_anchor::read_at_commit(&b, &cp.commit).expect("checkpoint chain").chain().map(|c| c.len()), Some(1));
}

// ---------------------------------------------------------------- grading reads the graded head's chain

fn head_of(r: &dyn BackendRead, c: &Hash) -> Head {
    let cm = commit::read_commit(r, c).expect("commit");
    Head {
        txn: 0,
        commit: *c,
        db_root: cm.db_root,
        time_ms: cm.time_ms,
    }
}

fn stamp_of(b: &dyn Backend) -> Stamp {
    grade::read_stamp(&*b.snapshot().expect("s")).expect("stamp").expect("a stamp")
}

fn set_aside_to(b: &mut dyn Backend, c: &Hash) {
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("txn");
    let to = head_of(&*txn, c);
    refs::set_aside(&mut *txn, to, T0 * 1000 + 999_999).expect("set aside");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

fn stored_is_full(b: &dyn Backend, what: &str) {
    let s = b.snapshot().expect("s");
    assert_eq!(grade::stored_entries(&*s).expect("stored"), grade::grade_head(&*s).expect("full").entries(), "{what}");
}

#[test]
fn grading_reads_the_chain_of_the_graded_head_only() {
    let mut h = anchor_history();
    // The stamps of G and of A, each graded right after its replay.
    let mut at_g = mem();
    h.load(&mut at_g, "G").expect("to G");
    let g_stamp = stamp_of(&at_g);
    let mut b = mem();
    h.load(&mut b, "G").expect("to G");
    let g_commit = rebuild::record_checkpoint(&mut b).expect("checkpoint").commit;
    h.load(&mut b, "A").expect("to A");
    let a_stamp = stamp_of(&b);
    assert_eq!((g_stamp.status, a_stamp.status), (Status::Ready, Status::Ready));
    assert_ne!(g_stamp.view_id, a_stamp.view_id, "G and A are graded under their own chains");
    // The head back at G: its checkpoint's chain, not main's.
    set_aside_to(&mut b, &g_commit);
    assert_eq!(stamp_of(&b).view_id, g_stamp.view_id, "a checkpointed head grades under its own chain");
    stored_is_full(&b, "back at G");
    // The same without a checkpoint of G: no verifiable state, no trust.
    let mut c = mem();
    h.load(&mut c, "A").expect("to A");
    let g_in_c = replay::state(&*c.snapshot().expect("s")).expect("state").expect("replayed");
    let g_commit_c = commit::read_commit(&*c.snapshot().expect("s"), &g_in_c.commit).expect("A").parents[0];
    set_aside_to(&mut c, &g_commit_c);
    assert_eq!(stamp_of(&c).status, Status::TrustUnavailable, "never main's chain for an older replayed commit");
    stored_is_full(&c, "G without a checkpoint");
    // A local commit on main inherits main's chain.
    let mut d = mem();
    h.load(&mut d, "A").expect("to A");
    {
        let mut txn = d.begin(WriteClass::Normal, budget()).expect("txn");
        let base = txn.head();
        let db = commit::read_db(&*txn, &base.db_root).expect("db");
        let tables: Vec<(&str, Hash)> = db.tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(&mut *txn, &tables).expect("db root");
        // The parent's session: its header is in `_sessions` already.
        let session = commit::read_commit(&*txn, &base.commit).expect("parent").session;
        let cm = commit::Commit {
            parents: vec![base.commit],
            db_root,
            level_roots: Vec::new(),
            time_ms: base.time_ms + 1,
            session,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        cretula::history::write_step(&mut *txn, &cm).expect("local step");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    assert_eq!(stamp_of(&d).view_id, a_stamp.view_id, "a local commit grades under main's chain");
    stored_is_full(&d, "local commit");
    // Two stores in one process with different chains do not mix.
    for _ in 0..2 {
        assert_eq!(stamp_of(&at_g).view_id, g_stamp.view_id);
        assert_eq!(stamp_of(&d).view_id, a_stamp.view_id);
    }
}
