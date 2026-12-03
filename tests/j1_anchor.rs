// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Effective anchor chain of a store (trust chain persistence and genesis
//! binding). The candidate file, one step (extend,
//! refuse a shorter or forked chain, keep the chain and open 21, the gate
//! view before the step), the binding of a step's chain to its store and
//! its parent commit, the leaf in the store read with the store's own
//! genesis, the state of one commit, two stores in one process, reopen and
//! compaction, the cache key, and the file of a Git commit (exact path; a
//! directory there is a bad file). Every key here is made inside the test
//! from a fixed seed and is test only.

#![cfg(feature = "store")]

mod e4_common;

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use cretula::Hash;
use cretula::commit::{self, Commit};
use cretula::dump::BadReason;
use cretula::error::Error;
use cretula::evidence::{
    AnchorChain, AnchorStatement, ChainFault, NAMESPACE, PublicKey, Revocation, Revoked, Role, Sig,
    verify_anchor_chain,
};
use cretula::gitsrc::{Git, Oid};
use cretula::hashing::{self, StoreNodes, write_nodes};
use cretula::history;
use cretula::j1_anchor::{
    self, AnchorStep, BoundTxn, Broken, Candidate, CandidateFault, StepAnchor, TrustRoot, Verdict, parse_anchor_file,
    write_anchor_file,
};
use cretula::j1_state::{self, AnchorLeaf, J1State};
use cretula::prolly;
use cretula::replay::{self, LocalRoots};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::MemVfs;
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendTxn, Durability, LocalChange, ObjKind, RewritePlan, RewritePurpose, SpaceBudget, StoreIdentity,
    WriteClass, reachable,
};
use cretula::varint;
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const OWN_B: u8 = 0x66;
const MNT: u8 = 0x44;
const MNT2: u8 = 0x45;
const MNT3: u8 = 0x46;
const REL: u8 = 0x33;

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

fn aid(a: &AnchorStatement) -> Hash {
    a.id().expect("anchor id")
}

/// Genesis of an owner: owner, maintainer `MNT`, release `REL`.
fn a0(owner: u8) -> AnchorStatement {
    sign(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[owner]),
            maintainer_keys: keys(&[MNT]),
            release_keys: keys(&[REL]),
            automation_keys: vec![],
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        owner,
    )
}

/// The statement after `prev`, changed by `f`, signed by `owner`.
fn after(prev: &AnchorStatement, owner: u8, f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut a = prev.clone();
    a.seq = prev.seq + 1;
    a.prev = Some(aid(prev));
    f(&mut a);
    sign(a, owner)
}

/// `[a0, a1 (adds MNT2), a2 (retires MNT)]` of `OWN`.
fn chain3() -> Vec<AnchorStatement> {
    let s0 = a0(OWN);
    let s1 = after(&s0, OWN, |a| a.maintainer_keys = keys(&[MNT, MNT2]));
    let s2 = after(&s1, OWN, |a| {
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

/// `[a0, a1']`: a fork of [`chain3`] at seq 1 (adds `MNT3`).
fn fork() -> Vec<AnchorStatement> {
    let s0 = a0(OWN);
    let s1 = after(&s0, OWN, |a| a.maintainer_keys = keys(&[MNT, MNT3]));
    vec![s0, s1]
}

fn genesis() -> Hash {
    aid(&a0(OWN))
}

fn genesis_b() -> Hash {
    aid(&a0(OWN_B))
}

fn verified(s: &[AnchorStatement], g: &Hash) -> AnchorChain {
    verify_anchor_chain(s, g, None).expect("verifies")
}

fn cand(s: &[AnchorStatement]) -> Candidate {
    Candidate::Statements(s.iter().map(|x| x.encode().expect("encode")).collect())
}

fn leb(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode_u64(n as u64, &mut out);
    out
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 30)
}

fn cfg_of(uuid: u8, g: Hash) -> BackendConfig {
    history::engine_config([uuid; 16], g)
}

fn cfg(g: Hash) -> BackendConfig {
    cfg_of(0x3A, g)
}

fn bound(b: &mut dyn Backend) -> BoundTxn<'_> {
    j1_anchor::begin(b, WriteClass::Normal, budget()).expect("begin")
}

/// The root of a fresh store and its chain before the first step.
fn fresh_of(uuid: u8, g: Hash) -> (TrustRoot, StepAnchor) {
    let mut b = MemBackend::new(cfg_of(uuid, g)).expect("mem");
    let root = TrustRoot::of(&b);
    let before = bound(&mut b).before_step().expect("before");
    assert_eq!((before.commit(), before.chain()), (Hash::ZERO, None));
    (root, before)
}

static TIME: AtomicU32 = AtomicU32::new(1);

/// An engine commit on `parent` (none for [`Hash::ZERO`]) with an empty
/// database, stored in `t`.
fn put_commit(t: &mut dyn BackendTxn, parent: &Hash) -> Hash {
    t.put_object(ObjKind::NODE, &[0]).expect("empty node");
    let db_root = commit::write_db(t, &[]).expect("db");
    let c = Commit {
        parents: if *parent == Hash::ZERO { Vec::new() } else { vec![*parent] },
        db_root,
        level_roots: Vec::new(),
        time_ms: i64::from(TIME.fetch_add(1, Ordering::SeqCst)),
        session: Hash([0x5E; 32]),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    t.put_object(ObjKind::COMMIT, &c.encode().expect("commit")).expect("put commit")
}

/// Publishes in `b` the state of a new engine commit made by `st` (its
/// anchor leaf, the commit on the step's parent) and returns the chain
/// after it, as replay takes it: through the bound read of the published
/// state ([`BoundTxn::after_step`]), never from a caller's commit.
fn advance(b: &mut dyn Backend, st: &AnchorStep) -> StepAnchor {
    let mut bt = bound(b);
    let empty = bt.put_object(ObjKind::NODE, &[0]).expect("empty");
    let gate = bt.write_leaf(&empty, st).expect("leaf");
    let c = put_commit(&mut *bt, &st.parent());
    let sh = bt.put_object(ObjKind::PENDING, &state(c, gate).encode().expect("state")).expect("state");
    bt.set_local(LocalChange::SetPending(Some(sh))).expect("pending");
    let after = bt.after_step(st).expect("after the step");
    assert_eq!(after.commit(), c);
    let t = bt.into_inner();
    let head = t.head();
    t.commit(head, Durability::Full).expect("commit");
    after
}

/// A store, its root, and its chain after one replayed step whose file was
/// `s` (none for no file).
fn at_prev(g: Hash, s: Option<&[AnchorStatement]>) -> (MemBackend, TrustRoot, StepAnchor) {
    let mut b = MemBackend::new(cfg(g)).expect("mem");
    let root = TrustRoot::of(&b);
    let before = bound(&mut b).before_step().expect("before");
    let st = root.step(&before, &Hash::ZERO, &s.map_or(Candidate::Absent, cand)).expect("step");
    assert!(!st.trust_broken());
    let after = advance(&mut b, &st);
    (b, root, after)
}

/// The step after `before`, judged after the commit `before` is the chain
/// of.
fn step(root: &TrustRoot, before: &StepAnchor, c: &Candidate) -> AnchorStep {
    root.step(before, &before.commit(), c).expect("step")
}

// ---------------------------------------------------------------- the file

#[test]
fn the_anchor_file_round_trips_and_keeps_one_layout() {
    let c = chain3();
    let file = write_anchor_file(&c).expect("write");
    let text = String::from_utf8(file.clone()).expect("utf8");
    assert!(text.starts_with("cretula-text 1 table=anchor scope=_\n"), "{text}");
    assert!(text.contains("record 00000000000000000002\n"), "{text}");
    let back = parse_anchor_file(&file).expect("parse");
    assert_eq!(back, c.iter().map(|s| s.encode().expect("encode")).collect::<Vec<_>>());
    assert_eq!(Candidate::from_bytes(&file), cand(&c));
    assert_eq!(parse_anchor_file(&write_anchor_file(&[]).expect("empty")), Ok(Vec::new()));

    let layout = |t: &str| parse_anchor_file(t.as_bytes());
    let swap = |from: &str, to: &str| text.replacen(from, to, 1);
    assert_eq!(layout(&swap("table=anchor", "table=anchors")), Err(CandidateFault::Layout));
    assert_eq!(layout(&swap("scope=_", "scope=x")), Err(CandidateFault::Layout));
    assert_eq!(
        layout(&swap("record 00000000000000000002", "record 00000000000000000005")),
        Err(CandidateFault::Layout),
        "ids are the positions"
    );
    assert_eq!(layout(&swap("@ statement", "@ stmt").replacen("/ statement", "/ stmt", 1)), Err(CandidateFault::Layout));
    let nonce = text.find("\n~ 0000").expect("a nonce line") + 3;
    let mut bad = text.clone();
    bad.replace_range(nonce..=nonce, "1");
    assert_eq!(layout(&bad), Err(CandidateFault::Layout), "the nonce is zero");
    assert_eq!(layout(&format!("{text}\n")), Err(CandidateFault::Syntax), "trailing text");
    assert_eq!(layout(&text.replace('\n', "\r\n")), Err(CandidateFault::Syntax), "CRLF");
    assert_eq!(parse_anchor_file(&[0xFF, 0xFE]), Err(CandidateFault::Syntax));
}

// ---------------------------------------------------------------- one step

#[test]
fn an_empty_chain_takes_a_whole_verified_candidate() {
    let g = genesis();
    let c = chain3();
    let (mut b, root, none) = at_prev(g, None);
    let st = step(&root, &none, &cand(&c));
    assert_eq!(st.verdict(), &Verdict::Extended);
    assert!(!st.trust_broken() && st.changed());
    assert_eq!(st.effective().map(AnchorChain::head), Some((2, aid(&c[2]))));
    assert!(st.before().is_none());

    // Unchanged file: nothing moves, 21 closed.
    let after = advance(&mut b, &st);
    let again = step(&root, &after, &cand(&c));
    assert_eq!(again.verdict(), &Verdict::Unchanged);
    assert!(!again.changed() && !again.trust_broken());

    // No chain and no file: no trust, nothing broken.
    let st = step(&root, &none, &Candidate::Absent);
    assert_eq!(st.verdict(), &Verdict::NoTrust);
    assert!(st.effective().is_none() && st.gate_view().is_none() && !st.trust_broken());

    // A candidate from another genesis is broken; nothing is taken.
    let other = step(&root, &none, &cand(&[a0(OWN_B)]));
    match other.verdict() {
        Verdict::Broken(Broken::Chain(e)) => assert_eq!(e.fault, ChainFault::Genesis),
        v => panic!("{v:?}"),
    }
    assert!(other.effective().is_none() && other.gate_view().is_none() && other.trust_broken());
}

#[test]
fn a_shorter_chain_is_broken_and_the_effective_chain_stays() {
    let g = genesis();
    let c = chain3();
    let (_b, root, e) = at_prev(g, Some(&c));
    for n in 1..c.len() {
        let st = step(&root, &e, &cand(&c[..n]));
        assert_eq!(
            st.verdict(),
            &Verdict::Broken(Broken::Behind {
                effective: 3,
                candidate: n,
            }),
            "a chain cut to {n}"
        );
        assert!(st.trust_broken() && !st.changed());
        assert_eq!(st.effective(), e.chain(), "the revocation in statement 2 stays in force");
        assert!(st.effective().expect("e").latest().revocation(&epk(MNT)).is_some());
    }
    let full = verified(&c, &g);
    assert!(matches!(j1_anchor::extends(&full, &verified(&c[..2], &g)), Err(Broken::Behind { .. })));
}

#[test]
fn a_forked_chain_is_broken_and_the_effective_chain_stays() {
    let g = genesis();
    let c = chain3();
    let f = fork();
    // The effective chain ends at seq 1; the fork has another seq 1.
    let (_b, root, e) = at_prev(g, Some(&c[..2]));
    let st = step(&root, &e, &cand(&f));
    assert_eq!(st.verdict(), &Verdict::Broken(Broken::Fork { seq: 1 }));
    assert_eq!(st.effective(), e.chain());
    // A longer fork: the fork plus a statement after it.
    let mut longer = f.clone();
    longer.push(after(&f[1], OWN, |a| a.maintainer_keys = keys(&[MNT3])));
    let st = step(&root, &e, &cand(&longer));
    assert_eq!(st.verdict(), &Verdict::Broken(Broken::Fork { seq: 1 }));
    assert_eq!(st.effective(), e.chain());
    if let Verdict::Broken(b) = st.verdict() {
        assert_eq!(b.code(), "anchor-mismatch");
    }
}

#[test]
fn a_damaged_or_missing_file_keeps_the_chain_until_it_is_repaired() {
    let g = genesis();
    let c = chain3();
    let (_b, root, e) = at_prev(g, Some(&c[..2]));
    // The new tail signed by a key that is not an owner.
    let mut damaged = c.clone();
    damaged[2] = sign(damaged[2].clone(), MNT);
    let st = step(&root, &e, &cand(&damaged));
    match st.verdict() {
        Verdict::Broken(Broken::Chain(err)) => assert_eq!((err.index, err.fault), (2, ChainFault::Signers)),
        v => panic!("{v:?}"),
    }
    assert_eq!(st.effective(), e.chain());
    // A non-canonical statement.
    let mut bytes: Vec<Vec<u8>> = c.iter().map(|s| s.encode().expect("encode")).collect();
    bytes[1].push(0);
    let st = step(&root, &e, &Candidate::Statements(bytes));
    assert!(matches!(st.verdict(), Verdict::Broken(Broken::Chain(err)) if err.fault == ChainFault::Malformed));
    assert_eq!(st.effective(), e.chain());
    // A bad file, a directory at the path, a missing file.
    let st = step(&root, &e, &Candidate::Bad(CandidateFault::Syntax));
    assert_eq!(st.verdict(), &Verdict::Broken(Broken::File(CandidateFault::Syntax)));
    let st = step(&root, &e, &Candidate::Bad(CandidateFault::Blob(BadReason::NotBlob)));
    assert!(st.trust_broken());
    let st = step(&root, &e, &Candidate::Absent);
    assert_eq!(st.verdict(), &Verdict::Broken(Broken::Absent));
    assert_eq!(st.effective(), e.chain());
    // Repaired: the whole chain verifies and extends; 21 closes.
    let st = step(&root, &e, &cand(&c));
    assert_eq!(st.verdict(), &Verdict::Extended);
    assert!(!st.trust_broken());
    assert_eq!(st.effective().map(AnchorChain::len), Some(3));
}

#[test]
fn a_key_added_in_a_step_does_not_count_in_that_step() {
    let g = genesis();
    let c = chain3();
    let mnt2 = epk(MNT2);
    // Effective [a0]; the step's file adds MNT2.
    let (mut b, root, e) = at_prev(g, Some(&c[..1]));
    let st = step(&root, &e, &cand(&c[..2]));
    assert_eq!(st.verdict(), &Verdict::Extended);
    let view = st.gate_view().expect("gate view");
    assert_eq!(view.seq(), 0);
    assert!(!view.may_sign(Role::Maintainer, &mnt2), "the step's own key judges nothing in the step");
    assert!(!view.knows(&mnt2.bytes()));
    assert!(st.effective().expect("after").latest().may_sign(Role::Maintainer, &mnt2));
    // The next step is judged with it.
    let a1 = advance(&mut b, &st);
    let next = step(&root, &a1, &cand(&c[..2]));
    assert!(next.gate_view().expect("view").may_sign(Role::Maintainer, &mnt2));
    // A revocation in a step applies from the next step on.
    let a2 = advance(&mut b, &next);
    let st = step(&root, &a2, &cand(&c));
    assert!(st.gate_view().expect("view").may_sign(Role::Maintainer, &epk(MNT)));
    assert!(st.effective().expect("after").latest().revocation(&epk(MNT)).is_some());

    // Empty chain: the gate is statement 0 alone; the rest of the file does
    // not count in the step.
    let (_b, root, none) = at_prev(g, None);
    let st = step(&root, &none, &cand(&c));
    let view = st.gate_view().expect("genesis view");
    assert_eq!((view.seq(), view.anchor_id()), (0, g));
    assert!(!view.knows(&mnt2.bytes()));
    // A broken tail does not take the genesis view away.
    let mut damaged = c.clone();
    damaged[1] = sign(damaged[1].clone(), MNT);
    let st = step(&root, &none, &cand(&damaged));
    assert!(st.trust_broken());
    assert_eq!(st.gate_view().map(|v| v.seq()), Some(0));
    assert!(st.effective().is_none());
}

// ---------------------------------------------------------------- binding

#[test]
fn a_chain_of_another_store_is_refused() {
    let c = chain3();
    let (_a, ra, ea) = at_prev(genesis(), Some(&c));
    let (_b, rb, eb) = at_prev(genesis_b(), None);
    assert_ne!(ra, rb);
    // Store B's step refuses store A's chain, and the other way round.
    let r = rb.step(&ea, &ea.commit(), &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
    let r = ra.step(&eb, &eb.commit(), &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
    // The same genesis in another store is still another store.
    let (rc, _) = fresh_of(0x3B, genesis());
    assert_eq!(rc.genesis(), ra.genesis());
    let r = rc.step(&ea, &ea.commit(), &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
    // A step of store A is not written into store B's tree, nor taken back
    // from B's published state.
    let sa = step(&ra, &ea, &cand(&c));
    let mut b = MemBackend::new(cfg(genesis_b())).expect("mem");
    let mut bt = bound(&mut b);
    let empty = bt.put_object(ObjKind::NODE, &[0]).expect("empty");
    let r = bt.write_leaf(&empty, &sa);
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
    let r = bt.after_step(&sa);
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
    let r = bt.after_untouched(&ea);
    assert!(r.as_ref().is_err_and(j1_anchor::is_foreign), "{r:?}");
}

#[test]
fn a_chain_of_an_earlier_step_is_refused() {
    let c = chain3();
    let mnt = epk(MNT);
    let mut b = MemBackend::new(cfg(genesis())).expect("mem");
    let root = TrustRoot::of(&b);
    let e0 = bound(&mut b).before_step().expect("before");
    let s1 = root.step(&e0, &Hash::ZERO, &cand(&c[..1])).expect("step 1");
    let after1 = advance(&mut b, &s1);
    let s2 = step(&root, &after1, &cand(&c[..2]));
    let after2 = advance(&mut b, &s2);
    let s3 = step(&root, &after2, &cand(&c));
    // The published state is step 3's now: step 2 is not taken back from it.
    let after3 = advance(&mut b, &s3);
    let r = bound(&mut b).after_step(&s2);
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    let r = bound(&mut b).after_untouched(&after2);
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    let (c2, c3) = (after2.commit(), after3.commit());
    // MNT counted after step 2 and is revoked after step 3.
    assert!(after2.chain().expect("chain").latest().may_sign(Role::Maintainer, &mnt));
    assert!(!after3.chain().expect("chain").latest().may_sign(Role::Maintainer, &mnt));
    // Step 4 follows step 3: the chain after step 2 is refused, so MNT
    // cannot enter step 4's gate view.
    let r = root.step(&after2, &c3, &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    let r = root.step(&after3, &c2, &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    let r = root.step(&e0, &c3, &cand(&c));
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "the empty chain before step 1 is not step 4's");
    let s4 = root.step(&after3, &c3, &cand(&c)).expect("step 4");
    let view = s4.gate_view().expect("view");
    assert!(!view.may_sign(Role::Maintainer, &mnt));
    assert!(view.revocation(&mnt).is_some());
}

// ---------------------------------------------------------------- the store

fn state(commit: Hash, gate: Hash) -> J1State {
    let empty = prolly::empty_root();
    J1State {
        id_len: 20,
        cursor: vec![0xC1; 20],
        commit,
        rule_version: j1_state::RULE_VERSION,
        config: Hash([0xC3; 32]),
        files: empty,
        paths: empty,
        open: empty,
        closed: empty,
        purged: empty,
        gate,
    }
}

fn commit_pending(bt: BoundTxn<'_>, p: Hash) {
    let mut t = bt.into_inner();
    t.set_local(LocalChange::SetPending(Some(p))).expect("set");
    let head = t.head();
    t.commit(head, Durability::Full).expect("commit");
}

/// A store whose one replayed step (at the never-committed head) left the
/// file `s` (none for no file).
fn store_with(g: Hash, s: Option<&[AnchorStatement]>) -> MemBackend {
    let mut b = MemBackend::new(cfg(g)).expect("mem");
    let mut bt = bound(&mut b);
    let root = *bt.root();
    let before = bt.before_step().expect("before");
    let empty = bt.put_object(ObjKind::NODE, &[0]).expect("empty");
    let st = root.step(&before, &Hash::ZERO, &s.map_or(Candidate::Absent, cand)).expect("step");
    let gate = bt.write_leaf(&empty, &st).expect("leaf");
    let sh = bt.put_object(ObjKind::PENDING, &state(Hash::ZERO, gate).encode().expect("state")).expect("state");
    commit_pending(bt, sh);
    b
}

fn gate_of(b: &dyn Backend) -> Hash {
    let s = b.snapshot().expect("snapshot");
    j1_state::read_state(&*s).expect("state").expect("a state").gate
}

#[test]
fn the_leaf_holds_the_canonical_statements() {
    let g = genesis();
    let c = chain3();
    let e = verified(&c, &g);
    let b = store_with(g, Some(&c));
    let s = b.snapshot().expect("snapshot");
    let gate = gate_of(&b);
    let mut want = vec![0x04, 0x01];
    want.extend(aid(&c[2]).0);
    want.extend(leb(3));
    for x in &c {
        let enc = x.encode().expect("encode");
        want.extend(leb(enc.len()));
        want.extend(enc);
    }
    let leaf = prolly::get(&StoreNodes(&*s), &gate, &[0x01]).expect("get").expect("leaf");
    let blob = s.object(&leaf).expect("read").expect("blob");
    assert_eq!(blob.kind, ObjKind::BLOB);
    assert_eq!(blob.bytes.as_ref(), want.as_slice());
    let read = j1_anchor::read_at_head(&b).expect("store");
    assert_eq!(read.chain(), Some(&e));
    assert_eq!(read.commit(), Hash::ZERO);
    let input = read.anchor_input().expect("input").expect("some");
    assert_eq!(input.genesis, g);
    assert_eq!(input.statements, c.iter().map(|x| x.encode().expect("encode")).collect::<Vec<_>>());
    // No leaf, no chain.
    let none = store_with(g, None);
    assert_eq!(j1_anchor::read_at_head(&none).expect("store").chain(), None);
    let never = MemBackend::new(cfg(g)).expect("mem");
    assert_eq!(j1_anchor::read_at_head(&never).expect("store").chain(), None);
}

/// A store whose gate leaf value is `blob`.
fn store_with_blob(g: Hash, blob: &[u8]) -> MemBackend {
    let mut b = MemBackend::new(cfg(g)).expect("mem");
    let mut bt = bound(&mut b);
    bt.put_object(ObjKind::NODE, &[0]).expect("empty node");
    let v = bt.put_object(ObjKind::BLOB, blob).expect("blob");
    let up = prolly::build(&[(vec![0x01], v)]).expect("tree");
    write_nodes(&mut *bt, &up.nodes).expect("nodes");
    let sh = bt.put_object(ObjKind::PENDING, &state(Hash::ZERO, up.root).encode().expect("state")).expect("state");
    commit_pending(bt, sh);
    b
}

#[test]
fn a_leaf_that_is_not_the_canonical_blob_is_refused() {
    let g = genesis();
    let c = chain3();
    let enc: Vec<Vec<u8>> = c.iter().map(|s| s.encode().expect("encode")).collect();
    let good = AnchorLeaf::new(c.clone()).expect("leaf").encode();
    assert!(j1_anchor::read_at_head(&store_with_blob(g, &good)).expect("good").chain().is_some());

    let corrupt = |blob: &[u8], what: &str| {
        let r = j1_anchor::read_at_head(&store_with_blob(g, blob));
        assert!(matches!(r, Err(Error::Corrupt { .. })), "{what}: {r:?}");
    };
    // The bare concatenation of the statements.
    corrupt(&enc.concat(), "bare concatenation");
    // The concatenation behind the header, without lengths.
    let mut no_len = vec![0x04, 0x01];
    no_len.extend(aid(&c[2]).0);
    no_len.extend(leb(3));
    no_len.extend(enc.concat());
    corrupt(&no_len, "no lengths");
    let mut trailing = good.clone();
    trailing.push(0);
    corrupt(&trailing, "trailing byte");
    let mut tail = good.clone();
    tail[2] ^= 1;
    corrupt(&tail, "wrong tail");
    let mut tag = good.clone();
    tag[0] = 0x05;
    corrupt(&tag, "wrong tag");
    let mut n0 = vec![0x04, 0x01];
    n0.extend([0u8; 32]);
    n0.push(0);
    corrupt(&n0, "empty chain leaf");
    // Statements out of seq order.
    let mut swapped = vec![0x04, 0x01];
    swapped.extend(aid(&c[2]).0);
    swapped.extend(leb(2));
    for e in [&enc[1], &enc[0]] {
        swapped.extend(leb(e.len()));
        swapped.extend(e);
    }
    corrupt(&swapped, "out of order");
}

#[test]
fn two_stores_with_different_genesis_anchors_do_not_mix() {
    let (ga, gb) = (genesis(), genesis_b());
    assert_ne!(ga, gb);
    let ca = chain3();
    let s0 = a0(OWN_B);
    let cb = vec![s0.clone(), after(&s0, OWN_B, |a| a.maintainer_keys = keys(&[MNT, MNT3]))];
    // Both live in one process; reads alternate.
    let a = store_with(ga, Some(&ca));
    let b = store_with(gb, Some(&cb));
    for _ in 0..2 {
        assert_eq!(j1_anchor::read_at_head(&a).expect("a").chain(), Some(&verified(&ca, &ga)));
        assert_eq!(j1_anchor::read_at_head(&b).expect("b").chain(), Some(&verified(&cb, &gb)));
    }
    assert_eq!(j1_anchor::read_at_head(&a).expect("a").root(), &TrustRoot::of(&a));
    // A store whose header names B's genesis, holding A's chain: refused.
    let mixed = store_with_blob(gb, &AnchorLeaf::new(ca.clone()).expect("leaf").encode());
    let r = j1_anchor::read_at_head(&mixed);
    assert!(matches!(r, Err(Error::Tampered { .. })), "{r:?}");
    // A step of store B never takes store A's file.
    let rb = TrustRoot::of(&b);
    let before = j1_anchor::read_at_head(&b).expect("b");
    let st = rb.step(&before, &Hash::ZERO, &cand(&ca)).expect("step");
    assert!(st.trust_broken());
    assert_eq!(st.effective(), before.chain());
    // The cache keys differ by store.
    let ka = j1_anchor::read_at_head(&a).expect("a").key();
    assert_ne!(ka, before.key());
    assert_ne!(ka.genesis(), before.key().genesis());
}

/// An engine commit with an empty database at `time` on `parent`.
fn commit_of(parent: Option<Hash>, time: i64) -> Commit {
    Commit {
        parents: parent.into_iter().collect(),
        db_root: hashing::db_root(&[]).expect("db root"),
        level_roots: Vec::new(),
        time_ms: time,
        session: Hash([0x5E; 32]),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    }
}

/// Engine commits of the two states: stored, so a walk finds them.
fn c1() -> Hash {
    commit_of(None, 1).hash().expect("c1")
}

fn c2() -> Hash {
    commit_of(Some(c1()), 2).hash().expect("c2")
}

/// Two replayed steps in one transaction: the state of [`c1`] (chain
/// `[a0]`) behind a checkpoint, the state of [`c2`] (`[a0, a1]`) current.
/// Step 2 takes the chain after step 1 back from step 1's published state.
fn two_states(b: &mut dyn Backend) -> (AnchorChain, AnchorChain) {
    let c = chain3();
    let mut bt = bound(b);
    let root = *bt.root();
    let empty = bt.put_object(ObjKind::NODE, &[0]).expect("empty");
    assert_eq!(commit::write_db(&mut *bt, &[]).expect("db"), hashing::db_root(&[]).expect("db root"));
    assert_eq!(bt.put_object(ObjKind::COMMIT, &commit_of(None, 1).encode().expect("c1")).expect("c1"), c1());
    assert_eq!(bt.put_object(ObjKind::COMMIT, &commit_of(Some(c1()), 2).encode().expect("c2")).expect("c2"), c2());
    let before = bt.before_step().expect("before");
    let s1 = root.step(&before, &Hash::ZERO, &cand(&c[..1])).expect("step 1");
    let g1 = bt.write_leaf(&empty, &s1).expect("leaf 1");
    let st1 = bt.put_object(ObjKind::PENDING, &state(c1(), g1).encode().expect("state")).expect("state 1");
    bt.set_local(LocalChange::SetPending(Some(st1))).expect("pending 1");
    let after1 = bt.after_step(&s1).expect("after step 1");
    assert_eq!(after1.commit(), c1());
    let s2 = root.step(&after1, &c1(), &cand(&c[..2])).expect("step 2");
    let g2 = bt.write_leaf(&g1, &s2).expect("leaf 2");
    let st2 = bt.put_object(ObjKind::PENDING, &state(c2(), g2).encode().expect("state")).expect("state 2");
    let entry = bt.put_object(ObjKind::PENDING, &replay::encode_checkpoint(&st1, &c1())).expect("entry");
    let up = prolly::build(&[(c1().0.to_vec(), entry)]).expect("tree");
    write_nodes(&mut *bt, &up.nodes).expect("nodes");
    let roots = LocalRoots {
        checkpoints: up.root,
        ..LocalRoots::empty()
    };
    let p = bt.put_object(ObjKind::PENDING, &replay::encode_pointer(Some(&st2), &roots)).expect("pointer");
    commit_pending(bt, p);
    (s1.effective().cloned().expect("e1"), s2.effective().cloned().expect("e2"))
}

#[test]
fn a_commit_reads_its_own_state_never_a_later_or_earlier_one() {
    let mut b = MemBackend::new(cfg(genesis())).expect("mem");
    let (e1, e2) = two_states(&mut b);
    let a1 = j1_anchor::read_at_commit(&b, &c1()).expect("c1");
    assert_eq!((a1.commit(), a1.chain()), (c1(), Some(&e1)));
    let a2 = j1_anchor::read_at_commit(&b, &c2()).expect("c2");
    assert_eq!((a2.commit(), a2.chain()), (c2(), Some(&e2)));
    assert!(matches!(j1_anchor::read_at_commit(&b, &Hash([0xE3; 32])), Err(Error::NotFound)));
    // The head is not at the state's commit: the head read is refused, not
    // answered with another step's chain.
    let r = j1_anchor::read_at_head(&b);
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    // Inside a transaction, the chain before the next step is the one after
    // c2, and only a step whose parent is c2 takes it.
    let bt = bound(&mut b);
    let root = *bt.root();
    let before = bt.before_step().expect("before");
    assert_eq!(before, a2);
    assert_eq!(bt.at_commit(&c1()).expect("c1"), a1);
    assert!(bt.at_head().is_err_and(|e| j1_anchor::is_stale(&e)));
    let r = root.step(&a1, &c2(), &cand(&chain3()));
    assert!(r.as_ref().is_err_and(j1_anchor::is_stale), "{r:?}");
    assert!(root.step(&before, &c2(), &cand(&chain3())).is_ok());
}

#[test]
fn the_head_read_answers_when_the_state_is_at_the_head() {
    let g = genesis();
    let c = chain3();
    let b = store_with(g, Some(&c[..2]));
    let s = b.snapshot().expect("snapshot");
    assert_eq!(s.head().commit, Hash::ZERO);
    assert_eq!(j1_anchor::read_at_head(&b).expect("head").chain(), Some(&verified(&c[..2], &g)));
}

#[test]
fn the_cache_key_changes_with_the_effective_chain() {
    let g = genesis();
    let c = chain3();
    let (mut b, root, e1) = at_prev(g, Some(&c[..2]));
    let st = step(&root, &e1, &cand(&c));
    assert!(st.changed());
    let before = e1.key();
    let after = advance(&mut b, &st).key();
    assert_ne!(before, after, "a trust update is a cache miss");
    assert_eq!(after.head(), Some((2, aid(&c[2]))));
    // A cache filled before the update does not answer after it.
    let mut cache: HashMap<j1_anchor::AnchorKey, &str> = HashMap::new();
    cache.insert(before, "graded under [a0, a1]");
    assert!(!cache.contains_key(&after));
    // Broken: the chain and the key stay.
    let broken = step(&root, &e1, &cand(&c[..1]));
    assert_eq!(advance(&mut b, &broken).key(), before);
    let (_, _, none) = at_prev(g, None);
    assert_eq!((none.key().genesis(), none.key().head()), (g, None));
    assert_ne!(none.key(), before);
}

fn compact(b: &mut dyn Backend) {
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &j1_state::WALKER).expect("reachable"),
        }
    };
    let mut m = b.maintain().expect("maintain");
    m.rewrite(&plan, &j1_state::WALKER).expect("rewrite");
}

#[test]
fn the_chain_survives_reopen_and_compaction() {
    let g = genesis();
    let vfs = MemVfs::new();
    let (e1, e2) = {
        let mut b = LogBackend::create(vfs.clone(), Path::new("/s"), "store", cfg(g)).expect("create");
        two_states(&mut b)
    };
    let mut b = LogBackend::open(vfs.clone(), Path::new("/s"), "store", cfg(g)).expect("open");
    assert_eq!(j1_anchor::read_at_commit(&b, &c1()).expect("c1").chain(), Some(&e1));
    assert_eq!(j1_anchor::read_at_commit(&b, &c2()).expect("c2").chain(), Some(&e2));
    compact(&mut b);
    drop(b);
    let b = LogBackend::open(vfs, Path::new("/s"), "store", cfg(g)).expect("reopen");
    assert_eq!(j1_anchor::read_at_commit(&b, &c1()).expect("c1").chain(), Some(&e1));
    assert_eq!(j1_anchor::read_at_commit(&b, &c2()).expect("c2").chain(), Some(&e2));
}

// ---------------------------------------------------------------- Git

fn require_git() -> bool {
    if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
        eprintln!("skipped: CRETULA_SKIP_GIT_TESTS=1");
        return false;
    }
    let out = Command::new("git").arg("--version").output();
    assert!(
        out.is_ok_and(|o| o.status.success()),
        "these tests need git on the search path; set CRETULA_SKIP_GIT_TESTS=1 to skip them"
    );
    true
}

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Repo {
    dir: PathBuf,
    n: u32,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Repo {
    fn new() -> Repo {
        let dir = std::env::temp_dir().join(format!("j1-anchor-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        let r = Repo { dir, n: 0 };
        r.git(&["init", "-q", "-b", "main"], None, &[]);
        r
    }

    fn git(&self, args: &[&str], input: Option<&[u8]>, env: &[(&str, &Path)]) -> String {
        let mut c = Command::new("git");
        c.arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000")
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().expect("spawn git");
        if let Some(bytes) = input {
            child.stdin.take().expect("stdin").write_all(bytes).expect("stdin");
        }
        let out = child.wait_with_output().expect("git");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
    }

    /// A commit of `(path, mode, bytes)` files on `parent`.
    fn commit(&mut self, files: &[(&str, u32, Vec<u8>)], parent: Option<&str>) -> String {
        self.n += 1;
        let index = self.dir.join(format!(".git/j1-index-{}", self.n));
        let env = [("GIT_INDEX_FILE", index.as_path())];
        for (path, mode, bytes) in files {
            let blob = self.git(&["hash-object", "-w", "--stdin"], Some(bytes), &[]);
            self.git(&["update-index", "--add", "--cacheinfo", &format!("{mode:o},{blob},{path}")], None, &env);
        }
        let tree = self.git(&["write-tree"], None, &env);
        let _ = fs::remove_file(&index);
        let msg = format!("c{}", self.n);
        let mut args = vec!["commit-tree", tree.as_str(), "-m", msg.as_str()];
        if let Some(p) = parent {
            args.push("-p");
            args.push(p);
        }
        self.git(&args, None, &[])
    }
}

const REG: u32 = 0o100_644;
const DIR_BAD: Candidate = Candidate::Bad(CandidateFault::Blob(BadReason::NotBlob));

fn oid(h: &str) -> Oid {
    Oid::from_hex(h).expect("oid")
}

fn at(git: &mut Git, h: &str) -> Candidate {
    j1_anchor::candidate_at(git, &oid(h)).expect("read")
}

/// The candidate of the step of `h`, from its own changes.
fn of_step(git: &mut Git, h: &str) -> Option<Candidate> {
    let raw = git.read_commit(&oid(h)).expect("commit");
    let changes = git.changes(&raw).expect("changes");
    j1_anchor::candidate_of_changes(git, &oid(h), &changes).expect("read")
}

/// Replays `commits` from a fresh store and lists which steps leave 21
/// open; returns the last effective chain's length.
fn replay_steps(git: &mut Git, commits: &[&String]) -> (Vec<bool>, Option<usize>) {
    let mut b = MemBackend::new(cfg(genesis())).expect("mem");
    let root = TrustRoot::of(&b);
    let mut before = bound(&mut b).before_step().expect("before");
    let mut broken = Vec::new();
    for h in commits {
        let st = step(&root, &before, &at(git, h));
        broken.push(st.trust_broken());
        before = advance(&mut b, &st);
    }
    (broken, before.chain().map(AnchorChain::len))
}

#[test]
fn the_candidate_of_a_commit_comes_from_its_tree() {
    if !require_git() {
        return;
    }
    let c = chain3();
    let f2 = write_anchor_file(&c[..2]).expect("f2");
    let f3 = write_anchor_file(&c).expect("f3");
    let db = |s: &str| ("db/note.vtx", REG, s.as_bytes().to_vec());
    let anchor = |b: &[u8]| ("trust/anchor.vtx", REG, b.to_vec());
    let under = |name: &'static str| (name, REG, b"x".to_vec());
    let mut r = Repo::new();
    let c0 = r.commit(&[db("zero")], None);
    let c1 = r.commit(&[db("zero"), anchor(&f2)], Some(&c0));
    let c2 = r.commit(&[db("two"), anchor(&f2)], Some(&c1));
    let c3 = r.commit(&[db("two"), anchor(&f3)], Some(&c2));
    let c4 = r.commit(&[db("two")], Some(&c3));
    let c5 = r.commit(&[db("two"), ("trust/anchor.vtx", 0o120_000, b"elsewhere".to_vec())], Some(&c4));
    let c6 = r.commit(&[db("two"), anchor(b"not a dump")], Some(&c5));
    // File to directory, a second entry under it, one taken away again.
    let c7 = r.commit(&[db("two"), under("trust/anchor.vtx/x")], Some(&c6));
    let c8 = r.commit(&[db("two"), under("trust/anchor.vtx/x"), under("trust/anchor.vtx/y")], Some(&c7));
    let c9 = r.commit(&[db("two"), under("trust/anchor.vtx/y")], Some(&c8));
    // Directory back to the file, then `trust` itself a file.
    let c10 = r.commit(&[db("two"), anchor(&f3)], Some(&c9));
    let c11 = r.commit(&[db("two"), ("trust", REG, b"a file".to_vec())], Some(&c10));
    let mut git = Git::open(&r.dir).expect("open");
    let want = [
        (&c0, Candidate::Absent),
        (&c1, cand(&c[..2])),
        (&c2, cand(&c[..2])),
        (&c3, cand(&c)),
        (&c4, Candidate::Absent),
        (&c5, Candidate::Bad(CandidateFault::Blob(BadReason::Mode))),
        (&c6, Candidate::Bad(CandidateFault::Syntax)),
        (&c7, DIR_BAD),
        (&c8, DIR_BAD),
        (&c9, DIR_BAD),
        (&c10, cand(&c)),
        // `trust` itself a file: the anchor's directory is not a tree.
        (&c11, Candidate::Bad(CandidateFault::Blob(BadReason::Mode))),
    ];
    for (i, (h, w)) in want.iter().enumerate() {
        assert_eq!(&at(&mut git, h), w, "commit {i}");
        // The step's own changes give the same file; a step that does not
        // touch the path gives none.
        match of_step(&mut git, h) {
            Some(x) => assert_eq!(&x, w, "step {i}"),
            None => assert!(i == 0 || i == 2, "step {i} touches the path"),
        }
    }
    let all = [&c0, &c1, &c2, &c3, &c4, &c5, &c6, &c7, &c8, &c9, &c10, &c11];
    let (broken, len) = replay_steps(&mut git, &all);
    assert_eq!(broken, [false, false, false, false, true, true, true, true, true, true, false, true]);
    assert_eq!(len, Some(3), "deleting or damaging the file never moves the chain back");
}

#[test]
fn a_directory_first_seen_at_the_anchor_path_opens_trust_broken() {
    if !require_git() {
        return;
    }
    let mut r = Repo::new();
    let c0 = r.commit(&[("db/note.vtx", REG, b"zero".to_vec())], None);
    let c1 = r.commit(&[("db/note.vtx", REG, b"zero".to_vec()), ("trust/anchor.vtx/any-name", REG, b"x".to_vec())], Some(&c0));
    let mut git = Git::open(&r.dir).expect("open");
    assert_eq!(at(&mut git, &c0), Candidate::Absent);
    assert_eq!(at(&mut git, &c1), DIR_BAD);
    assert_eq!(of_step(&mut git, &c1), Some(DIR_BAD));
    let (broken, len) = replay_steps(&mut git, &[&c0, &c1]);
    assert_eq!(broken, [false, true], "no chain yet and no file is no trust; a directory is a bad file");
    assert_eq!(len, None);
}
