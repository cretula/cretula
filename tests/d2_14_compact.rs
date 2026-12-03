// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Compact planning and the failure harness: the
//! frozen plan bytes, what the plan hash binds, the three loss counts over
//! every named root and how a plan computes them, the refusal of any
//! pruning, the tag 1 authorization of a plan, the `.rewrite-pending`
//! rules (a compact never adopts one), and what each apply step reports
//! on failure. Every key here is made inside the test from a fixed seed
//! and is test only.

#![cfg(feature = "store")]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::compact::{
    Closure, CompactPlan, DOMAIN_KEEP, DOMAIN_PLAN, Fault, Gate, OldFile, PendingAction, PendingKind, PendingState,
    Progress, Step, check_first_version, failure, keep_root, kept, lost_counts, pending_action, pending_state,
};
use cretula::evidence::{AnchorStatement, AnchorView, DOMAIN_CLAIM_SIG, NAMESPACE, PublicKey, Sig, verify_anchor_chain};
use cretula::rebuild_authorization::{
    AuthRole, Authorization, Counts, Expected, Operation, Preimage, Reject, key_fingerprint, verify,
};
use cretula::storage::{Head, StoreIdentity};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;

/// An hour from now: inside the 7-day lifetime cap.
fn far() -> i64 {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis();
    i64::try_from(ms).expect("ms") + 3_600_000
}

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn anchor() -> AnchorView {
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![epk(REL)],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("anchor message");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    verify_anchor_chain(std::slice::from_ref(&a), &a.id().expect("id"), None).expect("chain").latest()
}

fn closure(refs: &[(&str, u8)], commits: &[u8], versions: &[u8]) -> Closure {
    Closure {
        refs: refs.iter().map(|(n, t)| ((*n).to_owned(), h(*t))).collect(),
        commits: commits.iter().map(|c| h(*c)).collect(),
        versions: versions.iter().map(|v| h(*v)).collect(),
    }
}

fn base() -> StoreIdentity {
    StoreIdentity {
        store_uuid: [0xAA; 16],
        generation: 3,
        txn: 7,
    }
}

fn head() -> Head {
    Head {
        txn: 7,
        commit: h(1),
        db_root: h(2),
        time_ms: 1000,
    }
}

/// `main` at commit 4 holding version 5; nothing outside `{4, 5}`.
fn current() -> Closure {
    closure(&[("main", 4)], &[4], &[5])
}

fn keep() -> BTreeSet<Hash> {
    [h(5), h(4)].into_iter().collect()
}

fn plan() -> CompactPlan {
    CompactPlan::new(base(), head(), h(3), &current(), keep())
}

fn signed(signer: u8, role: AuthRole, operation: Operation, p: &CompactPlan, expires_ms: i64) -> Vec<u8> {
    let pre = Preimage {
        operation,
        store_uuid: p.base().store_uuid,
        plan_hash: p.hash().expect("plan hash"),
        counts: p.counts(),
        role,
        key_fingerprint: key_fingerprint(&epk(signer)),
        expires_ms,
    };
    let msg = pre.encode().expect("preimage");
    let sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg));
    Authorization::new(&msg, &sig.blob()).expect("authorization").encode()
}

#[test]
fn plan_v1_bytes_are_frozen() {
    // Independent values: python3 hashlib over the bytes spelled out here.
    const KEEP_ROOT: &str = "181df4951e41df32883f88bd75d78e2af95092a7bf0d090dba6ce4938579e928";
    const PLAN_HASH: &str = "4e1ea217548517a218214b157d37c69dd478449c5b5fa9e89b4e862ddb1cb284";
    assert_eq!(DOMAIN_KEEP, b"cretula/v1/compact-keep\0");
    assert_eq!(DOMAIN_PLAN, b"cretula/v1/compact-plan\0");
    let p = plan();
    assert_eq!(p.counts(), Counts::ZERO);
    assert_eq!((p.base(), p.head(), p.local_hash(), p.keep()), (base(), head(), h(3), &keep()));
    assert_eq!(keep_root(p.keep()).0.to_vec(), unhex(KEEP_ROOT));
    let mut want = b"cretula/v1/compact-plan\0".to_vec();
    want.extend(unhex("070e 0302 0508 6e6f2d7072756e65 0610"));
    want.extend([0xAA; 16]);
    want.extend(unhex("0306 030e 030e 0620"));
    want.extend([1; 32]);
    want.extend(unhex("0620"));
    want.extend([2; 32]);
    want.extend(unhex("03d00f 0620"));
    want.extend([3; 32]);
    want.extend(unhex("0620"));
    want.extend(unhex(KEEP_ROOT));
    want.extend(unhex("0300 0300 0300"));
    assert_eq!(p.preimage().expect("preimage"), want);
    assert_eq!(p.hash().expect("hash").0.to_vec(), unhex(PLAN_HASH));
    let e = p.expected().expect("expected");
    assert_eq!(e.operation(), Operation::Compact);
    assert_eq!(e.required_role(), AuthRole::Maintainer);
}

#[test]
fn plan_hash_binds_every_field() {
    let mut variants: Vec<(&str, CompactPlan)> = Vec::new();
    let mk = |b: StoreIdentity, hd: Head, l: Hash, c: Closure, k: BTreeSet<Hash>| CompactPlan::new(b, hd, l, &c, k);
    variants.push(("store_uuid", mk(StoreIdentity { store_uuid: [0xAB; 16], ..base() }, head(), h(3), current(), keep())));
    variants.push(("generation", mk(StoreIdentity { generation: 4, ..base() }, head(), h(3), current(), keep())));
    variants.push(("txn", mk(StoreIdentity { txn: 8, ..base() }, head(), h(3), current(), keep())));
    variants.push(("head.txn", mk(base(), Head { txn: 8, ..head() }, h(3), current(), keep())));
    variants.push(("head.commit", mk(base(), Head { commit: h(9), ..head() }, h(3), current(), keep())));
    variants.push(("head.db_root", mk(base(), Head { db_root: h(9), ..head() }, h(3), current(), keep())));
    variants.push(("head.time_ms", mk(base(), Head { time_ms: 1001, ..head() }, h(3), current(), keep())));
    // main does not move, but a new proposal reference or candidate
    // changes the local state.
    variants.push(("local_hash", mk(base(), head(), h(9), current(), keep())));
    let mut k = keep();
    k.insert(h(6));
    variants.push(("keep +1", mk(base(), head(), h(3), current(), k)));
    let mut k = keep();
    k.remove(&h(5));
    variants.push(("keep -1 (loses version 5)", mk(base(), head(), h(3), current(), k)));
    let mut c = current();
    c.refs.insert("tag/x".into(), h(9));
    variants.push(("refs", mk(base(), head(), h(3), c, keep())));
    let mut c = current();
    c.commits.insert(h(8));
    variants.push(("commits", mk(base(), head(), h(3), c, keep())));
    let mut c = current();
    c.versions.insert(h(7));
    variants.push(("versions", mk(base(), head(), h(3), c, keep())));
    let mut seen = BTreeMap::new();
    seen.insert(plan().hash().expect("hash"), "base");
    for (what, p) in &variants {
        if let Some(other) = seen.insert(p.hash().expect("hash"), *what) {
            panic!("{what} hashes like {other}");
        }
    }
    let same = CompactPlan::new(base(), head(), h(3), &current(), [h(4), h(5)].into_iter().collect());
    assert_eq!(same.hash().expect("hash"), plan().hash().expect("hash"));
    assert_ne!(keep_root(&BTreeSet::new()), keep_root(&[Hash::ZERO].into_iter().collect()));
    let big = mk(StoreIdentity { generation: u64::MAX, ..base() }, head(), h(3), current(), keep());
    assert!(big.hash().is_err(), "a generation past i64 must not wrap");
}

#[test]
fn lost_counts_walk_every_named_root() {
    let refs = [("main", 0x11), ("tag/v1", 0x12), ("proposal/a", 0x13), ("local-archive/x", 0x14)];
    let old = closure(&refs, &[0x11, 0x12, 0x13, 0x14], &[0x21, 0x22, 0x23, 0x24, 0x25]);
    assert_eq!(lost_counts(&old, &old.clone()), Counts::ZERO);
    let no_proposal = closure(
        &[("main", 0x11), ("tag/v1", 0x12), ("local-archive/x", 0x14)],
        &[0x11, 0x12, 0x14],
        &[0x21, 0x22, 0x23, 0x24],
    );
    assert_eq!(lost_counts(&old, &no_proposal), Counts { refs: 1, commits: 1, versions: 1 });
    let no_archive = closure(
        &[("main", 0x11), ("tag/v1", 0x12), ("proposal/a", 0x13)],
        &[0x11, 0x12, 0x13, 0x14],
        &[0x21, 0x22, 0x23, 0x24, 0x25],
    );
    assert_eq!(lost_counts(&old, &no_archive), Counts { refs: 1, commits: 0, versions: 0 });
    let moved = closure(
        &[("main", 0x11), ("tag/v1", 0x11), ("proposal/a", 0x13), ("local-archive/x", 0x14)],
        &[0x11, 0x13, 0x14],
        &[0x21, 0x22, 0x23, 0x24, 0x25],
    );
    assert_eq!(lost_counts(&old, &moved), Counts { refs: 1, commits: 1, versions: 0 });
    let no_version = closure(&refs, &[0x11, 0x12, 0x13, 0x14], &[0x21, 0x22, 0x23, 0x24]);
    assert_eq!(lost_counts(&old, &no_version), Counts { refs: 0, commits: 0, versions: 1 });
    let mut more = no_proposal.clone();
    more.refs.insert("proposal/b".into(), h(0x15));
    more.commits.insert(h(0x15));
    more.versions.insert(h(0x26));
    assert_eq!(lost_counts(&old, &more), Counts { refs: 1, commits: 1, versions: 1 });
}

#[test]
fn a_plan_counts_its_own_losses() {
    // Objects outside every closure (garbage) are dropped for free.
    let mut k = keep();
    k.insert(h(0x60));
    assert_eq!(CompactPlan::new(base(), head(), h(3), &current(), k).counts(), Counts::ZERO);
    // A proposal whose commit and version are not kept.
    let mut c = current();
    c.refs.insert("proposal/a".into(), h(0x13));
    c.commits.insert(h(0x13));
    c.versions.insert(h(0x23));
    let p = CompactPlan::new(base(), head(), h(3), &c, keep());
    assert_eq!(p.counts(), Counts { refs: 1, commits: 1, versions: 1 });
    assert_eq!(p.check_first_version(), Err(Fault::Pruning(p.counts())));
    assert_eq!(p.expected().expect("e").required_role(), AuthRole::Owner);
    // An archive reference whose commit is kept loses nothing.
    let mut c = current();
    c.refs.insert("local-archive/x".into(), h(4));
    assert_eq!(CompactPlan::new(base(), head(), h(3), &c, keep()).counts(), Counts::ZERO);
    assert_eq!(kept(&c, &keep()), c);
    // Keeping less than the closure is a loss even if the caller meant none.
    let mut k = keep();
    k.remove(&h(4));
    let p = CompactPlan::new(base(), head(), h(3), &current(), k);
    assert_eq!(p.counts(), Counts { refs: 1, commits: 1, versions: 0 });
    assert!(p.check_first_version().is_err());
}

#[test]
fn first_version_refuses_any_loss() {
    assert_eq!(check_first_version(Counts::ZERO), Ok(()));
    for c in [
        Counts { refs: 1, commits: 0, versions: 0 },
        Counts { refs: 0, commits: 1, versions: 0 },
        Counts { refs: 0, commits: 0, versions: 1 },
        Counts { refs: 5, commits: 6, versions: 7 },
    ] {
        let r = check_first_version(c);
        assert_eq!(r, Err(Fault::Pruning(c)));
        let f = r.expect_err("pruning");
        assert_eq!((f.exit_code(), f.code()), (4, "PruningRefused"));
    }
}

#[test]
fn compact_takes_a_tag_one_authorization_of_its_plan() {
    let a = anchor();
    let p = plan();
    let e = p.expected().expect("expected");
    let m = verify(Some(&signed(MNT, AuthRole::Maintainer, Operation::Compact, &p, far())), &e, &a).expect("maintainer");
    assert_eq!((m.operation, m.role), (Operation::Compact, AuthRole::Maintainer));
    assert!(verify(Some(&signed(OWN, AuthRole::Owner, Operation::Compact, &p, far())), &e, &a).is_ok());

    let reject = |f: &[u8], e: &Expected| verify(Some(f), e, &a).expect_err("refused");
    let r = reject(&signed(MNT, AuthRole::Maintainer, Operation::Rebuild, &p, far()), &e);
    assert_eq!(
        r,
        Reject::WrongOperation {
            signed: Operation::Rebuild,
            expected: Operation::Compact
        }
    );
    assert_eq!(Fault::Authorization(r).exit_code(), 4);
    // Signed before a proposal reference was added: same main, other local
    // state.
    let later = CompactPlan::new(base(), head(), h(9), &current(), keep());
    let r = reject(&signed(MNT, AuthRole::Maintainer, Operation::Compact, &p, far()), &later.expected().expect("e"));
    assert_eq!(r, Reject::Stale("plan_hash"));
    assert_eq!(Fault::Authorization(r).exit_code(), 2);
    let other_store = CompactPlan::new(StoreIdentity { store_uuid: [0xBB; 16], ..base() }, head(), h(3), &current(), keep());
    let r = reject(&signed(MNT, AuthRole::Maintainer, Operation::Compact, &p, far()), &other_store.expected().expect("e"));
    assert_eq!(r, Reject::Stale("store_uuid"));
    // A purge testimony or an ordinary confirmation signs a claim message.
    let pre = Authorization::parse(&signed(OWN, AuthRole::Owner, Operation::Compact, &p, far())).expect("parse");
    let claim_msg = [DOMAIN_CLAIM_SIG, &p.hash().expect("hash").0].concat();
    let claim_sig = Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &claim_msg)).blob();
    let carrier = ce::encode(&Value::Map(vec![
        ("preimage".into(), Value::Bytes(pre.preimage_bytes().to_vec())),
        ("sshsig".into(), Value::Bytes(claim_sig)),
    ]))
    .expect("ce");
    assert!(matches!(reject(&carrier, &e), Reject::Signature(_)));
    let r = reject(&signed(MNT, AuthRole::Maintainer, Operation::Compact, &p, 1), &e);
    assert!(matches!(r, Reject::Expired { .. }));
    assert_eq!(Fault::Authorization(r).exit_code(), 2);
    assert_eq!(verify(None, &e, &a), Err(Reject::Missing));

    // A plan that would lose something: the first version refuses it even
    // with a valid owner signature; a maintainer could not sign it anyway.
    let mut c = current();
    c.refs.insert("tag/x".into(), h(9));
    let pruning = CompactPlan::new(base(), head(), h(3), &c, keep());
    assert_eq!(pruning.counts(), Counts { refs: 1, commits: 0, versions: 0 });
    let pe = pruning.expected().expect("e");
    assert!(verify(Some(&signed(OWN, AuthRole::Owner, Operation::Compact, &pruning, far())), &pe, &a).is_ok());
    assert_eq!(pruning.check_first_version(), Err(Fault::Pruning(pruning.counts())));
    assert_eq!(
        reject(&signed(MNT, AuthRole::Maintainer, Operation::Compact, &pruning, far()), &pe),
        Reject::RoleTooLow {
            signed: AuthRole::Maintainer,
            required: AuthRole::Owner
        }
    );
    // A signature for the zero-loss plan does not cover the losing one.
    assert_eq!(
        reject(&signed(OWN, AuthRole::Owner, Operation::Compact, &p, far()), &pe),
        Reject::Stale("plan_hash")
    );
}

#[test]
fn a_compact_pending_file_is_never_adopted() {
    for kind in [PendingKind::Compact, PendingKind::Unreadable] {
        assert_eq!(pending_action(Gate::Locked, Some(kind)), PendingAction::Discard, "{kind:?}");
    }
    assert_eq!(pending_action(Gate::Locked, Some(PendingKind::Purge)), PendingAction::Leave);
    for gate in [Gate::Preview, Gate::Refused, Gate::Locked] {
        assert_eq!(pending_action(gate, None), PendingAction::Nothing);
    }
    for gate in [Gate::Preview, Gate::Refused] {
        for kind in [PendingKind::Compact, PendingKind::Purge, PendingKind::Unreadable] {
            assert_eq!(pending_action(gate, Some(kind)), PendingAction::Leave, "{gate:?} {kind:?}");
        }
    }
    assert_eq!(pending_state(PendingAction::Nothing, true), PendingState::None);
    assert_eq!(pending_state(PendingAction::Leave, true), PendingState::KeptNotOurs);
    assert_eq!(pending_state(PendingAction::Discard, true), PendingState::Discarded);
    assert_eq!(pending_state(PendingAction::Discard, false), PendingState::DeleteFailed);

    // The final check refuses after a complete, synced pending file was
    // written (the authorization expired, or the key left the anchor):
    // the report says the old file is in force and what became of the
    // pending file, and the next locked open removes it rather than
    // renaming it.
    let mut pr = Progress::START;
    for s in [Step::Preview, Step::Locked, Step::WritePending, Step::SyncPending] {
        pr = pr.finish(s).expect("in order");
    }
    for reject in [
        Reject::Expired { expires_ms: 5, now_ms: 5 },
        Reject::RoleNotHeld(AuthRole::Maintainer),
    ] {
        for removed in [true, false] {
            let left = pending_state(pending_action(Gate::Locked, Some(PendingKind::Compact)), removed);
            let o = pr.failed(Fault::Authorization(reject), left);
            assert_eq!(o.old_file, OldFile::InForce);
            assert_eq!(o.fault, Some(Fault::Authorization(reject)));
            assert_eq!(o.pending, if removed { PendingState::Discarded } else { PendingState::DeleteFailed });
            assert_eq!(o.exit, reject.exit_code());
            assert_eq!(pending_action(Gate::Locked, Some(PendingKind::Compact)), PendingAction::Discard);
        }
    }
}

#[test]
fn each_apply_step_reports_what_it_left() {
    let faults = [
        (Fault::Busy, 1, "Busy"),
        (Fault::PurgePending, 4, "PurgePending"),
        (Fault::Stale, 2, "Stale"),
        (Fault::Pruning(Counts { refs: 1, commits: 0, versions: 0 }), 4, "PruningRefused"),
        (Fault::Authorization(Reject::Missing), 2, "AuthorizationMissing"),
        (Fault::Authorization(Reject::Expired { expires_ms: 5, now_ms: 5 }), 2, "AuthorizationExpired"),
        (Fault::Authorization(Reject::Signature("x")), 4, "AuthorizationSignature"),
        (Fault::Authorization(Reject::Format("x")), 5, "AuthorizationFormat"),
        (Fault::NoSpace { needed_bytes: 123_456 }, 1, "Io"),
        (Fault::FileCap, 1, "Full"),
        (Fault::Io, 1, "Io"),
        (Fault::Invariant, 3, "Invariant"),
    ];
    let before = [Step::Preview, Step::Locked, Step::WritePending, Step::SyncPending, Step::FinalCheck];
    let states = [PendingState::None, PendingState::Discarded, PendingState::KeptNotOurs, PendingState::DeleteFailed];
    for at in before {
        for (fault, exit, code) in faults {
            for pending in states {
                let o = failure(at, fault, pending);
                assert_eq!((o.exit, o.code, o.old_file), (exit, code, OldFile::InForce), "{at:?} {fault:?}");
                let needed = if let Fault::NoSpace { needed_bytes } = fault { Some(needed_bytes) } else { None };
                assert_eq!((o.needed_bytes, o.fault, o.pending), (needed, Some(fault), pending), "{at:?} {fault:?}");
            }
        }
    }
    for (fault, _, _) in faults {
        let o = failure(Step::Rename, fault, PendingState::None);
        assert_eq!((o.exit, o.code, o.old_file, o.fault), (1, "RewriteUncertain", OldFile::Uncertain, Some(fault)));
        let o = failure(Step::SyncDir, fault, PendingState::None);
        assert_eq!((o.exit, o.code, o.old_file, o.fault), (1, "DurabilityUncertain", OldFile::Replaced, Some(fault)));
        let o = failure(Step::Reopen, fault, PendingState::None);
        let want = if fault.is_io() { (1, "ReopenIo") } else { (3, "ReopenMismatch") };
        assert_eq!((o.exit, o.code, o.old_file, o.fault), (want.0, want.1, OldFile::Replaced, Some(fault)), "{fault:?}");
        assert_eq!(o.needed_bytes, None);
    }
    assert_eq!(failure(Step::Reopen, Fault::Io, PendingState::None).exit, 1, "reopen I/O is not an invariant");
    assert_eq!(failure(Step::Reopen, Fault::Invariant, PendingState::None).exit, 3);
    for at in Step::ALL {
        let o = failure(at, Fault::Io, PendingState::None);
        assert_eq!(o.old_file == OldFile::InForce, at < Step::Rename, "{at:?}");
    }
}

#[test]
fn only_a_finished_reopen_reports_success() {
    let mut pr = Progress::START;
    assert_eq!(pr.completed(), None);
    assert_eq!(pr.finish(Step::Locked), Err(Some(Step::Preview)), "steps run in order");
    for (i, s) in Step::ALL.into_iter().enumerate() {
        assert_eq!(pr.next_step(), Some(s));
        let o = pr.failed(Fault::Io, PendingState::None);
        assert_eq!(o, failure(s, Fault::Io, PendingState::None), "failure while {s:?} runs");
        pr = pr.finish(s).expect("next");
        if i + 1 < Step::ALL.len() {
            assert_eq!(pr.completed(), None, "after {s:?}");
        }
    }
    assert_eq!(pr.next_step(), None);
    assert_eq!(pr.finish(Step::Reopen), Err(None));
    let done = pr.completed().expect("done");
    assert_eq!(
        (done.exit, done.code, done.old_file, done.needed_bytes, done.fault, done.pending),
        (0, "Compacted", OldFile::Replaced, None, None, PendingState::None)
    );
}
