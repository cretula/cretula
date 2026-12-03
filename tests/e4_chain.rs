// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Anchor chain, release chain, and trust views. Golden ids come from
//! `tests/ref_py/e4_evidence_ref.py`
//! (development vectors). Every key here is made inside the test from a
//! fixed seed and is test only. RSA keys are either format-only or the
//! public halves of the hardware token keys (`tests/data/token_rsa/`); no
//! RSA signing secret exists here, so every RSA signature is filler and the
//! tests check why it is refused.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::evidence::{
    ActorKey, AnchorChain, AnchorStatement, Ceiling, ChainError, ChainFault, MAX_WITHDRAWN, NAMESPACE, PathEntry, Position,
    PublicKey, RSA_PREFIX, ReleaseFault, Revocation, Revoked, Role, Scope, Seal, Signer, TrustView, automation_expiry_ok,
    confirm_ceiling, decode_anchor_chain, is_tightening, path_entries, position_status, position_status_of, release_root,
    verify_anchor_chain, verify_release_chain, verify_release_chain_from, view_id,
};
use e4_common::{public_key, seed, sshsig_sign};
use std::slice::from_ref as one;

// Golden values from tests/ref_py/e4_evidence_ref.py (python3 3.9.6).
const CH0_ID: &str = "7a0fbcc3b437d9e60385d8a31f35acb4ea4cf9440d747fb31571792fd664d96c";
const CH1_ID: &str = "bdf563bc68af9866d0d2a8a3726937eb352577c6f7b61bcf7a758eb83835fd39";
const CH2_ID: &str = "d8101c871f2b3c91cf06794683e4f01e2cfb6cb9a294cf056278729859b3d9ea";
const VIEW_ID: &str = "a3871e35a31f8f3c95c9b832304e3c15c2ed2ea30d19a2e759239df8ab5edfa8";
const FULL_ANCHOR_ID: &str = "373b36f74de890fc29a22e2a718b2367b07713f07e4d9d04512a94da3ba5e4eb";
const S_REL1_ID: &str = "b74ad887c101eafeaf4da741d3b92bd39aff81a753cba82bf94353b0b87fdb99";

// Test-only seeds.
const A: u8 = 0x11;
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const OWN2: u8 = 0x66;
const AUTO: u8 = 0x77;
const AUTO2: u8 = 0x88;
const OWN3: u8 = 0x99;
const X: u8 = 0xAA;

const PACK1: &[u8] = b"datadesk test pack bytes";

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn hx(s: &str) -> Hash {
    let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect();
    Hash(v.try_into().expect("32 bytes"))
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn rsa(i: u8) -> PublicKey {
    let mut b = RSA_PREFIX.to_vec();
    b.push(0xc0 + i);
    b.extend(std::iter::repeat_n(i, 510));
    b.push(1);
    PublicKey::from_bytes(&b).expect("rsa key")
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn revoke(s: u8, role: Role, kind: Revocation, cut: Option<(u64, Hash)>) -> Revoked {
    Revoked {
        key: epk(s),
        role,
        kind,
        cut,
    }
}

struct Spec<'a> {
    owners: &'a [u8],
    maint: &'a [u8],
    rel: &'a [u8],
    auto: &'a [u8],
}

fn unsigned(seq: u64, prev: Option<Hash>, k: &Spec, revoked: Vec<Revoked>, floor: u64, withdrawn: Vec<(u64, Hash)>) -> AnchorStatement {
    AnchorStatement {
        seq,
        prev,
        owner_keys: keys(k.owners),
        maintainer_keys: keys(k.maint),
        release_keys: keys(k.rel),
        automation_keys: keys(k.auto),
        revoked,
        release_floor: floor,
        withdrawn,
        sigs: vec![],
    }
}

/// Replaces the signatures with ones by `signers` (test seeds).
fn signed(mut a: AnchorStatement, signers: &[u8]) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    let mut sigs: Vec<_> = signers
        .iter()
        .map(|s| cretula::evidence::Sig::ed25519(public_key(&seed(*s)), sshsig_sign(&seed(*s), NAMESPACE, &msg)))
        .collect();
    sigs.sort_by_key(|g| g.key().bytes());
    a.sigs = sigs;
    a
}

fn id(a: &AnchorStatement) -> Hash {
    a.id().expect("id")
}

const SPEC0: Spec = Spec {
    owners: &[OWN],
    maint: &[MNT],
    rel: &[REL],
    auto: &[AUTO],
};
const SPEC1: Spec = Spec {
    owners: &[OWN, OWN2],
    maint: &[MNT],
    rel: &[REL2],
    auto: &[AUTO],
};
const SPEC2: Spec = Spec {
    owners: &[OWN, OWN2],
    maint: &[MNT],
    rel: &[REL2],
    auto: &[AUTO2],
};

fn rev1() -> Vec<Revoked> {
    vec![revoke(REL, Role::Release, Revocation::Retired, Some((1, hx(S_REL1_ID))))]
}

fn rev2() -> Vec<Revoked> {
    let mut r = rev1();
    r.push(revoke(AUTO, Role::Automation, Revocation::Compromised, None));
    r
}

/// The golden chain: genesis; a second owner joins, the release key rotates
/// with a cut; the automation key is revoked as compromised and replaced,
/// the floor rises to 1, one seal is withdrawn.
fn golden() -> Vec<AnchorStatement> {
    let c0 = signed(unsigned(0, None, &SPEC0, vec![], 0, vec![]), &[OWN]);
    let c1 = signed(unsigned(1, Some(id(&c0)), &SPEC1, rev1(), 0, vec![]), &[OWN, OWN2]);
    let c2 = signed(unsigned(2, Some(id(&c1)), &SPEC2, rev2(), 1, vec![(2, h(0x9a))]), &[OWN2]);
    vec![c0, c1, c2]
}

fn genesis() -> Hash {
    hx(CH0_ID)
}

fn fault(r: Result<AnchorChain, ChainError>) -> (usize, ChainFault, usize) {
    let e = r.expect_err("refused");
    (e.index, e.fault, e.good)
}

/// Statement 3 after the golden chain, with `f` applied before signing.
fn next3(base: &[AnchorStatement], signers: &[u8], f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut a = base[2].clone();
    a.seq = 3;
    a.prev = Some(id(&base[2]));
    f(&mut a);
    signed(a, signers)
}

/// The statement after the last of `base`, with `f` applied before signing.
fn next(base: &[AnchorStatement], signers: &[u8], f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let last = base.last().expect("base");
    let mut a = last.clone();
    a.seq = last.seq + 1;
    a.prev = Some(id(last));
    f(&mut a);
    signed(a, signers)
}

/// The same signature with one byte flipped.
fn flipped(s: &cretula::evidence::Sig) -> cretula::evidence::Sig {
    let mut raw = s.sig().to_vec();
    raw[10] ^= 1;
    cretula::evidence::Sig::new(s.key().clone(), &raw).expect("sig")
}

// ---------------------------------------------------------------- golden vectors

#[test]
fn golden_chain_matches_the_reference() {
    let c = golden();
    assert_eq!(id(&c[0]).to_hex(), CH0_ID);
    assert_eq!(id(&c[1]).to_hex(), CH1_ID);
    assert_eq!(id(&c[2]).to_hex(), CH2_ID);
    for a in &c {
        let bytes = a.encode().expect("encode");
        assert_eq!(&AnchorStatement::decode(&bytes).expect("decode"), a);
    }
    let chain = verify_anchor_chain(&c, &genesis(), Some((2, hx(CH2_ID)))).expect("chain");
    assert_eq!(chain.head(), (2, hx(CH2_ID)));
    assert_eq!(chain.len(), 3);
    assert_eq!(chain.id(1), Some(hx(CH1_ID)));
    let enc: Vec<Vec<u8>> = c.iter().map(|a| a.encode().expect("e")).collect();
    let refs: Vec<&[u8]> = enc.iter().map(Vec::as_slice).collect();
    assert_eq!(decode_anchor_chain(&refs, &genesis(), None).expect("bytes"), chain);
    let mut bad = enc[1].clone();
    bad.push(0);
    let refs = vec![enc[0].as_slice(), bad.as_slice(), enc[2].as_slice()];
    assert_eq!(fault(decode_anchor_chain(&refs, &genesis(), None)), (1, ChainFault::Malformed, 1));

    let tv = TrustView::new(chain.latest(), &[], h(0x77));
    assert_eq!(tv.view_id().to_hex(), VIEW_ID);
    assert_eq!(view_id(&hx(CH2_ID), &h(0x77)).to_hex(), VIEW_ID);

    // Owner token 3A: RSA owners, maintainers, release keys and one
    // Ed25519 automation key (format only).
    let full = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![rsa(1), rsa(2)],
        maintainer_keys: vec![rsa(5), rsa(6)],
        release_keys: vec![rsa(3), rsa(4)],
        automation_keys: vec![epk(AUTO)],
        revoked: vec![revoke(A, Role::Owner, Revocation::Retired, None)],
        release_floor: 3,
        withdrawn: vec![(4, h(0x9c)), (5, h(0x9b))],
        sigs: vec![
            cretula::evidence::Sig::new(rsa(1), &[0x5b; 512]).expect("sig"),
            cretula::evidence::Sig::new(rsa(2), &[0x5c; 512]).expect("sig"),
        ],
    };
    assert_eq!(id(&full).to_hex(), FULL_ANCHOR_ID);
    assert_eq!(AnchorStatement::decode(&full.encode().expect("e")).expect("d"), full);
    // Format-only RSA keys with filler signatures: the signer set matches,
    // the RSA verifier refuses the signatures.
    assert_eq!(fault(verify_anchor_chain(one(&full), &id(&full), None)), (0, ChainFault::BadSignature, 0));
}

// ---------------------------------------------------------------- single statement

#[test]
fn statement_rules_for_the_new_fields() {
    let c2 = golden().remove(2);
    let edit = |f: &dyn Fn(&mut AnchorStatement)| {
        let mut x = c2.clone();
        f(&mut x);
        x.check().map_err(|e| e.code())
    };
    assert_eq!(edit(&|_| {}), Ok(()));
    assert_eq!(edit(&|x| x.automation_keys = vec![rsa(1)]), Err("Invalid"), "RSA automation key");
    assert_eq!(edit(&|x| x.automation_keys = keys(&[AUTO2, 1, 2])), Err("Invalid"), "three automation keys");
    assert_eq!(edit(&|x| x.automation_keys = keys(&[AUTO2, 1])), Ok(()), "two automation keys");
    assert_eq!(edit(&|x| x.automation_keys = keys(&[MNT])), Err("Invalid"), "automation key also maintainer");
    assert_eq!(edit(&|x| x.automation_keys = keys(&[AUTO])), Err("Invalid"), "revoked key as automation");
    assert_eq!(
        edit(&|x| x.revoked[1].cut = Some((1, h(1)))),
        Err("Invalid"),
        "automation revocation with a cut"
    );
    for role in Role::ALL {
        let unsorted = |x: &mut AnchorStatement| {
            let mut k = keys(&[1, 2]);
            k.reverse();
            match role {
                Role::Owner => x.owner_keys = k,
                Role::Maintainer => x.maintainer_keys = k,
                Role::Release => x.release_keys = k,
                Role::Automation => x.automation_keys = k,
            }
        };
        assert_eq!(edit(&unsorted), Err("Invalid"), "{role:?} keys not ascending");
    }
    assert_eq!(edit(&|x| x.withdrawn = vec![(3, h(1)), (2, h(1))]), Err("Invalid"), "withdrawn not ascending");
    assert_eq!(edit(&|x| x.withdrawn = vec![(2, h(1)), (2, h(1))]), Err("Invalid"), "withdrawn twice");
    assert_eq!(edit(&|x| x.withdrawn = vec![(2, h(1)), (2, h(2))]), Ok(()), "same seq, two seals");
    assert_eq!(edit(&|x| x.withdrawn = vec![(0, h(1))]), Err("Invalid"), "withdrawn seq 0");
    assert_eq!(edit(&|x| x.release_floor = 3), Err("Invalid"), "withdrawn below the floor");
    assert_eq!(edit(&|x| x.withdrawn = vec![(2, Hash::ZERO)]), Err("Invalid"), "zero seal id");
    assert_eq!(
        edit(&|x| x.withdrawn = (1..=MAX_WITHDRAWN as u64).map(|s| (s, h(1))).collect()),
        Ok(()),
        "64 withdrawn"
    );
    assert_eq!(
        edit(&|x| x.withdrawn = (1..=MAX_WITHDRAWN as u64 + 1).map(|s| (s, h(1))).collect()),
        Err("Invalid"),
        "65 withdrawn"
    );
    assert_eq!(edit(&|x| x.release_floor = u64::MAX), Err("Invalid"), "floor past i64");
    // Role names round-trip, automation included.
    for role in Role::ALL {
        assert_eq!(Role::of_actor(role.as_str()), Some(role));
    }
    assert_eq!(Role::of_actor("unattributed"), None);
    let mut x = c2;
    x.revoked.push(revoke(9, Role::Automation, Revocation::Retired, None));
    let x = AnchorStatement::decode(&x.encode().expect("e")).expect("decode");
    assert_eq!(x.revoked[2].role, Role::Automation);
}

// ---------------------------------------------------------------- anchor chain attacks

#[test]
fn signer_set_is_exactly_the_required_set() {
    let c = golden();
    let g = genesis();
    let with = |i: usize, s: AnchorStatement| {
        let mut v = c.clone();
        v[i] = s;
        v
    };
    // Genesis: every owner key signs, nobody else.
    let extra0 = signed(c[0].clone(), &[OWN, X]);
    assert_eq!(fault(verify_anchor_chain(one(&extra0), &id(&extra0), None)), (0, ChainFault::Signers, 0));
    let two = signed(unsigned(0, None, &SPEC1, vec![], 0, vec![]), &[OWN]);
    assert_eq!(fault(verify_anchor_chain(one(&two), &id(&two), None)), (0, ChainFault::Signers, 0), "genesis owner missing");
    let two = signed(two, &[OWN, OWN2]);
    verify_anchor_chain(one(&two), &id(&two), None).expect("both genesis owners");

    // Statement 1 adds OWN2: OWN (a previous owner) and OWN2 (new) sign.
    let only_new = signed(c[1].clone(), &[OWN2]);
    assert_eq!(fault(verify_anchor_chain(&with(1, only_new), &g, None)), (1, ChainFault::Signers, 1), "no previous owner");
    let only_old = signed(c[1].clone(), &[OWN]);
    assert_eq!(fault(verify_anchor_chain(&with(1, only_old), &g, None)), (1, ChainFault::Signers, 1), "new owner did not sign");
    let stand_in = signed(c[1].clone(), &[OWN, X]);
    assert_eq!(fault(verify_anchor_chain(&with(1, stand_in), &g, None)), (1, ChainFault::Signers, 1), "stranger for the new owner");
    // Statement 2: exactly one of the two previous owners.
    let both = signed(c[2].clone(), &[OWN, OWN2]);
    assert_eq!(fault(verify_anchor_chain(&with(2, both), &g, None)), (2, ChainFault::Signers, 2), "added signature");
    let stranger = signed(c[2].clone(), &[OWN2, X]);
    assert_eq!(fault(verify_anchor_chain(&with(2, stranger), &g, None)), (2, ChainFault::Signers, 2), "stranger signature");
    let swapped = signed(c[2].clone(), &[X]);
    assert_eq!(fault(verify_anchor_chain(&with(2, swapped), &g, None)), (2, ChainFault::Signers, 2), "swapped signer");
    let none = signed(c[2].clone(), &[]);
    assert_eq!(fault(verify_anchor_chain(&with(2, none), &g, None)), (2, ChainFault::Signers, 2), "no signature");
    let other_owner = signed(c[2].clone(), &[OWN]);
    verify_anchor_chain(&with(2, other_owner), &g, None).expect("either owner may sign");
    // A signature that does not verify.
    let mut bad = c[2].clone();
    let mut raw = bad.sigs[0].sig().to_vec();
    raw[10] ^= 1;
    bad.sigs[0] = cretula::evidence::Sig::new(bad.sigs[0].key().clone(), &raw).expect("sig");
    assert_eq!(fault(verify_anchor_chain(&with(2, bad), &g, None)), (2, ChainFault::BadSignature, 2));
    // A signature over another statement.
    let mut moved = c[2].clone();
    moved.sigs = c[1].sigs.iter().filter(|s| *s.key() == epk(OWN2)).cloned().collect();
    assert_eq!(fault(verify_anchor_chain(&with(2, moved), &g, None)), (2, ChainFault::BadSignature, 2));
    // Owner rotation: OWN3 replaces OWN; one previous owner plus the newcomer.
    let rot = next3(&c, &[OWN2, OWN3], |a| a.owner_keys = keys(&[OWN2, OWN3]));
    let mut v = c.clone();
    v.push(rot);
    verify_anchor_chain(&v, &g, None).expect("rotation");
    // A removed and revoked owner signs the next statement.
    let gone = next3(&c, &[OWN2], |a| {
        a.owner_keys = keys(&[OWN2]);
        a.revoked.push(revoke(OWN, Role::Owner, Revocation::Compromised, None));
    });
    let mut v = c.clone();
    v.push(gone);
    let after = signed(
        {
            let mut a = v[3].clone();
            a.seq = 4;
            a.prev = Some(id(&v[3]));
            a
        },
        &[OWN],
    );
    v.push(after);
    assert_eq!(fault(verify_anchor_chain(&v, &g, None)), (4, ChainFault::Signers, 4), "signed after revocation");
}

#[test]
fn chain_links_monotone_fields_and_identity() {
    let c = golden();
    let g = genesis();
    assert_eq!(fault(verify_anchor_chain(&[], &g, None)), (0, ChainFault::Empty, 0));
    assert_eq!(fault(verify_anchor_chain(&c, &h(1), None)), (0, ChainFault::Genesis, 0));
    // Skipped statement.
    assert_eq!(fault(verify_anchor_chain(&[c[0].clone(), c[2].clone()], &g, None)), (1, ChainFault::Seq, 1));
    // Fork: another statement 1, validly signed; the old statement 2 does not
    // follow it, and a store that accepted the real one refuses it.
    let fork1 = signed(unsigned(1, Some(id(&c[0])), &SPEC0, vec![], 5, vec![]), &[OWN]);
    let forked = vec![c[0].clone(), fork1.clone(), c[2].clone()];
    assert_eq!(fault(verify_anchor_chain(&forked, &g, None)), (2, ChainFault::Prev, 2));
    verify_anchor_chain(&forked[..2], &g, None).expect("the fork alone verifies");
    assert_eq!(
        fault(verify_anchor_chain(&forked[..2], &g, Some((1, hx(CH1_ID))))),
        (1, ChainFault::Mismatch, 2),
        "fork of the accepted anchor"
    );
    assert_eq!(fault(verify_anchor_chain(&c[..2], &g, Some((2, hx(CH2_ID))))), (2, ChainFault::Behind, 2), "shorter chain");
    verify_anchor_chain(&c, &g, Some((1, hx(CH1_ID)))).expect("longer than accepted");
    // A broken last statement fails the whole chain; the good prefix is only
    // reported.
    let mut tail = c.clone();
    tail[2].release_floor = 0;
    assert_eq!(fault(verify_anchor_chain(&tail, &g, None)), (2, ChainFault::BadSignature, 2));

    let push = |s: AnchorStatement| {
        let mut v = c.clone();
        v.push(s);
        verify_anchor_chain(&v, &g, None).map(|_| ()).map_err(|e| (e.index, e.fault))
    };
    // Revocations only grow, unchanged.
    assert_eq!(push(next3(&c, &[OWN], |a| { a.revoked.remove(0); })), Err((3, ChainFault::RevokedShrunk)));
    assert_eq!(
        push(next3(&c, &[OWN], |a| a.revoked[0].cut = Some((2, h(5))))),
        Err((3, ChainFault::RevokedShrunk)),
        "changed cut"
    );
    assert_eq!(
        push(next3(&c, &[OWN], |a| a.revoked[1].kind = Revocation::Retired)),
        Err((3, ChainFault::RevokedShrunk)),
        "changed kind"
    );
    // The floor never falls; withdrawals stay unless the floor passes them.
    assert_eq!(
        push(next3(&c, &[OWN], |a| {
            a.release_floor = 0;
        })),
        Err((3, ChainFault::FloorLowered))
    );
    assert_eq!(push(next3(&c, &[OWN], |a| a.withdrawn.clear())), Err((3, ChainFault::WithdrawnShrunk)));
    assert_eq!(
        push(next3(&c, &[OWN], |a| {
            a.withdrawn.clear();
            a.release_floor = 3;
        })),
        Ok(()),
        "floor passes the withdrawal"
    );
    assert_eq!(push(next3(&c, &[OWN], |a| a.withdrawn.push((7, h(7))))), Ok(()), "more withdrawn");
    // One key, one identity, across the whole chain.
    assert_eq!(
        push(next3(&c, &[OWN], |a| {
            a.maintainer_keys.clear();
            a.release_keys = keys(&[REL2, MNT]);
        })),
        Err((3, ChainFault::KeyReused)),
        "former maintainer as release key"
    );
    assert_eq!(
        push(next3(&c, &[OWN], |a| {
            a.maintainer_keys.clear();
            a.revoked.push(revoke(MNT, Role::Release, Revocation::Retired, None));
        })),
        Err((3, ChainFault::KeyReused)),
        "revoked under another role"
    );
    assert_eq!(
        push(next3(&c, &[OWN], |a| a.revoked.push(revoke(X, Role::Maintainer, Revocation::Retired, None)))),
        Ok(()),
        "revoking a key never listed"
    );
    // (Signing refuses such a statement, so the key goes in after signing.)
    let mut revived = next3(&c, &[OWN], |_| {});
    revived.maintainer_keys = keys(&[MNT, AUTO]);
    assert_eq!(push(revived), Err((3, ChainFault::Malformed)), "revoked key back in a role");
    // Removed (not revoked) and back in the same role is the same identity.
    let gone = next3(&c, &[OWN], |a| a.maintainer_keys.clear());
    let mut v = c.clone();
    v.push(gone.clone());
    let mut back = gone;
    back.seq = 4;
    back.prev = Some(id(&v[3]));
    back.maintainer_keys = keys(&[MNT]);
    v.push(signed(back.clone(), &[OWN]));
    verify_anchor_chain(&v, &g, None).expect("back in its role");
    back.maintainer_keys.clear();
    back.automation_keys = keys(&[AUTO2, MNT]);
    v[4] = signed(back, &[OWN]);
    assert_eq!(fault(verify_anchor_chain(&v, &g, None)), (4, ChainFault::KeyReused, 4), "removed maintainer as automation");
}

#[test]
fn views_and_tightening() {
    let c = golden();
    let chain = verify_anchor_chain(&c, &genesis(), None).expect("chain");
    let v0 = chain.view(0).expect("v0");
    let v2 = chain.latest();
    assert_eq!(chain.view(2).expect("v2"), v2);
    assert!(chain.view(3).is_none());
    assert_eq!(v0.anchor_id(), hx(CH0_ID));
    assert!(v0.may_sign(Role::Automation, &epk(AUTO)));
    assert!(!v0.may_sign(Role::Automation, &epk(AUTO2)), "a base view does not see later keys");
    assert!(!v2.may_sign(Role::Automation, &epk(AUTO)));
    assert!(v2.may_sign(Role::Automation, &epk(AUTO2)));
    assert_eq!(v2.current_role(&epk(REL)), None);
    assert_eq!(v2.ever_role(&epk(REL)), Some(Role::Release));
    assert_eq!(v2.ever_role(&epk(AUTO)), Some(Role::Automation));
    assert_eq!(v2.revocation(&epk(AUTO)).map(|r| r.kind), Some(Revocation::Compromised));
    assert_eq!(v2.keys(Role::Owner), keys(&[OWN, OWN2]).as_slice());
    assert_eq!(v2.release_floor(), 1);
    assert!(v2.is_withdrawn(2, &h(0x9a)));
    assert!(v2.is_withdrawn(0, &h(1)), "below the floor");
    assert!(!v2.is_withdrawn(2, &h(0x9b)));

    assert!(!is_tightening(&c[1], &c[2]), "a new automation key");
    assert!(!is_tightening(&c[0], &c[1]), "a new owner");
    let only_revoke = next3(&c, &[OWN], |a| {
        a.automation_keys.clear();
        a.revoked.push(revoke(AUTO2, Role::Automation, Revocation::Compromised, None));
    });
    assert!(is_tightening(&c[2], &only_revoke));
    let mut v = c.clone();
    v.push(only_revoke);
    verify_anchor_chain(&v, &genesis(), None).expect("owner alone revokes automation");
    assert!(is_tightening(&c[2], &next3(&c, &[OWN], |a| a.release_floor = 2)));
    assert!(!is_tightening(&c[2], &next3(&c, &[OWN], |a| a.release_keys = keys(&[REL2, X]))));
}

// ---------------------------------------------------------------- trust views

#[test]
fn trust_view_roles_actors_and_conflicts() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let ak = |actor: &str, key: PublicKey, revoked: bool| ActorKey {
        actor: actor.to_owned(),
        key,
        revoked,
    };
    let actors = vec![
        ak("author", epk(A), false),
        ak("reviewer", epk(0x12), true),
        ak("automation", epk(0x13), false),
        ak("x", epk(AUTO), false),
        ak("y", epk(MNT), false),
        ak("p", rsa(1), false),
        ak("q", epk(0x14), false),
        ak("r", epk(0x14), false),
        ak("Bad Name", epk(0x15), false),
    ];
    let tv = TrustView::new(chain.latest(), &actors, h(0x77));
    let codes: Vec<(&str, &str)> = tv.conflicts().iter().map(|c| (c.actor.as_str(), c.code)).collect();
    assert_eq!(
        codes,
        vec![
            ("automation", "reserved-actor"),
            ("x", "anchor-key"),
            ("y", "anchor-key"),
            ("p", "not-ed25519"),
            ("r", "two-actors"),
            ("Bad Name", "bad-actor-name"),
        ]
    );
    assert_eq!(tv.signer_of(&epk(OWN)), Some(Signer::Role(Role::Owner)));
    assert_eq!(tv.signer_of(&epk(MNT)), Some(Signer::Role(Role::Maintainer)));
    assert_eq!(tv.signer_of(&epk(REL2)), Some(Signer::Role(Role::Release)));
    assert_eq!(tv.signer_of(&epk(AUTO2)), Some(Signer::Role(Role::Automation)));
    assert_eq!(tv.signer_of(&epk(AUTO)), None, "revoked automation key");
    assert_eq!(tv.signer_of(&epk(REL)), None, "retired release key");
    assert_eq!(tv.signer_of(&epk(A)), Some(Signer::Actor("author".into())));
    assert_eq!(tv.signer_of(&epk(0x12)), None, "revoked actor key");
    assert_eq!(tv.signer_of(&epk(0x14)), None, "key of two actors counts for nobody");
    assert!(!tv.may_sign("q", &epk(0x14)));
    assert!(tv.may_sign("automation", &epk(AUTO2)));
    assert!(!tv.may_sign("automation", &epk(AUTO)));
    assert!(!tv.may_sign("automation", &epk(0x13)), "_actors cannot add an automation key");
    assert!(!tv.may_sign("owner", &epk(MNT)));
    assert!(tv.may_sign("author", &epk(A)));
    assert!(!tv.may_sign("reviewer", &epk(0x12)));
    assert!(!tv.may_sign("unattributed", &epk(A)));
    assert!(tv.was_key_of("automation", &epk(AUTO)));
    assert!(tv.was_key_of("release", &epk(REL)));
    assert!(!tv.was_key_of("maintainer", &epk(REL)));
    assert!(tv.was_key_of("reviewer", &epk(0x12)));
    assert!(!tv.was_key_of("author", &epk(0x12)));
    assert!(tv.knows_actor("author") && tv.knows_actor("automation") && !tv.knows_actor("q"));
    assert_eq!(tv.view_id(), view_id(&hx(CH2_ID), &h(0x77)));
    assert_ne!(TrustView::new(chain.view(1).expect("v1"), &actors, h(0x77)).view_id(), tv.view_id());
    assert_ne!(TrustView::new(chain.latest(), &actors, h(0x78)).view_id(), tv.view_id());

    assert_eq!(confirm_ceiling("owner"), Some(Ceiling::High));
    assert_eq!(confirm_ceiling("maintainer"), Some(Ceiling::Low));
    assert_eq!(confirm_ceiling("automation"), Some(Ceiling::Low));
    assert_eq!(confirm_ceiling("release"), None);
    assert_eq!(confirm_ceiling("author"), None);
    let day = 24 * 60 * 60 * 1000;
    // Against the engine event time, never the claim's own valid_ms.
    let event = 1_800_000_000_000_i64;
    assert!(automation_expiry_ok(event, Some(event + 30 * day)).expect("window"));
    assert!(automation_expiry_ok(event, Some(event + 1)).expect("window"));
    assert!(!automation_expiry_ok(event, Some(event + 30 * day + 1)).expect("window"), "past 30 days");
    assert!(!automation_expiry_ok(event, None).expect("window"), "no expiry");
    assert!(!automation_expiry_ok(event, Some(event)).expect("window"), "expires at the event");
    assert!(!automation_expiry_ok(event, Some(event - 1)).expect("window"), "already expired");
    // A claim stating valid_ms in 2100 with expires_ms = valid_ms + 30 days:
    // judged at the event time, it runs far past 30 days.
    let valid_2100 = 4_102_444_800_000_i64;
    assert!(
        !automation_expiry_ok(event, Some(valid_2100 + 30 * day)).expect("window"),
        "future valid_ms does not stretch the limit"
    );
    match automation_expiry_ok(i64::MAX - 1, Some(i64::MAX - 1)) {
        Err(cretula::Error::Limit { what: "automation window", .. }) => {}
        other => panic!("overflow at the top must be Limit, got {other:?}"),
    }
}

// ---------------------------------------------------------------- release chain

fn rseal(signer: u8, seq: u64, prev: Option<Hash>, pack: &[u8], time_ms: i64) -> Seal {
    let mut s = Seal {
        scope: Scope::Release,
        root: release_root(pack),
        state: None,
        chain: "release".into(),
        prev,
        seq,
        actor: "release".into(),
        time_ms,
        sig: cretula::evidence::Sig::ed25519(public_key(&seed(signer)), [0; 64]),
    };
    let msg = s.signing_message().expect("msg");
    s.sig = cretula::evidence::Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg));
    s
}

fn sid(s: &Seal) -> Hash {
    s.id().expect("id")
}

fn rfault(r: Result<(u64, Hash), cretula::evidence::ReleaseError>) -> (usize, ReleaseFault) {
    let e = r.expect_err("refused");
    (e.index, e.fault)
}

/// A one-statement-longer chain: statement 3 after the golden chain.
fn view3(f: impl Fn(&mut AnchorStatement)) -> cretula::evidence::AnchorView {
    let mut c = golden();
    let s = next3(&c, &[OWN], f);
    c.push(s);
    verify_anchor_chain(&c, &genesis(), None).expect("chain").latest()
}

#[test]
fn release_chain_continuity_cuts_and_withdrawal() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let v0 = chain.view(0).expect("v0");
    let v1 = chain.view(1).expect("v1");
    let r1 = rseal(REL, 1, None, PACK1, 1_700_000_300_000);
    assert_eq!(sid(&r1).to_hex(), S_REL1_ID);
    let r2 = rseal(REL, 2, Some(sid(&r1)), b"pack 2", 2);
    let r3 = rseal(REL, 3, Some(sid(&r2)), b"pack 3", 3);

    // Before the rotation: continuous updates, several at once.
    assert_eq!(verify_release_chain(&v0, &[], &[r1.clone(), r2.clone(), r3.clone()]), Ok((3, sid(&r3))));
    assert_eq!(verify_release_chain(&v0, one(&r1), &[r2.clone(), r3.clone()]), Ok((3, sid(&r3))));
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[])), (0, ReleaseFault::Empty));
    // Gap, older seal, fork, changed seal, bad signature, other keys.
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), one(&r3))), (0, ReleaseFault::Seq), "gap");
    assert_eq!(
        rfault(verify_release_chain(&v0, &[r1.clone(), r2.clone()], one(&r1))),
        (0, ReleaseFault::Seq),
        "downgrade"
    );
    let r2b = rseal(REL, 2, Some(sid(&r1)), b"pack 2b", 2);
    let r3b = rseal(REL, 3, Some(sid(&r2b)), b"pack 3b", 3);
    assert_eq!(
        rfault(verify_release_chain(&v0, &[r1.clone(), r2.clone()], one(&r3b))),
        (0, ReleaseFault::Prev),
        "fork"
    );
    let mut changed = r2.clone();
    changed.prev = Some(h(3));
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[changed])), (0, ReleaseFault::Prev));
    let mut forged = r2.clone();
    forged.time_ms = r2.time_ms + 1;
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[forged])), (0, ReleaseFault::BadSignature), "re-dated");
    // A time below 1 is refused by `Seal::check` before any signature check.
    let mut zero = r2.clone();
    zero.time_ms = 0;
    assert_ne!(rfault(verify_release_chain(&v0, one(&r1), &[zero])).1, ReleaseFault::BadSignature, "time 0");
    let by_maint = rseal(MNT, 2, Some(sid(&r1)), b"pack 2", 2);
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[by_maint])), (0, ReleaseFault::NotReleaseKey));
    let by_x = rseal(X, 2, Some(sid(&r1)), b"pack 2", 2);
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[by_x])), (0, ReleaseFault::NotReleaseKey));
    let mut batch = r2.clone();
    batch.scope = Scope::Batch;
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[batch])), (0, ReleaseFault::NotRelease));
    let mut later = r2.clone();
    later.chain = String::new();
    assert_eq!(rfault(verify_release_chain(&v0, one(&r1), &[later])), (0, ReleaseFault::NotRelease));

    // After a normal retirement with cut (1, r1): a device at r1 crosses it.
    let n2 = rseal(REL2, 2, Some(sid(&r1)), b"new 2", 4);
    let n3 = rseal(REL2, 3, Some(sid(&n2)), b"new 3", 5);
    assert_eq!(verify_release_chain(&v1, one(&r1), &[n2.clone(), n3.clone()]), Ok((3, sid(&n3))));
    assert_eq!(verify_release_chain(&v1, &[], &[r1.clone(), n2.clone()]), Ok((2, sid(&n2))), "through the cut");
    // The retired key past its cut, as a middle or as the end.
    assert_eq!(
        rfault(verify_release_chain(&v1, &[], &[r1.clone(), r2.clone(), r3.clone()])),
        (1, ReleaseFault::PastCut)
    );
    assert_eq!(rfault(verify_release_chain(&v1, &[], one(&r1))), (0, ReleaseFault::EndpointKey), "retired endpoint");
    // A device that took r2 (signed after the cut) is voided back to r1.
    assert_eq!(position_status(&v1, &[r1.clone(), r2.clone()]), Ok(Position::Voided { last_good: Some((1, sid(&r1))) }));
    assert_eq!(position_status(&v0, &[r1.clone(), r2.clone()]), Ok(Position::Valid), "before the cut was known");
    assert_eq!(position_status(&v1, &[r1.clone(), n2.clone()]), Ok(Position::Valid));
    assert_eq!(
        rfault(verify_release_chain(&v1, &[r1.clone(), r2.clone()], one(&n3))),
        (0, ReleaseFault::StartVoided)
    );
    // A new key's seal hung on the voided tail.
    let n3_on_tail = rseal(REL2, 3, Some(sid(&r2)), b"tail 3", 6);
    assert_eq!(
        rfault(verify_release_chain(&v1, &[], &[r1.clone(), r2.clone(), n3_on_tail])),
        (1, ReleaseFault::PastCut)
    );
    // Another seal at the cut's seq.
    let other1 = rseal(REL2, 1, None, b"other 1", 7);
    assert_eq!(rfault(verify_release_chain(&v1, &[], one(&other1))), (0, ReleaseFault::CutMismatch));
    assert_eq!(position_status(&v1, &[other1]), Ok(Position::Voided { last_good: None }), "first seal void");
    // The path itself must be one chain.
    assert_eq!(
        position_status(&v1, &[r1.clone(), n3.clone()]).map_err(|e| e.fault),
        Err(ReleaseFault::PathBroken)
    );

    // Compromise of REL2 found after n3: cut (2, n2); the key of seed OWN3
    // (unused elsewhere in this test) becomes the release key.
    let v4 = view3(|a| {
        a.release_keys = keys(&[OWN3]);
        a.revoked.push(revoke(REL2, Role::Release, Revocation::Compromised, Some((2, sid(&n2)))));
    });
    assert_eq!(
        position_status(&v4, &[r1.clone(), n2.clone(), n3.clone()]),
        Ok(Position::Voided { last_good: Some((2, sid(&n2))) })
    );
    let m3 = rseal(OWN3, 3, Some(sid(&n2)), b"m3", 8);
    assert_eq!(verify_release_chain(&v4, &[r1.clone(), n2.clone()], one(&m3)), Ok((3, sid(&m3))));
    // No cut: none of its seals count.
    let v5 = view3(|a| {
        a.release_keys = keys(&[OWN3]);
        a.revoked.push(revoke(REL2, Role::Release, Revocation::Compromised, None));
    });
    assert_eq!(
        rfault(verify_release_chain(&v5, one(&r1), &[n2.clone(), m3.clone()])),
        (0, ReleaseFault::PastCut)
    );

    // Withdrawal: listed, or below the floor, only matters at the end.
    let mut listed = vec![(2, h(0x9a)), (2, sid(&n2))];
    listed.sort();
    let w = view3(|a| a.withdrawn = listed.clone());
    assert_eq!(rfault(verify_release_chain(&w, one(&r1), one(&n2))), (0, ReleaseFault::Withdrawn));
    assert_eq!(verify_release_chain(&w, one(&r1), &[n2.clone(), n3.clone()]), Ok((3, sid(&n3))));
    let f = view3(|a| {
        a.release_floor = 3;
        a.withdrawn.clear();
    });
    assert_eq!(rfault(verify_release_chain(&f, one(&r1), one(&n2))), (0, ReleaseFault::Withdrawn), "floor");
    assert_eq!(verify_release_chain(&f, &[r1], &[n2, n3.clone()]), Ok((3, sid(&n3))));
}

// ---------------------------------------------------------------- leaked keys and anchor edges

/// A leaked release key signs a fork below its cut. A
/// device that took it is voided once the key is revoked as Compromised;
/// Retired keys keep the old rule.
#[test]
fn compromised_key_fork_below_the_cut_is_voided() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let v1 = chain.view(1).expect("v1");
    let r1 = rseal(REL, 1, None, PACK1, 1_700_000_300_000);
    let n2 = rseal(REL2, 2, Some(sid(&r1)), b"new 2", 4);
    let n3 = rseal(REL2, 3, Some(sid(&n2)), b"new 3", 5);
    let f2 = rseal(REL2, 2, Some(sid(&r1)), b"forged 2", 9);
    // 1-2: REL2 leaks; while it is still current a device at r1 takes f2.
    assert_eq!(verify_release_chain(&v1, one(&r1), one(&f2)), Ok((2, sid(&f2))));
    // 3: the owner revokes REL2 as Compromised, cut at the last good seal n3,
    // and the key of seed OWN3 becomes the release key.
    let revoke_rel2 = |kind: Revocation, cut: Option<(u64, Hash)>| {
        view3(move |a| {
            a.release_keys = keys(&[OWN3]);
            a.revoked.push(revoke(REL2, Role::Release, kind, cut));
        })
    };
    let vc = revoke_rel2(Revocation::Compromised, Some((3, sid(&n3))));
    let m4 = rseal(OWN3, 4, Some(sid(&n3)), b"m4", 10);
    // 4: the forged tail is voided back to r1.
    let last_r1 = Position::Voided { last_good: Some((1, sid(&r1))) };
    assert_eq!(position_status(&vc, &[r1.clone(), f2.clone()]), Ok(last_r1));
    assert_eq!(
        rfault(verify_release_chain(&vc, &[r1.clone(), f2.clone()], &[n3.clone(), m4.clone()])),
        (0, ReleaseFault::StartVoided)
    );
    // 5: from last_good the real chain connects.
    assert_eq!(
        verify_release_chain(&vc, one(&r1), &[n2.clone(), n3.clone(), m4.clone()]),
        Ok((4, sid(&m4)))
    );
    // A fork of several seals covering the cut's seq: the entry at seq 3 is
    // not the cut's seal, so it pins nothing and the fork goes back to r1.
    let f3 = rseal(REL2, 3, Some(sid(&f2)), b"forged 3", 13);
    let f4 = rseal(REL2, 4, Some(sid(&f3)), b"forged 4", 14);
    assert_eq!(position_status(&vc, &[r1.clone(), f2.clone(), f3.clone()]), Ok(last_r1));
    assert_eq!(position_status(&vc, &[r1.clone(), f2.clone(), f3.clone(), f4.clone()]), Ok(last_r1));
    assert_eq!(
        rfault(verify_release_chain(&vc, one(&r1), &[f2.clone(), f3, f4])),
        (1, ReleaseFault::CutMismatch),
        "the fork offered as an update"
    );
    // An honest device still at n2 falls back too, then reconnects.
    assert_eq!(position_status(&vc, &[r1.clone(), n2.clone()]), Ok(last_r1));
    // A device that reached the cut is not touched.
    assert_eq!(position_status(&vc, &[r1.clone(), n2.clone(), n3.clone()]), Ok(Position::Valid));
    assert_eq!(verify_release_chain(&vc, &[r1.clone(), n2.clone(), n3.clone()], one(&m4)), Ok((4, sid(&m4))));
    // The built-in pack (first entry) is kept even when the leaked key signed it.
    assert_eq!(position_status(&vc, one(&f2)), Ok(Position::Valid));
    // A later seal by a key that did not leak pins the entries before it.
    let vfar = revoke_rel2(Revocation::Compromised, Some((5, h(0x55))));
    let m3 = rseal(OWN3, 3, Some(sid(&n2)), b"m3", 11);
    assert_eq!(position_status(&vfar, &[r1.clone(), n2.clone(), m3.clone()]), Ok(Position::Valid));
    assert_eq!(position_status(&vfar, &[r1.clone(), n2.clone()]), Ok(last_r1));
    // ... but a later seal by the leaked key itself pins nothing.
    assert_eq!(position_status(&vfar, &[r1.clone(), n2.clone(), n3.clone()]), Ok(last_r1));
    // A seal by a key that did not leak pins every leaked-key entry before it,
    // not only the one right before it.
    assert_eq!(
        position_status(&vfar, &[r1.clone(), n2.clone(), n3.clone(), m4.clone()]),
        Ok(Position::Valid)
    );
    // Retired: the key did not leak; laggards and the fork stay as they were.
    let vr = revoke_rel2(Revocation::Retired, Some((3, sid(&n3))));
    assert_eq!(position_status(&vr, &[r1.clone(), n2.clone()]), Ok(Position::Valid));
    assert_eq!(position_status(&vr, &[r1.clone(), f2.clone()]), Ok(Position::Valid));

    // The light entry for pack-state: (seq, seal_id, key) per position.
    let light = |p: &[Seal]| -> Vec<PathEntry> { p.iter().map(|s| PathEntry::of(s).expect("entry")).collect() };
    assert_eq!(position_status_of(&vc, &light(&[r1.clone(), f2.clone()])), Ok(last_r1));
    assert_eq!(position_status_of(&vc, &light(&[r1.clone(), n2.clone(), n3.clone()])), Ok(Position::Valid));
    assert_eq!(path_entries(&[r1.clone(), n2.clone()]), Ok(light(&[r1.clone(), n2.clone()])));
    assert_eq!(
        verify_release_chain_from(&vc, &light(one(&r1)), &[n2.clone(), n3.clone(), m4.clone()]),
        Ok((4, sid(&m4)))
    );
    assert_eq!(
        position_status_of(&vc, &light(&[r1.clone(), n3])).map_err(|e| (e.index, e.fault)),
        Err((1, ReleaseFault::PathBroken)),
        "light path seq gap"
    );
    // The key is what tells a fork apart: same (seq, seal_id) with the honest
    // key reads as the honest seal.
    let mut lied = light(&[r1, f2]);
    lied[1].key = epk(OWN3);
    assert_eq!(position_status_of(&vc, &lied), Ok(Position::Valid));
}

/// One of two signatures broken.
#[test]
fn one_bad_signature_of_two_fails_the_statement() {
    let c = golden();
    assert_eq!(c[1].sigs.len(), 2);
    for k in 0..2 {
        let mut v = c.clone();
        v[1].sigs[k] = flipped(&v[1].sigs[k]);
        assert_eq!(fault(verify_anchor_chain(&v, &genesis(), None)), (1, ChainFault::BadSignature, 1), "signature {k}");
    }
}

/// A withdrawal exactly at the new floor
/// stays; only one the floor passes may leave.
#[test]
fn withdrawal_at_the_new_floor_stays() {
    let c = golden();
    let check = |v: &[AnchorStatement]| verify_anchor_chain(v, &genesis(), None).map(|_| ()).map_err(|e| (e.index, e.fault));
    // (2, ..) at floor 1, the floor rises to 2 and the entry leaves.
    let mut v = c.clone();
    v.push(next(&c, &[OWN], |a| {
        a.release_floor = 2;
        a.withdrawn.clear();
    }));
    assert_eq!(check(&v), Err((3, ChainFault::WithdrawnShrunk)));
    // [(4, x), (6, y)]: floor 4 may not drop (4, x); floor 5 may.
    let mut v = c.clone();
    v.push(next(&c, &[OWN], |a| a.withdrawn = vec![(2, h(0x9a)), (4, h(0x41)), (6, h(0x61))]));
    check(&v).expect("three withdrawn");
    let mut at = v.clone();
    at.push(next(&v, &[OWN], |a| {
        a.release_floor = 4;
        a.withdrawn = vec![(6, h(0x61))];
    }));
    assert_eq!(check(&at), Err((4, ChainFault::WithdrawnShrunk)));
    let mut past = v.clone();
    past.push(next(&v, &[OWN], |a| {
        a.release_floor = 5;
        a.withdrawn = vec![(6, h(0x61))];
    }));
    check(&past).expect("floor passes (4, x)");
}

/// A device path broken on one side only.
#[test]
fn device_path_links_both_seq_and_prev() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let v0 = chain.view(0).expect("v0");
    let r1 = rseal(REL, 1, None, PACK1, 1_700_000_300_000);
    let wrong_prev = rseal(REL, 2, Some(h(0xee)), b"pack 2", 2);
    let wrong_seq = rseal(REL, 3, Some(sid(&r1)), b"pack 3", 3);
    let good = rseal(REL, 2, Some(sid(&r1)), b"pack 2", 2);
    let more = rseal(REL, 3, Some(sid(&good)), b"pack 3", 3);
    for (what, s) in [("prev only", &wrong_prev), ("seq only", &wrong_seq)] {
        let path = [r1.clone(), s.clone()];
        let broken = (1, ReleaseFault::PathBroken);
        assert_eq!(position_status(&v0, &path).map_err(|e| (e.index, e.fault)), Err(broken), "{what}");
        assert_eq!(path_entries(&path).map_err(|e| (e.index, e.fault)), Err(broken), "{what}");
        assert_eq!(rfault(verify_release_chain(&v0, &path, one(&more))), (1, ReleaseFault::PathBroken), "{what}");
    }
    assert_eq!(verify_release_chain(&v0, &[r1, good], one(&more)), Ok((3, sid(&more))));
}

/// A base view does not know keys added later.
#[test]
fn base_view_does_not_know_later_keys() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let v0 = chain.view(0).expect("v0");
    let v2 = chain.latest();
    assert_eq!(v0.ever_role(&epk(AUTO2)), None);
    assert!(!v0.knows(&epk(AUTO2).bytes()));
    assert!(!v0.knows(&epk(OWN2).bytes()));
    assert_eq!(v2.ever_role(&epk(AUTO2)), Some(Role::Automation));
    assert!(v2.knows(&epk(AUTO2).bytes()));
    let z = [ActorKey {
        actor: "z".into(),
        key: epk(AUTO2),
        revoked: false,
    }];
    let base = TrustView::new(v0, &z, h(0x77));
    assert!(base.conflicts().is_empty());
    assert_eq!(base.signer_of(&epk(AUTO2)), Some(Signer::Actor("z".into())));
    assert!(!base.was_key_of("automation", &epk(AUTO2)));
    let now = TrustView::new(v2, &z, h(0x77));
    assert_eq!(now.conflicts().len(), 1);
    assert_eq!(now.signer_of(&epk(AUTO2)), Some(Signer::Role(Role::Automation)));
}

/// Listing a revoked key again for the same actor does not
/// revive it, in either order.
#[test]
fn second_listing_cannot_unrevoke() {
    let chain = verify_anchor_chain(&golden(), &genesis(), None).expect("chain");
    let ak = |revoked: bool| ActorKey {
        actor: "s".into(),
        key: epk(0x16),
        revoked,
    };
    for order in [[ak(true), ak(false)], [ak(false), ak(true)]] {
        let tv = TrustView::new(chain.latest(), &order, h(0x77));
        assert!(tv.conflicts().is_empty());
        assert_eq!(tv.signer_of(&epk(0x16)), None);
        assert!(!tv.may_sign("s", &epk(0x16)));
        assert!(tv.was_key_of("s", &epk(0x16)));
    }
}

fn token(label: &str) -> PublicKey {
    let line: &[u8] = match label {
        "owner-1" => include_bytes!("data/token_rsa/owner-1.pub"),
        "owner-2" => include_bytes!("data/token_rsa/owner-2.pub"),
        "maintainer-1" => include_bytes!("data/token_rsa/maintainer-1.pub"),
        "maintainer-2" => include_bytes!("data/token_rsa/maintainer-2.pub"),
        "release-1" => include_bytes!("data/token_rsa/release-1.pub"),
        _ => include_bytes!("data/token_rsa/release-2.pub"),
    };
    PublicKey::from_openssh_line(line).expect("token key")
}

fn sorted(mut k: Vec<PublicKey>) -> Vec<PublicKey> {
    k.sort_by_key(PublicKey::bytes);
    k
}

/// An anchor chain shaped like the real one, with the six
/// token public keys and filler signatures (no signing secret here).
#[test]
fn token_keys_chain_shape_and_refusals() {
    let filler = |k: &PublicKey| cretula::evidence::Sig::new(k.clone(), &[0x5b; 512]).expect("sig");
    let owners = sorted(vec![token("owner-1"), token("owner-2")]);
    let mut g = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: owners.clone(),
        maintainer_keys: sorted(vec![token("maintainer-1"), token("maintainer-2")]),
        release_keys: sorted(vec![token("release-1"), token("release-2")]),
        automation_keys: vec![epk(AUTO)],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: owners.iter().map(filler).collect(),
    };
    g.check().expect("token genesis");
    let bytes = g.encode().expect("encode");
    assert!(bytes.len() < 32 << 10);
    assert_eq!(AnchorStatement::decode(&bytes).expect("decode"), g);
    // Both owners "sign": the signer set matches, the RSA verifier refuses.
    assert_eq!(fault(verify_anchor_chain(one(&g), &id(&g), None)), (0, ChainFault::BadSignature, 0));
    // One owner only: the signer set is short.
    g.sigs.truncate(1);
    assert_eq!(fault(verify_anchor_chain(one(&g), &id(&g), None)), (0, ChainFault::Signers, 0));

    // A release seal under a token release key: the shape passes, the
    // filler signature does not.
    let rel1 = token("release-1");
    let v = view3(|a| a.release_keys = sorted(vec![epk(REL2), rel1.clone()]));
    let mut s = rseal(REL2, 1, None, b"rsa pack", 12);
    s.sig = filler(&rel1);
    assert_eq!(s.check(), Ok(()));
    assert_eq!(rfault(verify_release_chain(&v, &[], one(&s))), (0, ReleaseFault::BadSignature));
}

/// Every path of 1 to 5 positions over four keys (leaked,
/// current, retired, never a release key) and two ids per position (the
/// cut's id where a cut sits, or another): a returned `last_good`, taken as
/// a path of its own, re-judges as Valid.
#[test]
fn every_last_good_re_judges_as_valid() {
    let r1 = rseal(REL, 1, None, PACK1, 1_700_000_300_000);
    let n2 = rseal(REL2, 2, Some(sid(&r1)), b"new 2", 4);
    let n3 = rseal(REL2, 3, Some(sid(&n2)), b"new 3", 5);
    let views = [
        ("compromised cut (3, n3)", Revocation::Compromised, (3, sid(&n3))),
        ("compromised cut (5, ..)", Revocation::Compromised, (5, h(0x55))),
        ("retired cut (3, n3)", Revocation::Retired, (3, sid(&n3))),
    ];
    let keys4 = [epk(REL2), epk(OWN3), epk(REL), epk(X)];
    for (what, kind, cut) in views {
        let v = view3(move |a| {
            a.release_keys = keys(&[OWN3]);
            a.revoked.push(revoke(REL2, Role::Release, kind, Some(cut)));
        });
        let cut_id = |seq: u64| v.cuts().find(|(c, _)| *c == seq).map(|(_, id)| id);
        let (mut paths, mut voided, mut bad) = (0u32, 0u32, 0u32);
        for len in 1..=5u32 {
            for code in 0..8u32.pow(len) {
                let path: Vec<PathEntry> = (0..len)
                    .map(|i| {
                        let pick = (code >> (3 * i)) & 7;
                        let seq = u64::from(i) + 1;
                        let plain = cut_id(seq).unwrap_or(h(u8::try_from(seq).expect("seq")));
                        PathEntry {
                            seq,
                            seal_id: if pick & 4 == 0 { plain } else { h(0x80 + u8::try_from(seq).expect("seq")) },
                            key: keys4[(pick & 3) as usize].clone(),
                        }
                    })
                    .collect();
                paths += 1;
                if let Ok(Position::Voided { last_good }) = position_status_of(&v, &path) {
                    voided += 1;
                    if let Some((seq, id)) = last_good {
                        let n = usize::try_from(seq).expect("seq");
                        let back = &path[..n];
                        assert_eq!(back.last().map(|e| (e.seq, e.seal_id)), Some((seq, id)));
                        if position_status_of(&v, back) != Ok(Position::Valid) {
                            bad += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(paths, 37_448, "{what}");
        assert!(voided > 0, "{what}");
        assert_eq!(bad, 0, "{what}: a last_good that does not re-judge as Valid");
    }
}
