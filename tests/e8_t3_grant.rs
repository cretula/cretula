// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! whole-grant decisions (`guard::grant`) against
//! `tests/ref_py/e8_t3_grant_vectors.json` (computed by `e8_ref.py`), and
//! with real signatures in a real trust view. Every key is made here from a
//! fixed test seed and is test only.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::evidence::{
    ActorKey, AnchorStatement, Batch, CarryStanding, GateStamp, NAMESPACE, OBJECT_GRANT, PublicKey, Revocation, Revoked,
    Role, Scope, Seal, Sig, TrustView, VerifiedSeal, carry_targets, grant_signing_message, grant_verdict,
    verify_anchor_chain,
};
use cretula::guard::ReasonInstance;
use cretula::guard::grant::{
    DIMENSIONS, Decision, EXCEEDED, EXPIRING_MS, Found, Pending, REJECT_ORDER, Signer, SignerRole, Trust, Usage, Use,
    carried, carry_object, decide, first_acceptance, grant_w, is_small, issuer_fits, limits_five, needs_second,
    signature_layer, signers_of, w_of,
};
use cretula::hash::sha512::sha512;
use cretula::systables::{Grant, GrantLimits, SignedGrant, SystemRecord};
use e4_common::{public_key, seed, sshsig_data, sshsig_sign};

const VECTORS: &str = include_str!("ref_py/e8_t3_grant_vectors.json");

// Test-only key seeds.
const OWN: u8 = 1;
const ADA: u8 = 2;
const OWN2: u8 = 3;
const MNT: u8 = 4;
const OWN_OLD: u8 = 5;
const STRANGER: u8 = 8;
const AUTO: u8 = 9;
const MNT2: u8 = 14;

const EXP: i64 = 9_000_000_000_000;
const HOUR: i64 = 3_600_000;
const GID: Hash = Hash([0x5A; 32]);
const SESS: Hash = Hash([0xAB; 32]);

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

// ---------------------------------------------------------------- a second frame of one key

type Sc = [u64; 4];
const L: Sc = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];

fn sc_ge(a: &Sc, b: &Sc) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sc_sub(a: &Sc, b: &Sc) -> Sc {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, o1) = a[i].overflowing_sub(b[i]);
        let (d2, o2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(o1 || o2);
    }
    out
}

fn sc_add(a: &Sc, b: &Sc) -> Sc {
    let mut out = [0u64; 4];
    let mut c = 0u64;
    for i in 0..4 {
        let (s1, o1) = a[i].overflowing_add(b[i]);
        let (s2, o2) = s1.overflowing_add(c);
        out[i] = s2;
        c = u64::from(o1 || o2);
    }
    if sc_ge(&out, &L) { sc_sub(&out, &L) } else { out }
}

fn sc_reduce(bytes: &[u8]) -> Sc {
    let mut r: Sc = [0; 4];
    for byte in bytes.iter().rev() {
        for bit in (0..8).rev() {
            r = sc_add(&r, &r);
            if (byte >> bit) & 1 == 1 {
                r = sc_add(&r, &[1, 0, 0, 0]);
            }
        }
    }
    r
}

fn sc_mul(a: &Sc, b: &Sc) -> Sc {
    let mut r: Sc = [0; 4];
    for i in (0..256).rev() {
        r = sc_add(&r, &r);
        if (b[i / 64] >> (i % 64)) & 1 == 1 {
            r = sc_add(&r, a);
        }
    }
    r
}

fn clamped(seed_bytes: &[u8; 32]) -> [u8; 32] {
    let hash = sha512(seed_bytes);
    let mut a = [0u8; 32];
    a.copy_from_slice(&hash[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    a
}

/// An Ed25519 SSHSIG signature by `by` over `msg` with the nonce scalar of
/// seed `nonce` instead of the RFC 8032 one: as valid, different bytes.
fn sig_with_nonce(by: u8, nonce: u8, msg: &[u8]) -> Sig {
    let data = sshsig_data(NAMESPACE, msg);
    let pk = public_key(&seed(by));
    let big_r = public_key(&seed(nonce));
    let k = sc_reduce(&sha512(&[big_r.as_slice(), &pk, &data].concat()));
    let s = sc_add(&sc_reduce(&clamped(&seed(nonce))), &sc_mul(&k, &sc_reduce(&clamped(&seed(by)))));
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&big_r);
    for (i, limb) in s.iter().enumerate() {
        out[32 + 8 * i..40 + 8 * i].copy_from_slice(&limb.to_le_bytes());
    }
    Sig::ed25519(pk, out)
}

// ---------------------------------------------------------------- view

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| key(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement, signers: &[u8]) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    let mut sigs: Vec<Sig> = signers.iter().map(|s| sig_over(*s, &msg)).collect();
    sigs.sort_by_key(|g| g.key().bytes());
    a.sigs = sigs;
    a
}

/// Owners `OWN`, `OWN2` (added in statement 1) and `OWN_OLD` (revoked there); maintainers
/// `MNT`, `MNT2`; automation `AUTO`; `_actors` key `ADA`.
fn view() -> TrustView {
    let s0 = sign_anchor(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[OWN, OWN_OLD]),
            maintainer_keys: keys(&[MNT, MNT2]),
            release_keys: vec![],
            automation_keys: keys(&[AUTO]),
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        &[OWN, OWN_OLD],
    );
    let id0 = s0.id().expect("id");
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(id0);
    s1.owner_keys = keys(&[OWN, OWN2]);
    s1.revoked = vec![Revoked {
        key: key(OWN_OLD),
        role: Role::Owner,
        kind: Revocation::Retired,
        cut: None,
    }];
    let s1 = sign_anchor(s1, &[OWN, OWN2]);
    let anchor = verify_anchor_chain(&[s0, s1], &id0, None).expect("chain").latest();
    let actors = [ActorKey {
        actor: "ada".into(),
        key: key(ADA),
        revoked: false,
    }];
    TrustView::new(anchor, &actors, h(0x77))
}

// ---------------------------------------------------------------- grants

fn grant(issued_by: &str, limits: [u32; 3], level: u8, loss: u32) -> Grant {
    Grant {
        actor: "ada".into(),
        scope: "notes".into(),
        tables: vec!["notes".into()],
        limits: GrantLimits {
            insert: limits[0],
            modify: limits[1],
            delete: limits[2],
        },
        max_level_touched: level,
        max_loss_weight: loss,
        expires_ms: EXP,
        instruction_ref: "ref-1".into(),
        instruction_hash: h(0x0f),
        issued_by: issued_by.into(),
    }
}

fn message(g: &Grant) -> Vec<u8> {
    let bare = SignedGrant {
        grant: g.clone(),
        sigs: vec![],
    };
    grant_signing_message(&bare.id().expect("id"))
}

fn with_sigs(g: Grant, sigs: &[Sig]) -> SignedGrant {
    let mut blobs: Vec<Vec<u8>> = sigs.iter().map(Sig::blob).collect();
    blobs.sort();
    SignedGrant { grant: g, sigs: blobs }
}

fn signed(g: Grant, signers: &[u8]) -> SignedGrant {
    let msg = message(&g);
    let sigs: Vec<Sig> = signers.iter().map(|s| sig_over(*s, &msg)).collect();
    with_sigs(g, &sigs)
}

/// A signature by `by` over another message: framed right, math wrong.
fn broken(by: u8) -> Sig {
    sig_over(by, b"not the grant")
}

fn stamp(v: &TrustView, g: &SignedGrant) -> Option<&'static str> {
    let s = first_acceptance(v, g, 1_000).expect("stamp");
    assert_eq!(s.counts, s.reason.is_none());
    assert_eq!(s.event_ms, 1_000);
    // The model over resolved signers agrees with the stamp.
    let model = signature_layer(&g.grant, &signers_of(v, g).expect("signers"));
    assert_eq!(model, s.reason, "model and stamp differ for {:?}", g.grant.issued_by);
    s.reason
}

#[test]
fn w_is_over_the_signed_limits() {
    let l = |i, m, d| GrantLimits {
        insert: i,
        modify: m,
        delete: d,
    };
    assert_eq!(grant_w(&l(1, 1, 1), 0), 21);
    assert_eq!(grant_w(&l(0, 0, 2000), 0), 30_000);
    assert_eq!(grant_w(&l(1, 0, 0), 4), 16);
    assert_eq!(grant_w(&l(1, 0, 0), 5), 16, "a level above 4 weighs 16");
    assert_eq!(grant_w(&l(1, 0, 0), 255), 16);
    let max = u32::MAX;
    assert_eq!(grant_w(&l(max, max, max), 255), i64::from(max) * 21 * 16, "no overflow");
    for (lv, wt) in [(0u8, 1i64), (1, 2), (2, 4), (3, 8), (4, 16)] {
        assert_eq!(grant_w(&l(0, 1, 0), lv), 5 * wt);
    }
    // Small: three conditions, each boundary.
    let small = |limits, level, loss| is_small(&grant("maintainer", limits, level, loss));
    assert!(small([10_000, 0, 0], 0, 0));
    assert!(!small([10_001, 0, 0], 0, 0));
    assert!(small([0, 0, 1], 3, 0));
    assert!(!small([0, 0, 1], 4, 0));
    assert!(small([1, 0, 0], 4, 0));
    assert!(small([1, 0, 0], 0, 50));
    assert!(!small([1, 0, 0], 0, 51));
    assert!(!needs_second(&grant("owner", [20_000, 0, 0], 0, 0)));
    assert!(needs_second(&grant("owner", [20_001, 0, 0], 0, 0)));
    assert!(issuer_fits(&grant("owner", [20_001, 0, 0], 0, 99)));
    assert!(!issuer_fits(&grant("maintainer", [10_001, 0, 0], 0, 0)));
    assert!(!issuer_fits(&grant("ada", [1, 0, 0], 0, 0)));
    assert_eq!(limits_five(&grant("owner", [1, 2, 3], 4, 5)), [1, 2, 3, 4, 5]);
}

// ---------------------------------------------------------------- first acceptance (real keys)

#[test]
fn first_acceptance_boundaries() {
    let v = view();
    let st = |by: &str, limits, level, loss, signers: &[u8]| stamp(&v, &signed(grant(by, limits, level, loss), signers));
    let role = Some("grant-role");
    assert_eq!(st("maintainer", [10_000, 0, 0], 0, 0, &[MNT]), None);
    assert_eq!(st("maintainer", [10_001, 0, 0], 0, 0, &[MNT]), role, "10,001 with only a maintainer");
    assert_eq!(st("maintainer", [10_001, 0, 0], 0, 0, &[MNT, OWN]), role, "issuer still maintainer");
    assert_eq!(st("owner", [10_001, 0, 0], 0, 0, &[OWN]), None);
    assert_eq!(st("owner", [20_000, 0, 0], 0, 0, &[OWN]), None);
    assert_eq!(st("owner", [20_001, 0, 0], 0, 0, &[OWN]), role);
    assert_eq!(st("owner", [20_001, 0, 0], 0, 0, &[OWN, MNT]), None);
    assert_eq!(st("owner", [20_001, 0, 0], 0, 0, &[OWN, OWN2]), role, "a second owner is not a maintainer");
    assert_eq!(st("maintainer", [20_001, 0, 0], 0, 0, &[MNT, MNT2]), role, "two maintainers");
    assert_eq!(st("owner", [20_001, 0, 0], 0, 0, &[MNT, MNT2]), role, "no owner key");
    assert_eq!(st("maintainer", [0, 0, 1], 4, 0, &[MNT]), role, "D4 deletes");
    assert_eq!(st("maintainer", [0, 0, 1], 3, 0, &[MNT]), None);
    assert_eq!(st("maintainer", [10, 0, 0], 4, 0, &[MNT]), None, "D4 without deletes");
    assert_eq!(st("owner", [0, 0, 1], 4, 0, &[OWN]), None);
    assert_eq!(st("maintainer", [1, 0, 0], 0, 50, &[MNT]), None);
    assert_eq!(st("maintainer", [1, 0, 0], 0, 51, &[MNT]), role, "loss over 50");
    assert_eq!(st("owner", [1, 0, 0], 0, 51, &[OWN]), None);
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[]), Some("grant-unsigned"));
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[STRANGER]), role, "no role key");
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[OWN, STRANGER]), None, "a stranger adds nothing, spoils nothing");
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[OWN, AUTO, ADA]), None);
    assert_eq!(st("maintainer", [1, 0, 0], 0, 0, &[AUTO]), role, "automation");
    assert_eq!(st("maintainer", [1, 0, 0], 0, 0, &[ADA]), role, "_actors key");
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[OWN_OLD]), role, "revoked owner key");
    assert_eq!(st("owner", [1, 0, 0], 0, 0, &[MNT]), role, "maintainer key on an owner grant");
    assert_eq!(st("ada", [1, 0, 0], 0, 0, &[OWN]), role, "issuer not a role");
    assert!(first_acceptance(&v, &signed(grant("owner", [1, 0, 0], 0, 0), &[OWN]), 0).is_err());
}

#[test]
fn w_uses_signed_limits_not_use() {
    let v = view();
    // A maintainer signs 2,000 deletes at level 0: W = 30,000, not small.
    let g = signed(grant("maintainer", [0, 0, 2000], 0, 0), &[MNT]);
    assert_eq!(w_of(&g.grant), 30_000);
    assert_eq!(stamp(&v, &g), Some("grant-role"));
    // E4's signature layer alone (no second signer asked) would let it in.
    assert!(grant_verdict(&v, &g, false, 1_000).expect("e4").counts);
    let owner_alone = signed(grant("owner", [0, 0, 2000], 0, 0), &[OWN]);
    assert_eq!(stamp(&v, &owner_alone), Some("grant-role"));
    let pair = signed(grant("owner", [0, 0, 2000], 0, 0), &[OWN, MNT]);
    assert_eq!(stamp(&v, &pair), None);
    // A grant signed small stays small whatever is used later.
    let small = grant("maintainer", [10, 0, 0], 0, 0);
    let sm = signed(small.clone(), &[MNT]);
    let st = first_acceptance(&v, &sm, 1_000).expect("stamp");
    let mut u = use_of(Found::Present {
        grant: &small,
        trust: Trust::Stamp(&st),
    });
    u.used.insert = 50_000;
    assert_eq!(decide(Some(&u)).expect("decide"), Decision::Exceeded(vec!["grant-exceeded-insert"]));
}

#[test]
fn bad_signature_comes_before_role() {
    let v = view();
    // Role fails too (maintainer, 10,001), but the broken signature wins.
    let g = grant("maintainer", [10_001, 0, 0], 0, 0);
    let one_bad = with_sigs(g.clone(), &[broken(MNT)]);
    assert_eq!(stamp(&v, &one_bad), Some("grant-bad-signature"));
    let msg = message(&g);
    let good_and_bad = with_sigs(g, &[sig_over(MNT, &msg), broken(STRANGER)]);
    assert_eq!(stamp(&v, &good_and_bad), Some("grant-bad-signature"));
    // A broken stranger signature beside a good owner one rejects the grant.
    let og = grant("owner", [1, 0, 0], 0, 0);
    let msg = message(&og);
    assert_eq!(stamp(&v, &with_sigs(og, &[sig_over(OWN, &msg), broken(STRANGER)])), Some("grant-bad-signature"));
}

#[test]
fn one_key_in_two_frames_is_one_signer() {
    let v = view();
    let g = grant("owner", [20_001, 0, 0], 0, 0);
    let msg = message(&g);
    let a = sig_over(OWN, &msg);
    let b = sig_with_nonce(OWN, 101, &msg);
    assert_ne!(a.blob(), b.blob());
    assert!(b.verify(&msg).is_ok(), "the second frame is a valid signature");
    let twice = with_sigs(g.clone(), &[a.clone(), b]);
    assert_eq!(twice.signatures().expect("frames").len(), 2);
    assert_eq!(stamp(&v, &twice), Some("grant-role"), "20,001 by one owner key in two frames");
    // Two frames of one maintainer key next to the owner: one second signer, enough.
    let m1 = sig_over(MNT, &msg);
    let m2 = sig_with_nonce(MNT, 102, &msg);
    assert_eq!(stamp(&v, &with_sigs(g.clone(), &[a.clone(), m1, m2])), None);
    // The same frame twice is not a valid list.
    let dup = SignedGrant {
        grant: g.clone(),
        sigs: vec![a.blob(), a.blob()],
    };
    assert!(dup.signatures().is_err());
    assert_eq!(first_acceptance(&v, &dup, 1_000).expect("stamp").reason, Some("grant-bad-signature"));
    // The model over signers dedupes by key as well, whatever the frames say.
    let own = key(OWN).bytes();
    let frames = [
        Signer {
            key: own.clone(),
            role: Some(SignerRole::Owner),
            verifies: true,
        },
        Signer {
            key: own,
            role: Some(SignerRole::Maintainer),
            verifies: true,
        },
    ];
    assert_eq!(signature_layer(&g, &frames), Some("grant-role"));
}

// ---------------------------------------------------------------- carry

fn seal(by: u8, scope: Scope, root: Hash, actor: &str, time_ms: i64) -> Seal {
    let mut x = Seal {
        scope,
        root,
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: actor.into(),
        time_ms,
        sig: Sig::ed25519(public_key(&seed(by)), [0; 64]),
    };
    x.sig = sig_over(by, &x.signing_message().expect("msg"));
    x
}

fn carry_of(items: &[(Hash, Hash)]) -> (Batch, VerifiedSeal) {
    let b = Batch::sorted(
        "owner",
        items.iter().map(|(id, rh)| ("_grants".to_owned(), id.to_hex(), *rh)).collect(),
        vec![],
        vec![],
    );
    let s = seal(OWN, Scope::Carry, b.root().expect("root"), "owner", 2_000);
    (b, s.verified().expect("verified"))
}

#[test]
fn carry_takes_only_grants_whose_first_stamp_counted() {
    let v = view();
    let ok = signed(grant("owner", [1, 0, 0], 0, 0), &[OWN]);
    let role = signed(grant("maintainer", [15_000, 0, 0], 0, 0), &[MNT]);
    let moved = signed(grant("owner", [2, 0, 0], 0, 0), &[OWN]);
    let bg = grant("owner", [3, 0, 0], 0, 0);
    let bad = with_sigs(bg.clone(), &[sig_over(OWN, &message(&bg)), broken(MNT)]);
    let ids: Vec<Hash> = [&ok, &role, &moved, &bad].iter().map(|g| g.id().expect("id")).collect();
    let rh = |i: usize| h(0xc0 + u8::try_from(i).expect("small"));
    let stamps: Vec<GateStamp> =
        [&ok, &role, &moved, &bad].iter().map(|g| first_acceptance(&v, g, 1_000).expect("stamp")).collect();
    assert!(stamps[0].counts && stamps[2].counts);
    assert_eq!(stamps[1].reason, Some("grant-role"));
    assert_eq!(stamps[3].reason, Some("grant-bad-signature"));
    // `moved` is named at another version than the stored one.
    let (b, x) = carry_of(&[(ids[0], rh(0)), (ids[1], rh(1)), (ids[2], h(0xee)), (ids[3], rh(3))]);
    let all = [&ok, &role, &moved, &bad];
    let lookup_with = |liar: bool| {
        let (stamps, ids, all) = (&stamps, &ids, &all);
        move |table: &str, id: &str| {
            let i = ids.iter().position(|g| g.to_hex() == id)?;
            (table == "_grants").then(|| {
                let mut st = stamps[i];
                if liar {
                    st = GateStamp {
                        counts: true,
                        reason: None,
                        event_ms: st.event_ms,
                    };
                }
                carry_object(all[i], rh(i), &st)
            })
        }
    };
    let got = carry_targets(&v, &x, &b, lookup_with(false));
    assert_eq!(got, vec![(OBJECT_GRANT, ids[0])]);
    assert!(carried(&got, &ids[0]));
    assert!(!carried(&got, &ids[1]));
    assert!(!carried(&[(1, ids[0])], &ids[0]), "a claim kind is not a grant");
    // A caller that claims every stamp counted still gets no grant whose
    // version differs or whose signatures do not all verify.
    let mut got = carry_targets(&v, &x, &b, lookup_with(true));
    got.sort();
    let mut want = vec![(OBJECT_GRANT, ids[0]), (OBJECT_GRANT, ids[1])];
    want.sort();
    assert_eq!(got, want);
    // E4's stamp alone would have carried the maintainer's 15,000 grant.
    let e4 = grant_verdict(&v, &role, false, 1_000).expect("e4");
    assert_eq!(CarryStanding::of_stamp(&e4), CarryStanding::Counted);
    assert_eq!(CarryStanding::of_stamp(&stamps[1]), CarryStanding::NotCarried);
}

// ---------------------------------------------------------------- use

fn base_grant() -> Grant {
    grant("owner", [3, 2, 1], 2, 7)
}

const COUNTED: GateStamp = GateStamp {
    counts: true,
    reason: None,
    event_ms: 1_000,
};

fn use_of(found: Found<'_>) -> Use<'_> {
    Use {
        found,
        voided: false,
        actor: "ada",
        tables: &["notes"],
        in_scope: true,
        event_ms: EXP - HOUR - 1,
        ci: false,
        used: Usage::default(),
    }
}

fn stamped<'a>(grant: &'a Grant, st: &'a GateStamp) -> Use<'a> {
    use_of(Found::Present {
        grant,
        trust: Trust::Stamp(st),
    })
}

fn code(u: &Use<'_>) -> Decision {
    decide(Some(u)).expect("decide")
}

#[test]
fn not_cited_and_missing_are_apart() {
    assert_eq!(decide(None).expect("decide"), Decision::NotCited);
    assert!(Decision::NotCited.pending(&GID, &SESS).expect("pending").is_empty());
    assert!(Decision::NotCited.reasons(&GID).expect("reasons").is_empty());
    let missing = code(&use_of(Found::Missing));
    assert_eq!(missing, Decision::Rejected("grant-missing"));
    assert_eq!(missing.pending(&GID, &SESS).expect("pending").len(), 1);
}

#[test]
fn first_rejection_in_order() {
    let g = base_grant();
    let none: [Signer; 0] = [];
    let bad = [Signer {
        key: vec![1; 32],
        role: Some(SignerRole::Owner),
        verifies: false,
    }];
    let maint = [Signer {
        key: vec![4; 32],
        role: Some(SignerRole::Maintainer),
        verifies: true,
    }];
    let stranger = [Signer {
        key: vec![8; 32],
        role: None,
        verifies: true,
    }];
    let all_bad = |found| Use {
        found,
        voided: true,
        actor: "bob",
        tables: &["other"],
        in_scope: false,
        event_ms: EXP,
        ci: true,
        used: Usage {
            insert: 9,
            modify: 9,
            delete: 9,
            level: 9,
            loss: 9,
        },
    };
    let present = |trust| Found::Present { grant: &g, trust };
    let mut seen = Vec::new();
    for found in [
        Found::Missing,
        Found::Unreadable,
        Found::SameStep,
        present(Trust::Signers(&none)),
        present(Trust::Signers(&bad)),
        present(Trust::Signers(&stranger)),
    ] {
        seen.extend(code(&all_bad(found)).codes());
    }
    let mut u = all_bad(present(Trust::Stamp(&COUNTED)));
    seen.extend(code(&u).codes());
    u.voided = false;
    seen.extend(code(&u).codes());
    u.actor = "ada";
    u.tables = &["notes"];
    u.in_scope = true;
    seen.extend(code(&u).codes());
    u.event_ms = EXP - 1;
    seen.extend(code(&u).codes());
    assert_eq!(seen, REJECT_ORDER);
    u.event_ms = EXP - HOUR - 1;
    assert_eq!(code(&u), Decision::Exceeded(EXCEEDED.to_vec()));
    // A maintainer key on an owner grant is `grant-role` (step 6 above used a stranger).
    let m = Use {
        found: present(Trust::Signers(&maint)),
        ..use_of(Found::Missing)
    };
    assert_eq!(code(&m), Decision::Rejected("grant-role"));
}

#[test]
fn stamps_are_read_strictly() {
    let g = base_grant();
    let role = GateStamp {
        counts: false,
        reason: Some("grant-role"),
        event_ms: 1_000,
    };
    let u = stamped;
    assert_eq!(code(&u(&g, &COUNTED)), Decision::Allowed);
    assert_eq!(code(&u(&g, &role)), Decision::Rejected("grant-role"));
    for (counts, reason) in [(false, Some("malformed")), (true, Some("grant-role")), (false, None), (false, Some("key-revoked"))] {
        let st = GateStamp {
            counts,
            reason,
            event_ms: 1_000,
        };
        assert!(decide(Some(&u(&g, &st))).is_err(), "{counts} {reason:?}");
    }
}

#[test]
fn expiry_boundaries() {
    let g = base_grant();
    let at = |t: i64, ci: bool| {
        let mut u = use_of(Found::Present {
            grant: &g,
            trust: Trust::Stamp(&COUNTED),
        });
        u.event_ms = t;
        u.ci = ci;
        code(&u)
    };
    assert_eq!(EXPIRING_MS, HOUR);
    assert_eq!(at(EXP - 1, false), Decision::Allowed);
    assert_eq!(at(EXP, false), Decision::Rejected("grant-expired"));
    assert_eq!(at(EXP, true), Decision::Rejected("grant-expired"), "expired wins over expiring");
    assert_eq!(at(EXP - HOUR, true), Decision::Rejected("grant-expiring"), "exactly one hour");
    assert_eq!(at(EXP - HOUR - 1, true), Decision::Allowed, "one millisecond outside");
    assert_eq!(at(EXP - HOUR, false), Decision::Allowed, "no margin outside CI");
    assert_eq!(at(EXP - 1, true), Decision::Rejected("grant-expiring"));
    let mut u = use_of(Found::Present {
        grant: &g,
        trust: Trust::Stamp(&COUNTED),
    });
    u.event_ms = 0;
    assert!(decide(Some(&u)).is_err());
}

#[test]
fn scope_actor_and_tables() {
    let mut g = base_grant();
    g.tables = vec!["notes".into(), "places".into()];
    let ok = || {
        use_of(Found::Present {
            grant: &g,
            trust: Trust::Stamp(&COUNTED),
        })
    };
    assert_eq!(code(&ok()), Decision::Allowed);
    let mut u = ok();
    u.tables = &["places", "notes"];
    assert_eq!(code(&u), Decision::Allowed);
    u.tables = &[];
    assert_eq!(code(&u), Decision::Allowed);
    u.tables = &["notes", "other"];
    assert_eq!(code(&u), Decision::Rejected("grant-mismatch"));
    let mut u = ok();
    u.in_scope = false;
    assert_eq!(code(&u), Decision::Rejected("grant-mismatch"));
    let mut u = ok();
    u.actor = "bob";
    assert_eq!(code(&u), Decision::Rejected("grant-mismatch"));
    let mut u = ok();
    u.voided = true;
    assert_eq!(code(&u), Decision::Rejected("grant-voided"));
}

#[test]
fn quota_and_pending_keys() {
    let g = base_grant();
    let mut u = use_of(Found::Present {
        grant: &g,
        trust: Trust::Stamp(&COUNTED),
    });
    u.used = Usage {
        insert: 3,
        modify: 2,
        delete: 1,
        level: 2,
        loss: 7,
    };
    assert_eq!(code(&u), Decision::Allowed, "at the limits");
    for (i, dim) in DIMENSIONS.iter().enumerate() {
        let mut v = u;
        let mut five = [3, 2, 1, 2, 7];
        five[i] += 1;
        v.used = Usage {
            insert: five[0],
            modify: five[1],
            delete: five[2],
            level: five[3],
            loss: five[4],
        };
        let d = code(&v);
        assert_eq!(d, Decision::Exceeded(vec![EXCEEDED[i]]));
        let p = d.pending(&GID, &SESS).expect("pending");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].kind(), 18);
        assert_eq!(p[0].parts(), vec![GID.0.to_vec(), SESS.0.to_vec(), dim.as_bytes().to_vec()]);
    }
    u.used.insert = 4;
    u.used.loss = 8;
    let d = code(&u);
    assert_eq!(d, Decision::Exceeded(vec!["grant-exceeded-insert", "grant-exceeded-loss"]));
    assert!(d.pending(&GID, &SESS).expect("pending").iter().all(|p| p.kind() == 18), "never also GuardRejected");
    u.used.delete = -1;
    assert!(decide(Some(&u)).is_err());
    // Any other rejection is one GuardRejected keyed by its reason key.
    let r = Decision::Rejected("grant-expired");
    let p = r.pending(&GID, &SESS).expect("pending");
    let want = ReasonInstance::new("grant-expired", Some("_grants"), None, Some(&GID.to_hex())).expect("instance");
    assert_eq!(p, vec![Pending::GuardRejected {
        session: SESS,
        reason_key: want.key().expect("key"),
    }]);
    assert_eq!(p[0].kind(), 20);
    assert_eq!(p[0].parts(), vec![SESS.0.to_vec(), want.key().expect("key").0.to_vec()]);
    let un = Pending::Unconfirmed {
        session: SESS,
        change_digest: h(0x33),
    };
    assert_eq!((un.kind(), un.parts()), (17, vec![SESS.0.to_vec(), h(0x33).0.to_vec()]));
    assert!(Decision::Allowed.pending(&GID, &SESS).expect("pending").is_empty());
}

// ---------------------------------------------------------------- Python vectors

enum Json {
    Str(String),
    Num(i64),
    Bool(bool),
    Null,
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, k: &str) -> &Json {
        let Json::Obj(m) = self else { panic!("object") };
        &m.iter().find(|(n, _)| n == k).unwrap_or_else(|| panic!("no key {k}")).1
    }

    fn arr(&self) -> &[Json] {
        let Json::Arr(a) = self else { panic!("array") };
        a
    }

    fn str(&self) -> &str {
        let Json::Str(s) = self else { panic!("string") };
        s
    }

    fn num(&self) -> i64 {
        let Json::Num(n) = self else { panic!("number") };
        *n
    }

    fn show(&self) -> String {
        match self {
            Json::Str(s) => format!("\"{s}\""),
            Json::Num(n) => n.to_string(),
            Json::Bool(b) => b.to_string(),
            Json::Null => "null".into(),
            Json::Arr(a) => format!("[{}]", a.iter().map(Json::show).collect::<Vec<_>>().join(",")),
            Json::Obj(m) => {
                let mut kv: Vec<String> = m.iter().map(|(k, v)| format!("\"{k}\":{}", v.show())).collect();
                kv.sort();
                format!("{{{}}}", kv.join(","))
            }
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"');
        self.i += 1;
        let start = self.i;
        while self.b[self.i] != b'"' {
            assert_ne!(self.b[self.i], b'\\', "escapes are not used in the vectors");
            self.i += 1;
        }
        let out = std::str::from_utf8(&self.b[start..self.i]).expect("utf8").to_owned();
        self.i += 1;
        out
    }

    fn word(&mut self, w: &str, v: Json) -> Json {
        assert!(self.b[self.i..].starts_with(w.as_bytes()), "bad literal");
        self.i += w.len();
        v
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'"' => Json::Str(self.string()),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            b'[' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    match self.b[self.i] {
                        b']' => {
                            self.i += 1;
                            return Json::Arr(out);
                        }
                        b',' => self.i += 1,
                        _ => out.push(self.value()),
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    match self.b[self.i] {
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(out);
                        }
                        b',' => self.i += 1,
                        _ => {
                            let k = self.string();
                            self.ws();
                            assert_eq!(self.b[self.i], b':');
                            self.i += 1;
                            out.push((k, self.value()));
                        }
                    }
                }
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len() && (self.b[self.i].is_ascii_digit() || self.b[self.i] == b'-') {
                    self.i += 1;
                }
                Json::Num(std::str::from_utf8(&self.b[start..self.i]).expect("num").parse().expect("int"))
            }
        }
    }
}

fn byte_of(hex2: &str) -> u8 {
    u8::from_str_radix(hex2, 16).expect("hex")
}

fn engine_expect(c: &Json) -> Json {
    let lim: Vec<u32> = c.get("limits").arr().iter().map(|j| u32::try_from(j.num()).expect("u32")).collect();
    let g = grant(
        c.get("issued_by").str(),
        [lim[0], lim[1], lim[2]],
        u8::try_from(c.get("level").num()).expect("u8"),
        u32::try_from(c.get("loss").num()).expect("u32"),
    );
    let signers: Vec<Signer> = c
        .get("sigs")
        .arr()
        .iter()
        .map(|s| {
            let s = s.arr();
            Signer {
                key: vec![byte_of(s[0].str()); 32],
                role: match &s[1] {
                    Json::Str(r) if r == "owner" => Some(SignerRole::Owner),
                    Json::Str(r) if r == "maintainer" => Some(SignerRole::Maintainer),
                    Json::Null => None,
                    _ => panic!("role"),
                },
                verifies: matches!(s[2], Json::Bool(true)),
            }
        })
        .collect();
    let flags: Vec<&str> = c.get("flags").arr().iter().map(Json::str).collect();
    let f = |n: &str| flags.contains(&n);
    let found = if f("absent") {
        Found::Missing
    } else if f("masked") {
        Found::Unreadable
    } else if f("same_step") {
        Found::SameStep
    } else {
        Found::Present {
            grant: &g,
            trust: Trust::Signers(&signers),
        }
    };
    let used: Vec<i64> = c.get("used").arr().iter().map(Json::num).collect();
    let u = Use {
        found,
        voided: f("voided"),
        actor: if f("mismatch") { "bob" } else { "ada" },
        tables: &["notes"],
        in_scope: true,
        event_ms: if f("expired") {
            EXP
        } else if f("expiring") {
            EXP - HOUR
        } else {
            EXP - HOUR - 1
        },
        ci: f("ci"),
        used: Usage {
            insert: used[0],
            modify: used[1],
            delete: used[2],
            level: used[3],
            loss: used[4],
        },
    };
    let d = decide(Some(&u)).expect("decide");
    let reasons: Vec<Value> = d.reasons(&GID).expect("reasons").iter().map(ReasonInstance::to_value).collect();
    let pending = d
        .pending(&GID, &SESS)
        .expect("pending")
        .iter()
        .map(|p| {
            Json::Arr(vec![
                Json::Num(i64::from(p.kind())),
                Json::Arr(p.parts().iter().map(|x| Json::Str(hex(x))).collect()),
            ])
        })
        .collect();
    Json::Obj(vec![
        ("codes".into(), Json::Arr(d.codes().into_iter().map(|s| Json::Str(s.into())).collect())),
        ("pending".into(), Json::Arr(pending)),
        ("reasons".into(), Json::Str(hex(&ce::encode(&Value::List(reasons)).expect("ce")))),
        ("small".into(), Json::Bool(is_small(&g))),
        ("w".into(), Json::Num(w_of(&g))),
    ])
}

#[test]
fn python_vectors_match_byte_for_byte() {
    let doc = Parser {
        b: VECTORS.as_bytes(),
        i: 0,
    }
    .value();
    let cases = doc.get("cases").arr();
    assert!(cases.len() >= 40, "case count {}", cases.len());
    let mut seen = std::collections::BTreeSet::new();
    for c in cases {
        let name = c.get("name").str();
        let want = c.get("expect");
        assert_eq!(engine_expect(c).show(), want.show(), "{name}");
        for code in want.get("codes").arr() {
            seen.insert(code.str().to_owned());
        }
    }
    let all: std::collections::BTreeSet<String> =
        REJECT_ORDER.iter().chain(EXCEEDED.iter()).map(|s| (*s).to_owned()).collect();
    assert_eq!(seen, all, "every grant code is reached by a vector");
}
