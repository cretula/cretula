// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Trust bundle (`VTB1`) encoding, verification, and publisher checks.
//! Every key here is made inside the test from a fixed seed and is test only.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{
    BundleError, BundleFault, MAX_TRUST_BUNDLE_LEN, TrustBundle, TrustFloor, VerifiedBundle, build_trust_bundle,
    open_trust_bundle, seal_bytes, seal_from_bytes,
};
use cretula::evidence::{
    AnchorStatement, ChainFault, DOMAIN_SEAL_ID, MAX_ANCHOR_LEN, MAX_SEAL_LEN, NAMESPACE, Position, PublicKey,
    ReleaseFault, Revocation, Revoked, Role, Scope, Seal, Sig, position_status, release_root, verify_release_chain,
};
use cretula::hash::sha256::Sha256;
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const REL3: u8 = 0x5a;
const AUTO: u8 = 0x77;

const NONE: TrustFloor = TrustFloor {
    anchor: None,
    release: None,
};

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    a
}

fn aid(a: &AnchorStatement) -> Hash {
    a.id().expect("anchor id")
}

/// Genesis: owner, maintainer, release key `REL`, automation key.
fn a0() -> AnchorStatement {
    sign_anchor(AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: keys(&[OWN]),
        maintainer_keys: keys(&[MNT]),
        release_keys: keys(&[REL]),
        automation_keys: keys(&[AUTO]),
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    })
}

/// The statement after `prev`, changed by `f` before signing.
fn after(prev: &AnchorStatement, f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut a = prev.clone();
    a.seq = prev.seq + 1;
    a.prev = Some(aid(prev));
    f(&mut a);
    sign_anchor(a)
}

fn revoke(key: u8, role: Role, kind: Revocation, cut: Option<(u64, Hash)>) -> Revoked {
    Revoked {
        key: epk(key),
        role,
        kind,
        cut,
    }
}

/// `REL` leaked: revoked as compromised with a cut at `cut`, `REL2` takes
/// over.
fn compromise(prev: &AnchorStatement, cut: (u64, Hash)) -> AnchorStatement {
    after(prev, |a| {
        a.release_keys = keys(&[REL2]);
        a.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some(cut)));
    })
}

fn rseal(signer: u8, seq: u64, prev: Option<Hash>, pack: &[u8]) -> Seal {
    let mut s = Seal {
        scope: Scope::Release,
        root: release_root(pack),
        state: None,
        chain: "release".into(),
        prev,
        seq,
        actor: "release".into(),
        time_ms: 1_700_000_000_000 + i64::try_from(seq).expect("seq"),
        sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
    };
    let msg = s.signing_message().expect("msg");
    s.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg));
    s
}

fn sid(s: &Seal) -> Hash {
    s.id().expect("seal id")
}

/// Release seals `signers[0]`, `signers[1]`, … on one chain from seq 1.
fn chain_of(signers: &[u8]) -> Vec<Seal> {
    let mut out: Vec<Seal> = Vec::new();
    for (i, s) in signers.iter().enumerate() {
        let prev = out.last().map(sid);
        let seq = u64::try_from(i + 1).expect("seq");
        out.push(rseal(*s, seq, prev, format!("pack {seq}").as_bytes()));
    }
    out
}

fn genesis() -> Hash {
    aid(&a0())
}

fn build(anchors: &[AnchorStatement], seals: &[Seal], published: &TrustFloor) -> Result<Vec<u8>, BundleError> {
    build_trust_bundle(anchors, seals, &genesis(), published)
}

fn open(bytes: &[u8], accepted: &TrustFloor) -> Result<VerifiedBundle, BundleError> {
    open_trust_bundle(bytes, &genesis(), accepted)
}

fn fault<T: std::fmt::Debug>(r: Result<T, BundleError>) -> (usize, BundleFault) {
    let e = r.expect_err("refused");
    (e.index, e.fault)
}

/// Independent seal encoding: the eleven fields in record order.
fn seal_ce(s: &Seal) -> Vec<u8> {
    let opt = |h: Option<Hash>| h.map_or(Value::Null, |h| Value::Bytes(h.0.to_vec()));
    ce::encode(&Value::Map(vec![
        ("scope".into(), Value::Str(s.scope.as_str().into())),
        ("root".into(), Value::Bytes(s.root.0.to_vec())),
        ("state".into(), Value::Null),
        ("chain".into(), Value::Str(s.chain.clone())),
        ("prev".into(), opt(s.prev)),
        ("seq".into(), Value::Int(i64::try_from(s.seq).expect("seq"))),
        ("actor".into(), Value::Str(s.actor.clone())),
        ("time_ms".into(), Value::Int(s.time_ms)),
        ("alg".into(), Value::Str("sshsig-ed25519".into())),
        ("public_key".into(), Value::Bytes(s.sig.key().bytes())),
        ("signature".into(), Value::Bytes(s.sig.sig().to_vec())),
    ]))
    .expect("ce")
}

/// Independent framing of the format; no checks.
fn frame_raw(version: u16, reserved: u16, counts: (u32, u32), anchors: &[Vec<u8>], seals: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"VTB1".to_vec();
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&reserved.to_le_bytes());
    out.extend_from_slice(&counts.0.to_le_bytes());
    out.extend_from_slice(&counts.1.to_le_bytes());
    for item in anchors.iter().chain(seals) {
        out.extend_from_slice(&u32::try_from(item.len()).expect("len").to_le_bytes());
        out.extend_from_slice(item);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn frame(anchors: &[AnchorStatement], seals: &[Vec<u8>]) -> Vec<u8> {
    let a: Vec<Vec<u8>> = anchors.iter().map(|s| s.encode().expect("encode")).collect();
    let counts = (u32::try_from(a.len()).expect("n"), u32::try_from(seals.len()).expect("n"));
    frame_raw(1, 0, counts, &a, seals)
}

fn frame_seals(anchors: &[AnchorStatement], seals: &[Seal]) -> Vec<u8> {
    frame(anchors, &seals.iter().map(seal_ce).collect::<Vec<_>>())
}

/// Replaces the trailing CRC after an edit.
fn recrc(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() - 4;
    let crc = crc32c(&b[..n]);
    b[n..].copy_from_slice(&crc.to_le_bytes());
    b
}

fn decode_fault(b: &[u8]) -> (usize, BundleFault) {
    fault(TrustBundle::decode(b))
}

// ---------------------------------------------------------------- layout and seal bytes

#[test]
fn layout_is_the_frozen_frame_and_seal_bytes_are_the_seal_id_preimage() {
    let seals = chain_of(&[REL, REL]);
    let bytes = build(&[a0()], &seals, &NONE).expect("build");
    assert_eq!(bytes, frame_seals(&[a0()], &seals), "independent framing");
    assert_eq!(&bytes[..4], b"VTB1");
    assert_eq!(bytes[4..8], [1, 0, 0, 0], "version 1, reserved 0, little-endian");
    assert_eq!(bytes[8..16], [1, 0, 0, 0, 2, 0, 0, 0]);
    assert_eq!(build(&[a0()], &seals, &NONE).expect("again"), bytes, "same input, same bytes");

    let b = TrustBundle::decode(&bytes).expect("decode");
    assert_eq!(b.anchors(), &[a0()]);
    assert_eq!(b.seals(), seals.as_slice());
    for s in &seals {
        let sb = seal_bytes(s).expect("seal bytes");
        assert_eq!(sb, seal_ce(s));
        let mut h = Sha256::new();
        h.update(DOMAIN_SEAL_ID);
        h.update(&sb);
        assert_eq!(Hash(h.finalize()), sid(s), "seal_id preimage");
        assert_eq!(&seal_from_bytes(&sb).expect("round trip"), s);
        // The bytes sit in the file as they are.
        assert!(bytes.windows(sb.len()).any(|w| w == sb.as_slice()));
    }
    let v = open(&bytes, &NONE).expect("open");
    assert_eq!(v.anchor_head(), (0, genesis()));
    assert_eq!(v.release_head(), Some((2, sid(&seals[1]))));
    assert_eq!(v.seals(), seals.as_slice());

    // No seals yet is a bundle too.
    let only = build(&[a0()], &[], &NONE).expect("no seals");
    assert_eq!(only.len(), 16 + 4 + a0().encode().expect("a0").len() + 4);
    assert_eq!(open(&only, &NONE).expect("open").release_head(), None);
}

#[test]
fn a_seal_in_any_other_encoding_is_refused() {
    let s = &chain_of(&[REL])[0];
    let good = seal_ce(s);
    let Value::Map(fields) = ce::decode(&good).expect("ce") else { panic!("map") };
    // The stored record form carries a nonce per field.
    let with_nonce = |m: &[(String, Value)]| {
        Value::Map(m.iter().map(|(k, v)| (k.clone(), Value::List(vec![Value::Bytes(vec![7; 16]), v.clone()]))).collect())
    };
    let mut extra = fields.clone();
    extra.push(("nonce".into(), Value::Bytes(vec![7; 16])));
    let mut swapped = fields.clone();
    swapped.swap(0, 1);
    for bad in [with_nonce(&fields), Value::Map(extra), Value::Map(swapped), Value::List(vec![])] {
        let b = ce::encode(&bad).expect("ce");
        assert!(seal_from_bytes(&b).is_err());
        let file = frame(&[a0()], &[b]);
        assert_eq!(decode_fault(&file), (0, BundleFault::SealMalformed));
    }
    // A second seal broken that way is reported at its index.
    let seals = chain_of(&[REL, REL]);
    let file = frame(&[a0()], &[seal_ce(&seals[0]), ce::encode(&with_nonce(&fields)).expect("ce")]);
    assert_eq!(decode_fault(&file), (1, BundleFault::SealMalformed));
    // An anchor statement with a byte after it.
    let mut a = a0().encode().expect("a0");
    a.push(0);
    let file = frame_raw(1, 0, (1, 0), &[a], &[]);
    assert_eq!(decode_fault(&file), (0, BundleFault::AnchorMalformed));
}

// ---------------------------------------------------------------- limits first

#[test]
fn sizes_and_counts_are_bounded_before_reading() {
    let seals = chain_of(&[REL]);
    let good = build(&[a0()], &seals, &NONE).expect("build");

    // Whole file: 16 MiB is the cap, one byte more is refused outright.
    assert_eq!(MAX_TRUST_BUNDLE_LEN, 16 << 20);
    let mut big = vec![0u8; MAX_TRUST_BUNDLE_LEN + 1];
    big[..4].copy_from_slice(b"VTB1");
    assert_eq!(decode_fault(&big), (0, BundleFault::TooLarge));
    big.pop();
    assert_ne!(decode_fault(&big).1, BundleFault::TooLarge, "16 MiB itself is within the cap");
    assert_eq!(decode_fault(&good[..19]), (0, BundleFault::Truncated));

    // Counts past what the file can hold, and no anchor at all.
    for counts in [(u32::MAX, 0), (1, u32::MAX), (u32::MAX, u32::MAX), (0, 1), (0, 0)] {
        let mut b = good.clone();
        b[8..12].copy_from_slice(&counts.0.to_le_bytes());
        b[12..16].copy_from_slice(&counts.1.to_le_bytes());
        assert_eq!(decode_fault(&recrc(b)), (0, BundleFault::Counts), "{counts:?}");
    }

    // One seal: at most 4 KiB, checked on the length field.
    assert_eq!(MAX_SEAL_LEN, 4096);
    let a_len = a0().encode().expect("a0").len();
    let seal_len_at = 16 + 4 + a_len;
    for (len, want) in [(4097u32, BundleFault::ItemTooLarge), (u32::MAX, BundleFault::ItemTooLarge), (4096, BundleFault::Truncated)] {
        let mut b = good.clone();
        b[seal_len_at..seal_len_at + 4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode_fault(&recrc(b)), (0, want), "seal len {len}");
    }
    let file = frame(&[a0()], &[vec![0u8; MAX_SEAL_LEN + 1]]);
    assert_eq!(decode_fault(&file), (0, BundleFault::ItemTooLarge));
    let file = frame(&[a0()], &[vec![0u8; MAX_SEAL_LEN]]);
    assert_eq!(decode_fault(&file), (0, BundleFault::SealMalformed), "4 KiB itself is read");
    // One statement: at most MAX_ANCHOR_LEN.
    let file = frame_raw(1, 0, (1, 0), &[vec![0u8; MAX_ANCHOR_LEN + 1]], &[]);
    assert_eq!(decode_fault(&file), (0, BundleFault::ItemTooLarge));

    // Nothing may follow the last item, and the last item may not be cut.
    let mut b = good.clone();
    b.insert(b.len() - 4, 0);
    assert_eq!(decode_fault(&recrc(b)), (0, BundleFault::TrailingBytes));
    let mut b = good.clone();
    b.remove(b.len() - 5);
    assert_eq!(decode_fault(&recrc(b)), (0, BundleFault::Truncated));
}

#[test]
fn header_and_crc_are_checked() {
    let good = build(&[a0()], &chain_of(&[REL]), &NONE).expect("build");
    let edit = |at: usize, v: u8| {
        let mut b = good.clone();
        b[at] = v;
        recrc(b)
    };
    assert_eq!(decode_fault(&edit(3, b'2')), (0, BundleFault::Magic));
    assert_eq!(decode_fault(&edit(4, 2)), (0, BundleFault::Version));
    assert_eq!(decode_fault(&edit(5, 1)), (0, BundleFault::Version), "version is little-endian u16");
    assert_eq!(decode_fault(&edit(6, 1)), (0, BundleFault::Reserved));
    assert_eq!(decode_fault(&edit(7, 1)), (0, BundleFault::Reserved));
    // Any changed byte without a new CRC.
    for at in [16, 40, good.len() / 2, good.len() - 5, good.len() - 1] {
        let mut b = good.clone();
        b[at] ^= 0x01;
        assert_eq!(decode_fault(&b), (0, BundleFault::Crc), "byte {at}");
    }
}

// ---------------------------------------------------------------- both chains

#[test]
fn crc_and_decoding_are_not_trust() {
    let seals = chain_of(&[REL, REL]);
    let good = build(&[a0()], &seals, &NONE).expect("build");

    // A seal signature changed: still canonical, the CRC recomputed.
    let mut forged = seals.clone();
    let mut raw = forged[1].sig.sig().to_vec();
    raw[10] ^= 1;
    forged[1].sig = Sig::new(forged[1].sig.key().clone(), &raw).expect("sig");
    let file = frame_seals(&[a0()], &forged);
    assert!(TrustBundle::decode(&file).is_ok(), "decodes");
    assert_eq!(fault(open(&file, &NONE)), (1, BundleFault::Release(ReleaseFault::BadSignature)));

    // An anchor signature changed.
    let mut a = a0();
    let mut raw = a.sigs[0].sig().to_vec();
    raw[3] ^= 1;
    a.sigs[0] = Sig::new(a.sigs[0].key().clone(), &raw).expect("sig");
    let file = frame_seals(&[a.clone()], &seals);
    assert!(TrustBundle::decode(&file).is_ok());
    let f = fault(open(&file, &NONE));
    assert!(matches!(f.1, BundleFault::Anchor(ChainFault::Genesis | ChainFault::BadSignature)), "{f:?}");
    // Verified against its own id as genesis, the bad signature shows.
    let r = open_trust_bundle(&file, &aid(&a), &NONE);
    assert_eq!(fault(r), (0, BundleFault::Anchor(ChainFault::BadSignature)));

    // Another genesis.
    assert_eq!(
        fault(open_trust_bundle(&good, &Hash([9; 32]), &NONE)),
        (0, BundleFault::Anchor(ChainFault::Genesis))
    );
    // A second statement with a bad prev.
    let mut a1 = after(&a0(), |a| a.release_floor = 1);
    a1.prev = Some(Hash([5; 32]));
    let a1 = sign_anchor(a1);
    assert_eq!(fault(build(&[a0(), a1], &seals, &NONE)), (1, BundleFault::Anchor(ChainFault::Prev)));
}

#[test]
fn the_release_chain_runs_from_seq_one_on_one_chain() {
    let seals = chain_of(&[REL, REL, REL]);
    // From seq 2: the head of the file is not the start of the chain.
    let file = frame_seals(&[a0()], &seals[1..]);
    assert_eq!(fault(open(&file, &NONE)), (0, BundleFault::Release(ReleaseFault::Seq)));
    // A gap.
    let file = frame_seals(&[a0()], &[seals[0].clone(), seals[2].clone()]);
    assert_eq!(fault(open(&file, &NONE)), (1, BundleFault::Release(ReleaseFault::Seq)));
    // A fork: seq 3 hangs off another seq 2.
    let s2b = rseal(REL, 2, Some(sid(&seals[0])), b"pack 2b");
    let file = frame_seals(&[a0()], &[seals[0].clone(), s2b, seals[2].clone()]);
    assert_eq!(fault(open(&file, &NONE)), (2, BundleFault::Release(ReleaseFault::Prev)));
    // Not a release seal.
    let mut snap = seals[0].clone();
    snap.scope = Scope::Carry;
    snap.actor = "owner".into();
    snap.chain = String::new();
    snap.seq = 0;
    let file = frame_seals(&[a0()], &[snap]);
    assert_eq!(fault(open(&file, &NONE)), (0, BundleFault::Release(ReleaseFault::NotRelease)));
    // A key that was never a release key.
    let by_mnt = chain_of(&[REL, MNT]);
    assert_eq!(fault(build(&[a0()], &by_mnt, &NONE)), (1, BundleFault::ReleaseVoided));
    // A retired key past its cut.
    let a1 = after(&a0(), |a| {
        a.release_keys = keys(&[REL2]);
        a.revoked.push(revoke(REL, Role::Release, Revocation::Retired, Some((1, sid(&seals[0])))));
    });
    assert_eq!(fault(build(&[a0(), a1], &seals[..2], &NONE)), (1, BundleFault::ReleaseVoided));
}

/// Attack round 0.2 (pack), ATK-2: from the first seal whose key the
/// anchor chain never named as a release key, the chain is voided whatever
/// the signatures say, so none is checked: a file of seals signed by a
/// stranger key costs no signature check each. A broken signature after
/// such a seal is not what refuses the file; one before it still is.
#[test]
fn signatures_from_a_stranger_key_seal_on_are_not_checked() {
    const STRANGER: u8 = 0x66;
    let broken = |mut seal: Seal| {
        let mut raw = seal.sig.sig().to_vec();
        raw[10] ^= 1;
        seal.sig = Sig::new(seal.sig.key().clone(), &raw).expect("sig");
        seal
    };
    for (signers, voided_at) in [(vec![REL, STRANGER, STRANGER], 1), (vec![STRANGER, STRANGER], 0), (vec![STRANGER, REL], 0)] {
        let mut seals = chain_of(&signers);
        let last = seals.len() - 1;
        seals[last] = broken(seals[last].clone());
        let file = frame_seals(&[a0()], &seals);
        assert_eq!(fault(open(&file, &NONE)), (voided_at, BundleFault::ReleaseVoided), "{signers:?}");
    }
    let mut seals = chain_of(&[REL, STRANGER]);
    seals[0] = broken(seals[0].clone());
    let file = frame_seals(&[a0()], &seals);
    assert_eq!(fault(open(&file, &NONE)), (0, BundleFault::Release(ReleaseFault::BadSignature)));
}

// ---------------------------------------------------------------- leaked key, tightening

#[test]
fn a_leaked_release_key_ships_with_the_next_seal_by_a_current_key() {
    let old = chain_of(&[REL, REL]);
    let published = open(&build(&[a0()], &old, &NONE).expect("build"), &NONE).expect("open").floor();
    let a1 = compromise(&a0(), (2, sid(&old[1])));

    // The revocation alone: refused, whatever was published before.
    for p in [NONE, published] {
        assert_eq!(fault(build(&[a0(), a1.clone()], &old, &p)), (1, BundleFault::CompromisedAlone));
    }
    // No seal at all yet.
    let bare = after(&a0(), |a| {
        a.release_keys = keys(&[REL2]);
        a.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, None));
    });
    assert_eq!(fault(build(&[a0(), bare], &[], &NONE)), (1, BundleFault::CompromisedAlone));
    // The device side does not refuse it (the writer is where it stops).
    assert!(open(&frame_seals(&[a0(), a1.clone()], &old), &published).is_ok());

    // The leaked key's own next seal: past its cut.
    let mut leaked = old.clone();
    leaked.push(rseal(REL, 3, Some(sid(&old[1])), b"pack 3"));
    assert_eq!(fault(build(&[a0(), a1.clone()], &leaked, &published)), (2, BundleFault::ReleaseVoided));

    // With the new key's next seal in the same file: valid end to end.
    let mut next = old.clone();
    next.push(rseal(REL2, 3, Some(sid(&old[1])), b"pack 3"));
    let bytes = build(&[a0(), a1.clone()], &next, &published).expect("build");
    let v = open(&bytes, &published).expect("open");
    assert_eq!(v.release_head(), Some((3, sid(&next[2]))));
    let view = v.view();
    // A device on seq 1 or 2 climbs to the new key's seal.
    assert_eq!(verify_release_chain(&view, &next[..1], &next[1..]), Ok((3, sid(&next[2]))));
    assert_eq!(verify_release_chain(&view, &next[..2], &next[2..]), Ok((3, sid(&next[2]))));
    // A device that took a forged seq 3 by the leaked key falls back.
    let forged = rseal(REL, 3, Some(sid(&old[1])), b"forged 3");
    assert!(verify_release_chain(&view, &[old[0].clone(), old[1].clone(), forged], &next[2..]).is_err());

    // A key current at the newest anchor, not the leaked one, must sign it:
    // a third key added, the new key retired at once, its seal last.
    let a1r = after(&a0(), |a| {
        a.release_keys = keys(&[REL3]);
        a.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some((2, sid(&old[1])))));
        a.revoked.push(revoke(REL2, Role::Release, Revocation::Retired, Some((3, sid(&next[2])))));
    });
    assert_eq!(fault(build(&[a0(), a1r], &next, &published)), (1, BundleFault::CompromisedAlone));

    // Once shipped, later bundles carry it: a later tightening ships alone
    // against what was published, and the new key's seal is still there.
    let shipped = v.floor();
    let a2 = after(&a1, |a| a.withdrawn = vec![(3, sid(&next[2]))]);
    let later = build(&[a0(), a1.clone(), a2.clone()], &next, &shipped).expect("withdraw alone");
    assert!(open(&later, &shipped).is_ok());
    // Retiring the new key later ships alone too, against what was
    // published; without that floor the writer sees the leak as new and
    // wants a current key's seal last.
    let a3 = after(&a2, |a| {
        a.release_keys = keys(&[REL3]);
        a.revoked.push(revoke(REL2, Role::Release, Revocation::Retired, Some((3, sid(&next[2])))));
    });
    let chain = [a0(), a1, a2, a3];
    assert!(build(&chain, &next, &shipped).is_ok());
    assert_eq!(fault(build(&chain, &next, &NONE)), (1, BundleFault::CompromisedAlone));
}

#[test]
fn a_bundle_s_first_seal_gets_no_built_in_exemption() {
    // Only a device's own stored path, whose first seal the
    // caller checked against the built-in `seal_id`, pins that seal without
    // more. A trust bundle comes from the network: its seal 1, signed by a
    // leaked key, needs a later seal by a key that did not leak or a cut
    // reached on the chain.
    let one = chain_of(&[REL]);
    let s1 = sid(&one[0]);
    let two = chain_of(&[REL, REL]);
    let a1 = compromise(&a0(), (2, sid(&two[1])));
    let file = frame_seals(&[a0(), a1.clone()], &one);
    assert_eq!(fault(open(&file, &NONE)), (0, BundleFault::ReleaseVoided));
    assert_eq!(fault(build(&[a0(), a1.clone()], &one, &NONE)), (0, BundleFault::ReleaseVoided));
    // The device path keeps its exemption under the same anchor.
    let view = open(&frame_seals(&[a0(), a1.clone()], &[]), &NONE).expect("no seals").view();
    assert_eq!(position_status(&view, &one), Ok(Position::Valid));

    // Pinned by its cut: the cut sits on seal 1 itself, or the chain
    // reaches a cut further on.
    let at_one = compromise(&a0(), (1, s1));
    assert!(open(&frame_seals(&[a0(), at_one], &one), &NONE).is_ok());
    assert!(open(&frame_seals(&[a0(), a1], &two), &NONE).is_ok());
    // Pinned by a later seal of a key that did not leak, the cut not reached.
    let far = compromise(&a0(), (5, Hash([7; 32])));
    let vouched = chain_of(&[REL, REL2]);
    assert!(open(&frame_seals(&[a0(), far.clone()], &vouched), &NONE).is_ok());
    // Neither: the leaked key's seal alone, before a far cut.
    assert_eq!(fault(open(&frame_seals(&[a0(), far], &one), &NONE)), (0, BundleFault::ReleaseVoided));
    // A retired key did not leak: its first seal needs no pin.
    let retired = after(&a0(), |a| {
        a.release_keys = keys(&[REL2]);
        a.revoked.push(revoke(REL, Role::Release, Revocation::Retired, Some((2, sid(&two[1])))));
    });
    assert!(open(&frame_seals(&[a0(), retired], &one), &NONE).is_ok());
    // A voided later seal reports the first fault: seal 1 is not pinned by
    // the good prefix (its cut is not reached on it), so the index is 0, not
    // the device-exempt `last_good`.
    let wrong_cut = compromise(&a0(), (2, Hash([9; 32])));
    assert_eq!(fault(open(&frame_seals(&[a0(), wrong_cut], &two), &NONE)), (0, BundleFault::ReleaseVoided));
    // Pinned prefix: the cut sits on seal 1, seal 2 goes past it.
    let at_one = compromise(&a0(), (1, s1));
    assert_eq!(fault(open(&frame_seals(&[a0(), at_one], &two), &NONE)), (1, BundleFault::ReleaseVoided));
}

#[test]
fn the_next_seal_after_a_leak_is_not_withdrawn() {
    // The last seal is the end a device climbs to, so besides a
    // current release key it must not be withdrawn at the newest anchor.
    let old = chain_of(&[REL, REL]);
    let published = open(&build(&[a0()], &old, &NONE).expect("build"), &NONE).expect("open").floor();
    let cut = (2, sid(&old[1]));
    let mut next = old.clone();
    next.push(rseal(REL2, 3, Some(sid(&old[1])), b"pack 3"));
    let s3 = sid(&next[2]);
    let leak = |f: &dyn Fn(&mut AnchorStatement)| {
        after(&a0(), |a| {
            a.release_keys = keys(&[REL2]);
            a.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some(cut)));
            f(a);
        })
    };
    let listed = leak(&|a: &mut AnchorStatement| a.withdrawn = vec![(3, s3)]);
    let floored = leak(&|a: &mut AnchorStatement| a.release_floor = 4);
    for a1 in [&listed, &floored] {
        // The key is current; the seal is withdrawn in the same statement.
        assert!(a1.release_keys.contains(next[2].sig.key()));
        for p in [NONE, published] {
            assert_eq!(fault(build(&[a0(), a1.clone()], &next, &p)), (1, BundleFault::CompromisedAlone));
        }
        // The device side does not refuse it (the writer is where it stops).
        assert!(open(&frame_seals(&[a0(), a1.clone()], &next), &published).is_ok());
    }
    // A later seal by the new key, not withdrawn, ships the leak.
    let mut more = next.clone();
    more.push(rseal(REL2, 4, Some(s3), b"pack 4"));
    let bytes = build(&[a0(), listed.clone()], &more, &published).expect("build");
    let v = open(&bytes, &published).expect("open");
    assert_eq!(verify_release_chain(&v.view(), &more[..2], &more[2..]), Ok((4, sid(&more[3]))));
    // Unchanged: the same statement without the withdrawal ships.
    assert!(build(&[a0(), leak(&|_: &mut AnchorStatement| {})], &next, &published).is_ok());
}

#[test]
fn the_published_floor_is_read_back_from_the_last_shipped_file() {
    // The publish command passes the floor of the last
    // VTB1 it shipped, reopened and verified; `TrustFloor::default()` only
    // for a first publication. The writer takes a floor, not that file
    // (the voided-fork rule may lower its release half), so the source is
    // the caller's contract.
    let old = chain_of(&[REL, REL]);
    let first = build(&[a0()], &old, &TrustFloor::default()).expect("first");
    let published = open(&first, &NONE).expect("reopen").floor();
    assert_eq!(
        published,
        TrustFloor {
            anchor: Some((0, genesis())),
            release: Some((2, sid(&old[1]))),
        }
    );
    let a1 = compromise(&a0(), (2, sid(&old[1])));
    assert_eq!(fault(build(&[a0(), a1.clone()], &old, &published)), (1, BundleFault::CompromisedAlone));
    // Why it must be read back: a typed anchor floor at the statement that
    // revokes the key makes the leak look shipped and skips the rule.
    let typed = TrustFloor {
        anchor: Some((1, aid(&a1))),
        release: published.release,
    };
    assert!(build(&[a0(), a1], &old, &typed).is_ok());
}

#[test]
fn every_other_tightening_ships_alone() {
    let seals = chain_of(&[REL, REL]);
    let s2 = sid(&seals[1]);
    let published = open(&build(&[a0()], &seals, &NONE).expect("build"), &NONE).expect("open").floor();
    let tightenings = [
        after(&a0(), |a| a.withdrawn = vec![(2, s2)]),
        after(&a0(), |a| a.release_floor = 2),
        after(&a0(), |a| {
            a.release_keys = keys(&[REL2]);
            a.revoked.push(revoke(REL, Role::Release, Revocation::Retired, Some((2, s2))));
        }),
        after(&a0(), |a| {
            a.automation_keys = vec![];
            a.revoked.push(revoke(AUTO, Role::Automation, Revocation::Compromised, None));
        }),
        after(&a0(), |a| {
            a.maintainer_keys = vec![];
            a.revoked.push(revoke(MNT, Role::Maintainer, Revocation::Compromised, None));
        }),
    ];
    for (i, a1) in tightenings.into_iter().enumerate() {
        for p in [NONE, published] {
            let bytes = build(&[a0(), a1.clone()], &seals, &p).unwrap_or_else(|e| panic!("tightening {i}: {e:?}"));
            let v = open(&bytes, &p).expect("open");
            assert_eq!(v.anchor_head(), (1, aid(&a1)));
            assert_eq!(v.release_head(), Some((2, s2)));
        }
    }
}

// ---------------------------------------------------------------- no going back

#[test]
fn an_older_chain_is_refused() {
    let seals = chain_of(&[REL, REL]);
    let a1 = after(&a0(), |a| a.release_floor = 1);
    let new = build(&[a0(), a1.clone()], &seals, &NONE).expect("build");
    let accepted = open(&new, &NONE).expect("open").floor();
    assert_eq!(accepted.anchor, Some((1, aid(&a1))));
    assert!(open(&new, &accepted).is_ok());

    // Fewer anchors than accepted.
    let old = build(&[a0()], &seals, &NONE).expect("old");
    assert_eq!(fault(open(&old, &accepted)), (1, BundleFault::Anchor(ChainFault::Behind)));
    // Another statement at the accepted seq.
    let a1b = after(&a0(), |a| a.release_floor = 2);
    let other = build(&[a0(), a1b], &seals, &NONE).expect("other");
    assert_eq!(fault(open(&other, &accepted)), (1, BundleFault::Anchor(ChainFault::Mismatch)));
    // Fewer release seals than accepted.
    let short = build(&[a0(), a1.clone()], &seals[..1], &NONE).expect("short");
    assert_eq!(fault(open(&short, &accepted)), (1, BundleFault::ReleaseBehind));
    // Another seal at the accepted seq.
    let fork = vec![seals[0].clone(), rseal(REL, 2, Some(sid(&seals[0])), b"pack 2b")];
    let forked = build(&[a0(), a1.clone()], &fork, &NONE).expect("fork");
    assert_eq!(fault(open(&forked, &accepted)), (1, BundleFault::ReleaseMismatch));
    let zero = TrustFloor {
        anchor: None,
        release: Some((0, sid(&seals[0]))),
    };
    assert_eq!(fault(open(&new, &zero)).1, BundleFault::ReleaseBehind);

    // The writer refuses the same against what it last published.
    assert_eq!(fault(build(&[a0()], &seals, &accepted)), (1, BundleFault::Anchor(ChainFault::Behind)));
    assert_eq!(fault(build(&[a0(), a1.clone()], &seals[..1], &accepted)), (1, BundleFault::ReleaseBehind));
    assert_eq!(fault(build(&[a0(), a1.clone()], &fork, &accepted)), (1, BundleFault::ReleaseMismatch));
    // Moving on is fine.
    let more = chain_of(&[REL, REL, REL]);
    let v = open(&build(&[a0(), a1], &more, &accepted).expect("more"), &accepted).expect("open");
    assert_eq!(v.release_head(), Some((3, sid(&more[2]))));
}

#[test]
fn the_writer_refuses_what_a_device_would_refuse() {
    // An anchor statement that breaks its own rules.
    let mut bad = a0();
    bad.owner_keys = vec![];
    assert_eq!(fault(build(&[bad], &[], &NONE)), (0, BundleFault::AnchorMalformed));
    assert_eq!(fault(build(&[], &[], &NONE)), (0, BundleFault::Counts));
    // A seal over 4 KiB never reaches the file.
    let mut big = chain_of(&[REL])[0].clone();
    big.actor = "release".into();
    big.chain = "x".repeat(MAX_SEAL_LEN);
    assert_eq!(fault(build(&[a0()], &[big], &NONE)), (0, BundleFault::ItemTooLarge));
    // Codes are stable and distinct.
    let codes = [
        BundleFault::TooLarge,
        BundleFault::Truncated,
        BundleFault::Magic,
        BundleFault::Version,
        BundleFault::Reserved,
        BundleFault::Crc,
        BundleFault::Counts,
        BundleFault::ItemTooLarge,
        BundleFault::TrailingBytes,
        BundleFault::AnchorMalformed,
        BundleFault::SealMalformed,
        BundleFault::ReleaseVoided,
        BundleFault::ReleaseBehind,
        BundleFault::ReleaseMismatch,
        BundleFault::CompromisedAlone,
    ]
    .map(BundleFault::code);
    let mut sorted = codes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), codes.len());
    assert_eq!(BundleFault::CompromisedAlone.code(), "trust-compromised-alone");
    assert_eq!(BundleFault::Anchor(ChainFault::Behind).code(), "anchor-behind");
}
