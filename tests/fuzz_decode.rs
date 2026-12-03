// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Random inputs for every decoder. The only requirement is that they return
//! instead of panicking.

#![forbid(unsafe_code)]

use std::hint::black_box;

use cretula::base64;
use cretula::rand::SplitMix64;
use cretula::varint;

#[test]
fn varint_and_base64_decode_100k_random_strings() {
    let mut rng = SplitMix64::new(0xF022_5EED);
    let mut buf = [0u8; 64];
    for _ in 0..100_000 {
        let len = rng.next_below(buf.len() as u64 + 1) as usize;
        for byte in &mut buf[..len] {
            *byte = rng.next_u64() as u8;
        }
        let sample = black_box(&buf[..len]);
        let _ = black_box(varint::decode_u64(sample));
        let _ = black_box(varint::decode_i64(sample));
        let _ = black_box(base64::decode(sample));
    }
}

/// Evidence decoders: SSHSIG frames and armor, the signature entry, key
/// blobs and `.pub` lines, anchor statements. Random bytes, and valid
/// inputs with 1 to 3 bytes changed and then cut. Whatever is accepted
/// re-encodes to its input.
#[cfg(feature = "build")]
#[test]
fn evidence_decoders_take_60k_hostile_inputs() {
    use cretula::evidence::{AnchorStatement, PublicKey, RSA_PREFIX, Sig};
    use cretula::sshsig;

    let ed_key = PublicKey::Ed25519([7; 32]);
    let mut rsa_bytes = RSA_PREFIX.to_vec();
    rsa_bytes.push(0xc1);
    rsa_bytes.extend(std::iter::repeat_n(1u8, 510));
    rsa_bytes.push(1);
    let rsa_key = PublicKey::from_bytes(&rsa_bytes).expect("rsa");
    let ed_sig = Sig::new(ed_key.clone(), &[9; 64]).expect("sig");
    let rsa_sig = Sig::new(rsa_key.clone(), &[9; 512]).expect("sig");
    let anchor = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![rsa_key.clone(), ed_key.clone()],
        maintainer_keys: vec![],
        release_keys: vec![],
        automation_keys: vec![PublicKey::Ed25519([8; 32])],
        revoked: vec![],
        release_floor: 2,
        withdrawn: vec![(3, cretula::Hash([5; 32]))],
        sigs: vec![ed_sig.clone()],
    }
    .encode()
    .expect("anchor");
    let pub_line = format!("ssh-rsa {} c", base64::encode(&rsa_bytes)).into_bytes();
    let seeds: Vec<Vec<u8>> = vec![
        ed_sig.blob(),
        rsa_sig.blob(),
        ed_sig.armored().into_bytes(),
        anchor,
        ed_key.ssh_blob(),
        rsa_bytes.clone(),
        pub_line,
    ];
    let mut rng = SplitMix64::new(0xE4_F122);
    for round in 0..60_000u32 {
        let mut input = if round % 4 == 0 {
            let len = rng.next_below(700) as usize;
            (0..len).map(|_| rng.next_u64() as u8).collect::<Vec<u8>>()
        } else {
            let mut v = seeds[rng.next_below(seeds.len() as u64) as usize].clone();
            for _ in 0..=rng.next_below(3) {
                if !v.is_empty() {
                    let at = rng.next_below(v.len() as u64) as usize;
                    v[at] ^= 1 << rng.next_below(8);
                }
            }
            v
        };
        if round % 3 == 0 && !input.is_empty() {
            input.truncate(rng.next_below(input.len() as u64 + 1) as usize);
        }
        let sample = black_box(input.as_slice());
        if let Ok(f) = sshsig::parse_frame(sample) {
            let again = sshsig::frame_blob(&f.key_blob, &f.namespace, &f.sig_type, &f.sig);
            if f.reserved.is_empty() && f.hash_algorithm == b"sha512" && !f.namespace.is_empty() {
                assert_eq!(again.expect("frame"), sample);
            }
        }
        let _ = black_box(sshsig::dearmor(sample));
        for key in [&ed_key, &rsa_key] {
            if let Ok(s) = Sig::from_blob(sample, key) {
                assert_eq!(s.blob(), sample);
            }
            if let Ok(s) = Sig::from_armored(sample, key) {
                assert_eq!(s.key(), key);
            }
        }
        if let Ok(k) = Sig::framed_key(sample) {
            let _ = black_box(k);
        }
        if let Ok(k) = PublicKey::from_ssh_blob(sample) {
            assert_eq!(k.ssh_blob(), sample);
        }
        if let Ok(k) = PublicKey::from_bytes(sample) {
            assert_eq!(k.bytes(), sample);
        }
        let _ = black_box(PublicKey::from_openssh_line(sample));
        if let Ok(a) = AnchorStatement::decode(sample) {
            assert_eq!(a.encode().expect("encode"), sample);
        }
    }
}

/// RSA-4096 verification: random moduli and signatures (half of the moduli
/// forced to a legal shape), and a real `ssh-keygen` signature with 1 to 3
/// bits changed in the modulus, the signature, or the framed blob. Nothing
/// panics and nothing changed verifies.
#[test]
fn rsa_verify_takes_2k_hostile_inputs() {
    use cretula::rsa;

    let frames = include_str!("data/token_rsa/keygen_frames.txt");
    let cases = include_str!("data/token_rsa/keygen_cases.txt");
    let (_, b64) = frames.lines().next().and_then(|l| l.split_once(' ')).expect("frame");
    let blob = base64::decode(b64.as_bytes()).expect("blob");
    let msg_hex = cases.lines().next().and_then(|l| l.split(' ').nth(1)).expect("case");
    let message: Vec<u8> = (0..msg_hex.len()).step_by(2).map(|i| u8::from_str_radix(&msg_hex[i..i + 2], 16).expect("hex")).collect();
    let n: [u8; 512] = blob[4 + 6 + 4 + 23..4 + 6 + 4 + 535].try_into().expect("n");
    let sig: [u8; 512] = blob[blob.len() - 512..].try_into().expect("sig");
    rsa::verify_sshsig(&n, b"cretula", &message, &sig).expect("seed verifies");

    let mut rng = SplitMix64::new(0x45A_F022);
    let fill = |buf: &mut [u8; 512], rng: &mut SplitMix64| {
        for b in buf.iter_mut() {
            *b = rng.next_u64() as u8;
        }
    };
    for round in 0..2_000u32 {
        let (mut nn, mut ss) = (n, sig);
        match round % 4 {
            0 => {
                fill(&mut nn, &mut rng);
                fill(&mut ss, &mut rng);
                if round % 8 == 0 {
                    nn[0] |= 0x80;
                    nn[511] |= 1;
                }
            }
            1 => {
                for _ in 0..=rng.next_below(3) {
                    nn[rng.next_below(512) as usize] ^= 1 << rng.next_below(8);
                }
            }
            _ => {
                for _ in 0..=rng.next_below(3) {
                    ss[rng.next_below(512) as usize] ^= 1 << rng.next_below(8);
                }
            }
        }
        let r = rsa::verify_sshsig(black_box(&nn), b"cretula", black_box(&message), black_box(&ss));
        assert!(r.is_err() || (nn == n && ss == sig), "round {round}");
        let _ = black_box(rsa::public_op(&nn, &ss));
    }
    #[cfg(feature = "build")]
    {
        use cretula::evidence::{PublicKey, Sig};
        let key = Sig::framed_key(&blob).expect("key");
        assert!(matches!(key, PublicKey::Rsa4096(_)));
        for round in 0..500u32 {
            let mut v = blob.clone();
            for _ in 0..=rng.next_below(3) {
                let at = rng.next_below(v.len() as u64) as usize;
                v[at] ^= 1 << rng.next_below(8);
            }
            if round % 3 == 0 {
                v.truncate(rng.next_below(v.len() as u64 + 1) as usize);
            }
            if let Ok(s) = Sig::from_blob(black_box(&v), &key) {
                assert_eq!(s.blob(), v);
                assert!(s.verify(&message).is_err() || v == blob, "round {round}");
            }
        }
    }
}
