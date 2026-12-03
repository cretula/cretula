// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! RFC 8032 §7.1 Ed25519 vectors and rejection of malformed inputs.
//!
//! Secret keys from the RFC are not stored. Only the public key, the
//! message, and the signature are needed to verify.

#![forbid(unsafe_code)]

use cretula::ed25519::{self, Error};

fn hex(input: &str) -> Vec<u8> {
    let bytes: Vec<u8> = input.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(bytes.len().is_multiple_of(2), "odd hex length");
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not hex"),
        }
    };
    bytes.chunks(2).map(|pair| (val(pair[0]) << 4) | val(pair[1])).collect()
}

fn arr32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

fn arr64(bytes: &[u8]) -> [u8; 64] {
    bytes.try_into().expect("64 bytes")
}

struct Vector {
    name: &'static str,
    public_key: &'static str,
    message: &'static str,
    signature: &'static str,
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "TEST 1",
            public_key: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            message: "",
            signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        },
        Vector {
            name: "TEST 2",
            public_key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            message: "72",
            signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        },
        Vector {
            name: "TEST 3",
            public_key: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            message: "af82",
            signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        },
        Vector {
            name: "TEST 1024",
            public_key: "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
            message: "\
                08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98\
                fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8\
                79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d\
                658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc\
                1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe\
                ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e\
                06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef\
                efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7\
                aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1\
                85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2\
                d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24\
                554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270\
                88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc\
                2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07\
                07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba\
                b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a\
                ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e\
                c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7\
                51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c\
                42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8\
                ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df\
                f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08\
                d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649\
                de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4\
                88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3\
                2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e\
                6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f\
                b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5\
                0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1\
                369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d\
                b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c\
                0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
            signature: "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350\
                         aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
        },
        Vector {
            name: "SHA(abc)",
            public_key: "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            message: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                      2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            signature: "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
                         09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        },
    ]
}

#[test]
fn rfc8032_section_7_1() {
    let cases = vectors();
    assert!(cases.len() >= 5);
    for case in &cases {
        let pk = hex(case.public_key);
        let msg = hex(case.message);
        let sig = hex(case.signature);
        if case.name == "TEST 1" {
            assert!(msg.is_empty(), "{}", case.name);
        }
        if case.name == "TEST 1024" {
            assert_eq!(msg.len(), 1023, "{}", case.name);
        }
        if case.name == "SHA(abc)" {
            assert_eq!(msg.len(), 64, "{}", case.name);
        }
        assert_eq!(pk.len(), 32, "{}", case.name);
        assert_eq!(sig.len(), 64, "{}", case.name);
        ed25519::verify(&pk, &msg, &sig).unwrap_or_else(|err| panic!("{}: {err}", case.name));
    }
}

#[test]
fn flipped_signature_byte_fails() {
    let case = &vectors()[0];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = hex(case.signature);
    for i in 0..sig.len() {
        let mut bad = sig.clone();
        bad[i] ^= 0x01;
        assert!(ed25519::verify(&pk, &msg, &bad).is_err(), "byte {i}");
    }
    let mut bad_msg = vec![0x01];
    assert!(ed25519::verify(&pk, &bad_msg, &sig).is_err());
    bad_msg.clear();
    let case2 = &vectors()[1];
    let pk2 = hex(case2.public_key);
    let mut msg2 = hex(case2.message);
    let sig2 = hex(case2.signature);
    msg2[0] ^= 0x01;
    assert!(ed25519::verify(&pk2, &msg2, &sig2).is_err());
}

#[test]
fn scalar_not_below_group_order() {
    let case = &vectors()[0];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));
    // L itself, and S + L, both sit outside 0 <= S < L.
    let order: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut at_l = sig;
    at_l[32..].copy_from_slice(&order);
    assert_eq!(ed25519::verify(&pk, &msg, &at_l), Err(Error::ScalarNotInRange));

    let mut s_plus_l = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(sig[32 + i]) + u16::from(order[i]) + carry;
        s_plus_l[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes");
    let mut malleable = sig;
    malleable[32..].copy_from_slice(&s_plus_l);
    assert_eq!(ed25519::verify(&pk, &msg, &malleable), Err(Error::ScalarNotInRange));
}

#[test]
fn noncanonical_points_are_rejected() {
    let case = &vectors()[0];
    let pk = arr32(&hex(case.public_key));
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));

    // y = p = 2^255 - 19, which does not fit the canonical range 0..p.
    let mut y_eq_p = [0xffu8; 32];
    y_eq_p[0] = 0xed;
    y_eq_p[31] = 0x7f;

    let mut bad_r = sig;
    bad_r[..32].copy_from_slice(&y_eq_p);
    assert_eq!(ed25519::verify(&pk, &msg, &bad_r), Err(Error::NonCanonicalR));
    assert_eq!(ed25519::verify(&y_eq_p, &msg, &sig), Err(Error::NonCanonicalPublicKey));

    // x = 0 and the sign bit set: the non-canonical encoding of the identity.
    let mut neg_zero = [0u8; 32];
    neg_zero[0] = 1;
    neg_zero[31] = 0x80;
    let mut bad_r = sig;
    bad_r[..32].copy_from_slice(&neg_zero);
    assert_eq!(ed25519::verify(&pk, &msg, &bad_r), Err(Error::NonCanonicalR));
    assert_eq!(ed25519::verify(&neg_zero, &msg, &sig), Err(Error::NonCanonicalPublicKey));
}

#[test]
fn small_order_points_are_rejected() {
    let case = &vectors()[0];
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));

    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut order2 = [0xffu8; 32];
    order2[0] = 0xec;
    order2[31] = 0x7f;
    let zero = [0u8; 32];
    let mut zero_odd = [0u8; 32];
    zero_odd[31] = 0x80;

    for point in [identity, order2, zero, zero_odd] {
        assert_eq!(
            ed25519::verify(&point, &msg, &sig),
            Err(Error::SmallOrderPublicKey),
            "{point:?}"
        );
        let mut bad_r = sig;
        bad_r[..32].copy_from_slice(&point);
        assert_eq!(ed25519::verify(&hex(case.public_key), &msg, &bad_r), Err(Error::SmallOrderR));
    }
}

#[test]
fn length_errors() {
    let case = &vectors()[2];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = hex(case.signature);
    assert_eq!(ed25519::verify(&pk[..31], &msg, &sig), Err(Error::PublicKeyLength));
    assert_eq!(ed25519::verify(&pk, &msg, &sig[..63]), Err(Error::SignatureLength));
    assert_eq!(ed25519::verify(&[], &[], &[]), Err(Error::PublicKeyLength));
}

#[test]
fn scalar_zero_and_neighbors_of_l() {
    let case = &vectors()[0];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));
    let mut order = [0u8; 32];
    order.copy_from_slice(&[
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ]);

    let mut at_zero = sig;
    at_zero[32..].fill(0);
    assert!(matches!(
        ed25519::verify(&pk, &msg, &at_zero),
        Err(err) if err != Error::ScalarNotInRange
    ));

    let mut just_below = order;
    just_below[0] -= 1;
    let mut below = sig;
    below[32..].copy_from_slice(&just_below);
    assert!(matches!(
        ed25519::verify(&pk, &msg, &below),
        Err(err) if err != Error::ScalarNotInRange
    ));

    let mut just_above = order;
    just_above[0] += 1;
    let mut above = sig;
    above[32..].copy_from_slice(&just_above);
    assert_eq!(ed25519::verify(&pk, &msg, &above), Err(Error::ScalarNotInRange));
}

#[test]
fn y_two_is_not_on_the_curve() {
    let case = &vectors()[0];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));
    let mut y2 = [0u8; 32];
    y2[0] = 0x02;
    assert_eq!(ed25519::verify(&y2, &msg, &sig), Err(Error::PublicKeyNotOnCurve));
    let mut bad_r = sig;
    bad_r[..32].copy_from_slice(&y2);
    assert_eq!(ed25519::verify(&pk, &msg, &bad_r), Err(Error::RNotOnCurve));
}

#[test]
fn order_eight_points_are_rejected() {
    let case = &vectors()[0];
    let pk = hex(case.public_key);
    let msg = hex(case.message);
    let sig = arr64(&hex(case.signature));
    let order8 = hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05");
    let mut flipped = order8.clone();
    flipped[31] ^= 0x80;
    for point in [order8, flipped] {
        assert_eq!(
            ed25519::verify(&point, &msg, &sig),
            Err(Error::SmallOrderPublicKey),
            "{point:?}"
        );
        let mut bad_r = sig;
        bad_r[..32].copy_from_slice(&point);
        assert_eq!(ed25519::verify(&pk, &msg, &bad_r), Err(Error::SmallOrderR));
    }
}
