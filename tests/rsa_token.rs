// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The six hardware-token keys (two tokens, each with an owner, a
//! maintainer, and a release key) and their test signatures, made on the
//! tokens through PKCS#11 in namespace `cretula-token-test`.
//!
//! Files under `tests/data/token_rsa/`, all public: `<label>.pub`,
//! `probe-<label>.txt` (the signed message), `probe-<label>.txt.sig` (the
//! armored SSHSIG).

#![forbid(unsafe_code)]
#![cfg(feature = "build")]

use cretula::evidence::{PublicKey, Sig};
use cretula::rsa::{self, Error};
use cretula::sshsig;

const NS: &[u8] = b"cretula-token-test";

struct Token {
    label: &'static str,
    pub_line: &'static [u8],
    message: &'static [u8],
    armored: &'static [u8],
}

macro_rules! token {
    ($label:literal) => {
        Token {
            label: $label,
            pub_line: include_bytes!(concat!("data/token_rsa/", $label, ".pub")),
            message: include_bytes!(concat!("data/token_rsa/probe-", $label, ".txt")),
            armored: include_bytes!(concat!("data/token_rsa/probe-", $label, ".txt.sig")),
        }
    };
}

fn tokens() -> [Token; 6] {
    [
        token!("owner-1"),
        token!("owner-2"),
        token!("maintainer-1"),
        token!("maintainer-2"),
        token!("release-1"),
        token!("release-2"),
    ]
}

fn modulus(key: &PublicKey) -> [u8; 512] {
    match key {
        PublicKey::Rsa4096(n) => **n,
        PublicKey::Ed25519(_) => panic!("token keys are RSA"),
    }
}

#[test]
fn token_signatures_verify() {
    let all = tokens();
    let keys: Vec<PublicKey> = all
        .iter()
        .map(|t| PublicKey::from_openssh_line(t.pub_line).unwrap_or_else(|e| panic!("{}: {e}", t.label)))
        .collect();
    for (i, (t, key)) in all.iter().zip(&keys).enumerate() {
        assert!(key.is_rsa(), "{}", t.label);
        assert!(keys[..i].iter().all(|k| k != key), "{}: six different keys", t.label);
        let blob = sshsig::dearmor(t.armored).unwrap_or_else(|e| panic!("{}: {e}", t.label));
        let f = sshsig::parse_frame(&blob).expect("frame");
        assert_eq!(f.namespace, NS, "{}", t.label);
        assert!(f.reserved.is_empty());
        assert_eq!(f.hash_algorithm, b"sha512");
        assert_eq!(f.sig_type, b"rsa-sha2-512");
        assert_eq!(f.key_blob, key.ssh_blob());
        assert_eq!(Sig::framed_key(&blob).expect("framed key"), *key);
        // The token's frame is the one fixed form the engine writes.
        assert_eq!(sshsig::frame_blob(&key.ssh_blob(), NS, b"rsa-sha2-512", &f.sig).expect("blob"), blob);
        let sig: [u8; 512] = f.sig.as_slice().try_into().expect("512 bytes");
        let n = modulus(key);
        rsa::verify_sshsig(&n, NS, t.message, &sig).unwrap_or_else(|e| panic!("{}: {e}", t.label));
        eprintln!("{}: {} B message, good RSA-4096 signature", t.label, t.message.len());

        // Bound to the message, the namespace, and the key.
        let mut m = t.message.to_vec();
        m.push(b'\n');
        assert_eq!(rsa::verify_sshsig(&n, NS, &m, &sig), Err(Error::EncodingMismatch));
        let mut s = sig;
        s[200] ^= 0x10;
        assert!(rsa::verify_sshsig(&n, NS, t.message, &s).is_err());
        assert!(Sig::new(key.clone(), &sig).expect("sig").verify(t.message).is_err(), "not good as evidence");
        for other in keys.iter().filter(|k| *k != key) {
            assert!(rsa::verify_sshsig(&modulus(other), NS, t.message, &sig).is_err());
        }
        let mut s_plus_n = [0u8; 512];
        let mut carry = 0u16;
        for j in (0..512).rev() {
            let v = u16::from(sig[j]) + u16::from(n[j]) + carry;
            s_plus_n[j] = v as u8;
            carry = v >> 8;
        }
        if carry == 0 {
            assert_eq!(rsa::verify_sshsig(&n, NS, t.message, &s_plus_n), Err(Error::SignatureNotBelowModulus));
        }
    }
}
