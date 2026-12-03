// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Public keys and stored signatures: Ed25519 or RSA-4096.
//!
//! Algorithm registry, a closed table. The code is the one byte in
//! [`sig_cache_key`]. Codes 3 and 4 are reserved and are not produced:
//! their parameter set, key length, signature length, `alg` string, and
//! byte layout stay unset until a later version implements them. 0 and
//! 5..=255 are unassigned. A key length or an `alg` string outside this
//! table is refused (R2).
//!
//! | code | algorithm | key bytes | signature bytes | seal `alg` |
//! |---|---|---|---|---|
//! | 1 | Ed25519 | 32, the raw key | 64, `R || S` | `sshsig-ed25519` (wire `ssh-ed25519`) |
//! | 2 | RSA-4096 | 535, the OpenSSH key blob | 512, big-endian, zero-padded | `sshsig-rsa-sha2-512` (key `ssh-rsa`, signature `rsa-sha2-512`) |
//! | 3 | Ed25519 + ML-DSA composite | reserved, unset | reserved, unset | reserved, unset |
//! | 4 | RSA-4096 + ML-DSA composite | reserved, unset | reserved, unset | reserved, unset |
//!
//! The algorithm follows from the key length; nothing else is stored. The
//! RSA key blob is the fixed 23-byte prefix [`RSA_PREFIX`] (exponent
//! 65537, modulus length 513) and the 512-byte modulus `n`, whose top and
//! bottom bits are 1. [`Sig::verify`] checks RSA signatures with
//! [`crate::rsa`].

use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use super::{NAMESPACE, digest, fixed};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::sshsig;
use crate::varint;

/// Domain of a verification cache key.
pub const DOMAIN_SIG_OK: &[u8] = b"cretula/v1/sig-ok\0";

/// `SHA256("cretula/v1/sig-ok\0" || alg || LEB(len key) || key || LEB(len
/// message) || message || LEB(len sig) || sig)`; `alg` 1 is Ed25519, 2 is
/// RSA-4096. Codes 3 and 4 are reserved and are not written; 0 and
/// 5..=255 are unassigned. `key` is the stored key bytes, `message` what
/// [`Sig::verify`] takes (before the SSHSIG frame).
#[must_use]
pub fn sig_cache_key(sig: &Sig, message: &[u8]) -> Hash {
    let key = sig.key.bytes();
    let alg: [u8; 1] = [if sig.key.is_rsa() { 2 } else { 1 }];
    let leb = |n: usize| {
        let mut v = Vec::new();
        varint::encode_u64(n as u64, &mut v);
        v
    };
    let (lk, lm, ls) = (leb(key.len()), leb(message.len()), leb(sig.sig.len()));
    digest(&[DOMAIN_SIG_OK, &alg, &lk, &key, &lm, message, &ls, &sig.sig])
}

/// Successful signature checks, by [`sig_cache_key`]. Only a success is
/// kept, so a hit means the same key, message, and signature verified
/// before; it replaces the arithmetic only.
#[derive(Debug, Default)]
pub struct SigCache {
    ok: RwLock<HashSet<Hash>>,
    math: AtomicUsize,
    hits: AtomicUsize,
}

impl SigCache {
    raw_pub! {
    /// A cache holding `keys`. Public with `raw` (tests and fixtures): a
    /// key held is taken as a signature that verified, so outside `raw` only
    /// the engine fills one, from its own checks.
    #[must_use]
    pub fn with(keys: impl IntoIterator<Item = Hash>) -> SigCache {
        SigCache {
            ok: RwLock::new(keys.into_iter().collect()),
            ..SigCache::default()
        }
    }
    }

    /// Whether `key` verified.
    #[must_use]
    pub fn contains(&self, key: &Hash) -> bool {
        self.ok.read().is_ok_and(|s| s.contains(key))
    }

    /// Every key held.
    #[must_use]
    pub fn keys(&self) -> Vec<Hash> {
        let mut v: Vec<Hash> = self.ok.read().map(|s| s.iter().copied().collect()).unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Signature checks that ran the arithmetic while installed.
    #[must_use]
    pub fn math(&self) -> usize {
        self.math.load(Ordering::Relaxed)
    }

    /// Checks answered from the cache while installed.
    #[must_use]
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    fn insert(&self, key: Hash) {
        if let Ok(mut s) = self.ok.write() {
            s.insert(key);
        }
    }

    /// Installs `cache` for [`Sig::verify`] on this thread until the guard
    /// is dropped. Crate-only: a caller must not be able to
    /// make a signature verify by installing a cache.
    #[must_use]
    pub(crate) fn install(cache: &Arc<SigCache>) -> SigCacheGuard {
        let prev = ACTIVE.with(|a| a.replace(Some(Arc::clone(cache))));
        SigCacheGuard { prev }
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<Arc<SigCache>>> = const { RefCell::new(None) };
}

/// Uninstalls a [`SigCache`] when dropped.
#[derive(Debug)]
pub struct SigCacheGuard {
    prev: Option<Arc<SigCache>>,
}

impl Drop for SigCacheGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        ACTIVE.with(|a| *a.borrow_mut() = prev);
    }
}

/// Prefix of every accepted RSA-4096 key blob: `string "ssh-rsa"`,
/// `mpint 65537`, and the length (513) and leading zero of `mpint n`.
pub const RSA_PREFIX: [u8; 23] = [
    0, 0, 0, 7, b's', b's', b'h', b'-', b'r', b's', b'a', 0, 0, 0, 3, 1, 0, 1, 0, 0, 2, 1, 0,
];
/// Length of an RSA-4096 key as stored.
pub const RSA_KEY_LEN: usize = 535;
/// Length of an RSA-4096 signature.
pub const RSA_SIG_LEN: usize = 512;
const ED_TYPE: &[u8] = b"ssh-ed25519";
const RSA_SIG_TYPE: &[u8] = b"rsa-sha2-512";

/// A public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// Ed25519, 32 bytes.
    Ed25519([u8; 32]),
    /// RSA-4096 with exponent 65537: the 512-byte modulus.
    Rsa4096(Box<[u8; 512]>),
}

impl PublicKey {
    /// The stored bytes: 32 for Ed25519, the 535-byte OpenSSH blob for RSA.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            PublicKey::Ed25519(k) => k.to_vec(),
            PublicKey::Rsa4096(n) => [RSA_PREFIX.as_slice(), n.as_slice()].concat(),
        }
    }

    /// Reads stored key bytes: 32 bytes, or 535 bytes with the fixed RSA
    /// prefix and a 4096-bit odd modulus.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other bytes.
    pub fn from_bytes(b: &[u8]) -> Result<PublicKey> {
        match b.len() {
            32 => Ok(PublicKey::Ed25519(fixed(b, "Ed25519 key")?)),
            RSA_KEY_LEN => {
                let (prefix, n) = b.split_at(RSA_PREFIX.len());
                if prefix != RSA_PREFIX {
                    return Err(Error::invalid("RSA key must be ssh-rsa, exponent 65537, 4096 bits"));
                }
                let n: [u8; 512] = fixed(n, "RSA modulus")?;
                if n[0] & 0x80 == 0 || n[511] & 1 == 0 {
                    return Err(Error::invalid("RSA modulus must be exactly 4096 bits and odd"));
                }
                Ok(PublicKey::Rsa4096(Box::new(n)))
            }
            _ => Err(Error::invalid("public key must be 32 bytes (Ed25519) or 535 bytes (RSA-4096)")),
        }
    }

    /// Whether it is an RSA key.
    #[must_use]
    pub fn is_rsa(&self) -> bool {
        matches!(self, PublicKey::Rsa4096(_))
    }

    /// The OpenSSH public key blob (what `.pub` files Base64-encode).
    #[must_use]
    pub fn ssh_blob(&self) -> Vec<u8> {
        match self {
            PublicKey::Ed25519(k) => {
                let mut out = Vec::with_capacity(51);
                out.extend_from_slice(&(ED_TYPE.len() as u32).to_be_bytes());
                out.extend_from_slice(ED_TYPE);
                out.extend_from_slice(&32u32.to_be_bytes());
                out.extend_from_slice(k);
                out
            }
            PublicKey::Rsa4096(_) => self.bytes(),
        }
    }

    /// Reads an OpenSSH public key blob: `string "ssh-ed25519" || string
    /// key[32]`, or the 535-byte `ssh-rsa` blob of [`PublicKey::from_bytes`].
    /// Nothing may follow.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other blob.
    pub fn from_ssh_blob(blob: &[u8]) -> Result<PublicKey> {
        let mut pos = 0;
        match ssh_string(blob, &mut pos) {
            Some(t) if t == ED_TYPE => {
                let key = ssh_string(blob, &mut pos).filter(|k| k.len() == 32 && pos == blob.len());
                match key {
                    Some(k) => Ok(PublicKey::Ed25519(fixed(k, "Ed25519 key")?)),
                    None => Err(Error::invalid("ssh-ed25519 key blob must hold exactly a 32-byte key")),
                }
            }
            // Exactly the 535-byte form; a 32-byte prefix of it must not read
            // as a raw Ed25519 key.
            Some(t) if t == b"ssh-rsa" && blob.len() == RSA_KEY_LEN => PublicKey::from_bytes(blob),
            _ => Err(Error::invalid("key blob is not ssh-ed25519 or ssh-rsa")),
        }
    }

    /// Reads one OpenSSH public key line (`.pub` file): `<type> <base64
    /// blob> [comment]`, the type being `ssh-ed25519` or `ssh-rsa` and equal
    /// to the blob's. Surrounding ASCII whitespace is ignored; the comment is
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other line, a non-canonical Base64 token,
    /// or a key [`PublicKey::from_ssh_blob`] refuses.
    pub fn from_openssh_line(line: &[u8]) -> Result<PublicKey> {
        let bad = || Error::invalid("public key line must be `<type> <base64> [comment]` on one line");
        let text = std::str::from_utf8(line).map_err(|_| bad())?.trim_matches([' ', '\t', '\r', '\n']);
        if text.contains(['\r', '\n']) {
            return Err(bad());
        }
        let mut parts = text.split([' ', '\t']).filter(|p| !p.is_empty());
        let (Some(ty), Some(b64)) = (parts.next(), parts.next()) else {
            return Err(bad());
        };
        let blob = crate::base64::decode(b64.as_bytes()).map_err(|_| bad())?;
        let key = PublicKey::from_ssh_blob(&blob)?;
        let want: &str = if key.is_rsa() { "ssh-rsa" } else { "ssh-ed25519" };
        if ty != want {
            return Err(Error::invalid("public key line type differs from its blob"));
        }
        Ok(key)
    }

    fn sig_type(&self) -> &'static [u8] {
        match self {
            PublicKey::Ed25519(_) => ED_TYPE,
            PublicKey::Rsa4096(_) => RSA_SIG_TYPE,
        }
    }

    fn sig_len(&self) -> usize {
        match self {
            PublicKey::Ed25519(_) => 64,
            PublicKey::Rsa4096(_) => RSA_SIG_LEN,
        }
    }
}

fn ssh_string<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len_bytes: [u8; 4] = b.get(*pos..pos.checked_add(4)?)?.try_into().ok()?;
    let start = *pos + 4;
    let end = start.checked_add(usize::try_from(u32::from_be_bytes(len_bytes)).ok()?)?;
    let out = b.get(start..end)?;
    *pos = end;
    Some(out)
}

/// A signature as stored: a key and the bare signature, in one of the two
/// legal shapes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sig {
    key: PublicKey,
    sig: Vec<u8>,
}

impl Sig {
    /// A signature by `key`: 64 bytes for Ed25519, 512 for RSA.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another length.
    pub fn new(key: PublicKey, sig: &[u8]) -> Result<Sig> {
        if sig.len() != key.sig_len() {
            return Err(Error::invalid("signature length does not match its key"));
        }
        Ok(Sig { key, sig: sig.to_vec() })
    }

    /// An Ed25519 signature.
    #[must_use]
    pub fn ed25519(key: [u8; 32], sig: [u8; 64]) -> Sig {
        Sig {
            key: PublicKey::Ed25519(key),
            sig: sig.to_vec(),
        }
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The signature bytes.
    #[must_use]
    pub fn sig(&self) -> &[u8] {
        &self.sig
    }

    /// Checks the signature over `message` in [`NAMESPACE`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it does not verify (RSA: [`crate::rsa`]).
    pub fn verify(&self, message: &[u8]) -> Result<()> {
        let Some(cache) = ACTIVE.with(|a| a.borrow().clone()) else {
            return self.verify_math(message);
        };
        let key = sig_cache_key(self, message);
        if cache.contains(&key) {
            cache.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        cache.math.fetch_add(1, Ordering::Relaxed);
        self.verify_math(message)?;
        cache.insert(key);
        Ok(())
    }

    /// [`Sig::verify`] without any installed [`SigCache`].
    pub(crate) fn verify_uncached(&self, message: &[u8]) -> Result<()> {
        self.verify_math(message)
    }

    fn verify_math(&self, message: &[u8]) -> Result<()> {
        match &self.key {
            PublicKey::Ed25519(k) => {
                let s: [u8; 64] = fixed(&self.sig, "Ed25519 signature")?;
                sshsig::verify_raw(k, NAMESPACE, message, &s)
                    .map_err(|e| Error::invalid(&format!("signature: {e}")))
            }
            PublicKey::Rsa4096(n) => {
                let s: [u8; RSA_SIG_LEN] = fixed(&self.sig, "RSA signature")?;
                crate::rsa::verify_sshsig(n, NAMESPACE, message, &s)
                    .map_err(|e| Error::invalid(&format!("signature: {e}")))
            }
        }
    }

    /// The SSHSIG blob `ssh-keygen -Y sign -n cretula` writes for it.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        // The namespace is a non-empty constant, the only error case.
        sshsig::frame_blob(&self.key.ssh_blob(), NAMESPACE, self.key.sig_type(), &self.sig).unwrap_or_default()
    }

    /// The armored SSHSIG text, for `ssh-keygen -Y verify`.
    #[must_use]
    pub fn armored(&self) -> String {
        sshsig::armor(&self.blob())
    }

    /// Takes a binary SSHSIG blob made by `ssh-keygen -Y sign`: version 1,
    /// namespace [`NAMESPACE`], empty reserved string, `sha512`,
    /// `expected_key` as the framed key, the signature type of that key
    /// (`ssh-ed25519`; for RSA only `rsa-sha2-512`) and its exact length,
    /// nothing after. Keeps only the key and signature.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other frame. The signature itself is not
    /// checked here.
    pub fn from_blob(blob: &[u8], expected_key: &PublicKey) -> Result<Sig> {
        let f = sshsig::parse_frame(blob).map_err(|e| Error::invalid(&format!("signature frame: {e}")))?;
        if f.namespace != NAMESPACE {
            return Err(Error::invalid("signature namespace is not the evidence namespace"));
        }
        if !f.reserved.is_empty() {
            return Err(Error::invalid("signature reserved field must be empty"));
        }
        if f.hash_algorithm != b"sha512" {
            return Err(Error::invalid("signature hash must be sha512"));
        }
        if f.key_blob != expected_key.ssh_blob() {
            return Err(Error::invalid("signature was framed with another key"));
        }
        if f.sig_type != expected_key.sig_type() {
            return Err(Error::invalid("signature type is not the one this key uses"));
        }
        Sig::new(expected_key.clone(), &f.sig)
    }

    /// The key a binary SSHSIG blob was framed with, for looking up its role
    /// before calling [`Sig::from_blob`] with it. Only reads the frame
    /// structure and the key blob; checks nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the frame does not parse or the key is not an
    /// accepted Ed25519 or RSA-4096 key.
    pub fn framed_key(blob: &[u8]) -> Result<PublicKey> {
        let f = sshsig::parse_frame(blob).map_err(|e| Error::invalid(&format!("signature frame: {e}")))?;
        PublicKey::from_ssh_blob(&f.key_blob)
    }

    /// [`Sig::from_blob`] for armored text.
    ///
    /// # Errors
    ///
    /// As [`Sig::from_blob`], or an armor that does not parse.
    pub fn from_armored(text: &[u8], expected_key: &PublicKey) -> Result<Sig> {
        let blob = sshsig::dearmor(text).map_err(|e| Error::invalid(&format!("signature armor: {e}")))?;
        Sig::from_blob(&blob, expected_key)
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Map(vec![
            ("key".to_owned(), Value::Bytes(self.key.bytes())),
            ("sig".to_owned(), Value::Bytes(self.sig.clone())),
        ])
    }

    pub(crate) fn from_value(v: &Value) -> Result<Sig> {
        let Value::Map(m) = v else {
            return Err(Error::invalid("signature must be a map"));
        };
        match m.as_slice() {
            [(k, Value::Bytes(key)), (s, Value::Bytes(sig))] if k == "key" && s == "sig" => {
                Sig::new(PublicKey::from_bytes(key)?, sig)
            }
            _ => Err(Error::invalid("signature must be {key, sig}")),
        }
    }
}
