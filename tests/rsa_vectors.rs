// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! RSA-4096 / SHA-512 verification (`src/rsa.rs`) against fixed vectors:
//!
//! - `tests/ref_py/rsa_vectors.json`: 6 accepted and 41 refused SSHSIG
//!   blobs with the reason the Python reference (`rsa_sshsig_ref.py`)
//!   gives. Read with the small JSON reader below.
//! - `tests/data/token_rsa/bignum.txt`: `n s m` lines with
//!   `m = pow(s, 65537, n)` from Python, for moduli chosen to stress carry
//!   chains (all-ones limbs, `n` just above `2^4095` and just below
//!   `2^4096`) plus random and `ssh-keygen` moduli.
//! - `tests/data/token_rsa/encoding_negatives.txt`: real signatures over
//!   eight near misses of the one encoding (DigestInfo without NULL, with
//!   the SHA-256 OID, one length byte off; block type 2; an extra zero; a
//!   short FF run with garbage; the last digest byte; the separator).
//! - Hand-made checks: `s` = 0, 1, `n − 1`, `n`, `n + 1`, `s + n`; even
//!   and short moduli.

#![forbid(unsafe_code)]

use cretula::hash::sha512::sha512;
use cretula::rsa::{self, Error};

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn arr(b: &[u8]) -> [u8; 512] {
    b.try_into().expect("512 bytes")
}

/// `a + b` as 512 big-endian bytes, or `None` when it needs a 513th byte.
fn add(a: &[u8; 512], b: &[u8; 512]) -> Option<[u8; 512]> {
    let mut out = [0u8; 512];
    let mut carry = 0u16;
    for i in (0..512).rev() {
        let v = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    (carry == 0).then_some(out)
}

fn small(v: u8) -> [u8; 512] {
    let mut out = [0u8; 512];
    out[511] = v;
    out
}

/// `a − b` for `a ≥ b`.
fn sub(a: &[u8; 512], b: &[u8; 512]) -> [u8; 512] {
    let mut out = [0u8; 512];
    let mut borrow = 0i16;
    for i in (0..512).rev() {
        let mut v = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if v < 0 {
            v += 256;
            borrow = 1;
        }
        out[i] = v as u8;
    }
    assert_eq!(borrow, 0);
    out
}

// ---------------------------------------------------------------- minimal JSON reader

#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn parse(text: &str) -> Json {
        let mut p = Parser { b: text.as_bytes(), i: 0 };
        let v = p.value();
        p.ws();
        assert_eq!(p.i, p.b.len(), "json: trailing text");
        v
    }

    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn field(&self, key: &str) -> &Json {
        self.get(key).unwrap_or_else(|| panic!("json: no field {key}"))
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("json: not a string: {other:?}"),
        }
    }

    fn items(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("json: not an array: {other:?}"),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.ws();
        *self.b.get(self.i).expect("json: unexpected end")
    }

    fn eat(&mut self, c: u8) {
        assert_eq!(self.peek(), c, "json: expected {} at {}", c as char, self.i);
        self.i += 1;
    }

    fn lit(&mut self, word: &str, v: Json) -> Json {
        assert!(self.b[self.i..].starts_with(word.as_bytes()), "json: bad literal at {}", self.i);
        self.i += word.len();
        v
    }

    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                if self.peek() == b'}' {
                    self.i += 1;
                    return Json::Obj(out);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    out.push((k, self.value()));
                    match self.peek() {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(out);
                        }
                        c => panic!("json: unexpected {} at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut out = Vec::new();
                if self.peek() == b']' {
                    self.i += 1;
                    return Json::Arr(out);
                }
                loop {
                    out.push(self.value());
                    match self.peek() {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(out);
                        }
                        c => panic!("json: unexpected {} at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            _ => {
                let start = self.i;
                while matches!(self.b.get(self.i), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.i += 1;
                }
                assert!(self.i > start, "json: unexpected byte at {start}");
                Json::Num(String::from_utf8(self.b[start..self.i].to_vec()).expect("ascii"))
            }
        }
    }

    fn hex4(&mut self) -> u32 {
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).expect("ascii");
        self.i += 4;
        u32::from_str_radix(s, 16).expect("json: \\u escape")
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("json: utf-8"),
                b'\\' => {
                    let e = self.b[self.i];
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut cp = self.hex4();
                            if (0xd800..0xdc00).contains(&cp) {
                                assert_eq!(&self.b[self.i..self.i + 2], b"\\u", "json: lone surrogate");
                                self.i += 2;
                                let lo = self.hex4();
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                            char::from_u32(cp).expect("json: code point")
                        }
                        _ => panic!("json: bad escape at {}", self.i),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                _ => {
                    assert!(c >= 0x20, "json: control byte in string");
                    out.push(c);
                }
            }
        }
    }
}

#[test]
fn json_reader_basics() {
    let v = Json::parse(r#" {"a": [1, -2.5e3, true, false, null], "b": "x\"\\\/\n\u00e9\ud83d\ude00", "c": {}} "#);
    assert_eq!(v.field("b").str(), "x\"\\/\né😀");
    assert_eq!(v.field("a").items().len(), 5);
    assert!(matches!(&v.field("a").items()[1], Json::Num(n) if n == "-2.5e3"));
    assert!(matches!(&v.field("a").items()[2..], [Json::Bool(true), Json::Bool(false), Json::Null]));
    assert!(matches!(v.field("c"), Json::Obj(m) if m.is_empty()));
}

// ---------------------------------------------------------------- reference vectors

const VECTORS: &str = include_str!("ref_py/rsa_vectors.json");

struct Vector {
    name: String,
    reason: Option<String>,
    public_key: Vec<u8>,
    namespace: Vec<u8>,
    message: Vec<u8>,
    blob: Vec<u8>,
    proof: Option<String>,
}

fn vectors() -> Vec<Vector> {
    let root = Json::parse(VECTORS);
    let mut out = Vec::new();
    for v in root.field("vectors").items() {
        let expect = v.field("expect").str();
        let reason = match v.field("reason") {
            Json::Null => None,
            r => Some(r.str().to_owned()),
        };
        assert_eq!(expect == "accept", reason.is_none(), "{expect} {reason:?}");
        out.push(Vector {
            name: v.field("name").str().to_owned(),
            reason,
            public_key: unhex(v.field("public_key_hex").str()),
            namespace: unhex(v.field("namespace_hex").str()),
            message: unhex(v.field("message_hex").str()),
            blob: unhex(v.field("blob_hex").str()),
            proof: v.get("proof").map(|p| p.str().to_owned()),
        });
    }
    let counts = root.field("counts");
    let want = |k: &str| match counts.field(k) {
        Json::Num(n) => n.parse::<usize>().expect("count"),
        other => panic!("{other:?}"),
    };
    assert_eq!(out.len(), want("total"));
    assert_eq!(out.iter().filter(|v| v.reason.is_none()).count(), want("accept"));
    assert_eq!(out.iter().filter(|v| v.reason.is_some()).count(), want("reject"));
    out
}

/// Reference reasons that the engine's key entry (`PublicKey::from_ssh_blob`,
/// one fixed 23-byte prefix and the top and bottom bits of `n`) folds into
/// one refusal.
#[cfg(feature = "build")]
const KEY_SHAPE: [&str; 6] = [
    "UnexpectedKeyType",
    "BadPublicKey",
    "NonCanonicalPublicKey",
    "ExponentNot65537",
    "ModulusBitLength",
    "ModulusEven",
];

/// The checks of `Sig::from_blob` in the reference order, with the
/// namespace as an argument (the vectors use `file`, `cretula`, and others),
/// then `rsa::verify_sshsig`. Returns the reference
/// reason code, or `KeyShape` for the folded key refusals.
#[cfg(feature = "build")]
fn engine_reason(pk: &[u8], namespace: &[u8], message: &[u8], blob: &[u8]) -> Option<&'static str> {
    use cretula::evidence::{PublicKey, Sig};
    use cretula::sshsig::{self, Error as E};

    let f = match sshsig::parse_frame(blob) {
        Ok(f) => f,
        Err(E::Truncated) => return Some("Truncated"),
        Err(E::BadMagic) => return Some("BadMagic"),
        Err(E::BadVersion(_)) => return Some("BadVersion"),
        Err(E::TrailingBytes) => return Some("TrailingBytes"),
        Err(E::BadSignature) => return Some("BadSignature"),
        Err(e) => panic!("unexpected frame error {e}"),
    };
    if f.namespace.is_empty() {
        return Some("EmptyNamespace");
    }
    if !f.reserved.is_empty() {
        return Some("ReservedNotEmpty");
    }
    if f.hash_algorithm != b"sha512" {
        return Some("UnsupportedHash");
    }
    match f.sig_type.as_slice() {
        b"rsa-sha2-512" => {}
        b"ssh-rsa" => return Some("SigTypeSshRsa"),
        b"rsa-sha2-256" => return Some("SigTypeRsaSha256"),
        _ => return Some("UnexpectedSigType"),
    }
    // The reference judges the length before the key; no vector has both
    // wrong, and the engine's length rule needs the key.
    let Ok(key) = PublicKey::from_ssh_blob(&f.key_blob) else {
        return Some(if f.sig.len() == rsa::LEN { "KeyShape" } else { "SignatureLength" });
    };
    let PublicKey::Rsa4096(n) = &key else {
        return Some("KeyShape");
    };
    if Sig::new(key.clone(), &f.sig).is_err() {
        return Some("SignatureLength");
    }
    if namespace.is_empty() {
        return Some("EmptyNamespace");
    }
    if namespace != f.namespace.as_slice() {
        return Some("NamespaceMismatch");
    }
    if pk != f.key_blob.as_slice() {
        return Some("KeyMismatch");
    }
    match rsa::verify_sshsig(n, namespace, message, &arr(&f.sig)) {
        Ok(()) => None,
        Err(Error::SignatureNotBelowModulus) => Some("SignatureGeModulus"),
        Err(Error::EncodingMismatch) => Some("EncodingMismatch"),
        Err(e) => panic!("unexpected RSA error {e}"),
    }
}

#[cfg(feature = "build")]
#[test]
fn reference_vectors_give_the_reference_reasons() {
    let all = vectors();
    let mut by_reason = std::collections::BTreeMap::<&str, usize>::new();
    for v in &all {
        let got = engine_reason(&v.public_key, &v.namespace, &v.message, &v.blob);
        let want = v.reason.as_deref().map(|r| if KEY_SHAPE.contains(&r) { "KeyShape" } else { r });
        assert_eq!(got, want, "{}", v.name);
        *by_reason.entry(got.unwrap_or("accept")).or_default() += 1;
    }
    eprintln!("rsa_vectors.json: {} vectors, {by_reason:?}", all.len());
    assert_eq!(by_reason.get("accept"), Some(&6));
    // The proofs that only a byte-exact compare catches all reach the math.
    for name in ["ff_byte_cleared", "short_ff_padding", "digestinfo_sha256", "sig_plus_n", "key_swapped_in_blob"] {
        assert!(all.iter().any(|v| v.name == name), "{name}");
    }
}

#[cfg(feature = "build")]
#[test]
fn reference_positives_rebuild_and_go_through_the_signature_entry() {
    use cretula::evidence::{NAMESPACE, PublicKey, Sig};
    use cretula::sshsig;

    let mut in_namespace = 0;
    for v in vectors().iter().filter(|v| v.reason.is_none()) {
        let f = sshsig::parse_frame(&v.blob).expect("frame");
        let rebuilt = sshsig::frame_blob(&f.key_blob, &f.namespace, b"rsa-sha2-512", &f.sig).expect("blob");
        assert_eq!(rebuilt, v.blob, "{} rebuilt frame", v.name);
        let key = PublicKey::from_ssh_blob(&v.public_key).expect("key");
        if v.namespace == NAMESPACE {
            in_namespace += 1;
            let sig = Sig::from_blob(&v.blob, &key).expect("entry");
            sig.verify(&v.message).unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert_eq!(sig.blob(), v.blob);
            assert!(sig.verify(b"hellp\n").is_err());
        } else {
            // The same signature is not good in the evidence namespace.
            let sig = Sig::new(key, &f.sig).expect("sig");
            assert!(sig.verify(&v.message).is_err(), "{}", v.name);
        }
    }
    assert_eq!(in_namespace, 1, "ok_hello_k3_cretula goes through the signature entry");
}

/// `s`, `s + n`, `n`, `n ± 1`, 0, 1 for each positive vector.
#[test]
fn signature_must_be_below_the_modulus() {
    let mut plus_n = 0;
    for v in vectors().iter().filter(|v| v.reason.is_none()) {
        let n = arr(&v.public_key[23..]);
        let sig = arr(&v.blob[v.blob.len() - 512..]);
        rsa::verify_sshsig(&n, &v.namespace, &v.message, &sig).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        if let Some(s_plus_n) = add(&sig, &n) {
            plus_n += 1;
            assert_eq!(rsa::public_op(&n, &s_plus_n), Err(Error::SignatureNotBelowModulus));
            assert_eq!(
                rsa::verify_sshsig(&n, &v.namespace, &v.message, &s_plus_n),
                Err(Error::SignatureNotBelowModulus),
                "{}",
                v.name
            );
        }
        let n_plus_1 = add(&n, &small(1)).expect("n + 1 fits");
        for s in [n, n_plus_1, [0xff; 512]] {
            assert_eq!(rsa::verify_sshsig(&n, &v.namespace, &v.message, &s), Err(Error::SignatureNotBelowModulus));
        }
        let n_minus_1 = sub(&n, &small(1));
        for s in [small(0), small(1), n_minus_1] {
            assert_eq!(rsa::verify_sshsig(&n, &v.namespace, &v.message, &s), Err(Error::EncodingMismatch));
        }
        assert_eq!(rsa::public_op(&n, &small(0)), Ok(small(0)));
        assert_eq!(rsa::public_op(&n, &small(1)), Ok(small(1)));
        assert_eq!(rsa::public_op(&n, &n_minus_1), Ok(n_minus_1), "odd exponent keeps -1");
    }
    eprintln!("s + n still 512 bytes for {plus_n} of 6 positives");
    assert!(plus_n > 0, "no positive vector has room for s + n");
}

#[test]
fn modulus_shape_is_checked_inside_rsa_verify() {
    let v = vectors().into_iter().find(|v| v.name == "ok_hello_k1_file").expect("vector");
    let n = arr(&v.public_key[23..]);
    let sig = arr(&v.blob[v.blob.len() - 512..]);
    let signed = cretula::sshsig::signed_data(&v.namespace, &v.message).expect("signed");
    rsa::verify(&n, &signed, &sig).expect("good");
    let mut even = n;
    even[511] &= 0xfe;
    let mut short = n;
    short[0] &= 0x7f;
    for bad in [even, short, [0; 512], small(1)] {
        assert_eq!(rsa::verify(&bad, &signed, &sig), Err(Error::BadModulus));
        assert_eq!(rsa::public_op(&bad, &small(0)), Err(Error::BadModulus));
    }
    // The odd 4096-bit all-ones modulus is a legal shape; no panic, no pass.
    assert_eq!(rsa::verify(&[0xff; 512], &signed, &sig), Err(Error::EncodingMismatch));
    assert!(matches!(rsa::verify_sshsig(&n, b"", &v.message, &sig), Err(Error::SignedData(_))));
    // The even-modulus reference vector, handed to rsa.rs directly.
    let ev = vectors().into_iter().find(|v| v.name == "modulus_even").expect("vector");
    assert_eq!(ev.public_key.len(), 535);
    assert_eq!(
        rsa::verify_sshsig(&arr(&ev.public_key[23..]), &ev.namespace, &ev.message, &sig),
        Err(Error::BadModulus)
    );
}

#[test]
fn encoding_is_the_reference_encoding() {
    for v in vectors().iter().filter(|v| v.reason.is_none()) {
        let n = arr(&v.public_key[23..]);
        let sig = arr(&v.blob[v.blob.len() - 512..]);
        let signed = cretula::sshsig::signed_data(&v.namespace, &v.message).expect("signed");
        let em = rsa::expected_encoding(&signed);
        assert_eq!(rsa::public_op(&n, &sig), Ok(em), "{}", v.name);
        assert_eq!(&em[em.len() - 64..], &sha512(&signed));
        if v.proof.as_deref() == Some("preimage-zeros-1mib") {
            assert_eq!(v.message, sha512(&vec![0u8; 1 << 20]).to_vec());
        }
    }
}

/// `tests/data/token_rsa/encoding_negatives.txt`: a throwaway key's `.pub`
/// line, the message (namespace `cretula`), then `good` and eight
/// signatures whose `s^65537 mod n` is a near miss of the one encoding
/// (raw private-key operation on a chosen 512-byte value; Python checked
/// `pow(s, 65537, n)` equals it, and `ssh-keygen -Y verify` took `good`).
#[test]
fn near_miss_encodings_are_refused() {
    let text = include_str!("data/token_rsa/encoding_negatives.txt");
    let mut lines = text.lines();
    let pub_line = lines.next().expect("key line");
    let blob = cretula::base64::decode(pub_line.split(' ').nth(1).expect("base64").as_bytes()).expect("b64");
    assert_eq!(blob.len(), 535);
    let n = arr(&blob[23..]);
    let message = unhex(lines.next().and_then(|l| l.strip_prefix("message ")).expect("message"));
    let signed = cretula::sshsig::signed_data(b"cretula", &message).expect("signed");
    let em = rsa::expected_encoding(&signed);
    let mut names = Vec::new();
    for line in lines {
        let (name, hex) = line.split_once(' ').expect("line");
        let s = arr(&unhex(hex));
        let m = rsa::public_op(&n, &s).expect("below n");
        let r = rsa::verify_sshsig(&n, b"cretula", &message, &s);
        if name == "good" {
            assert_eq!(r, Ok(()));
            assert_eq!(m, em);
            #[cfg(feature = "build")]
            {
                use cretula::evidence::{PublicKey, Sig};
                let key = PublicKey::from_openssh_line(pub_line.as_bytes()).expect("key");
                Sig::new(key, &s).expect("sig").verify(&message).expect("evidence path");
            }
            continue;
        }
        assert_eq!(r, Err(Error::EncodingMismatch), "{name}");
        assert_ne!(m, em, "{name}");
        // These keep the right hash in the last 64 bytes: a tail-only compare
        // would take them.
        if !matches!(name, "short_ff_garbage_after" | "digest_last_byte") {
            assert_eq!(&m[448..], &em[448..], "{name}");
        }
        names.push(name);
    }
    assert_eq!(names.len(), 8, "{names:?}");
}

#[test]
fn bignum_differential_vectors() {
    let text = include_str!("data/token_rsa/bignum.txt");
    let mut count = 0;
    for (i, line) in text.lines().enumerate() {
        let mut parts = line.split(' ');
        let (Some(n), Some(s), Some(m), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            panic!("line {i}");
        };
        let (n, s, m) = (arr(&unhex(n)), arr(&unhex(s)), arr(&unhex(m)));
        assert_eq!(rsa::public_op(&n, &s), Ok(m), "line {i}");
        count += 1;
    }
    assert_eq!(count, 108);
}
