// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! OpenSSH SSH signature (SSHSIG) parser and verifier.
//!
//! The armored form is the one written by `ssh-keygen -Y sign`:
//!
//! ```text
//! -----BEGIN SSH SIGNATURE-----
//! <base64 of the blob, wrapped with newlines>
//! -----END SSH SIGNATURE-----
//! ```
//!
//! The blob is the binary layout in `PROTOCOL.sshsig`:
//!
//! ```text
//! byte[6]  "SSHSIG"
//! uint32   version (only 1 is accepted)
//! string   public key (ssh-ed25519)
//! string   namespace
//! string   reserved
//! string   hash algorithm (only "sha512")
//! string   signature blob (ssh-ed25519 || 64-byte signature)
//! ```
//!
//! `string` and `uint32` are the SSH wire encoding (big-endian length).
//! A length that runs past the buffer is an error. No path panics on a
//! short or hostile buffer.
//!
//! Only version 1 is accepted. OpenSSH rejects a version greater than 1
//! and still reads version 0. A namespace is compared as raw bytes, so a
//! trailing NUL does not match the same text without it. OpenSSH compares
//! that field as a C string.
//!
//! The signed message is `SSHSIG || string namespace || string "" ||
//! string "sha512" || string SHA-512(message)` (raw digest bytes, not
//! hex). The reserved string in the blob is not covered by the signature:
//! it is parsed and kept, and the signed message always uses an empty
//! reserved string. OpenSSH signs that empty string and ignores a
//! different value on the wire. The namespace is an argument. Nothing
//! here defaults it. `sha256` is rejected even when `ssh-keygen` produced
//! the armor.
//!
//! [`parse_blob`], [`parse_armored`], and [`verify`] take Ed25519 only.
//! [`parse_frame`] reads a blob of any key type; stored signatures of
//! either accepted type (Ed25519, RSA-4096 with `rsa-sha2-512`, checked by
//! [`crate::rsa`]) go through it by way of `evidence::Sig`, and that is
//! also how `_grants` reads its `sigs` (`systables::grant_sig`).
//!
//! [`verify_armored_key`] checks a signature over a file against one
//! public key line and a namespace the caller names, for either accepted
//! type. The key rules are those of `evidence::Sig`: an `ssh-ed25519` key,
//! or an `ssh-rsa` key whose exponent is 65537 and whose modulus is exactly
//! 4096 bits and odd. The frame rules are too: empty reserved string,
//! `sha512`, signature type `ssh-ed25519` or `rsa-sha2-512` of exactly 64
//! or 512 bytes.

use crate::base64;
use crate::ed25519;
use crate::hash::sha512;
use crate::rsa;

const ARMOR_BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----";
const ARMOR_END: &[u8] = b"-----END SSH SIGNATURE-----";
const MAGIC: &[u8] = b"SSHSIG";
const KEY_TYPE: &[u8] = b"ssh-ed25519";
const RSA_KEY_TYPE: &[u8] = b"ssh-rsa";
const RSA_SIG_TYPE: &[u8] = b"rsa-sha2-512";
const RSA_EXPONENT: &[u8] = &[1, 0, 1];

/// Why an SSH signature or public key line was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The armor header, footer, or line ending is missing or misplaced.
    BadArmor,
    /// The armored body is not canonical Base64.
    Base64(base64::Error),
    /// The buffer ended inside a length or a value.
    Truncated,
    /// Bytes remain after a complete value.
    TrailingBytes,
    /// The six-byte magic is not `SSHSIG`.
    BadMagic,
    /// The version is not 1.
    BadVersion(u32),
    /// A namespace is empty. The format forbids that.
    EmptyNamespace,
    /// The hash name is not `sha512`.
    UnsupportedHash,
    /// A key or signature type is not `ssh-ed25519` (for
    /// [`verify_armored_key`] with an RSA key, the signature type is not
    /// `rsa-sha2-512`).
    UnexpectedKeyType,
    /// The public key line or the key blob is not an Ed25519 key (for
    /// [`verify_armored_key`], not a well-formed key line or blob).
    BadPublicKey,
    /// The signature blob is not a 64-byte Ed25519 signature.
    BadSignature,
    /// The key embedded in the signature is not the caller's key.
    KeyMismatch,
    /// The namespace embedded in the signature is not the caller's.
    NamespaceMismatch,
    /// The Ed25519 check failed.
    Signature(ed25519::Error),
    /// The key is neither Ed25519 nor RSA with a 4096-bit modulus and
    /// exponent 65537.
    UnsupportedKey,
    /// An allowed_signers line has an option other than
    /// `namespaces="..."` listing plain names.
    UnsupportedSignerOption,
    /// The reserved string in the signature is not empty.
    ReservedNotEmpty,
    /// The RSA-4096 check failed.
    RsaSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadArmor => f.write_str("SSH signature armor is invalid"),
            Self::Base64(err) => write!(f, "SSH signature base64: {err}"),
            Self::Truncated => f.write_str("SSH signature blob is truncated"),
            Self::TrailingBytes => f.write_str("SSH signature blob has trailing bytes"),
            Self::BadMagic => f.write_str("SSH signature magic is not SSHSIG"),
            Self::BadVersion(v) => write!(f, "SSH signature version {v} is not supported"),
            Self::EmptyNamespace => f.write_str("SSH signature namespace is empty"),
            Self::UnsupportedHash => f.write_str("SSH signature hash algorithm is not sha512"),
            Self::UnexpectedKeyType => f.write_str("SSH key or signature type is not the expected one"),
            Self::BadPublicKey => f.write_str("SSH public key is invalid"),
            Self::BadSignature => f.write_str("SSH Ed25519 signature blob is invalid"),
            Self::KeyMismatch => f.write_str("SSH signature was made by a different key"),
            Self::NamespaceMismatch => f.write_str("SSH signature namespace does not match"),
            Self::Signature(err) => write!(f, "SSH signature: {err}"),
            Self::UnsupportedKey => {
                f.write_str("SSH key is not Ed25519 or RSA with a 4096-bit modulus and exponent 65537")
            }
            Self::UnsupportedSignerOption => f.write_str("allowed_signers option is not supported"),
            Self::ReservedNotEmpty => f.write_str("SSH signature reserved field is not empty"),
            Self::RsaSignature => f.write_str("SSH signature: RSA-4096 signature does not verify"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Base64(err) => Some(err),
            Self::Signature(err) => Some(err),
            _ => None,
        }
    }
}

/// An Ed25519 public key read from an OpenSSH one-line public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// Raw 32-byte key.
    pub key: [u8; 32],
    /// Comment after the Base64 token. Empty when the line has none.
    pub comment: Vec<u8>,
}

/// A parsed SSHSIG blob. Fields are public so a test can change one byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Public key embedded in the blob.
    pub public_key: [u8; 32],
    /// Namespace. Never empty after a successful parse.
    pub namespace: Vec<u8>,
    /// Reserved field as it appears in the blob. Not interpreted.
    pub reserved: Vec<u8>,
    /// `sha512`. Any other name is rejected at parse time.
    pub hash_algorithm: Vec<u8>,
    /// Raw Ed25519 signature, `R || S`.
    pub signature: [u8; 64],
}

/// Parses `ssh-ed25519 <base64> [comment]`.
///
/// Leading and trailing ASCII whitespace is removed. An interior newline
/// is rejected. The comment is the bytes after the Base64 token.
pub fn parse_public_key(line: &[u8]) -> Result<PublicKey, Error> {
    let line = trim_ascii(line);
    if line.is_empty() || line.contains(&b'\n') || line.contains(&b'\r') {
        return Err(Error::BadPublicKey);
    }
    let Some(split) = line.iter().position(|b| *b == b' ' || *b == b'\t') else {
        return Err(Error::BadPublicKey);
    };
    let alg = &line[..split];
    if alg != KEY_TYPE {
        return Err(Error::UnexpectedKeyType);
    }
    let rest = trim_start_ascii(&line[split..]);
    if rest.is_empty() {
        return Err(Error::BadPublicKey);
    }
    let key_end = rest.iter().position(|b| *b == b' ' || *b == b'\t').unwrap_or(rest.len());
    let b64 = &rest[..key_end];
    if b64.is_empty() {
        return Err(Error::BadPublicKey);
    }
    let comment = trim_start_ascii(&rest[key_end..]).to_vec();
    let raw = base64::decode(b64).map_err(Error::Base64)?;
    let key = parse_key_blob(&raw)?;
    Ok(PublicKey { key, comment })
}

/// Parses an armored SSH signature.
pub fn parse_armored(input: &[u8]) -> Result<Signature, Error> {
    let Some(rest) = input.strip_prefix(ARMOR_BEGIN) else {
        return Err(Error::BadArmor);
    };
    let rest = if let Some(rest) = rest.strip_prefix(b"\r\n") {
        rest
    } else if let Some(rest) = rest.strip_prefix(b"\n") {
        rest
    } else {
        return Err(Error::BadArmor);
    };
    let marker = {
        let mut m = Vec::with_capacity(1 + ARMOR_END.len());
        m.push(b'\n');
        m.extend_from_slice(ARMOR_END);
        m
    };
    let Some(at) = find_slice(rest, &marker) else {
        return Err(Error::BadArmor);
    };
    let body = &rest[..at];
    let after = &rest[at + marker.len()..];
    if after.iter().any(|b| *b != b'\n' && *b != b'\r') {
        return Err(Error::BadArmor);
    }
    let mut b64 = Vec::with_capacity(body.len());
    for &byte in body {
        if byte == b'\n' || byte == b'\r' {
            continue;
        }
        b64.push(byte);
    }
    if b64.is_empty() {
        return Err(Error::BadArmor);
    }
    let blob = base64::decode(&b64).map_err(Error::Base64)?;
    parse_blob(&blob)
}

/// Parses the binary SSHSIG blob (already Base64-decoded).
pub fn parse_blob(blob: &[u8]) -> Result<Signature, Error> {
    if blob.len() < MAGIC.len() + 4 {
        return Err(Error::Truncated);
    }
    if &blob[..MAGIC.len()] != MAGIC {
        return Err(Error::BadMagic);
    }
    let mut pos = MAGIC.len();
    let version = read_u32(blob, &mut pos)?;
    if version != 1 {
        return Err(Error::BadVersion(version));
    }
    let public_key_blob = read_string(blob, &mut pos)?;
    let namespace = read_string(blob, &mut pos)?;
    let reserved = read_string(blob, &mut pos)?;
    let hash_algorithm = read_string(blob, &mut pos)?;
    let signature_blob = read_string(blob, &mut pos)?;
    if pos != blob.len() {
        return Err(Error::TrailingBytes);
    }
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    if hash_algorithm != b"sha512" {
        return Err(Error::UnsupportedHash);
    }
    let public_key = parse_key_blob(public_key_blob)?;
    let signature = parse_signature_blob(signature_blob)?;
    Ok(Signature {
        public_key,
        namespace: namespace.to_vec(),
        reserved: reserved.to_vec(),
        hash_algorithm: hash_algorithm.to_vec(),
        signature,
    })
}

/// Checks `signature` over `message` for `namespace` and `public_key`.
///
/// The namespace and the key inside the blob must equal the arguments.
/// A mismatch is an error even when the Ed25519 equation would hold for
/// the namespace stored in the blob.
pub fn verify(
    public_key: &[u8],
    namespace: &[u8],
    message: &[u8],
    signature: &Signature,
) -> Result<(), Error> {
    if public_key.len() != 32 {
        return Err(Error::BadPublicKey);
    }
    if namespace.is_empty() || signature.namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    if namespace != signature.namespace.as_slice() {
        return Err(Error::NamespaceMismatch);
    }
    if public_key != signature.public_key.as_slice() {
        return Err(Error::KeyMismatch);
    }
    let signed = signed_message(namespace, &signature.hash_algorithm, message)?;
    ed25519::verify(public_key, &signed, &signature.signature).map_err(Error::Signature)
}

/// Parses armored bytes and verifies them.
pub fn verify_armored(
    public_key: &[u8],
    namespace: &[u8],
    message: &[u8],
    armored: &[u8],
) -> Result<(), Error> {
    let signature = parse_armored(armored)?;
    verify(public_key, namespace, message, &signature)
}

/// The kind of key [`verify_armored_key`] accepted a signature from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Ed25519: `ssh-ed25519` key and signature.
    Ed25519,
    /// RSA with a 4096-bit modulus and exponent 65537: `ssh-rsa` key,
    /// `rsa-sha2-512` signature, checked by [`crate::rsa`].
    Rsa4096,
}

/// Checks armored SSHSIG text over `message` against one public key line
/// and `namespace`, as `ssh-keygen -Y verify` does for a single signer.
///
/// `public_key_line` is either an OpenSSH public key line (`<type> <base64>
/// [comment]`, a `.pub` file) or one allowed_signers line (`<principals>
/// [options] <type> <base64> [comment]`). The principals are not compared
/// with anything, but the field must be principals: a line whose first
/// field is an option (`cert-authority`, `name=value`) or has options run
/// into a quoted principal is refused as [`Error::BadPublicKey`], so no
/// option is ever skipped. The only option taken is `namespaces="a,b"` with plain
/// names, and then `namespace` must be one of them; `cert-authority`,
/// `valid-after`, `valid-before`, patterns, and unknown options are
/// refused. `namespace` has no default and must not be empty.
///
/// The signature must carry exactly the key of the line, `namespace`, an
/// empty reserved string, `sha512`, and the signature type of the key.
///
/// # Errors
///
/// [`Error::EmptyNamespace`] for an empty `namespace`;
/// [`Error::BadPublicKey`] for a line that is not a key line;
/// [`Error::UnsupportedKey`] or [`Error::UnsupportedSignerOption`] for a
/// key or option this does not take; [`Error::NamespaceMismatch`] or
/// [`Error::KeyMismatch`] when the signature is not by this key in this
/// namespace; any other variant when the armor, the frame, or the
/// signature itself is wrong.
pub fn verify_armored_key(
    public_key_line: &[u8],
    namespace: &[u8],
    message: &[u8],
    armored: &[u8],
) -> Result<KeyKind, Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    let signer = parse_signer_line(public_key_line)?;
    if let Some(allowed) = &signer.namespaces
        && !allowed.iter().any(|ns| ns.as_slice() == namespace)
    {
        return Err(Error::NamespaceMismatch);
    }
    let frame = parse_frame(&dearmor(armored)?)?;
    if frame.namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    if !frame.reserved.is_empty() {
        return Err(Error::ReservedNotEmpty);
    }
    if frame.hash_algorithm != b"sha512" {
        return Err(Error::UnsupportedHash);
    }
    if frame.namespace != namespace {
        return Err(Error::NamespaceMismatch);
    }
    if frame.key_blob != signer.blob {
        return Err(Error::KeyMismatch);
    }
    match &signer.key {
        SignerKey::Ed25519(key) => {
            if frame.sig_type != KEY_TYPE {
                return Err(Error::UnexpectedKeyType);
            }
            let sig: [u8; 64] = frame.sig.as_slice().try_into().map_err(|_| Error::BadSignature)?;
            verify_raw(key, namespace, message, &sig)?;
            Ok(KeyKind::Ed25519)
        }
        SignerKey::Rsa4096(n) => {
            if frame.sig_type != RSA_SIG_TYPE {
                return Err(Error::UnexpectedKeyType);
            }
            let sig: [u8; rsa::LEN] = frame.sig.as_slice().try_into().map_err(|_| Error::BadSignature)?;
            rsa::verify_sshsig(n, namespace, message, &sig).map_err(|err| match err {
                rsa::Error::SignedData(err) => err,
                rsa::Error::BadModulus => Error::UnsupportedKey,
                rsa::Error::SignatureNotBelowModulus | rsa::Error::EncodingMismatch => Error::RsaSignature,
            })?;
            Ok(KeyKind::Rsa4096)
        }
    }
}

enum SignerKey {
    Ed25519([u8; 32]),
    Rsa4096(Box<[u8; rsa::LEN]>),
}

struct Signer {
    /// OpenSSH public key blob, as framed in a signature by this key.
    blob: Vec<u8>,
    key: SignerKey,
    /// `namespaces="..."` of an allowed_signers line.
    namespaces: Option<Vec<Vec<u8>>>,
}

/// Reads an OpenSSH public key line or one allowed_signers line. The key
/// is the first `<type> <base64>` pair whose blob starts with `<type>`:
/// at field 0 (public key line), 1 (principals first), or 2 (principals
/// and options first).
fn parse_signer_line(line: &[u8]) -> Result<Signer, Error> {
    let line = trim_ascii(line);
    if line.is_empty() || line[0] == b'#' || line.iter().any(|&b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(Error::BadPublicKey);
    }
    let fields = split_fields(line);
    let (principal_field, options, blob) = if let Some(blob) = typed_blob(&fields, 0) {
        (None, None, blob)
    } else if let Some(blob) = typed_blob(&fields, 1) {
        (Some(fields[0]), None, blob)
    } else if let Some(blob) = typed_blob(&fields, 2) {
        (Some(fields[0]), Some(fields[1]), blob)
    } else {
        return Err(Error::BadPublicKey);
    };
    // An allowed_signers line: field 0 must be principals, never options
    // standing where the principals belong (those would be ignored).
    if let Some(field) = principal_field {
        principals(field)?;
    }
    let key = signer_key(&blob)?;
    let namespaces = options.map(signer_namespaces).transpose()?;
    Ok(Signer { blob, key, namespaces })
}

/// Checks the principals field of an allowed_signers line: one quoted
/// string with nothing after its closing quote, or an unquoted run with no
/// `"` and no `=` that is not an option name. Anything else is an option
/// in the principals' place, or options run into the principals.
fn principals(field: &[u8]) -> Result<(), Error> {
    const OPTION_NAMES: [&[u8]; 3] = [b"cert-authority", b"no-touch-required", b"verify-required"];
    let ok = if let Some(inner) = field.strip_prefix(b"\"") {
        matches!(inner.strip_suffix(b"\""), Some(text) if !text.is_empty() && !text.contains(&b'"'))
    } else {
        !field.contains(&b'"')
            && !field.contains(&b'=')
            && !OPTION_NAMES.iter().any(|name| field.eq_ignore_ascii_case(name))
    };
    if ok { Ok(()) } else { Err(Error::BadPublicKey) }
}

/// The blob of `fields[at + 1]` when it is canonical Base64 of a blob
/// whose first string is `fields[at]`.
fn typed_blob(fields: &[&[u8]], at: usize) -> Option<Vec<u8>> {
    let ty = fields.get(at)?;
    let blob = base64::decode(fields.get(at + 1)?).ok()?;
    let mut pos = 0;
    let matches = read_string(&blob, &mut pos).ok()? == *ty;
    matches.then_some(blob)
}

/// The accepted key in an OpenSSH public key blob.
fn signer_key(blob: &[u8]) -> Result<SignerKey, Error> {
    let mut pos = 0;
    let ty = read_string(blob, &mut pos).map_err(|_| Error::BadPublicKey)?;
    if ty == KEY_TYPE {
        return Ok(SignerKey::Ed25519(parse_key_blob(blob)?));
    }
    if ty != RSA_KEY_TYPE {
        return Err(Error::UnsupportedKey);
    }
    let e = read_string(blob, &mut pos).map_err(|_| Error::BadPublicKey)?;
    let n = read_string(blob, &mut pos).map_err(|_| Error::BadPublicKey)?;
    if pos != blob.len() {
        return Err(Error::BadPublicKey);
    }
    // mpint n of a 4096-bit modulus: a zero sign byte, then 512 bytes with
    // the top bit set; odd.
    let modulus = match n {
        [0, rest @ ..] if rest.len() == rsa::LEN => rest,
        _ => return Err(Error::UnsupportedKey),
    };
    if e != RSA_EXPONENT || modulus[0] & 0x80 == 0 || modulus[rsa::LEN - 1] & 1 == 0 {
        return Err(Error::UnsupportedKey);
    }
    let mut out = Box::new([0u8; rsa::LEN]);
    out.copy_from_slice(modulus);
    Ok(SignerKey::Rsa4096(out))
}

/// The names of an allowed_signers options field that holds exactly one
/// `namespaces="a,b"` option (name in any case) listing plain names.
fn signer_namespaces(options: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    const NAME: &[u8] = b"namespaces=";
    let options = split_outside_quotes(options, b',');
    let [option] = options.as_slice() else {
        return Err(Error::UnsupportedSignerOption);
    };
    if option.len() < NAME.len() || !option[..NAME.len()].eq_ignore_ascii_case(NAME) {
        return Err(Error::UnsupportedSignerOption);
    }
    let value = &option[NAME.len()..];
    let Some(list) = value.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")) else {
        return Err(Error::UnsupportedSignerOption);
    };
    let names: Vec<Vec<u8>> = list.split(|b| *b == b',').map(<[u8]>::to_vec).collect();
    let plain = |name: &Vec<u8>| {
        !name.is_empty() && !name.iter().any(|&b| matches!(b, b'"' | b'*' | b'?' | b'!' | b' ' | b'\t'))
    };
    if names.iter().all(plain) {
        Ok(names)
    } else {
        Err(Error::UnsupportedSignerOption)
    }
}

/// Fields separated by spaces or tabs; a double-quoted run is part of its
/// field even when it holds a space. An unclosed quote runs to the end.
fn split_fields(line: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < line.len() {
        if line[i] == b' ' || line[i] == b'\t' {
            i += 1;
            continue;
        }
        let start = i;
        let mut quoted = false;
        while i < line.len() && (quoted || (line[i] != b' ' && line[i] != b'\t')) {
            if line[i] == b'"' {
                quoted = !quoted;
            }
            i += 1;
        }
        out.push(&line[start..i]);
    }
    out
}

/// `input` split at each `sep` outside double quotes.
fn split_outside_quotes(input: &[u8], sep: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, &b) in input.iter().enumerate() {
        if b == b'"' {
            quoted = !quoted;
        } else if b == sep && !quoted {
            out.push(&input[start..i]);
            start = i + 1;
        }
    }
    out.push(&input[start..]);
    out
}

/// Checks a bare Ed25519 signature as if it came in an SSHSIG blob with
/// version 1, `namespace`, an empty reserved string, and `sha512`. The
/// blob itself is never needed: every field around the key and signature
/// is fixed, so [`blob`] rebuilds the exact bytes `ssh-keygen -Y sign`
/// writes.
pub fn verify_raw(public_key: &[u8; 32], namespace: &[u8], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    let signed = signed_message(namespace, b"sha512", message)?;
    ed25519::verify(public_key, &signed, signature).map_err(Error::Signature)
}

/// The binary SSHSIG blob of an Ed25519 `signature` by `public_key` in
/// `namespace`: version 1, empty reserved string, `sha512`.
pub fn blob(public_key: &[u8; 32], namespace: &[u8], signature: &[u8; 64]) -> Result<Vec<u8>, Error> {
    let mut key = Vec::with_capacity(51);
    write_string(&mut key, KEY_TYPE)?;
    write_string(&mut key, public_key)?;
    frame_blob(&key, namespace, KEY_TYPE, signature)
}

/// The fields of an SSHSIG blob of any key type, uninterpreted: the
/// OpenSSH public key blob, namespace, reserved string, hash name, and the
/// signature's type name and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// OpenSSH public key blob (`string type || key fields`).
    pub key_blob: Vec<u8>,
    /// Namespace.
    pub namespace: Vec<u8>,
    /// Reserved string.
    pub reserved: Vec<u8>,
    /// Hash name.
    pub hash_algorithm: Vec<u8>,
    /// Signature type name, for example `ssh-ed25519` or `rsa-sha2-512`.
    pub sig_type: Vec<u8>,
    /// Signature bytes.
    pub sig: Vec<u8>,
}

/// Parses an SSHSIG blob of any key type: magic, version 1, five strings,
/// the signature string being `string type || string bytes`, nothing
/// after. No field is interpreted.
pub fn parse_frame(blob: &[u8]) -> Result<Frame, Error> {
    if blob.len() < MAGIC.len() + 4 {
        return Err(Error::Truncated);
    }
    if &blob[..MAGIC.len()] != MAGIC {
        return Err(Error::BadMagic);
    }
    let mut pos = MAGIC.len();
    let version = read_u32(blob, &mut pos)?;
    if version != 1 {
        return Err(Error::BadVersion(version));
    }
    let key_blob = read_string(blob, &mut pos)?;
    let namespace = read_string(blob, &mut pos)?;
    let reserved = read_string(blob, &mut pos)?;
    let hash_algorithm = read_string(blob, &mut pos)?;
    let signature_blob = read_string(blob, &mut pos)?;
    if pos != blob.len() {
        return Err(Error::TrailingBytes);
    }
    let mut spos = 0;
    let sig_type = read_string(signature_blob, &mut spos)?;
    let sig = read_string(signature_blob, &mut spos)?;
    if spos != signature_blob.len() {
        return Err(Error::BadSignature);
    }
    Ok(Frame {
        key_blob: key_blob.to_vec(),
        namespace: namespace.to_vec(),
        reserved: reserved.to_vec(),
        hash_algorithm: hash_algorithm.to_vec(),
        sig_type: sig_type.to_vec(),
        sig: sig.to_vec(),
    })
}

/// The Base64-decoded body of armored SSH signature text (same armor rules
/// as [`parse_armored`]), not parsed further.
pub fn dearmor(input: &[u8]) -> Result<Vec<u8>, Error> {
    let rest = input.strip_prefix(ARMOR_BEGIN).ok_or(Error::BadArmor)?;
    let rest = rest
        .strip_prefix(b"\r\n")
        .or_else(|| rest.strip_prefix(b"\n"))
        .ok_or(Error::BadArmor)?;
    let mut marker = vec![b'\n'];
    marker.extend_from_slice(ARMOR_END);
    let at = find_slice(rest, &marker).ok_or(Error::BadArmor)?;
    if rest[at + marker.len()..].iter().any(|b| *b != b'\n' && *b != b'\r') {
        return Err(Error::BadArmor);
    }
    let b64: Vec<u8> = rest[..at].iter().copied().filter(|b| *b != b'\n' && *b != b'\r').collect();
    if b64.is_empty() {
        return Err(Error::BadArmor);
    }
    base64::decode(&b64).map_err(Error::Base64)
}

/// The SSHSIG blob with OpenSSH public key blob `key_blob`, `namespace`, an
/// empty reserved string, `sha512`, and signature `sig_type || sig`.
pub fn frame_blob(key_blob: &[u8], namespace: &[u8], sig_type: &[u8], sig: &[u8]) -> Result<Vec<u8>, Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    let mut sg = Vec::with_capacity(sig_type.len() + sig.len() + 8);
    write_string(&mut sg, sig_type)?;
    write_string(&mut sg, sig)?;
    let mut out = Vec::with_capacity(40 + key_blob.len() + namespace.len() + sg.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&1u32.to_be_bytes());
    write_string(&mut out, key_blob)?;
    write_string(&mut out, namespace)?;
    write_string(&mut out, b"")?;
    write_string(&mut out, b"sha512")?;
    write_string(&mut out, &sg)?;
    Ok(out)
}

/// The data an SSHSIG signature in `namespace` covers for `message`
/// (empty reserved string, `sha512`); the same for every key type.
pub fn signed_data(namespace: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    if namespace.is_empty() {
        return Err(Error::EmptyNamespace);
    }
    signed_message(namespace, b"sha512", message)
}

/// The armored form of a blob, as `ssh-keygen -Y sign` writes it: Base64
/// in lines of 70 characters between the armor lines, each line ending in
/// `\n`.
#[must_use]
pub fn armor(blob: &[u8]) -> String {
    let b64 = base64::encode(blob);
    let mut out = String::with_capacity(b64.len() + b64.len() / 70 + 64);
    out.push_str("-----BEGIN SSH SIGNATURE-----\n");
    for line in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END SSH SIGNATURE-----\n");
    out
}

fn signed_message(namespace: &[u8], hash_alg: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    if hash_alg != b"sha512" {
        return Err(Error::UnsupportedHash);
    }
    let digest = sha512::sha512(message);
    let mut out = Vec::with_capacity(6 + namespace.len() + hash_alg.len() + digest.len() + 16);
    out.extend_from_slice(MAGIC);
    write_string(&mut out, namespace)?;
    write_string(&mut out, b"")?;
    write_string(&mut out, hash_alg)?;
    write_string(&mut out, &digest)?;
    Ok(out)
}

fn parse_key_blob(blob: &[u8]) -> Result<[u8; 32], Error> {
    parse_typed_bytes(blob).map_err(|_| Error::BadPublicKey)
}

fn parse_signature_blob(blob: &[u8]) -> Result<[u8; 64], Error> {
    parse_typed_bytes(blob).map_err(|_| Error::BadSignature)
}

fn parse_typed_bytes<const N: usize>(blob: &[u8]) -> Result<[u8; N], ()> {
    let mut pos = 0;
    let alg = read_string(blob, &mut pos).map_err(|_| ())?;
    let raw = read_string(blob, &mut pos).map_err(|_| ())?;
    if pos != blob.len() || alg != KEY_TYPE || raw.len() != N {
        return Err(());
    }
    let mut out = [0u8; N];
    out.copy_from_slice(raw);
    Ok(out)
}

fn read_u32(input: &[u8], pos: &mut usize) -> Result<u32, Error> {
    let Some(rest) = input.get(*pos..) else {
        return Err(Error::Truncated);
    };
    if rest.len() < 4 {
        return Err(Error::Truncated);
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&rest[..4]);
    *pos += 4;
    Ok(u32::from_be_bytes(buf))
}

fn read_string<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Error> {
    let len = usize::try_from(read_u32(input, pos)?).map_err(|_| Error::Truncated)?;
    let Some(end) = pos.checked_add(len) else {
        return Err(Error::Truncated);
    };
    if end > input.len() {
        return Err(Error::Truncated);
    }
    let out = &input[*pos..end];
    *pos = end;
    Ok(out)
}

fn write_string(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(data.len()).map_err(|_| Error::Truncated)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn trim_ascii(input: &[u8]) -> &[u8] {
    trim_end_ascii(trim_start_ascii(input))
}

fn trim_start_ascii(input: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < input.len() && is_ascii_ws(input[i]) {
        i += 1;
    }
    &input[i..]
}

fn trim_end_ascii(input: &[u8]) -> &[u8] {
    let mut end = input.len();
    while end > 0 && is_ascii_ws(input[end - 1]) {
        end -= 1;
    }
    &input[..end]
}

fn is_ascii_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn find_slice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let last = hay.len() - needle.len();
    let mut i = 0;
    loop {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        if i == last {
            return None;
        }
        i += 1;
    }
}
