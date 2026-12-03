// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! RFC 4648 standard Base64 (alphabet `A–Z a–z 0–9 + /`, with `=` padding).
//!
//! [`decode`] rejects anything that is not a canonical padded encoding:
//! a non-alphabet byte, ASCII whitespace, a length that is not a multiple
//! of 4, padding that is missing or misplaced, and unused bits that are
//! not zero.

use std::fmt;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fn decode_map() -> [u8; 256] {
    let mut map = [0xFFu8; 256];
    let mut i = 0;
    while i < 64 {
        map[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    map
}

const DECODE: [u8; 256] = decode_map();

/// Why a Base64 string was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A byte is outside the standard alphabet and is not padding.
    InvalidCharacter,
    /// An ASCII whitespace byte is present.
    Whitespace,
    /// Padding is missing, repeated, or not at the end of the last quantum.
    InvalidPadding,
    /// The unused low bits of a padded quantum are not zero.
    NonZeroPaddingBits,
    /// The length is not a multiple of 4.
    InvalidLength,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCharacter => "base64 character is not in the standard alphabet",
            Self::Whitespace => "base64 input contains whitespace",
            Self::InvalidPadding => "base64 padding is invalid",
            Self::NonZeroPaddingBits => "base64 padding bits are not zero",
            Self::InvalidLength => "base64 length is not a multiple of 4",
        })
    }
}

impl std::error::Error for Error {}

/// Encodes `data` with the standard alphabet and `=` padding.
#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8) | u32::from(data[i + 2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = u32::from(data[i]) << 16;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(data[i]) << 16) | (u32::from(data[i + 1]) << 8);
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Decodes a standard padded Base64 string.
///
/// Whitespace is reported before length, and a non-alphabet byte is reported
/// before padding. A quantum is accepted only as `XXXX`, `XXX=`, or `XX==`.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, Error> {
    for &byte in input {
        if is_whitespace(byte) {
            return Err(Error::Whitespace);
        }
        if byte != b'=' && DECODE[byte as usize] == 0xFF {
            return Err(Error::InvalidCharacter);
        }
    }
    if !input.len().is_multiple_of(4) {
        return Err(Error::InvalidLength);
    }
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let last = input.len() / 4 - 1;
    for (index, chunk) in input.chunks_exact(4).enumerate() {
        let pad = match (chunk[0] == b'=', chunk[1] == b'=', chunk[2] == b'=', chunk[3] == b'=') {
            (false, false, false, false) => 0,
            (false, false, false, true) => 1,
            (false, false, true, true) => 2,
            _ => return Err(Error::InvalidPadding),
        };
        if pad > 0 && index != last {
            return Err(Error::InvalidPadding);
        }
        let c0 = DECODE[chunk[0] as usize];
        let c1 = DECODE[chunk[1] as usize];
        if pad == 2 {
            if c1 & 0x0F != 0 {
                return Err(Error::NonZeroPaddingBits);
            }
            out.push((c0 << 2) | (c1 >> 4));
            continue;
        }
        let c2 = DECODE[chunk[2] as usize];
        if pad == 1 {
            if c2 & 0x03 != 0 {
                return Err(Error::NonZeroPaddingBits);
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
            continue;
        }
        let c3 = DECODE[chunk[3] as usize];
        out.push((c0 << 2) | (c1 >> 4));
        out.push((c1 << 4) | (c2 >> 2));
        out.push((c2 << 6) | c3);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode, Error};
    use crate::rand::SplitMix64;

    #[test]
    fn rfc4648_section_10() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (raw, b64) in vectors {
            assert_eq!(encode(raw.as_bytes()), b64);
            assert_eq!(decode(b64.as_bytes()).unwrap(), raw.as_bytes());
        }
    }

    #[test]
    fn one_example_of_each_error() {
        assert_eq!(decode(b"AAA*"), Err(Error::InvalidCharacter));
        assert_eq!(decode(b"AA A"), Err(Error::Whitespace));
        assert_eq!(decode(b"Zm=v"), Err(Error::InvalidPadding));
        assert_eq!(decode(b"Zg==AAAA"), Err(Error::InvalidPadding));
        assert_eq!(decode(b"Zg==Zg=="), Err(Error::InvalidPadding));
        assert_eq!(decode(b"Zm8=AAAA"), Err(Error::InvalidPadding));
        assert_eq!(decode(b"Zh=="), Err(Error::NonZeroPaddingBits));
        assert_eq!(decode(b"Zm9="), Err(Error::NonZeroPaddingBits));
        assert_eq!(decode(b"AAA"), Err(Error::InvalidLength));
    }

    #[test]
    fn random_roundtrip() {
        let mut rng = SplitMix64::new(0xB64E_0001);
        for _ in 0..1_000 {
            let len = rng.next_below(129) as usize;
            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = rng.next_u64() as u8;
            }
            let encoded = encode(&data);
            assert_eq!(encoded.len() % 4, 0);
            assert_eq!(decode(encoded.as_bytes()).unwrap(), data);
        }
    }
}
