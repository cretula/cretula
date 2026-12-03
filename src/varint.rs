// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Unsigned LEB128 (`u64`) and zigzag-encoded `i64`.
//!
//! An unsigned value is the shortest little-endian base-128 string: seven
//! payload bits per byte, low group first, with the high bit set on every
//! byte except the last. Signed values are zigzag-mapped onto that encoding
//! (`0, -1, 1, -2, 2, ...`).

use std::fmt;

/// Why a varint byte string was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input ended while a continuation byte was still outstanding.
    Truncated,
    /// The tenth byte still has its continuation bit set.
    TooLong,
    /// The tenth byte carries bits that do not fit in a `u64`.
    Overflow,
    /// The encoding is longer than the shortest form (for example `80 00`).
    NonCanonical,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated varint",
            Self::TooLong => "varint longer than 10 bytes",
            Self::Overflow => "varint does not fit in u64",
            Self::NonCanonical => "varint is not the shortest encoding",
        })
    }
}

impl std::error::Error for Error {}

/// Appends the shortest unsigned LEB128 encoding of `value` to `out`.
pub fn encode_u64(value: u64, out: &mut Vec<u8>) {
    let mut value = value;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

/// Decodes one unsigned LEB128 integer from the front of `input`.
///
/// On success the second element is how many bytes were consumed. The rest
/// of `input` is left unread.
///
/// A tenth byte (`index == 9`) is classified as follows: continuation bit
/// set means [`Error::TooLong`]; payload `2..=127` means [`Error::Overflow`];
/// payload `0` means [`Error::NonCanonical`].
pub fn decode_u64(input: &[u8]) -> Result<(u64, usize), Error> {
    let mut value = 0u64;
    let mut shift = 0;
    for i in 0..10 {
        if i >= input.len() {
            return Err(Error::Truncated);
        }
        let byte = input[i];
        if i == 9 {
            if byte & 0x80 != 0 {
                return Err(Error::TooLong);
            }
            if byte > 1 {
                return Err(Error::Overflow);
            }
            if byte == 0 {
                return Err(Error::NonCanonical);
            }
            value |= 1_u64 << 63;
            return Ok((value, 10));
        }
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            if byte == 0 && i > 0 {
                return Err(Error::NonCanonical);
            }
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(Error::TooLong)
}

/// Maps `value` to an unsigned zigzag integer (`0, -1, 1, -2, 2, ...`).
#[must_use]
pub fn zigzag_encode(value: i64) -> u64 {
    let bits = value as u64;
    (bits << 1) ^ ((value >> 63) as u64)
}

/// Inverse of [`zigzag_encode`].
#[must_use]
pub fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// Appends the zigzag LEB128 encoding of `value` to `out`.
pub fn encode_i64(value: i64, out: &mut Vec<u8>) {
    encode_u64(zigzag_encode(value), out);
}

/// Decodes one zigzag LEB128 integer from the front of `input`.
///
/// The byte-level errors are the same as [`decode_u64`].
pub fn decode_i64(input: &[u8]) -> Result<(i64, usize), Error> {
    let (unsigned, used) = decode_u64(input)?;
    Ok((zigzag_decode(unsigned), used))
}

#[cfg(test)]
mod tests {
    use super::{decode_i64, decode_u64, encode_i64, encode_u64, Error};
    use crate::rand::SplitMix64;

    fn roundtrip_u64(value: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_u64(value, &mut buf);
        let (got, used) = decode_u64(&buf).unwrap();
        assert_eq!(got, value);
        assert_eq!(used, buf.len());
        buf
    }

    #[test]
    fn boundary_unsigned_encodings() {
        assert_eq!(roundtrip_u64(0), vec![0x00]);
        assert_eq!(roundtrip_u64(127), vec![0x7F]);
        assert_eq!(roundtrip_u64(128), vec![0x80, 0x01]);
        assert_eq!(roundtrip_u64(16_383), vec![0xFF, 0x7F]);
        assert_eq!(roundtrip_u64(16_384), vec![0x80, 0x80, 0x01]);
        assert_eq!(roundtrip_u64(u64::MAX).len(), 10);
        assert_eq!(roundtrip_u64(1_u64 << 63), {
            let mut bytes = vec![0x80; 9];
            bytes.push(0x01);
            bytes
        });
        assert_eq!(roundtrip_u64((1_u64 << 63) - 1).len(), 9);
    }

    #[test]
    fn boundary_signed_roundtrip() {
        for value in [0, -1, 1, i64::MIN, i64::MAX, 127, -128, 128, -16_384] {
            let mut buf = Vec::new();
            encode_i64(value, &mut buf);
            let (got, used) = decode_i64(&buf).unwrap();
            assert_eq!(got, value, "value {value}");
            assert_eq!(used, buf.len());
        }
        let mut min_bytes = Vec::new();
        encode_i64(i64::MIN, &mut min_bytes);
        assert_eq!(min_bytes.len(), 10);
        let mut max_bytes = Vec::new();
        encode_i64(i64::MAX, &mut max_bytes);
        assert_eq!(max_bytes.len(), 10);
    }

    #[test]
    fn rejects_each_error_class() {
        assert_eq!(decode_u64(&[]), Err(Error::Truncated));
        assert_eq!(decode_u64(&[0x80]), Err(Error::Truncated));
        assert_eq!(decode_u64(&[0x80, 0x80]), Err(Error::Truncated));

        assert_eq!(decode_u64(&[0x80, 0x00]), Err(Error::NonCanonical));
        assert_eq!(decode_u64(&[0xFF, 0x00]), Err(Error::NonCanonical));
        assert_eq!(decode_u64(&[0x80, 0x80, 0x00]), Err(Error::NonCanonical));
        let mut tenth_zero = vec![0x80; 9];
        tenth_zero.push(0x00);
        assert_eq!(decode_u64(&tenth_zero), Err(Error::NonCanonical));

        let mut overflow = vec![0x80; 9];
        overflow.push(0x02);
        assert_eq!(decode_u64(&overflow), Err(Error::Overflow));
        let mut overflow_high = vec![0xFF; 9];
        overflow_high.push(0x7F);
        assert_eq!(decode_u64(&overflow_high), Err(Error::Overflow));

        let mut too_long = vec![0x80; 10];
        assert_eq!(decode_u64(&too_long), Err(Error::TooLong));
        too_long[9] = 0xFF;
        assert_eq!(decode_u64(&too_long), Err(Error::TooLong));

        assert_eq!(decode_i64(&[0x80, 0x00]), Err(Error::NonCanonical));
        assert_eq!(decode_i64(&[0x80]), Err(Error::Truncated));
    }

    #[test]
    fn does_not_consume_trailing_bytes() {
        let mut buf = Vec::new();
        encode_u64(128, &mut buf);
        buf.push(0xFF);
        let (value, used) = decode_u64(&buf).unwrap();
        assert_eq!(value, 128);
        assert_eq!(used, 2);
    }

    #[test]
    fn random_roundtrip() {
        let mut rng = SplitMix64::new(0x0A71_7001);
        let mut buf = Vec::new();
        for _ in 0..100_000 {
            let value = rng.next_u64();
            buf.clear();
            encode_u64(value, &mut buf);
            let (got, used) = decode_u64(&buf).unwrap();
            assert_eq!(got, value);
            assert_eq!(used, buf.len());

            let signed = rng.next_u64() as i64;
            buf.clear();
            encode_i64(signed, &mut buf);
            let (got, used) = decode_i64(&buf).unwrap();
            assert_eq!(got, signed);
            assert_eq!(used, buf.len());
        }
    }
}
