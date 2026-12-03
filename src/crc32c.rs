// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! CRC-32C (Castagnoli), the reflected polynomial `0x82F63B78`.
//!
//! The initial register and the final XOR are both `0xFFFFFFFF`, which is
//! the iSCSI / SCTP convention (RFC 3720). Bytes are consumed least
//! significant bit first. Full blocks go through an 8-table slicing-by-8
//! step; the tail is one byte at a time on table 0.
//!
//! [`crc32c_append`] takes a finished checksum (already final-XORed) and
//! continues it, so `crc32c_append(crc32c(a), b) == crc32c(a || b)`.

/// Builds the eight reflected slicing tables.
const fn make_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let crc = tables[n - 1][i];
            tables[n][i] = (crc >> 8) ^ tables[0][(crc & 0xFF) as usize];
            i += 1;
        }
        n += 1;
    }
    tables
}

static TABLES: [[u32; 256]; 8] = make_tables();

/// CRC-32C of `data`.
///
/// The empty input checksums to `0`.
///
/// # Examples
///
/// ```
/// assert_eq!(cretula::crc32c::crc32c(b"123456789"), 0xE306_9283);
/// ```
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

/// Continues a finished CRC-32C.
///
/// `crc` is a value previously returned by [`crc32c`] or by this function.
/// Passing `0` is the same as [`crc32c`].
#[must_use]
pub fn crc32c_append(crc: u32, data: &[u8]) -> u32 {
    let mut crc = !crc;
    let mut chunks = data.chunks_exact(8);
    for chunk in chunks.by_ref() {
        crc = slice8(crc, chunk);
    }
    for &byte in chunks.remainder() {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = TABLES[0][index] ^ (crc >> 8);
    }
    !crc
}

#[inline(always)]
fn slice8(crc: u32, chunk: &[u8]) -> u32 {
    let one = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
    let two = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
    TABLES[0][(two >> 24) as usize & 0xFF]
        ^ TABLES[1][(two >> 16) as usize & 0xFF]
        ^ TABLES[2][(two >> 8) as usize & 0xFF]
        ^ TABLES[3][two as usize & 0xFF]
        ^ TABLES[4][(one >> 24) as usize & 0xFF]
        ^ TABLES[5][(one >> 16) as usize & 0xFF]
        ^ TABLES[6][(one >> 8) as usize & 0xFF]
        ^ TABLES[7][one as usize & 0xFF]
}

#[cfg(test)]
mod tests {
    use super::{crc32c, crc32c_append, TABLES};

    fn reference(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0x82F6_3B78;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    #[test]
    fn table_zero_matches_the_castagnoli_byte_table() {
        assert_eq!(TABLES[0][0], 0x0000_0000);
        assert_eq!(TABLES[0][1], 0xF26B_8303);
        assert_eq!(TABLES[0][2], 0xE13B_70F7);
    }

    #[test]
    fn catalogued_and_rfc3720_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0x00; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFF; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
        let dec: Vec<u8> = (0u8..32).rev().collect();
        assert_eq!(crc32c(&dec), 0x113F_DB5C);
    }

    #[test]
    fn append_matches_one_shot_and_the_bitwise_reference() {
        let samples: [&[u8]; 4] = [b"", b"123456789", b"a", &[0xFF; 32]];
        for sample in samples {
            assert_eq!(crc32c(sample), reference(sample));
            assert_eq!(crc32c_append(0, sample), crc32c(sample));
        }
        let data: Vec<u8> = (0u8..200).collect();
        assert_eq!(crc32c(&data), reference(&data));
        for split in 0..=data.len() {
            let continued = crc32c_append(crc32c(&data[..split]), &data[split..]);
            assert_eq!(continued, crc32c(&data), "split {split}");
        }
    }
}
