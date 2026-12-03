// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Column blocks: splits, scan widths, id seek, and the live-id locator.

#![forbid(unsafe_code)]

use cretula::index::{
    Bitmap, EncodedSegment, Locator, Loc, ProjRow, Segment, BLOCK_RAW_BYTES, BLOCK_ROWS,
    MAX_SEGMENT_ROWS,
};
use cretula::rand::SplitMix64;
use cretula::Error;

fn assert_corrupt(err: Error, what: &str) {
    match err {
        Error::Corrupt { what: got, .. } => assert_eq!(got, what, "{err}"),
        other => panic!("expected corrupt {what}, got {other}"),
    }
}

fn assert_limit(err: Error, what: &str) {
    match err {
        Error::Limit { what: got, .. } => assert_eq!(got, what, "{err}"),
        other => panic!("expected limit {what}, got {other}"),
    }
}

fn row(id: &[u8], scans: &[Option<i64>], texts: &[&[u8]], simhash: Option<u64>) -> ProjRow {
    ProjRow {
        id: id.to_vec(),
        scans: scans.to_vec(),
        texts: texts.iter().map(|t| t.to_vec()).collect(),
        simhash,
    }
}

fn ids(n: usize) -> Vec<ProjRow> {
    (0..n)
        .map(|i| row(format!("{i:08}").as_bytes(), &[Some(i as i64)], &[b"t"], None))
        .collect()
}

fn roundtrip(rows: &[ProjRow], n_scan: usize, n_text: usize) -> Segment {
    let built = Segment::build(rows, n_scan, n_text).unwrap();
    let encoded = built.encode().unwrap();
    let back = Segment::decode(&encoded).unwrap();
    assert_eq!(back.row_count(), rows.len() as u32);
    assert_eq!(back.scan_width(), n_scan);
    assert_eq!(back.text_width(), n_text);
    assert_eq!(back.encode().unwrap(), encoded);
    for (i, src) in rows.iter().enumerate() {
        let r = i as u32;
        assert_eq!(back.id(r).unwrap(), src.id.as_slice());
        for col in 0..n_scan {
            assert_eq!(back.scan(col, r).unwrap(), src.scans[col]);
        }
        for col in 0..n_text {
            assert_eq!(back.text(col, r).unwrap(), src.texts[col].as_slice());
        }
        assert_eq!(back.simhash(r).unwrap(), src.simhash);
    }
    back
}

fn scan_width(encoded: &EncodedSegment) -> u8 {
    encoded.blobs[1][15]
}

#[test]
fn boundary_1023_1024_1025() {
    for n in [1023usize, 1024, 1025] {
        let rows = ids(n);
        let seg = roundtrip(&rows, 1, 1);
        let expect_blocks = if n <= BLOCK_ROWS { 1 } else { 2 };
        assert_eq!(seg.block_count(), expect_blocks);
        assert_eq!(seg.block_start(0), Some(0));
        if n == 1025 {
            assert_eq!(seg.block_start(1), Some(1024));
            assert_eq!(seg.seek_id(b"00001024").unwrap(), Some(1024));
            assert_eq!(seg.seek_id_at_least(b"00001023").unwrap(), Some(1023));
            assert_eq!(seg.seek_id_at_least(b"00001024").unwrap(), Some(1024));
            assert_eq!(seg.seek_id(b"nope").unwrap(), None);
            assert_eq!(seg.seek_id_at_least(b"99999999").unwrap(), None);
        }
    }
    assert_eq!(BLOCK_ROWS, 1024);
}

#[test]
fn four_mib_split_and_heavy_row() {
    let exact = vec![b'x'; BLOCK_RAW_BYTES - 1];
    let one = [row(b"a", &[], &[&exact], None)];
    let seg = Segment::build(&one, 0, 1).unwrap();
    assert_eq!(seg.block_count(), 1);
    let mut two = one.to_vec();
    two.push(row(b"b", &[], &[b"z"], None));
    let seg = Segment::build(&two, 0, 1).unwrap();
    assert_eq!(seg.block_count(), 2);
    assert_eq!(seg.block_start(1), Some(1));
    let heavy_text = vec![b'y'; BLOCK_RAW_BYTES];
    let heavy = [row(b"a", &[], &[&heavy_text], None)];
    let seg = Segment::build(&heavy, 0, 1).unwrap();
    assert_eq!(seg.block_count(), 1);
    assert_eq!(seg.text(0, 0).unwrap().len(), BLOCK_RAW_BYTES);
}

#[test]
fn scan_widths_and_holes() {
    let cases = [
        (vec![Some(0), Some(255)], 1u8),
        (vec![Some(0), Some(256)], 2),
        (vec![Some(0), Some(65_535)], 2),
        (vec![Some(0), Some(65_536)], 4),
        (vec![Some(0), Some((1i64 << 32) - 1)], 4),
        (vec![Some(0), Some(1i64 << 32)], 8),
        (vec![Some(-10), Some(-10)], 1),
        (vec![Some(-10), Some(5)], 1),
        (vec![Some(i64::MIN), Some(i64::MAX)], 8),
        (vec![Some(7), None, Some(7)], 1),
    ];
    for (scans, width) in cases {
        let rows: Vec<ProjRow> = scans
            .iter()
            .enumerate()
            .map(|(i, v)| row(&[b'a' + i as u8], &[*v], &[], Some(0)))
            .collect();
        let seg = roundtrip(&rows, 1, 0);
        assert_eq!(scan_width(&seg.encode().unwrap()), width);
        assert_eq!(seg.simhash(0).unwrap(), Some(0));
    }
    let absent = [row(b"a", &[None], &[], None), row(b"b", &[None], &[], None)];
    let seg = roundtrip(&absent, 1, 0);
    assert_eq!(scan_width(&seg.encode().unwrap()), 0);
}

#[test]
fn empty_segment_and_text() {
    let seg = roundtrip(&[], 2, 3);
    assert_eq!(seg.block_count(), 0);
    assert_eq!(seg.seek_id(b"a").unwrap(), None);
    assert!(seg.id(0).is_err());
    let rows = [
        row(b"aa", &[], &[b"", b"aaaa"], None),
        row(b"ab", &[], &["é".as_bytes(), &[b'q'; 64]], Some(u64::MAX)),
    ];
    let seg = roundtrip(&rows, 0, 2);
    assert_eq!(seg.text(0, 0).unwrap(), b"");
    assert_eq!(seg.text(0, 1).unwrap(), "é".as_bytes());
    assert_eq!(MAX_SEGMENT_ROWS, 1 << 24);
}

#[test]
fn rejects_unsorted_truncated_width_and_bitset() {
    let bad = [row(b"b", &[], &[], None), row(b"a", &[], &[], None)];
    assert!(Segment::build(&bad, 0, 0).is_err());
    let rows = [row(b"aa", &[Some(1), Some(2)], &[b"t"], None), row(b"ab", &[Some(1), Some(9)], &[b"u"], None)];
    let seg = Segment::build(&rows, 2, 1).unwrap();
    let mut enc = seg.encode().unwrap();
    enc.manifest.push(0);
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column trailing");

    let mut enc = seg.encode().unwrap();
    enc.manifest[0] = b'X';
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column magic");

    let mut enc = seg.encode().unwrap();
    enc.blobs[0].push(0);
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column trailing");

    let mut enc = seg.encode().unwrap();
    let blob = &mut enc.blobs[0];
    let at = blob.iter().rposition(|b| *b == b'b').unwrap();
    blob[at] = b'a';
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column id order");

    let mut enc = seg.encode().unwrap();
    enc.blobs[1][15] = 2;
    enc.blobs[1].extend_from_slice(&[0, 0]);
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column width");

    let lone = [row(b"a", &[Some(3)], &[], None)];
    let mut enc = Segment::build(&lone, 1, 0).unwrap().encode().unwrap();
    enc.blobs[1][24] = 0x81;
    assert_corrupt(Segment::decode(&enc).unwrap_err(), "column bitset");

    let mut enc = Segment::build(&lone, 1, 0).unwrap().encode().unwrap();
    enc.blobs[1].pop();
    assert!(Segment::decode(&enc).is_err());
}

#[test]
fn cross_block_ids_must_increase_and_rows_stay_in_cap() {
    let pad = vec![b'x'; BLOCK_RAW_BYTES - 1];
    let rows = [row(b"a", &[], &[pad.as_slice()], None), row(b"z", &[], &[b"q"], None)];
    let seg = Segment::build(&rows, 0, 1).unwrap();
    assert_eq!(seg.block_count(), 2);
    let enc = seg.encode().unwrap();
    let back = Segment::decode(&enc).unwrap();
    assert_eq!(back.seek_id(b"a").unwrap(), Some(0));
    assert_eq!(back.seek_id(b"z").unwrap(), Some(1));

    let mut swapped = enc.clone();
    swap_first_ids(&mut swapped);
    assert_corrupt(Segment::decode(&swapped).unwrap_err(), "column id order");

    let mut over = enc;
    let too_many = MAX_SEGMENT_ROWS + 1;
    over.manifest[4..8].copy_from_slice(&too_many.to_le_bytes());
    assert_limit(Segment::decode(&over).unwrap_err(), "segment rows");
}

/// Turns a valid `a` then `z` pair of one-row blocks into `z` then `a`.
fn swap_first_ids(enc: &mut EncodedSegment) {
    let m = &mut enc.manifest;
    let mut i = 16;
    let mut at = [0usize; 2];
    for slot in &mut at {
        i += 8;
        let len = u16::from_le_bytes([m[i], m[i + 1]]) as usize;
        i += 2;
        assert_eq!(len, 1);
        *slot = i;
        i += len;
    }
    let first = m[at[0]];
    let second = m[at[1]];
    m[at[0]] = second;
    m[at[1]] = first;
    let mut id_blobs = Vec::new();
    for (idx, blob) in enc.blobs.iter().enumerate() {
        if blob.first() == Some(&1) {
            id_blobs.push(idx);
        }
    }
    assert_eq!(id_blobs.len(), 2);
    let left = enc.blobs[id_blobs[0]].len() - 1;
    let right = enc.blobs[id_blobs[1]].len() - 1;
    let left_id = enc.blobs[id_blobs[0]][left];
    let right_id = enc.blobs[id_blobs[1]][right];
    enc.blobs[id_blobs[0]][left] = right_id;
    enc.blobs[id_blobs[1]][right] = left_id;
}

#[test]
fn locator_same_row_different_segment() {
    let dead = Bitmap::from_values([1]);
    let seg1 = Locator::from_live(1, &[b"a".to_vec(), b"b".to_vec()], &dead).unwrap();
    let seg2 = Locator::from_live(2, &[b"b".to_vec()], &Bitmap::new()).unwrap();
    assert_eq!(seg1.len(), 1);
    let merged = Locator::merge(&seg1, &seg2).unwrap();
    assert_eq!(merged.seek(b"a"), Some(Loc { segment: 1, row: 0 }));
    assert_eq!(merged.seek(b"b"), Some(Loc { segment: 2, row: 0 }));
    assert_eq!(merged.seek(b"c"), None);
    let again = Locator::from_live(3, &[b"a".to_vec()], &Bitmap::new()).unwrap();
    assert!(Locator::merge(&merged, &again).is_err());
    assert_corrupt(
        Locator::from_live(1, &[b"a".to_vec()], &Bitmap::from_values([1])).unwrap_err(),
        "dead row",
    );
}

#[test]
fn fuzz_decode_does_not_panic() {
    let mut rng = SplitMix64::new(0xE3_0002);
    for _ in 0..100_000 {
        let len = rng.next_below(40) as usize;
        let mut manifest = vec![0u8; len];
        for byte in &mut manifest {
            *byte = rng.next_u64() as u8;
        }
        let blobs = if rng.next_below(4) == 0 {
            vec![manifest.clone()]
        } else {
            Vec::new()
        };
        let _ = Segment::decode(&EncodedSegment { manifest, blobs });
    }
}
