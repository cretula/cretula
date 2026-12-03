// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Automaton, first-byte fallback, and a direct byte search agree.
//!
//! Patterns and text are raw bytes. Normalized views are not built here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};

use cretula::crc32c::{crc32c, crc32c_append};
use cretula::frozen::automaton::{
    pattern_list_hash, Automaton, AutomatonRef, Hit, CACHE_VIEW_OFFSET, SECTION_CRC_OFFSET,
    SECTION_HEADER_LEN, SECTION_VERSION, STATE_STRIDE,
};
use cretula::frozen::fallback::FallbackMatcher;
use cretula::rand::SplitMix64;
use cretula::Error;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

struct CountAlloc;

unsafe impl GlobalAlloc for CountAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountAlloc = CountAlloc;

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn e6a_automaton() {
    reject_empty();
    assert_same("empty-set", &[], b"");
    assert_same("empty-text", &[b"ab", "你好".as_bytes()], b"");
    assert_same("miss", &[b"ab"], b"zzz");
    let ushers: &[&[u8]] = &[b"he", b"she", b"his", b"hers"];
    assert_same("ushers", ushers, b"ushers");
    assert_eq!(
        brute(ushers, b"ushers"),
        vec![
            Hit { pattern: 1, start: 1, end: 4 },
            Hit { pattern: 0, start: 2, end: 4 },
            Hit { pattern: 3, start: 2, end: 6 },
        ]
    );
    assert_same("overlap", &[b"aa"], b"aaa");
    assert_eq!(
        brute(&[b"aa"], b"aaa"),
        vec![
            Hit { pattern: 0, start: 0, end: 2 },
            Hit { pattern: 0, start: 1, end: 3 },
        ]
    );
    assert_same("prefix", &[b"ab", b"abc"], b"zabc");
    assert_same("chain", &[b"abc", b"bc", b"c"], b"abc");
    assert_same("dup", &[b"ab", b"ab"], b"ab");
    let byte_pats: Vec<Vec<u8>> = (0u8..=255).map(|byte| vec![byte]).collect();
    let byte_refs: Vec<&[u8]> = byte_pats.iter().map(Vec::as_slice).collect();
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    assert_same("bytes", &byte_refs, &all_bytes);
    assert_same(
        "zh",
        &["台電".as_bytes(), "你好".as_bytes(), "公司".as_bytes()],
        "喂你好，請注意台電公司".as_bytes(),
    );
    assert_same(
        "ja",
        &["東京".as_bytes(), "です".as_bytes(), "こんにちは".as_bytes()],
        "こんにちは東京です".as_bytes(),
    );
    assert_same("en", &[b"please", b"lhdn", b"thanks"], b"please check lhdn thanks");
    assert_same(
        "ar",
        &["مرحبا".as_bytes(), "السلام".as_bytes()],
        "السلام عليكم مرحبا".as_bytes(),
    );
    assert_same(
        "mix",
        &[
            "台電".as_bytes(),
            b"lhdn",
            "東京".as_bytes(),
            "مرحبا".as_bytes(),
            b"please",
        ],
        "喂你好，請注意台電，please lhdn，東京 مرحبا".as_bytes(),
    );
    let ah = "啊啊".as_bytes();
    assert_same("overlap-han", &[ah], "啊啊啊".as_bytes());
    let long = vec![b'a'; 20_000];
    assert_same("long", &[b"a", b"aa", b"aaa"], &long);

    let again: &[&[u8]] = &[b"he", b"she", b"his", b"hers"];
    let left = Automaton::build(again).unwrap();
    let right = Automaton::build(again).unwrap();
    assert_eq!(left.section(), right.section());

    let root = [9u8; 32];
    let rooted = Automaton::build_with_root(again, &root).unwrap();
    assert!(AutomatonRef::parse_for_root(rooted.section(), &root).is_ok());
    assert!(AutomatonRef::parse(rooted.section()).is_ok());
    let wrong = AutomatonRef::parse_for_root(rooted.section(), &[8u8; 32]).unwrap_err();
    assert!(matches!(wrong, Error::Tampered { .. }), "{wrong}");

    truncated();
    cache_binding();
    corrupt_sections();
    random_sentences();
    no_alloc_on_find();
}

fn cache_binding() {
    let pats: &[&[u8]] = &[b"ab", b"cd", b"ab"];
    let ac = Automaton::build_cache(pats, 7, 3, &[0u8; 32]).unwrap();
    let section = ac.section();
    let loaded = AutomatonRef::parse_cache(section, 7, 3, pats).unwrap();
    assert_eq!(loaded.view_id().unwrap(), 7);
    assert_eq!(loaded.norm_version().unwrap(), 3);
    assert_eq!(loaded.pattern_hash().unwrap(), pattern_list_hash(pats).unwrap());
    let wrong_view = AutomatonRef::parse_cache(section, 8, 3, pats).unwrap_err();
    assert!(
        matches!(wrong_view, Error::Tampered { what: "automaton view" }),
        "{wrong_view}"
    );
    let wrong_norm = AutomatonRef::parse_cache(section, 7, 4, pats).unwrap_err();
    assert!(
        matches!(wrong_norm, Error::Tampered { what: "automaton norm" }),
        "{wrong_norm}"
    );
    let swapped: &[&[u8]] = &[b"cd", b"ab", b"ab"];
    let wrong_order = AutomatonRef::parse_cache(section, 7, 3, swapped).unwrap_err();
    assert!(
        matches!(wrong_order, Error::Tampered { what: "automaton patterns" }),
        "{wrong_order}"
    );
    assert!(AutomatonRef::parse(section).is_ok());
    let plain = Automaton::build(pats).unwrap();
    assert!(AutomatonRef::parse_cache(plain.section(), 0, 0, pats).is_ok());
    assert_ne!(plain.section(), section);
    let mut flipped = section.to_vec();
    flipped[CACHE_VIEW_OFFSET] ^= 1;
    resign(&mut flipped);
    assert!(AutomatonRef::parse(&flipped).is_ok());
    let stale = AutomatonRef::parse_cache(&flipped, 7, 3, pats).unwrap_err();
    assert!(
        matches!(stale, Error::Tampered { what: "automaton view" }),
        "{stale}"
    );
}

fn reject_empty() {
    let err = Automaton::build(&[b""]).unwrap_err();
    assert!(matches!(err, Error::Invalid { .. }), "{err}");
    let err = FallbackMatcher::build(&[b""]).unwrap_err();
    assert!(matches!(err, Error::Invalid { .. }), "{err}");
}

fn assert_same(label: &str, patterns: &[&[u8]], text: &[u8]) {
    let ac = Automaton::build(patterns).unwrap_or_else(|err| panic!("{label}: build {err}"));
    let view = AutomatonRef::parse(ac.section()).unwrap_or_else(|err| panic!("{label}: parse {err}"));
    let fb = FallbackMatcher::build(patterns).unwrap_or_else(|err| panic!("{label}: fallback {err}"));
    let expect = brute(patterns, text);
    let mut buf = vec![Hit::default(); expect.len()];
    let n_ac = ac.find(text, &mut buf).unwrap_or_else(|err| panic!("{label}: ac {err}"));
    let got_ac = sorted(&buf[..n_ac]);
    let n_view = view
        .find(text, &mut buf)
        .unwrap_or_else(|err| panic!("{label}: view {err}"));
    let got_view = sorted(&buf[..n_view]);
    let n_fb = fb.find(text, &mut buf).unwrap_or_else(|err| panic!("{label}: fb {err}"));
    let got_fb = sorted(&buf[..n_fb]);
    same(label, "ac", &got_ac, &expect);
    same(label, "view", &got_view, &expect);
    same(label, "fb", &got_fb, &expect);
}

fn same(label: &str, kind: &str, got: &[Hit], expect: &[Hit]) {
    if got == expect {
        return;
    }
    let n = got.len().min(expect.len());
    let mut index = 0;
    while index < n && got[index] == expect[index] {
        index += 1;
    }
    panic!(
        "{label} {kind}: got {} expect {} at {index}: {:?} vs {:?}",
        got.len(),
        expect.len(),
        got.get(index),
        expect.get(index)
    );
}

fn sorted(hits: &[Hit]) -> Vec<Hit> {
    let mut out = hits.to_vec();
    out.sort_by_key(|hit| (hit.start, hit.end, hit.pattern));
    out
}

fn brute(patterns: &[&[u8]], text: &[u8]) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (id, pat) in patterns.iter().enumerate() {
        if pat.is_empty() || pat.len() > text.len() {
            continue;
        }
        let last = text.len() - pat.len();
        for start in 0..=last {
            if &text[start..start + pat.len()] == *pat {
                hits.push(Hit {
                    pattern: id as u32,
                    start: start as u32,
                    end: (start + pat.len()) as u32,
                });
            }
        }
    }
    sorted(&hits)
}

fn truncated() {
    let ac = Automaton::build(&[b"a"]).unwrap();
    let mut buf = [Hit::default(); 1];
    let err = ac.find(b"aaa", &mut buf).unwrap_err();
    assert!(matches!(err, Error::Truncated), "{err}");
    assert_eq!(buf[0], Hit { pattern: 0, start: 0, end: 1 });
    let fb = FallbackMatcher::build(&[b"a"]).unwrap();
    let err = fb.find(b"aaa", &mut buf).unwrap_err();
    assert!(matches!(err, Error::Truncated), "{err}");
}

fn corrupt_sections() {
    let ac = Automaton::build(&[b"ab"]).unwrap();
    let good = ac.section().to_vec();
    must_reject("empty", &[]);
    must_reject("short", &good[..10.min(good.len())]);
    let mut magic = good.clone();
    magic[0] = 0;
    resign(&mut magic);
    must_reject("magic", &magic);
    let mut version = good.clone();
    version[4] = 9;
    version[5] = 0;
    resign(&mut version);
    let err = AutomatonRef::parse(&version).unwrap_err();
    assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    let mut crc = good.clone();
    let last = crc.len() - 1;
    crc[last] ^= 0xff;
    must_reject("crc", &crc);
    let mut extra = good.clone();
    extra.push(0);
    resign(&mut extra);
    must_reject("trailing", &extra);
    let mut flags = good.clone();
    flags[28] = 1;
    resign(&mut flags);
    must_reject("flags", &flags);

    let states = u32::from_le_bytes(good[8..12].try_into().unwrap());
    let edges = u32::from_le_bytes(good[12..16].try_into().unwrap());
    let outs = u32::from_le_bytes(good[16..20].try_into().unwrap());
    assert!(states >= 2 && edges >= 1 && outs >= 1);
    let state1 = SECTION_HEADER_LEN + STATE_STRIDE;
    let mut fail = good.clone();
    fail[state1 + 12..state1 + 16].copy_from_slice(&1u32.to_le_bytes());
    resign(&mut fail);
    must_reject("fail-self", &fail);

    let out_at = SECTION_HEADER_LEN + states as usize * STATE_STRIDE + edges as usize * 8;
    let mut cycle = good.clone();
    cycle[out_at + 4..out_at + 8].copy_from_slice(&0u32.to_le_bytes());
    resign(&mut cycle);
    must_reject("out-cycle", &cycle);

    let len_at = out_at + outs as usize * 8;
    let mut zero_len = good.clone();
    zero_len[len_at..len_at + 4].fill(0);
    resign(&mut zero_len);
    must_reject("zero-len", &zero_len);

    let edge_at = SECTION_HEADER_LEN + states as usize * STATE_STRIDE;
    let mut edge = good.clone();
    edge[edge_at + 4..edge_at + 8].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
    resign(&mut edge);
    must_reject("edge-to", &edge);

    let mut rng = SplitMix64::new(0xE6A);
    for n in 0..80u64 {
        let len = rng.next_below(180) as usize;
        let mut blob = vec![0u8; len];
        for byte in &mut blob {
            *byte = rng.next_below(256) as u8;
        }
        let parsed = catch_unwind(AssertUnwindSafe(|| AutomatonRef::parse(&blob)));
        let Ok(parsed) = parsed else {
            panic!("garbage {n} panicked");
        };
        if let Ok(view) = parsed {
            let found = catch_unwind(AssertUnwindSafe(|| {
                let mut buf = [Hit::default(); 4];
                let _ = view.find(b"abc", &mut buf);
            }));
            assert!(found.is_ok(), "garbage {n} find panicked");
        }
    }
    let _ = SECTION_VERSION;
}

fn resign(buf: &mut [u8]) {
    buf[SECTION_CRC_OFFSET..SECTION_CRC_OFFSET + 4].fill(0);
    let sum = crc32c(&buf[..SECTION_CRC_OFFSET]);
    let sum = crc32c_append(sum, &buf[SECTION_CRC_OFFSET + 4..]);
    buf[SECTION_CRC_OFFSET..SECTION_CRC_OFFSET + 4].copy_from_slice(&sum.to_le_bytes());
}

fn must_reject(label: &str, bytes: &[u8]) {
    let parsed = catch_unwind(AssertUnwindSafe(|| AutomatonRef::parse(bytes)));
    match parsed {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("{label}: accepted"),
        Err(_) => panic!("{label}: panicked"),
    }
}

fn random_sentences() {
    let mut rng = SplitMix64::new(0x000E_6AAC);
    let pieces: &[&[u8]] = &[
        b"a",
        b"aa",
        b"b",
        b"he",
        b"she",
        "你".as_bytes(),
        "好".as_bytes(),
        "東京".as_bytes(),
        "مرح".as_bytes(),
        b"xyz",
        b"q",
    ];
    let mut owned = Vec::new();
    for piece in pieces {
        owned.push((*piece).to_vec());
    }
    for _ in 0..24 {
        let mut pat = Vec::new();
        let n = 1 + rng.next_below(3);
        for _ in 0..n {
            pat.extend_from_slice(pieces[rng.next_below(pieces.len() as u64) as usize]);
        }
        owned.push(pat);
    }
    let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    let ac = Automaton::build(&refs).unwrap();
    let view = AutomatonRef::parse(ac.section()).unwrap();
    let fb = FallbackMatcher::build(&refs).unwrap();
    let mut buf = vec![Hit::default(); 4096];
    for n in 0..100_000u32 {
        let mut text = Vec::new();
        let count = rng.next_below(10);
        for _ in 0..count {
            text.extend_from_slice(pieces[rng.next_below(pieces.len() as u64) as usize]);
        }
        let expect = brute(&refs, &text);
        if expect.len() > buf.len() {
            panic!("random {n}: need {}", expect.len());
        }
        let n_ac = ac.find(&text, &mut buf).unwrap_or_else(|err| panic!("random {n} ac {err}"));
        let got_ac = sorted(&buf[..n_ac]);
        let n_fb = fb.find(&text, &mut buf).unwrap_or_else(|err| panic!("random {n} fb {err}"));
        let got_fb = sorted(&buf[..n_fb]);
        let n_view = view
            .find(&text, &mut buf)
            .unwrap_or_else(|err| panic!("random {n} view {err}"));
        let got_view = sorted(&buf[..n_view]);
        same("random", "ac", &got_ac, &expect);
        same("random", "fb", &got_fb, &expect);
        same("random", "view", &got_view, &expect);
    }
}

fn no_alloc_on_find() {
    let patterns: &[&[u8]] = &[b"he", b"she", b"his", b"hers"];
    let text = b"ushers";
    let ac = Automaton::build(patterns).unwrap();
    let view = AutomatonRef::parse(ac.section()).unwrap();
    let fb = FallbackMatcher::build(patterns).unwrap();
    let mut buf = [Hit::default(); 8];
    assert_eq!(view.find(text, &mut buf).unwrap(), 3);
    assert_eq!(ac.find(text, &mut buf).unwrap(), 3);
    assert_eq!(fb.find(text, &mut buf).unwrap(), 3);
    let before = ALLOCS.load(Ordering::Relaxed);
    for _ in 0..200 {
        let n = view
            .find(std::hint::black_box(text), std::hint::black_box(&mut buf))
            .unwrap();
        std::hint::black_box(n);
        let n = ac
            .find(std::hint::black_box(text), std::hint::black_box(&mut buf))
            .unwrap();
        std::hint::black_box(n);
        let n = fb
            .find(std::hint::black_box(text), std::hint::black_box(&mut buf))
            .unwrap();
        std::hint::black_box(n);
    }
    let after = ALLOCS.load(Ordering::Relaxed);
    assert_eq!(before, after, "find allocated");
}
