// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Normalization version 1 and term match, written for this oracle.
//!
//! The Latin fold is built here from the text normalization rules (26 hand entries, then
//! NFD or NFKD of `Ll` letters down to ASCII, then letters whose NFD base
//! is one of those hand entries). The Unicode facts live in `latin_data`.
//! This file does not read the engine's `text::LATIN`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::OnceLock;

use super::latin_data::{LL, NFD, NFKD};

/// Class of one scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Han, kana, bopomofo, hangul, Thai, Lao, Khmer, Myanmar.
    Dense,
    /// White space, punctuation, and symbol blocks.
    Separator,
    /// Everything else.
    Word,
}

const DENSE: [(u32, u32); 18] = [
    (0x0E00, 0x0E7F),
    (0x0E80, 0x0EFF),
    (0x1000, 0x109F),
    (0x1100, 0x11FF),
    (0x1780, 0x17FF),
    (0x19E0, 0x19FF),
    (0x3040, 0x309F),
    (0x30A0, 0x30FF),
    (0x3100, 0x312F),
    (0x3130, 0x318F),
    (0x31A0, 0x31BF),
    (0x31F0, 0x31FF),
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xA960, 0xA97F),
    (0xA9E0, 0xA9FF),
    (0xAA60, 0xAA7F),
    (0xAC00, 0xD7FF),
];

const DENSE_HIGH: [(u32, u32); 2] = [(0xF900, 0xFAFF), (0x20000, 0x323AF)];

const SEPARATOR: [(u32, u32); 8] = [
    (0x21, 0x2F),
    (0x3A, 0x40),
    (0x5B, 0x60),
    (0x7B, 0x7E),
    (0x2000, 0x206F),
    (0x3000, 0x303F),
    (0xFE30, 0xFE4F),
    (0xFF5F, 0xFF65),
];

/// Full-width forms of U+FF61–FF9F, in order. The last two are the
/// half-width voiced and semi-voiced marks, which become U+309B and U+309C
/// when they do not compose.
const HALF_KANA: [char; 63] = [
    '\u{3002}', '\u{300C}', '\u{300D}', '\u{3001}', '\u{30FB}', '\u{30F2}', '\u{30A1}', '\u{30A3}', '\u{30A5}',
    '\u{30A7}', '\u{30A9}', '\u{30E3}', '\u{30E5}', '\u{30E7}', '\u{30C3}', '\u{30FC}', '\u{30A2}', '\u{30A4}',
    '\u{30A6}', '\u{30A8}', '\u{30AA}', '\u{30AB}', '\u{30AD}', '\u{30AF}', '\u{30B1}', '\u{30B3}', '\u{30B5}',
    '\u{30B7}', '\u{30B9}', '\u{30BB}', '\u{30BD}', '\u{30BF}', '\u{30C1}', '\u{30C4}', '\u{30C6}', '\u{30C8}',
    '\u{30CA}', '\u{30CB}', '\u{30CC}', '\u{30CD}', '\u{30CE}', '\u{30CF}', '\u{30D2}', '\u{30D5}', '\u{30D8}',
    '\u{30DB}', '\u{30DE}', '\u{30DF}', '\u{30E0}', '\u{30E1}', '\u{30E2}', '\u{30E4}', '\u{30E6}', '\u{30E8}',
    '\u{30E9}', '\u{30EA}', '\u{30EB}', '\u{30EC}', '\u{30ED}', '\u{30EF}', '\u{30F3}', '\u{309B}', '\u{309C}',
];

/// Hand entries for letters whose decomposition is not ASCII plus marks.
const HAND: &[(u32, &str)] = &[
    (0x00DF, "ss"),
    (0x00E6, "ae"),
    (0x00F0, "d"),
    (0x00F8, "o"),
    (0x00FE, "th"),
    (0x0111, "d"),
    (0x0127, "h"),
    (0x0131, "i"),
    (0x0133, "ij"),
    (0x0138, "k"),
    (0x0140, "l"),
    (0x0142, "l"),
    (0x014B, "n"),
    (0x0153, "oe"),
    (0x0167, "t"),
    (0x017F, "s"),
    (0x0180, "b"),
    (0x0192, "f"),
    (0x01B6, "z"),
    (0x01C6, "dz"),
    (0x01C9, "lj"),
    (0x01CC, "nj"),
    (0x01E5, "g"),
    (0x01F3, "dz"),
    (0x1E9C, "s"),
    (0x1E9D, "s"),
];

fn in_ranges(u: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))
}

fn is_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t'
            | '\n'
            | '\u{0B}'
            | '\u{0C}'
            | '\r'
            | '\u{85}'
            | '\u{A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
    )
}

/// Class of `c`.
pub fn class(c: char) -> Class {
    let u = c as u32;
    if in_ranges(u, &DENSE) || in_ranges(u, &DENSE_HIGH) {
        Class::Dense
    } else if is_space(c) || in_ranges(u, &SEPARATOR) {
        Class::Separator
    } else {
        Class::Word
    }
}

fn voiced(base: char) -> Option<char> {
    let u = base as u32;
    let plus_one = matches!(
        u,
        0x304B | 0x304D | 0x304F | 0x3051 | 0x3053 | 0x3055 | 0x3057 | 0x3059 | 0x305B | 0x305D | 0x305F
            | 0x3061 | 0x3064 | 0x3066 | 0x3068 | 0x306F | 0x3072 | 0x3075 | 0x3078 | 0x307B | 0x309D
            | 0x30AB | 0x30AD | 0x30AF | 0x30B1 | 0x30B3 | 0x30B5 | 0x30B7 | 0x30B9 | 0x30BB | 0x30BD
            | 0x30BF | 0x30C1 | 0x30C4 | 0x30C6 | 0x30C8 | 0x30CF | 0x30D2 | 0x30D5 | 0x30D8 | 0x30DB
            | 0x30FD
    );
    let to = if plus_one {
        u + 1
    } else {
        match u {
            0x3046 => 0x3094,
            0x30A6 => 0x30F4,
            0x30EF..=0x30F2 => u + 8,
            _ => return None,
        }
    };
    char::from_u32(to)
}

fn semi_voiced(base: char) -> Option<char> {
    match base as u32 {
        u @ (0x306F | 0x3072 | 0x3075 | 0x3078 | 0x307B | 0x30CF | 0x30D2 | 0x30D5 | 0x30D8 | 0x30DB) => {
            char::from_u32(u + 2)
        }
        _ => None,
    }
}

fn lookup<'a>(table: &'a [(u32, &'a str)], cp: u32) -> Option<&'a str> {
    table.binary_search_by_key(&cp, |e| e.0).ok().map(|i| table[i].1)
}

fn ascii_fold(dec: &str) -> Option<String> {
    let mut letters = String::new();
    for c in dec.chars() {
        let u = c as u32;
        if (0x0300..=0x036F).contains(&u) {
            continue;
        }
        if c.is_ascii_alphabetic() {
            letters.push(c.to_ascii_lowercase());
        } else {
            return None;
        }
    }
    if letters.is_empty() { None } else { Some(letters) }
}

fn decomposed(cp: u32) -> String {
    if let Some(s) = lookup(NFD, cp) {
        return s.to_string();
    }
    char::from_u32(cp).unwrap().to_string()
}

/// The 276-entry fold, built from [`HAND`] and the Unicode facts.
pub fn latin_entries() -> Vec<(char, String)> {
    let mut table: BTreeMap<char, String> = BTreeMap::new();
    for &cp in LL {
        let ch = char::from_u32(cp).unwrap();
        let nfd = decomposed(cp);
        let fold = ascii_fold(&nfd).or_else(|| lookup(NFKD, cp).and_then(ascii_fold));
        if let Some(fold) = fold {
            table.insert(ch, fold);
        }
    }
    let mut hand: BTreeMap<String, &str> = BTreeMap::new();
    for &(cp, fold) in HAND {
        let ch = char::from_u32(cp).unwrap();
        hand.insert(ch.to_string(), fold);
        table.insert(ch, fold.to_string());
    }
    for &cp in LL {
        let ch = char::from_u32(cp).unwrap();
        let bases: String = decomposed(cp).chars().filter(|c| !('\u{0300}'..='\u{036F}').contains(c)).collect();
        if let Some(fold) = hand.get(&bases) {
            table.insert(ch, (*fold).to_string());
        }
    }
    table.into_iter().collect()
}

fn latin_map() -> &'static BTreeMap<char, String> {
    static MAP: OnceLock<BTreeMap<char, String>> = OnceLock::new();
    MAP.get_or_init(|| latin_entries().into_iter().collect())
}

/// `XXXX ascii` lines, code point order, for the locked SHA-256.
pub fn latin_table_text() -> String {
    let mut out = String::new();
    for (ch, fold) in latin_entries() {
        let _ = writeln!(out, "{:04X} {fold}", ch as u32);
    }
    out
}

fn latin(c: char) -> Option<String> {
    latin_map().get(&c).cloned()
}

/// Normalization version 1 of `s`.
pub fn normalize(s: &str) -> String {
    let mut wide: Vec<char> = Vec::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        let u = c as u32;
        if (0xFF01..=0xFF5E).contains(&u) {
            wide.extend(char::from_u32(u - 0xFEE0));
        } else if u == 0x3000 {
            wide.push(' ');
        } else if (0xFF61..=0xFF9F).contains(&u) {
            let full = HALF_KANA[(u - 0xFF61) as usize];
            let composed = match it.peek() {
                Some('\u{FF9E}') if u < 0xFF9E => voiced(full),
                Some('\u{FF9F}') if u < 0xFF9E => semi_voiced(full),
                _ => None,
            };
            match composed {
                Some(k) => {
                    it.next();
                    wide.push(k);
                }
                None => wide.push(full),
            }
        } else {
            wide.push(c);
        }
    }
    let mut folded = String::with_capacity(s.len());
    let mut last: Option<char> = None;
    for c in wide.into_iter().flat_map(|c| c.to_lowercase()) {
        if ('\u{0300}'..='\u{036F}').contains(&c) {
            continue;
        }
        if c == '\u{3099}' || c == '\u{309A}' {
            let composed = last.and_then(|b| if c == '\u{3099}' { voiced(b) } else { semi_voiced(b) });
            if let Some(k) = composed {
                folded.pop();
                folded.push(k);
                last = Some(k);
                continue;
            }
        }
        match latin(c) {
            Some(ascii) => folded.push_str(&ascii),
            None => folded.push(c),
        }
        last = folded.chars().next_back();
    }
    let mut out = String::with_capacity(folded.len());
    let mut gap = false;
    for c in folded.chars() {
        if is_space(c) {
            gap = !out.is_empty();
        } else {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out
}

/// A short whole word (fewer than 3 word scalars) matches a whole word.
/// Anything else, including dense text, matches as a substring.
fn whole_word(term: &str) -> bool {
    term.chars().all(|c| class(c) == Class::Word) && term.chars().count() < 3
}

pub fn word_list(text: &str) -> Vec<String> {
    text.split(|c: char| class(c) != Class::Word)
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether normalized `term` matches normalized `text`. An empty term does not.
pub fn term_matches(term: &str, text: &str) -> bool {
    if term.is_empty() {
        return false;
    }
    if whole_word(term) {
        word_list(text).iter().any(|w| w == term)
    } else {
        text.contains(term)
    }
}

/// Normalized text plus its words, so a scan does not normalize again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub norm: String,
    pub words: Vec<String>,
}

pub fn prepare(raw: &str) -> Prepared {
    let norm = normalize(raw);
    let words = word_list(&norm);
    Prepared { norm, words }
}

pub fn prepared_matches(term: &str, col: &Prepared) -> bool {
    if term.is_empty() {
        return false;
    }
    if whole_word(term) {
        col.words.iter().any(|w| w == term)
    } else {
        col.norm.contains(term)
    }
}

/// Terms of a query string. Empty when normalization leaves nothing.
pub fn query_terms(q: &str) -> Vec<String> {
    normalize(q).split(' ').filter(|t| !t.is_empty()).map(str::to_string).collect()
}

/// Quote `s` as a query `STRING`.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
