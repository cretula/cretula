// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Text normalization version 1, character classes, and the term match of
//! full-text queries.
//!
//! Data and queries go through the same [`normalize`]. The steps, in
//! order:
//!
//! 1. **Width.** Full-width ASCII (U+FF01–FF5E) becomes half-width; U+3000
//!    becomes a space; half-width katakana (U+FF61–FF9F) becomes full-width.
//!    A half-width kana followed by a half-width voiced or semi-voiced mark
//!    (U+FF9E, U+FF9F) is composed when the composite exists (`ｶﾞ` → `ガ`);
//!    otherwise the marks become U+309B and U+309C.
//! 2. **Lower case.** Each scalar through `char::to_lowercase` (which may
//!    lengthen the text).
//! 3. **Latin accents.** A fixed table ([`LATIN`]) folds accented Latin
//!    lower-case letters to ASCII (`é` → `e`, `ß` → `ss`, `æ` → `ae`); then
//!    every combining mark U+0300–036F is dropped, so `e` + U+0301 equals
//!    `é`. A kana followed by U+3099 or U+309A is composed when the
//!    composite exists. There is no full Unicode normalization: other
//!    combining sequences stay as written.
//! 4. **Space.** Runs of white space (SP, HT, LF, VT, FF, CR, U+0085,
//!    U+00A0, U+1680, U+2000–200A, U+2028, U+2029, U+202F, U+205F) become
//!    one SP; leading and trailing space is dropped.
//!
//! There is no traditional/simplified conversion and no hiragana/katakana
//! folding. [`NORMALIZE_VERSION`] names the tables; it and
//! `char::UNICODE_VERSION` are part of an index spec's hash, so a change
//! to either rebuilds the indexes.
//!
//! [`LATIN`] was generated from Python 3.9 `unicodedata` (Unicode 13.0):
//! every lower-case letter (`Ll`) in U+00C0–024F and U+1E00–1EFF whose
//! NFD, or failing that NFKD, is ASCII letters plus marks U+0300–036F, plus
//! 26 hand entries for letters with no such decomposition (`ß ss`, `æ ae`,
//! `œ oe`, `ø o`, `đ d`, `ð d`, `ħ h`, `ı i`, `ĳ ij`, `ł l`, `ŀ l`, `ŋ n`,
//! `ŧ t`, `þ th`, `ſ s`, `ĸ k`, `ƀ b`, `ƒ f`, `ǥ g`, `ƶ z`, `ǆ dz`,
//! `ǉ lj`, `ǌ nj`, `ǳ dz`, `ẜ s`, `ẝ s`), and letters whose NFD base is
//! one of those (`ǿ o`, `ǽ ae`, `ǣ ae`, `ẛ s`).
//!
//! # Classes
//!
//! Fixed code point ranges, not `char::is_alphanumeric`:
//!
//! - **Dense**: Han (U+3400–4DBF, 4E00–9FFF, F900–FAFF, 20000–323AF),
//!   Hiragana (3040–309F), Katakana (30A0–30FF, 31F0–31FF), Bopomofo
//!   (3100–312F, 31A0–31BF), Hangul (1100–11FF, 3130–318F, A960–A97F,
//!   AC00–D7AF, D7B0–D7FF), Thai (0E00–0E7F), Lao (0E80–0EFF), Khmer
//!   (1780–17FF, 19E0–19FF), Myanmar (1000–109F, A9E0–A9FF, AA60–AA7F).
//! - **Separator**: the white space of step 4, ASCII punctuation and
//!   symbols, U+2000–206F, U+3000–303F, U+FE30–FE4F, U+FF5F–FF65.
//! - **Word**: everything else. A *word* is a maximal run of word scalars;
//!   dense and separator scalars both end it.
//!
//! # Match
//!
//! A query term made only of word scalars and shorter than 3 scalars
//! matches a whole word; any other term matches as a byte substring of the
//! normalized text. So `an` misses `banana` and hits a lone `an`; one or
//! two Han characters are found; `c++` is a substring.

/// Version of the normalization and class tables.
pub const NORMALIZE_VERSION: u32 = 1;

/// Class of one scalar of normalized text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Han, kana, Bopomofo, Hangul, Thai, Lao, Khmer, Myanmar.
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

fn in_ranges(u: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))
}

/// Whether `c` is white space in the sense of step 4.
#[must_use]
pub fn is_space(c: char) -> bool {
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
#[must_use]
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

/// Full-width forms of U+FF61–FF9F, in order.
const HALF_KANA: [char; 63] = [
    '\u{3002}', '\u{300C}', '\u{300D}', '\u{3001}', '\u{30FB}', '\u{30F2}', '\u{30A1}', '\u{30A3}', '\u{30A5}',
    '\u{30A7}', '\u{30A9}', '\u{30E3}', '\u{30E5}', '\u{30E7}', '\u{30C3}', '\u{30FC}', '\u{30A2}', '\u{30A4}',
    '\u{30A6}', '\u{30A8}', '\u{30AA}', '\u{30AB}', '\u{30AD}', '\u{30AF}', '\u{30B1}', '\u{30B3}', '\u{30B5}',
    '\u{30B7}', '\u{30B9}', '\u{30BB}', '\u{30BD}', '\u{30BF}', '\u{30C1}', '\u{30C4}', '\u{30C6}', '\u{30C8}',
    '\u{30CA}', '\u{30CB}', '\u{30CC}', '\u{30CD}', '\u{30CE}', '\u{30CF}', '\u{30D2}', '\u{30D5}', '\u{30D8}',
    '\u{30DB}', '\u{30DE}', '\u{30DF}', '\u{30E0}', '\u{30E1}', '\u{30E2}', '\u{30E4}', '\u{30E6}', '\u{30E8}',
    '\u{30E9}', '\u{30EA}', '\u{30EB}', '\u{30EC}', '\u{30ED}', '\u{30EF}', '\u{30F3}', '\u{309B}', '\u{309C}',
];

/// The kana composed of `base` and the voiced mark, if any.
fn voiced(base: char) -> Option<char> {
    let u = base as u32;
    let plus_one = matches!(
        u,
        0x304B | 0x304D | 0x304F | 0x3051 | 0x3053 | 0x3055 | 0x3057 | 0x3059 | 0x305B | 0x305D | 0x305F | 0x3061
            | 0x3064 | 0x3066 | 0x3068 | 0x306F | 0x3072 | 0x3075 | 0x3078 | 0x307B | 0x309D
            | 0x30AB | 0x30AD | 0x30AF | 0x30B1 | 0x30B3 | 0x30B5 | 0x30B7 | 0x30B9 | 0x30BB | 0x30BD | 0x30BF
            | 0x30C1 | 0x30C4 | 0x30C6 | 0x30C8 | 0x30CF | 0x30D2 | 0x30D5 | 0x30D8 | 0x30DB | 0x30FD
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

/// The kana composed of `base` and the semi-voiced mark, if any.
fn semi_voiced(base: char) -> Option<char> {
    match base as u32 {
        u @ (0x306F | 0x3072 | 0x3075 | 0x3078 | 0x307B | 0x30CF | 0x30D2 | 0x30D5 | 0x30D8 | 0x30DB) => {
            char::from_u32(u + 2)
        }
        _ => None,
    }
}

/// Latin lower-case letters and their ASCII folding, by code point.
pub const LATIN: [(char, &str); 276] = [
    ('\u{00DF}', "ss"), ('\u{00E0}', "a"), ('\u{00E1}', "a"), ('\u{00E2}', "a"), ('\u{00E3}', "a"), ('\u{00E4}', "a"),
    ('\u{00E5}', "a"), ('\u{00E6}', "ae"), ('\u{00E7}', "c"), ('\u{00E8}', "e"), ('\u{00E9}', "e"), ('\u{00EA}', "e"),
    ('\u{00EB}', "e"), ('\u{00EC}', "i"), ('\u{00ED}', "i"), ('\u{00EE}', "i"), ('\u{00EF}', "i"), ('\u{00F0}', "d"),
    ('\u{00F1}', "n"), ('\u{00F2}', "o"), ('\u{00F3}', "o"), ('\u{00F4}', "o"), ('\u{00F5}', "o"), ('\u{00F6}', "o"),
    ('\u{00F8}', "o"), ('\u{00F9}', "u"), ('\u{00FA}', "u"), ('\u{00FB}', "u"), ('\u{00FC}', "u"), ('\u{00FD}', "y"),
    ('\u{00FE}', "th"), ('\u{00FF}', "y"), ('\u{0101}', "a"), ('\u{0103}', "a"), ('\u{0105}', "a"), ('\u{0107}', "c"),
    ('\u{0109}', "c"), ('\u{010B}', "c"), ('\u{010D}', "c"), ('\u{010F}', "d"), ('\u{0111}', "d"), ('\u{0113}', "e"),
    ('\u{0115}', "e"), ('\u{0117}', "e"), ('\u{0119}', "e"), ('\u{011B}', "e"), ('\u{011D}', "g"), ('\u{011F}', "g"),
    ('\u{0121}', "g"), ('\u{0123}', "g"), ('\u{0125}', "h"), ('\u{0127}', "h"), ('\u{0129}', "i"), ('\u{012B}', "i"),
    ('\u{012D}', "i"), ('\u{012F}', "i"), ('\u{0131}', "i"), ('\u{0133}', "ij"), ('\u{0135}', "j"), ('\u{0137}', "k"),
    ('\u{0138}', "k"), ('\u{013A}', "l"), ('\u{013C}', "l"), ('\u{013E}', "l"), ('\u{0140}', "l"), ('\u{0142}', "l"),
    ('\u{0144}', "n"), ('\u{0146}', "n"), ('\u{0148}', "n"), ('\u{014B}', "n"), ('\u{014D}', "o"), ('\u{014F}', "o"),
    ('\u{0151}', "o"), ('\u{0153}', "oe"), ('\u{0155}', "r"), ('\u{0157}', "r"), ('\u{0159}', "r"), ('\u{015B}', "s"),
    ('\u{015D}', "s"), ('\u{015F}', "s"), ('\u{0161}', "s"), ('\u{0163}', "t"), ('\u{0165}', "t"), ('\u{0167}', "t"),
    ('\u{0169}', "u"), ('\u{016B}', "u"), ('\u{016D}', "u"), ('\u{016F}', "u"), ('\u{0171}', "u"), ('\u{0173}', "u"),
    ('\u{0175}', "w"), ('\u{0177}', "y"), ('\u{017A}', "z"), ('\u{017C}', "z"), ('\u{017E}', "z"), ('\u{017F}', "s"),
    ('\u{0180}', "b"), ('\u{0192}', "f"), ('\u{01A1}', "o"), ('\u{01B0}', "u"), ('\u{01B6}', "z"), ('\u{01C6}', "dz"),
    ('\u{01C9}', "lj"), ('\u{01CC}', "nj"), ('\u{01CE}', "a"), ('\u{01D0}', "i"), ('\u{01D2}', "o"), ('\u{01D4}', "u"),
    ('\u{01D6}', "u"), ('\u{01D8}', "u"), ('\u{01DA}', "u"), ('\u{01DC}', "u"), ('\u{01DF}', "a"), ('\u{01E1}', "a"),
    ('\u{01E3}', "ae"), ('\u{01E5}', "g"), ('\u{01E7}', "g"), ('\u{01E9}', "k"), ('\u{01EB}', "o"), ('\u{01ED}', "o"),
    ('\u{01F0}', "j"), ('\u{01F3}', "dz"), ('\u{01F5}', "g"), ('\u{01F9}', "n"), ('\u{01FB}', "a"), ('\u{01FD}', "ae"),
    ('\u{01FF}', "o"), ('\u{0201}', "a"), ('\u{0203}', "a"), ('\u{0205}', "e"), ('\u{0207}', "e"), ('\u{0209}', "i"),
    ('\u{020B}', "i"), ('\u{020D}', "o"), ('\u{020F}', "o"), ('\u{0211}', "r"), ('\u{0213}', "r"), ('\u{0215}', "u"),
    ('\u{0217}', "u"), ('\u{0219}', "s"), ('\u{021B}', "t"), ('\u{021F}', "h"), ('\u{0227}', "a"), ('\u{0229}', "e"),
    ('\u{022B}', "o"), ('\u{022D}', "o"), ('\u{022F}', "o"), ('\u{0231}', "o"), ('\u{0233}', "y"), ('\u{1E01}', "a"),
    ('\u{1E03}', "b"), ('\u{1E05}', "b"), ('\u{1E07}', "b"), ('\u{1E09}', "c"), ('\u{1E0B}', "d"), ('\u{1E0D}', "d"),
    ('\u{1E0F}', "d"), ('\u{1E11}', "d"), ('\u{1E13}', "d"), ('\u{1E15}', "e"), ('\u{1E17}', "e"), ('\u{1E19}', "e"),
    ('\u{1E1B}', "e"), ('\u{1E1D}', "e"), ('\u{1E1F}', "f"), ('\u{1E21}', "g"), ('\u{1E23}', "h"), ('\u{1E25}', "h"),
    ('\u{1E27}', "h"), ('\u{1E29}', "h"), ('\u{1E2B}', "h"), ('\u{1E2D}', "i"), ('\u{1E2F}', "i"), ('\u{1E31}', "k"),
    ('\u{1E33}', "k"), ('\u{1E35}', "k"), ('\u{1E37}', "l"), ('\u{1E39}', "l"), ('\u{1E3B}', "l"), ('\u{1E3D}', "l"),
    ('\u{1E3F}', "m"), ('\u{1E41}', "m"), ('\u{1E43}', "m"), ('\u{1E45}', "n"), ('\u{1E47}', "n"), ('\u{1E49}', "n"),
    ('\u{1E4B}', "n"), ('\u{1E4D}', "o"), ('\u{1E4F}', "o"), ('\u{1E51}', "o"), ('\u{1E53}', "o"), ('\u{1E55}', "p"),
    ('\u{1E57}', "p"), ('\u{1E59}', "r"), ('\u{1E5B}', "r"), ('\u{1E5D}', "r"), ('\u{1E5F}', "r"), ('\u{1E61}', "s"),
    ('\u{1E63}', "s"), ('\u{1E65}', "s"), ('\u{1E67}', "s"), ('\u{1E69}', "s"), ('\u{1E6B}', "t"), ('\u{1E6D}', "t"),
    ('\u{1E6F}', "t"), ('\u{1E71}', "t"), ('\u{1E73}', "u"), ('\u{1E75}', "u"), ('\u{1E77}', "u"), ('\u{1E79}', "u"),
    ('\u{1E7B}', "u"), ('\u{1E7D}', "v"), ('\u{1E7F}', "v"), ('\u{1E81}', "w"), ('\u{1E83}', "w"), ('\u{1E85}', "w"),
    ('\u{1E87}', "w"), ('\u{1E89}', "w"), ('\u{1E8B}', "x"), ('\u{1E8D}', "x"), ('\u{1E8F}', "y"), ('\u{1E91}', "z"),
    ('\u{1E93}', "z"), ('\u{1E95}', "z"), ('\u{1E96}', "h"), ('\u{1E97}', "t"), ('\u{1E98}', "w"), ('\u{1E99}', "y"),
    ('\u{1E9B}', "s"), ('\u{1E9C}', "s"), ('\u{1E9D}', "s"), ('\u{1EA1}', "a"), ('\u{1EA3}', "a"), ('\u{1EA5}', "a"),
    ('\u{1EA7}', "a"), ('\u{1EA9}', "a"), ('\u{1EAB}', "a"), ('\u{1EAD}', "a"), ('\u{1EAF}', "a"), ('\u{1EB1}', "a"),
    ('\u{1EB3}', "a"), ('\u{1EB5}', "a"), ('\u{1EB7}', "a"), ('\u{1EB9}', "e"), ('\u{1EBB}', "e"), ('\u{1EBD}', "e"),
    ('\u{1EBF}', "e"), ('\u{1EC1}', "e"), ('\u{1EC3}', "e"), ('\u{1EC5}', "e"), ('\u{1EC7}', "e"), ('\u{1EC9}', "i"),
    ('\u{1ECB}', "i"), ('\u{1ECD}', "o"), ('\u{1ECF}', "o"), ('\u{1ED1}', "o"), ('\u{1ED3}', "o"), ('\u{1ED5}', "o"),
    ('\u{1ED7}', "o"), ('\u{1ED9}', "o"), ('\u{1EDB}', "o"), ('\u{1EDD}', "o"), ('\u{1EDF}', "o"), ('\u{1EE1}', "o"),
    ('\u{1EE3}', "o"), ('\u{1EE5}', "u"), ('\u{1EE7}', "u"), ('\u{1EE9}', "u"), ('\u{1EEB}', "u"), ('\u{1EED}', "u"),
    ('\u{1EEF}', "u"), ('\u{1EF1}', "u"), ('\u{1EF3}', "y"), ('\u{1EF5}', "y"), ('\u{1EF7}', "y"), ('\u{1EF9}', "y"),
];

fn latin(c: char) -> Option<&'static str> {
    LATIN.binary_search_by(|(k, _)| k.cmp(&c)).ok().map(|i| LATIN[i].1)
}

/// Normalization version 1 of `s` (see the module docs).
#[must_use]
pub fn normalize(s: &str) -> String {
    // Step 1: width.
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
    // Steps 2 and 3: lower case, Latin folding, marks, kana composition.
    let mut folded = String::with_capacity(s.len());
    let mut last: Option<char> = None;
    for c in wide.iter().flat_map(|c| c.to_lowercase()) {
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
            Some(ascii) => folded.push_str(ascii),
            None => folded.push(c),
        }
        last = folded.chars().next_back();
    }
    // Step 4: space.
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

/// Maximal runs of word scalars in normalized text, in order.
pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| class(c) != Class::Word).filter(|w| !w.is_empty())
}

/// How a normalized query term is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermKind {
    /// Equal to a whole word of the text.
    Word,
    /// A byte substring of the text.
    Substring,
}

/// Kind of a normalized, non-empty term without spaces.
#[must_use]
pub fn term_kind(term: &str) -> TermKind {
    let all_word = term.chars().all(|c| class(c) == Class::Word);
    if all_word && term.chars().count() < 3 {
        TermKind::Word
    } else {
        TermKind::Substring
    }
}

/// Whether normalized `term` matches normalized `text`.
#[must_use]
pub fn term_matches(term: &str, text: &str) -> bool {
    match term_kind(term) {
        TermKind::Word => words(text).any(|w| w == term),
        TermKind::Substring => text.contains(term),
    }
}

/// The terms of a query string: normalized and split at spaces. Empty
/// when the normalized query is empty.
#[must_use]
pub fn query_terms(q: &str) -> Vec<String> {
    normalize(q).split(' ').filter(|t| !t.is_empty()).map(str::to_owned).collect()
}

/// Whether every term matches at least one of `columns` (each a normalized
/// text; one term never spans two columns).
#[must_use]
pub fn matches_all(terms: &[String], columns: &[String]) -> bool {
    terms.iter().all(|t| columns.iter().any(|c| term_matches(t, c)))
}
