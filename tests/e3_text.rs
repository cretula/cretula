// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! text normalization version 1, term matching, and SimHash version 1.
//!
//! Normalization vectors are written out by hand from the rules; the
//! SimHash fingerprints and feature hashes were computed by a separate
//! Python 3 program written from the definition, not from this
//! crate.

#![cfg(feature = "build")]

use cretula::rand::SplitMix64;
use cretula::simhash::{self, DENSE_ONE, DENSE_TWO, WORD_SHORT, WORD_TRI};
use cretula::text::{self, Class, TermKind};

#[test]
fn normalize_golden() {
    let cases: &[(&str, &str)] = &[
        ("ＡＢＣ１２３", "abc123"),
        ("Ｈｅｌｌｏ\u{3000}Ｗｏｒｌｄ", "hello world"),
        ("ｶﾞｷﾞｸﾞ", "ガギグ"),
        ("ﾊﾟﾋﾟ", "パピ"),
        ("ｱﾞ", "ア\u{309B}"),
        ("ｳﾞ", "ヴ"),
        ("ﾜﾞ", "ヷ"),
        ("ﾞ", "\u{309B}"),
        ("ｺﾝﾋﾟｭｰﾀｰ", "コンピューター"),
        ("Café", "cafe"),
        ("cafe\u{301}", "cafe"),
        ("Straße", "strasse"),
        ("ÆON Œuvre", "aeon oeuvre"),
        ("ÉCOLE", "ecole"),
        ("ÅNGSTRÖM", "angstrom"),
        ("ŁÓDŹ", "lodz"),
        ("İstanbul", "istanbul"),
        ("か\u{3099}", "が"),
        ("は\u{309A}", "ぱ"),
        ("あ\u{3099}", "あ\u{3099}"),
        ("  a\t\n b\u{A0}\u{2003}c  ", "a b c"),
        ("東京\u{3000}タワー", "東京 タワー"),
        ("", ""),
        ("\u{3000} \u{3000}", ""),
    ];
    for (input, want) in cases {
        assert_eq!(text::normalize(input), *want, "normalize({input:?})");
    }
}

#[test]
fn normalize_is_idempotent_on_its_output() {
    for s in ["ＡＢＣ ｶﾞ Café", "東京 タワー", "Straße  ÆON", "c++ and C#"] {
        let once = text::normalize(s);
        assert_eq!(text::normalize(&once), once);
    }
}

#[test]
fn latin_table_is_sorted_and_lower_case() {
    for w in text::LATIN.windows(2) {
        assert!(w[0].0 < w[1].0, "{:?} before {:?}", w[0].0, w[1].0);
    }
    for (c, ascii) in text::LATIN {
        assert!(ascii.bytes().all(|b| b.is_ascii_lowercase()), "{c:?}");
        assert!(!c.is_uppercase(), "{c:?}");
    }
}

#[test]
fn classes() {
    let cases = [
        ('a', Class::Word),
        ('é', Class::Word),
        ('9', Class::Word),
        ('東', Class::Dense),
        ('か', Class::Dense),
        ('タ', Class::Dense),
        ('한', Class::Dense),
        ('ก', Class::Dense),
        ('\u{20000}', Class::Dense),
        (' ', Class::Separator),
        ('-', Class::Separator),
        ('、', Class::Separator),
        ('\u{2014}', Class::Separator),
        ('｡', Class::Separator),
    ];
    for (c, want) in cases {
        assert_eq!(text::class(c), want, "{c:?}");
    }
}

#[test]
fn term_rules() {
    assert_eq!(text::term_kind("an"), TermKind::Word);
    assert_eq!(text::term_kind("ban"), TermKind::Substring);
    assert_eq!(text::term_kind("c+"), TermKind::Substring);
    assert_eq!(text::term_kind("東"), TermKind::Substring);
    assert!(!text::term_matches("an", "banana"));
    assert!(text::term_matches("an", "an apple"));
    assert!(text::term_matches("an", "banana-an"));
    assert!(text::term_matches("ban", "banana"));
    assert!(text::term_matches("c++", "i like c++ a lot"));
    assert!(text::term_matches("東", "東京"));
    assert!(!text::term_matches("東京", "京東"));
    assert!(!text::term_matches("of", "proof"));
    assert!(text::term_matches("of", "proof of work"));
    assert!(text::term_matches("an", "an東京"), "a dense scalar ends a word");
}

#[test]
fn query_terms_and_columns() {
    assert_eq!(text::query_terms("  Café   ＡＢ "), vec!["cafe".to_owned(), "ab".to_owned()]);
    assert!(text::query_terms("\u{3000} ").is_empty());
    let cols = vec!["new".to_owned(), "york".to_owned()];
    assert!(text::matches_all(&text::query_terms("new york"), &cols), "terms may sit in different columns");
    assert!(!text::matches_all(&text::query_terms("wyo"), &cols), "a term never spans two columns");
    assert!(!text::matches_all(&text::query_terms("new jersey"), &cols));
}

#[test]
fn fnv_and_mix_reference_values() {
    assert_eq!(simhash::fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(simhash::fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(simhash::fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    // The finalizer of the state after one increment is the first output
    // of the reference SplitMix64 with seed 0.
    assert_eq!(simhash::mix(0x9e37_79b9_7f4a_7c15), SplitMix64::new(0).next_u64());
    assert_eq!(simhash::mix(0x9e37_79b9_7f4a_7c15), 0xe220_a839_7b1d_cdaf);
    assert_eq!(simhash::feature_hash(WORD_SHORT, "an"), 0xcca5_5df0_e461_8f03);
    assert_eq!(simhash::feature_hash(DENSE_ONE, "東"), 0xc764_c647_864c_d35c);
}

fn feats(t: &str) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    simhash::features(t, &mut |c, f| out.push((c, f.to_owned())));
    out
}

#[test]
fn features_by_hand() {
    let f = |c: u8, s: &str| (c, s.to_owned());
    assert_eq!(feats("東京都"), vec![
        f(DENSE_ONE, "東"),
        f(DENSE_TWO, "東京"),
        f(DENSE_ONE, "京"),
        f(DENSE_TWO, "京都"),
        f(DENSE_ONE, "都"),
    ]);
    assert_eq!(feats("abcd ab"), vec![f(WORD_TRI, "abc"), f(WORD_TRI, "bcd"), f(WORD_SHORT, "ab")]);
    assert_eq!(feats("x東y"), vec![f(WORD_SHORT, "x"), f(DENSE_ONE, "東"), f(WORD_SHORT, "y")]);
    assert!(feats("--- ...").is_empty());
}

#[test]
fn fingerprint_golden_from_python() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let cases: &[(&[&str], Option<u64>)] = &[
        (&["the quick brown fox"], Some(0x4975_9988_3913_8464)),
        (&["東京都 渋谷区"], Some(0x7182_c151_4448_0251)),
        (&["weather report for the 0800 slot", "データ番号を確認した"], Some(0xcd04_14e5_7202_7772)),
        (&["a", "b"], Some(0x884a_82a0_8424_0322)),
        (&["ab"], Some(0x9f80_cace_0202_b8c9)),
        (&["--- ..."], None),
        (&[], None),
    ];
    for (texts, want) in cases {
        assert_eq!(simhash::fingerprint(&s(texts)), *want, "{texts:?}");
    }
    // One feature: the fingerprint is that feature's hash.
    assert_eq!(simhash::fingerprint(&s(&["ab"])), Some(simhash::feature_hash(WORD_SHORT, "ab")));
    // Two features: ties give 0, so only bits set in both survive.
    let both = simhash::feature_hash(WORD_SHORT, "a") & simhash::feature_hash(WORD_SHORT, "b");
    assert_eq!(simhash::fingerprint(&s(&["a", "b"])), Some(both));
}

#[test]
fn fingerprint_moves_little_for_a_small_edit() {
    let a = simhash::fingerprint(&[text::normalize("Please water the garden plants every morning before work today")]);
    let b = simhash::fingerprint(&[text::normalize("Please water the garden plants every morning before work now")]);
    let (a, b) = (a.expect("a"), b.expect("b"));
    assert!(simhash::distance(a, b) < 16, "distance {}", simhash::distance(a, b));
    assert_eq!(simhash::distance(a, a), 0);
}

#[test]
fn more_normalize_vectors() {
    let cases: &[(&str, &str)] = &[
        ("\u{1E9C}\u{1E9D}", "ss"),
        ("\u{1E9E}", "ss"),
        ("カ\u{0301}\u{3099}", "ガ"),
        ("カ\u{FF9E}", "カ\u{309B}"),
        ("ｶ\u{3099}", "ガ"),
        ("ﾟ", "\u{309C}"),
        ("Ǆ", "dz"),
        ("---", "---"),
    ];
    for (input, want) in cases {
        assert_eq!(text::normalize(input), *want, "normalize({input:?})");
    }
    assert_eq!(text::query_terms("---"), vec!["---".to_owned()], "punctuation-only terms are substrings");
    let t = text::query_terms("ab\u{301}");
    assert_eq!((t[0].as_str(), text::term_kind(&t[0])), ("ab", TermKind::Word), "length counts scalars after normalization");
    for (c, want) in [
        ('\u{30FB}', Class::Dense),
        ('\u{3400}', Class::Dense),
        ('\u{4DBF}', Class::Dense),
        ('\u{4DC0}', Class::Word),
        ('\u{9FFF}', Class::Dense),
        ('\u{323AF}', Class::Dense),
        ('\u{323B0}', Class::Word),
        ('\u{3040}', Class::Dense),
        ('\u{303F}', Class::Separator),
        ('\u{FF66}', Class::Word),
    ] {
        assert_eq!(text::class(c), want, "{c:?}");
    }
}

/// The whole Latin table, serialized as `XXXX ascii\n` lines in table
/// order, hashes to the digest an independent Python program got from the
/// generation rule in the module docs.
#[test]
fn latin_table_digest() {
    let mut ser = String::new();
    for (c, ascii) in text::LATIN {
        ser.push_str(&format!("{:04X} {ascii}\n", c as u32));
    }
    let d = cretula::hash::sha256::sha256(ser.as_bytes());
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "2c66fb73e9594387e7f15541b940b0c7ff57ad7f25164e3a2630acd99212e0b4");
}

#[test]
fn simhash_feature_edges() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    assert_eq!(feats("abc"), vec![(WORD_SHORT, "abc".to_owned())], "exactly three scalars: whole word");
    assert_eq!(
        feats("xabcx"),
        vec![(WORD_TRI, "xab".to_owned()), (WORD_TRI, "abc".to_owned()), (WORD_TRI, "bcx".to_owned())]
    );
    let (ab, cd) = (simhash::feature_hash(WORD_SHORT, "ab"), simhash::feature_hash(WORD_SHORT, "cd"));
    assert_eq!(simhash::fingerprint(&s(&["ab", "ab", "cd"])), Some(ab), "every occurrence votes");
    assert_eq!(simhash::fingerprint(&s(&["ab", "cd"])), Some(ab & cd));
    let (e, k) = (simhash::feature_hash(DENSE_ONE, "東"), simhash::feature_hash(DENSE_ONE, "京"));
    assert_eq!(simhash::fingerprint(&s(&["東", "京"])), Some(e & k), "no dense pair across entries");
    assert_ne!(simhash::fingerprint(&s(&["東京"])), Some(e & k));
}

/// Raw record -> text columns (each list element alone, other types
/// dropped) -> normalization -> fingerprint, against a Python value
/// computed from the hand-normalized columns `abc cafe`, `東京`, `ガ`.
#[test]
fn fingerprint_of_a_record() {
    use cretula::ce::Value;
    use cretula::query::{FieldType, IndexSpec, fingerprint_record, text_columns};
    use cretula::record::{Field, Record};
    let list = Value::List(vec![
        Value::Str("ＡＢＣ Café".to_owned()),
        Value::Int(5),
        Value::Str("東京".to_owned()),
        Value::Str("ｶﾞ".to_owned()),
    ]);
    let r = Record {
        table: "t".to_owned(),
        id: "x".to_owned(),
        fields: vec![
            Field { name: "name".to_owned(), nonce: [1; 16], value: list },
            Field { name: "other".to_owned(), nonce: [2; 16], value: Value::Str("ignored".to_owned()) },
        ],
    };
    let spec = IndexSpec::new(&[("name", FieldType::Str), ("other", FieldType::Str)]).texts(&["name"]);
    assert_eq!(text_columns(&r, spec.dup_fields()), vec!["abc cafe".to_owned(), "東京".to_owned(), "ガ".to_owned()]);
    assert_eq!(fingerprint_record(&r, &spec), Some(0x53c3_87d4_8544_ced5));
    let explicit = spec.clone().near_dups(&["other"]);
    assert_eq!(fingerprint_record(&r, &explicit), simhash::fingerprint(&["ignored".to_owned()]));
}
