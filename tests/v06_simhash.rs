// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Near-duplicate (SimHash) oracle harness.
//!
//! The fingerprint is [`oracle::fingerprint`], implemented directly from the SimHash specification.
//! Normalization uses the independent oracle normalizer, not the engine `text` module.
//! `query::fingerprint_record` is the engine side of the 10_000-row compare.
//! [`oracle::SimEngine`] is the index seam; [`oracle::Corpus`] is the
//! expected side. This file does not call `simhash` or `text`.
//!
//! Additional harness invariants enforced on the index implementation:
//!
//! - `pin` is a pre-made fingerprint. When it is set, the row's column text is not hashed.
//! - An id range includes `lo` and excludes `hi`. Comparison is raw bytes.
//! - `limit` counts classes plus fingerprint pairs, not expanded id pairs.
//!   Over the limit is [`oracle::NearError::Incomplete`] with no rows. `count` is the full size.
//!   An index may stop early; its `count` need only be greater than `limit`.
//! - An index returns [`oracle::NearError::Param`] when `max_distance` is above 3.
//!   This oracle also answers 4, and returns `Param` above 4.
//!   An unknown table is [`oracle::NearError::UnknownTable`], not `Param`
//!   (`no table {name:?}`, the same text as `ErrorKind::UnknownTable`).

#![cfg(feature = "build")]
#![forbid(unsafe_code)]

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "v06/mod.rs"]
mod v06;

#[path = "v06/simhash_oracle.rs"]
mod oracle;

use std::collections::{BTreeMap, BTreeSet};

use cretula::ce::Value;
use cretula::query::{fingerprint_record, FieldType, IndexSpec};
use cretula::record::{Field, Record};
use oracle::{
    distance, feature_hash, features, fingerprint, fnv1a64, mix, segment, shares_segment, Corpus, DupRow, IdRange,
    NearDups, NearError, NearReq, Sight, SimEngine, DENSE_ONE, DENSE_TWO, INDEX_MAX_DISTANCE, SIMHASH_VERSION,
    WORD_SHORT, WORD_TRI,
};

const BASE: u64 = 0x1111_2222_3333_4444;
const SKEW: u64 = 0xAAAA_AAAA_AAAA_0001;
const GOLDEN: u64 = 0x53c3_87d4_8544_ced5;
// id4 sits on the exclusive upper bound and is one bit off BASE.
// HIDDEN_ONLY has no live row. TWIN is one live row plus a masked twin.
// SEG3_A/B share only segment 3 at distance 3. Bit 45 makes a `part * 15` shift miss that segment.
const ID4_FP: u64 = BASE ^ (1u64 << 8);
const HIDDEN_ONLY: u64 = BASE ^ (1u64 << 40);
const TWIN: u64 = 0x0101_0000_0000_0000;
const SEG3_A: u64 = 0xABCD_0000_0000_0000;
const SEG3_B: u64 = SEG3_A ^ 1u64 ^ (1u64 << 16) ^ (1u64 << 45);
const RANDOM_SEED: u64 = 0x5630_360A_51A5_0010;
const CJK: [char; 7] = ['漢', '字', '東', '京', '資', '料', '語'];

fn owned(cols: &[&str]) -> Vec<String> {
    cols.iter().map(|s| (*s).to_owned()).collect()
}

fn fld(name: &str, value: Value) -> Field {
    Field { name: name.to_owned(), nonce: [0; 16], value }
}

fn specs() -> (IndexSpec, IndexSpec) {
    let all = IndexSpec::new(&[
        ("title", FieldType::Str),
        ("body", FieldType::Str),
        ("tags", FieldType::Str),
        ("n", FieldType::Int),
    ])
    .texts(&["title", "body", "tags"]);
    let title = all.clone().near_dups(&["title"]);
    (all, title)
}

fn columns(record: &Record, spec: &IndexSpec) -> Vec<String> {
    let mut out = Vec::new();
    for name in spec.dup_fields() {
        match record.field(name) {
            Some(Value::Str(s)) => out.push(v06::normalize(s)),
            Some(Value::List(items)) => {
                for item in items {
                    if let Value::Str(s) = item {
                        out.push(v06::normalize(s));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn both(record: &Record, spec: &IndexSpec) -> (Option<u64>, Option<u64>) {
    let engine = fingerprint_record(record, spec);
    let mine = fingerprint(&columns(record, spec));
    (engine, mine)
}

/// Count occurrences, then vote. A different loop from [`fingerprint`].
fn tally(cols: &[String]) -> Option<u64> {
    let mut counts: BTreeMap<(u8, String), i64> = BTreeMap::new();
    for col in cols {
        for (class, feat) in features(col) {
            *counts.entry((class, feat)).or_default() += 1;
        }
    }
    if counts.is_empty() {
        return None;
    }
    let mut acc = [0i64; 64];
    for ((class, feat), n) in &counts {
        let h = feature_hash(*class, feat);
        for (bit, slot) in acc.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *slot += *n;
            } else {
                *slot -= *n;
            }
        }
    }
    let mut fp = 0u64;
    for (bit, slot) in acc.iter().enumerate() {
        if *slot > 0 {
            fp |= 1u64 << bit;
        }
    }
    Some(fp)
}

fn ask(engine: &mut dyn SimEngine, table: &str, range: &IdRange, max_distance: u32, limit: u64) -> Result<NearDups, NearError> {
    engine.near_dups(&NearReq { table, range, max_distance, limit })
}

fn pin(id: &str, sight: Sight, fp: u64) -> DupRow {
    DupRow { id: id.to_owned(), sight, columns: Vec::new(), pin: Some(fp) }
}

fn text_row(id: &str, cols: &[&str]) -> DupRow {
    DupRow { id: id.to_owned(), sight: Sight::Live, columns: owned(cols), pin: None }
}

fn put(corpus: &mut Corpus, row: DupRow) {
    corpus.push("t", row).expect("unique id");
}

fn fixture() -> Corpus {
    let mut corpus = Corpus::new();
    corpus.add_table("t").expect("t");
    corpus.add_table("other").expect("other");
    put(&mut corpus, pin("id10", Sight::Live, BASE));
    put(&mut corpus, pin("id2", Sight::Live, BASE));
    put(&mut corpus, pin("id3", Sight::Live, BASE));
    put(&mut corpus, pin("zzz", Sight::Live, BASE));
    put(&mut corpus, pin("mask-1", Sight::Masked, BASE));
    put(&mut corpus, pin("held-1", Sight::PurgeHeld, BASE));
    put(&mut corpus, pin("id4", Sight::Live, ID4_FP));
    put(&mut corpus, pin("mask-only", Sight::Masked, HIDDEN_ONLY));
    put(&mut corpus, pin("held-only", Sight::PurgeHeld, HIDDEN_ONLY));
    put(&mut corpus, pin("twin", Sight::Live, TWIN));
    put(&mut corpus, pin("twin-mask", Sight::Masked, TWIN));
    put(&mut corpus, pin("s3a", Sight::Live, SEG3_A));
    put(&mut corpus, pin("s3b", Sight::Live, SEG3_B));
    put(&mut corpus, pin("d1", Sight::Live, BASE ^ (1u64 << 5)));
    put(&mut corpus, pin("d1b", Sight::Live, BASE ^ (1u64 << 16)));
    put(&mut corpus, pin("d2", Sight::Live, BASE ^ (0b11u64 << 20)));
    put(&mut corpus, pin("d3", Sight::Live, BASE ^ 0x7));
    put(&mut corpus, pin("d4s", Sight::Live, BASE ^ 0xf));
    put(&mut corpus, pin("d4x", Sight::Live, BASE ^ 0x0001_0001_0001_0001));
    for i in 0..40 {
        put(&mut corpus, pin(&format!("s{i:02}"), Sight::Live, SKEW));
    }
    for i in 1..=16u64 {
        let fp = 0x00AB | (i << 16) | (i << 32) | (i << 48);
        put(&mut corpus, pin(&format!("c{i:02}"), Sight::Live, fp));
    }
    put(&mut corpus, text_row("ta", &["abc"]));
    put(&mut corpus, text_row("tb", &["abc"]));
    put(&mut corpus, text_row("tc", &["abcd"]));
    put(&mut corpus, text_row("td", &["ab", "cd"]));
    put(&mut corpus, text_row("te", &["東京"]));
    put(&mut corpus, text_row("tf", &["東", "京"]));
    put(&mut corpus, text_row("empty", &[]));
    put(&mut corpus, text_row("punct", &["---"]));
    corpus.push("other", pin("nope", Sight::Live, BASE)).expect("other");
    corpus
}

fn ordered(a: u64, b: u64) -> (u64, u64) {
    if a < b { (a, b) } else { (b, a) }
}

#[test]
fn constants_and_one_feature_votes() {
    assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    assert_eq!(mix(0x9e37_79b9_7f4a_7c15), 0xe220_a839_7b1d_cdaf);
    assert_eq!(SIMHASH_VERSION, 1);
    assert_eq!(INDEX_MAX_DISTANCE, 3);

    let abc = feature_hash(WORD_SHORT, "abc");
    assert_eq!(fingerprint(&owned(&["abc"])), Some(abc));
    assert_eq!(tally(&owned(&["abc"])), Some(abc));
    let ab = feature_hash(WORD_SHORT, "ab");
    let cd = feature_hash(WORD_SHORT, "cd");
    assert_eq!(fingerprint(&owned(&["ab", "cd"])), Some(ab & cd));
    assert_eq!(fingerprint(&owned(&["ab", "ab", "cd"])), Some(ab));
    assert_eq!(fingerprint(&owned(&["cd", "ab", "ab"])), Some(ab));
    assert_eq!(tally(&owned(&["ab", "ab", "cd"])), Some(ab));
    assert_eq!(fingerprint(&owned(&[""])), None);
    assert_eq!(fingerprint(&owned(&["---"])), None);
    assert_eq!(fingerprint(&[]), None);
    assert_eq!(distance(abc, abc), 0);
    assert_eq!(distance(ab, cd), distance(cd, ab));
}

#[test]
fn feature_widths_do_not_cross_a_column() {
    assert_eq!(features("abc"), vec![(WORD_SHORT, "abc".to_owned())]);
    assert_eq!(features("abcd"), vec![(WORD_TRI, "abc".to_owned()), (WORD_TRI, "bcd".to_owned())]);
    assert_eq!(
        features("東京"),
        vec![(DENSE_ONE, "東".to_owned()), (DENSE_TWO, "東京".to_owned()), (DENSE_ONE, "京".to_owned())]
    );
    assert_eq!(features("・"), vec![(DENSE_ONE, "・".to_owned())]);
    assert_eq!(features("\u{4DBF}"), vec![(DENSE_ONE, "\u{4DBF}".to_owned())]);
    assert_eq!(features("\u{4DC0}"), vec![(WORD_SHORT, "\u{4DC0}".to_owned())]);
    assert_eq!(features("\u{323AF}"), vec![(DENSE_ONE, "\u{323AF}".to_owned())]);
    assert_eq!(features("\u{323B0}"), vec![(WORD_SHORT, "\u{323B0}".to_owned())]);
    assert_eq!(features("\u{FF66}"), vec![(WORD_SHORT, "\u{FF66}".to_owned())]);
    assert!(features(" ").is_empty());
    assert!(features("\u{3000}").is_empty());
    let split = features("\u{4DBF}\u{4DC0}");
    assert_eq!(split.len(), 2);
    assert_eq!(split[0].0, DENSE_ONE);
    assert_eq!(split[1].0, WORD_SHORT);

    let joined = fingerprint(&owned(&["東京"]));
    let apart = fingerprint(&owned(&["東", "京"]));
    assert_ne!(joined, apart);
    let e = feature_hash(DENSE_ONE, "東");
    let k = feature_hash(DENSE_ONE, "京");
    assert_eq!(apart, Some(e & k));
    assert_ne!(fingerprint(&owned(&["ab", "cd"])), fingerprint(&owned(&["abcd"])));
    // A separator adds no feature, so two short words match two columns.
    assert_eq!(fingerprint(&owned(&["ab cd"])), fingerprint(&owned(&["ab", "cd"])));
    assert_ne!(fingerprint(&owned(&["ab cd"])), fingerprint(&owned(&["abcd"])));
}

#[test]
fn golden_record_matches_the_engine() {
    let list = Value::List(vec![
        Value::Str("ＡＢＣ Café".to_owned()),
        Value::Int(5),
        Value::Str("東京".to_owned()),
        Value::Str("ｶﾞ".to_owned()),
    ]);
    let record = Record {
        table: "t".to_owned(),
        id: "x".to_owned(),
        fields: vec![
            fld("name", list),
            fld("other", Value::Str("ignored".to_owned())),
        ],
    };
    let spec = IndexSpec::new(&[("name", FieldType::Str), ("other", FieldType::Str)]).texts(&["name"]);
    assert_eq!(columns(&record, &spec), vec!["abc cafe".to_owned(), "東京".to_owned(), "ガ".to_owned()]);
    let (engine, mine) = both(&record, &spec);
    assert_eq!(engine, Some(GOLDEN));
    assert_eq!(mine, Some(GOLDEN));
    assert_eq!(tally(&columns(&record, &spec)), Some(GOLDEN));

    let cafe = Record {
        table: "t".to_owned(),
        id: "c".to_owned(),
        fields: vec![fld("title", Value::Str("Café".to_owned()))],
    };
    let one = IndexSpec::new(&[("title", FieldType::Str)]).texts(&["title"]);
    let (engine, mine) = both(&cafe, &one);
    assert_eq!(engine, mine);
    assert_eq!(mine, fingerprint(&owned(&["cafe"])));
    assert_ne!(mine, fingerprint(&owned(&["Café"])));

    let (all, title_only) = specs();
    let mixed = Record {
        table: "t".to_owned(),
        id: "m".to_owned(),
        fields: vec![
            fld("title", Value::Str("abc".to_owned())),
            fld("body", Value::Str("zzzz longword".to_owned())),
            fld("tags", Value::Str("東京".to_owned())),
            fld("n", Value::Int(7)),
        ],
    };
    let (all_e, all_o) = both(&mixed, &all);
    let (title_e, title_o) = both(&mixed, &title_only);
    assert_eq!(all_e, all_o);
    assert_eq!(title_e, title_o);
    assert_ne!(all_o, title_o);
    assert_eq!(title_o, fingerprint(&owned(&["abc"])));
}

fn raw_text(i: u32, slot: u32) -> String {
    match i.wrapping_add(slot.wrapping_mul(5)) % 12 {
        0 => String::new(),
        1 => "---".to_owned(),
        2 => "an".to_owned(),
        3 => "abc".to_owned(),
        4 => format!("w{i}abcd token"),
        5 => "東京資料庫".to_owned(),
        6 => "カバナ".to_owned(),
        7 => "Café ＡＢＣ".to_owned(),
        8 => "hello 世界".to_owned(),
        9 => "ｶﾞス".to_owned(),
        10 => "alpha alpha beta".to_owned(),
        _ => format!("mix {i} 漢字 end"),
    }
}

fn row_of<'a>(i: u32, all: &'a IndexSpec, title: &'a IndexSpec) -> (Record, &'a IndexSpec) {
    let tags = if i.is_multiple_of(5) {
        Value::List(vec![Value::Str(raw_text(i, 2)), Value::Int(i64::from(i)), Value::Str(raw_text(i, 3))])
    } else if i % 5 == 1 {
        Value::Null
    } else {
        Value::Str(raw_text(i, 2))
    };
    let spec = if i.is_multiple_of(17) { title } else { all };
    let record = Record {
        table: "alpha".to_owned(),
        id: format!("r{i:05}"),
        fields: vec![
            fld("title", Value::Str(raw_text(i, 0))),
            fld("body", Value::Str(raw_text(i, 1))),
            fld("tags", tags),
            fld("n", Value::Int(i64::from(i))),
        ],
    };
    (record, spec)
}

fn hex(v: Option<u64>) -> String {
    match v {
        Some(n) => format!("{n:016x}"),
        None => "none".to_owned(),
    }
}

struct Compare {
    equal: u32,
    none: u32,
    tally_miss: u32,
    first: String,
}

impl Compare {
    fn new() -> Self {
        Self { equal: 0, none: 0, tally_miss: 0, first: String::new() }
    }

    fn push(&mut self, record: &Record, spec: &IndexSpec) {
        let cols = columns(record, spec);
        let engine = fingerprint_record(record, spec);
        let mine = fingerprint(&cols);
        if tally(&cols) != mine {
            self.tally_miss += 1;
            if self.first.is_empty() {
                self.first = format!("tally {}", record.id);
            }
        }
        if engine == mine {
            self.equal += 1;
            if engine.is_none() {
                self.none += 1;
            }
        } else if self.first.is_empty() {
            let preview: String = cols.join("|").chars().take(120).collect();
            self.first = format!("id={} engine={} oracle={} cols={preview}", record.id, hex(engine), hex(mine));
        }
    }
}

struct Mix64(u64);

impl Mix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(u64::from(u32::try_from(n).expect("len")))).expect("index")
    }
}

fn norm_fp(text: &str) -> Option<u64> {
    fingerprint(&[v06::normalize(text)])
}

fn ham(a: Option<u64>, b: Option<u64>) -> u32 {
    match (a, b) {
        (Some(x), Some(y)) => distance(x, y),
        _ => u32::MAX,
    }
}

fn closer(d: u32, best: u32) -> bool {
    fn rank(n: u32) -> u32 {
        if (1..=3).contains(&n) {
            n
        } else if n == 0 {
            10
        } else {
            20 + n.min(40)
        }
    }
    rank(d) < rank(best)
}

fn replace_one(rng: &mut Mix64, text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let mut slots = Vec::new();
    for (i, c) in chars.iter().enumerate() {
        if *c != ' ' {
            slots.push(i);
        }
    }
    let at = slots[rng.index(slots.len())];
    let old = chars[at];
    chars[at] = if old.is_ascii_lowercase() {
        let mut n = b'a' + u8::try_from(rng.below(26)).expect("latin");
        if char::from(n) == old {
            n = b'a' + (n - b'a' + 1) % 26;
        }
        char::from(n)
    } else {
        let mut n = CJK[rng.index(CJK.len())];
        if n == old {
            let i = CJK.iter().position(|c| *c == old).unwrap_or(0);
            n = CJK[(i + 1) % CJK.len()];
        }
        n
    };
    chars.into_iter().collect()
}

fn close_rewrite(rng: &mut Mix64, orig: &str) -> String {
    let base = norm_fp(orig);
    let mut best = replace_one(rng, orig);
    let mut best_d = ham(base, norm_fp(&best));
    for _ in 1..32 {
        if (1..=3).contains(&best_d) {
            break;
        }
        let cand = replace_one(rng, orig);
        let d = ham(base, norm_fp(&cand));
        if closer(d, best_d) {
            best = cand;
            best_d = d;
        }
    }
    best
}

fn latin_word(rng: &mut Mix64) -> String {
    let len = 4 + rng.index(4);
    (0..len).map(|_| char::from(b'a' + u8::try_from(rng.below(26)).expect("latin"))).collect()
}

fn cjk_text(rng: &mut Mix64) -> String {
    let len = 4 + rng.index(5);
    (0..len).map(|_| CJK[rng.index(CJK.len())]).collect()
}

fn repeat_word(word: &str, n: usize) -> String {
    let mut out = String::new();
    for i in 0..n {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

fn random_pair(rng: &mut Mix64, i: u32) -> (String, String) {
    if i.is_multiple_of(7) {
        let orig = cjk_text(rng);
        (orig.clone(), close_rewrite(rng, &orig))
    } else {
        let word = latin_word(rng);
        let orig = repeat_word(&word, 3);
        let rewrite = if i.is_multiple_of(2) { repeat_word(&word, 4) } else { close_rewrite(rng, &orig) };
        (orig, rewrite)
    }
}

fn one_record(id: &str, text: &str) -> Record {
    Record {
        table: "rand".to_owned(),
        id: id.to_owned(),
        fields: vec![fld("title", Value::Str(text.to_owned()))],
    }
}

fn expect_rewrites(corpus: &mut Corpus, pairs: &[(String, String, u64, u64, u32)]) -> (u32, String) {
    let ans = ask(corpus, "rand", &IdRange::all(), INDEX_MAX_DISTANCE, u64::MAX).expect("near");
    let mut class_of: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for class in &ans.classes {
        class_of.insert(class.fingerprint, class.ids.iter().cloned().collect());
    }
    let near: BTreeSet<(u64, u64)> = ans.near.iter().map(|p| (p.a, p.b)).collect();
    let mut dist0 = 0u32;
    let mut dist_near = 0u32;
    let mut missed = String::new();
    for (id_a, id_b, fa, fb, d) in pairs {
        if *d == 0 {
            dist0 += 1;
            let ok = class_of.get(fa).is_some_and(|ids| ids.contains(id_a) && ids.contains(id_b));
            if !ok && missed.is_empty() {
                missed = format!("class {id_a} {id_b} fp={fa:016x}");
            }
        } else if *d <= INDEX_MAX_DISTANCE {
            dist_near += 1;
            if !near.contains(&ordered(*fa, *fb)) && missed.is_empty() {
                missed = format!("near {id_a} {id_b} d={d} {fa:016x} {fb:016x}");
            }
        }
    }
    println!(
        "rewrite_near classes={} near={} dist0={dist0} dist_1_to_3={dist_near}",
        ans.classes.len(),
        ans.near.len()
    );
    (dist0, missed)
}

#[test]
fn template_rows_match_engine() {
    let (all, title) = specs();
    let mut seen = Compare::new();
    for i in 0..12u32 {
        let (record, spec) = row_of(i, &all, &title);
        seen.push(&record, spec);
    }
    let mismatch = 12 - seen.equal;
    println!(
        "fingerprint_compare rows=12 equal={} mismatch={mismatch} none={} tally_miss={} generator=v06-sim-1",
        seen.equal, seen.none, seen.tally_miss
    );
    assert!(seen.first.is_empty(), "{}", seen.first);
    assert_eq!(seen.equal, 12);
}

#[test]
fn random_rewrites_match_engine() {
    let spec = IndexSpec::new(&[("title", FieldType::Str)]).texts(&["title"]);
    let mut seen = Compare::new();
    let mut corpus = Corpus::new();
    corpus.add_table("rand").expect("rand");
    let mut rng = Mix64(RANDOM_SEED);
    let mut pairs = Vec::with_capacity(10_000);
    for i in 0..10_000u32 {
        let (orig, rewrite) = random_pair(&mut rng, i);
        let left = one_record(&format!("r{i:05}"), &orig);
        let right = one_record(&format!("w{i:05}"), &rewrite);
        seen.push(&left, &spec);
        seen.push(&right, &spec);
        let cols_l = columns(&left, &spec);
        let cols_r = columns(&right, &spec);
        corpus
            .push("rand", DupRow { id: left.id.clone(), sight: Sight::Live, columns: cols_l.clone(), pin: None })
            .expect("row");
        corpus
            .push("rand", DupRow { id: right.id.clone(), sight: Sight::Live, columns: cols_r.clone(), pin: None })
            .expect("row");
        if let (Some(fa), Some(fb)) = (fingerprint(&cols_l), fingerprint(&cols_r)) {
            pairs.push((left.id, right.id, fa, fb, distance(fa, fb)));
        } else if seen.first.is_empty() {
            seen.first = format!("none r{i:05}");
        }
    }
    let mismatch = 20_000 - seen.equal;
    println!(
        "fingerprint_compare random=10000 rewrites=10000 equal={} mismatch={mismatch} none={} tally_miss={} generator=v06-sim-rand seed={RANDOM_SEED:016x}",
        seen.equal, seen.none, seen.tally_miss
    );
    assert!(seen.first.is_empty(), "{}", seen.first);
    assert_eq!(seen.equal, 20_000);
    assert_eq!(pairs.len(), 10_000);
    let (dist0, missed) = expect_rewrites(&mut corpus, &pairs);
    assert!(missed.is_empty(), "{missed}");
    assert!(dist0 > 1_000, "{dist0}");
}

#[test]
fn near_answers_are_monotone_symmetric_and_hide_held_rows() {
    let mut corpus = fixture();
    assert_eq!(corpus.self_check(), Ok(()));
    let range = IdRange::all();
    let mut lens = [0usize; 5];
    for d in 0..5 {
        let ans = ask(&mut corpus, "t", &range, d, u64::MAX).expect("distance");
        lens[d as usize] = ans.near.len();
        if d == 0 {
            assert!(ans.near.is_empty());
            assert!(!ans.classes.is_empty());
        }
    }
    println!(
        "near_self_check near0={} near1={} near2={} near3={} near4={}",
        lens[0], lens[1], lens[2], lens[3], lens[4]
    );
    for d in 0..4 {
        assert!(lens[d] < lens[d + 1], "distance {d} did not add a pair");
    }
    let ans = ask(&mut corpus, "t", &range, 4, u64::MAX).expect("4");
    let class = ans.classes.iter().find(|c| c.fingerprint == BASE).expect("base class");
    assert_eq!(class.ids, vec!["id10".to_owned(), "id2".to_owned(), "id3".to_owned(), "zzz".to_owned()]);
    assert!(!class.ids.iter().any(|id| id == "mask-1" || id == "held-1"));
    let abc = fingerprint(&owned(&["abc"])).expect("abc");
    let words = ans.classes.iter().find(|c| c.fingerprint == abc).expect("abc class");
    assert_eq!(words.ids, vec!["ta".to_owned(), "tb".to_owned()]);

    let d4s = BASE ^ 0xf;
    let d4x = BASE ^ 0x0001_0001_0001_0001;
    assert_eq!(distance(BASE, d4s), 4);
    assert_eq!(distance(BASE, d4x), 4);
    assert!(shares_segment(BASE, d4s));
    assert!(!shares_segment(BASE, d4x));
    assert!(ans.near.iter().any(|p| (p.a, p.b) == ordered(BASE, d4s)));
    assert!(ans.near.iter().any(|p| (p.a, p.b) == ordered(BASE, d4x)));
    let ans3 = ask(&mut corpus, "t", &range, 3, u64::MAX).expect("3");
    assert!(ans3.near.iter().all(|p| p.distance <= 3));
    assert!(!ans3.near.iter().any(|p| (p.a, p.b) == ordered(BASE, d4s)));
    assert!(!ans3.near.iter().any(|p| (p.a, p.b) == ordered(BASE, d4x)));

    let sizes = corpus.bucket_sizes("t", 0).expect("buckets");
    let fullest = sizes.values().copied().max().expect("bucket");
    let collide = sizes.get(&0x00AB).copied().unwrap_or(0);
    println!("near_buckets fullest_segment0={fullest} collide_00ab={collide}");
    assert!(fullest >= 40, "{fullest}");
    assert!(collide >= 16, "{collide}");
    let c1 = 0x00AB | (1u64 << 16) | (1u64 << 32) | (1u64 << 48);
    let c8 = 0x00AB | (8u64 << 16) | (8u64 << 32) | (8u64 << 48);
    assert!(shares_segment(c1, c8));
    assert!(distance(c1, c8) > oracle::ORACLE_MAX_DISTANCE);
    assert!(!ans.near.iter().any(|p| (p.a, p.b) == ordered(c1, c8)));

    let other = ask(&mut corpus, "other", &range, 3, u64::MAX).expect("other");
    assert!(other.classes.is_empty() && other.near.is_empty());
}

#[test]
fn hidden_fingerprint_and_segment3_pair_stay_exact() {
    let mut corpus = fixture();
    assert_eq!(distance(SEG3_A, SEG3_B), 3);
    assert_eq!(segment(SEG3_A, 3), segment(SEG3_B, 3));
    assert_ne!(segment(SEG3_A, 0), segment(SEG3_B, 0));
    assert_ne!(segment(SEG3_A, 1), segment(SEG3_B, 1));
    assert_ne!(segment(SEG3_A, 2), segment(SEG3_B, 2));
    assert!(shares_segment(SEG3_A, SEG3_B));

    let ans = ask(&mut corpus, "t", &IdRange::all(), 3, u64::MAX).expect("near");
    assert!(ans.near.iter().any(|p| (p.a, p.b) == ordered(SEG3_A, SEG3_B) && p.distance == 3));
    assert!(ans.classes.iter().all(|c| c.fingerprint != HIDDEN_ONLY));
    assert!(ans.near.iter().all(|p| p.a != HIDDEN_ONLY && p.b != HIDDEN_ONLY));
    assert!(ans.classes.iter().all(|c| c.fingerprint != TWIN));
    assert!(ans.classes.iter().all(|c| {
        !c.ids.iter().any(|id| id == "mask-only" || id == "held-only" || id == "twin-mask")
    }));

    let seg2 = corpus.bucket_sizes("t", 2).expect("seg2");
    assert_eq!(seg2.get(&segment(HIDDEN_ONLY, 2)).copied().unwrap_or(0), 0);
    let seg3 = corpus.bucket_sizes("t", 3).expect("seg3");
    assert_eq!(seg3.get(&segment(TWIN, 3)).copied().unwrap_or(0), 1);
    assert_eq!(seg3.get(&segment(SEG3_A, 3)).copied().unwrap_or(0), 2);
}

#[test]
fn range_and_limit_are_exact() {
    let mut corpus = fixture();
    let range = IdRange { lo: Some("id2".to_owned()), hi: Some("id4".to_owned()) };
    let ans = ask(&mut corpus, "t", &range, 4, u64::MAX).expect("range");
    assert_eq!(ans.classes.len(), 1);
    assert_eq!(ans.classes[0].fingerprint, BASE);
    assert_eq!(ans.classes[0].ids, vec!["id2".to_owned(), "id3".to_owned()]);
    assert!(ans.classes.iter().all(|c| !c.ids.iter().any(|id| id == "id4")));
    assert!(ans.near.is_empty());

    let all = IdRange::all();
    let full = ask(&mut corpus, "t", &all, 4, u64::MAX).expect("full");
    assert!(full.near.iter().any(|p| (p.a, p.b) == ordered(BASE, ID4_FP) && p.distance == 1));
    let n = full.len();
    assert!(n > 1, "{n}");
    let err = ask(&mut corpus, "t", &all, 4, n - 1).expect_err("over");
    assert_eq!(err, NearError::Incomplete { count: n, limit: n - 1 });
    let same = ask(&mut corpus, "t", &all, 4, n).expect("at limit");
    assert_eq!(same, full);
    let missing = ask(&mut corpus, "missing", &all, 3, 10).expect_err("table");
    assert_eq!(missing, NearError::UnknownTable("missing".to_owned()));
    let buckets = corpus.bucket_sizes("missing", 0).expect_err("buckets");
    assert_eq!(buckets, NearError::UnknownTable("missing".to_owned()));
    let far = ask(&mut corpus, "t", &all, 5, 10).expect_err("distance");
    assert!(matches!(far, NearError::Param(_)));
}
