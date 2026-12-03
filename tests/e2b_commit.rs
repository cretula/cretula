// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! commit, attribution, and database root objects, state commitments,
//! replay times, named references, the object walker over a commit graph,
//! and the publish checks.

#![cfg(feature = "build")]

#[cfg(feature = "store")]
mod headers;

use cretula::Hash;
use cretula::commit::{self, AttribEntry, Attribution, Commit, DbRoot, GitSource, RefKind, State};
use cretula::hash::sha256::sha256;
use cretula::hashing;
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::varint;

fn h(seed: u8) -> Hash {
    Hash([seed; 32])
}

fn hex(b: &[u8]) -> String {
    Hash(sha256(b)).to_hex()
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> Hash {
    let mut pre = domain.to_vec();
    pre.extend_from_slice(bytes);
    Hash(sha256(&pre))
}

fn minimal() -> Commit {
    Commit {
        parents: Vec::new(),
        db_root: h(3),
        level_roots: Vec::new(),
        time_ms: 1,
        session: h(6),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    }
}

fn sample() -> Commit {
    Commit {
        parents: vec![h(1), h(2)],
        db_root: h(3),
        level_roots: vec![(0, h(4)), (4, h(5))],
        time_ms: 1_795_000_000_123,
        session: h(6),
        attribution: Some(h(8)),
        proposal: Some(h(7)),
        impact: None,
        git: Some(GitSource {
            commit: vec![0xab; 20],
            parents: vec![vec![0x11; 20], vec![0x22; 20]],
        }),
    }
}

/// `sample` spelled out byte by byte, independent of the commit module.
fn sample_bytes() -> Vec<u8> {
    let mut b = vec![0x01, 0x02];
    b.extend_from_slice(&[1; 32]);
    b.extend_from_slice(&[2; 32]);
    b.extend_from_slice(&[3; 32]);
    b.push(0x02);
    b.push(0x00);
    b.extend_from_slice(&[4; 32]);
    b.push(0x04);
    b.extend_from_slice(&[5; 32]);
    varint::encode_u64(1_795_000_000_123, &mut b);
    b.extend_from_slice(&[6; 32]);
    b.push(0x01);
    b.extend_from_slice(&[8; 32]);
    b.push(0x01);
    b.extend_from_slice(&[7; 32]);
    b.push(0x00);
    b.extend_from_slice(&[0x01, 20]);
    b.extend_from_slice(&[0xab; 20]);
    b.push(0x02);
    b.extend_from_slice(&[0x11; 20]);
    b.extend_from_slice(&[0x22; 20]);
    b
}

fn entry(table: &str, id: &str, field: &str, session: Hash) -> AttribEntry {
    AttribEntry {
        table: table.into(),
        id: id.into(),
        field: field.into(),
        session,
    }
}

fn sample_attribution() -> Attribution {
    Attribution::new(vec![entry("alpha", "a1", "text", h(10)), entry("alpha", "a1", "", h(9))]).expect("attribution")
}

fn tree(n: u32, tag: u8) -> Hash {
    let entries: Vec<(Vec<u8>, Hash)> = (0..n)
        .map(|i| (format!("k{i:04}").into_bytes(), Hash(sha256(&[tag, i as u8]))))
        .collect();
    prolly::build(&entries).expect("build").root
}

#[test]
fn golden_vectors() {
    let min = minimal();
    let mut min_bytes = vec![0x01, 0x00];
    min_bytes.extend_from_slice(&[3; 32]);
    min_bytes.extend_from_slice(&[0x00, 0x01]);
    min_bytes.extend_from_slice(&[6; 32]);
    min_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(min.encode().expect("encode"), min_bytes);
    assert_eq!(min.hash().expect("hash"), domain_hash(b"cretula/v1/commit\0", &min_bytes));

    let s = sample();
    let bytes = s.encode().expect("encode");
    assert_eq!(bytes, sample_bytes());
    assert_eq!(s.hash().expect("hash"), domain_hash(b"cretula/v1/commit\0", &bytes));
    assert_eq!(commit::commit_hash(&bytes).expect("hash"), s.hash().expect("hash"));

    let mut state = vec![3u8; 32];
    state.push(2);
    state.push(0);
    state.extend_from_slice(&[4; 32]);
    state.push(4);
    state.extend_from_slice(&[5; 32]);
    assert_eq!(s.state().hash().expect("state"), domain_hash(b"cretula/v1/state\0", &state));

    let a = sample_attribution();
    let a_bytes = a.encode().expect("encode");
    let mut want = vec![0x01, 0x02, 5];
    want.extend_from_slice(b"alpha");
    want.extend_from_slice(&[2, b'a', b'1', 0]);
    want.extend_from_slice(&[9; 32]);
    want.push(5);
    want.extend_from_slice(b"alpha");
    want.extend_from_slice(&[2, b'a', b'1', 4]);
    want.extend_from_slice(b"text");
    want.extend_from_slice(&[10; 32]);
    assert_eq!(a_bytes, want);
    assert_eq!(a.hash().expect("hash"), domain_hash(b"cretula/v1/attrib\0", &a_bytes));

    let ta = tree(40, 1);
    let tb = tree(3, 2);
    let tables = [("b", tb), ("a", ta), ("empty", prolly::empty_root())];
    let db = DbRoot::new(&tables).expect("db");
    let db_bytes = db.encode().expect("encode");
    let mut want = vec![1, b'a'];
    want.extend_from_slice(&ta.0);
    want.extend_from_slice(&[1, b'b']);
    want.extend_from_slice(&tb.0);
    assert_eq!(db_bytes, want);
    assert_eq!(db.hash().expect("hash"), hashing::db_root(&tables).expect("db root"));
    assert_eq!(db.hash().expect("hash"), domain_hash(b"cretula/v1/db\0", &db_bytes));
    let empty_db = DbRoot::new(&[]).expect("empty");
    assert_eq!(empty_db.encode().expect("encode"), Vec::<u8>::new());

    let actual: Vec<(&str, String)> = vec![
        ("minimal commit hash", min.hash().expect("hash").to_hex()),
        ("sample commit bytes sha256", hex(&bytes)),
        ("sample commit bytes len", bytes.len().to_string()),
        ("sample commit hash", s.hash().expect("hash").to_hex()),
        ("sample state hash", s.state().hash().expect("state").to_hex()),
        ("sample attribution hash", a.hash().expect("hash").to_hex()),
        ("db root of a, b, empty", db.hash().expect("hash").to_hex()),
        ("db root of nothing", empty_db.hash().expect("hash").to_hex()),
    ];
    let expected: &[(&str, &str)] = &[
        ("minimal commit hash", "0fe61c6fa9de255ba4450c6fc4094848183763b467c0b46caf08013e38f97bd2"),
        ("sample commit bytes sha256", "a78f0cc7495819917341fbe6c40d6e88eef9d24897af9fc96091f1b0d40bd2a1"),
        ("sample commit bytes len", "333"),
        ("sample commit hash", "0d500d73c549e4180ff023683728f415cbe8d0f47cd398eb76dfd40cd4d7a397"),
        ("sample state hash", "6ea4a35c667bf731ff9d4ac6af44bd49227ba1c6ef53bd1573d1e9107912ccfb"),
        ("sample attribution hash", "a059a82946ecce1cfa6cd7cabbabc9230824ee9e183f9970bb981c0b4a7c863e"),
        ("db root of a, b, empty", "f995c0c291ea16f6e930871bbc053eefa57a8824a488485814b1f0377ec39a61"),
        ("db root of nothing", "f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7"),
    ];
    assert_eq!(actual.len(), expected.len());
    let mut bad = Vec::new();
    for ((name, got), (ename, want)) in actual.iter().zip(expected) {
        assert_eq!(name, ename);
        if got != want {
            bad.push(format!("        (\"{name}\", \"{got}\"),"));
        }
    }
    assert!(bad.is_empty(), "golden vectors differ; actual values:\n{}", bad.join("\n"));
}

fn random_hash(rng: &mut SplitMix64) -> Hash {
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    out[0] |= 1;
    Hash(out)
}

fn random_git(rng: &mut SplitMix64) -> GitSource {
    let len = if rng.next_u64() & 1 == 0 { 20 } else { 32 };
    let id = |rng: &mut SplitMix64| {
        let mut v: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        v[0] |= 1;
        v
    };
    GitSource {
        commit: id(rng),
        parents: (0..rng.next_below(4)).map(|_| id(rng)).collect(),
    }
}

fn random_commit(rng: &mut SplitMix64) -> Commit {
    let parents = (0..rng.next_below(4)).map(|_| random_hash(rng)).collect();
    let mut level_roots = Vec::new();
    let mut level = 0u64;
    for _ in 0..rng.next_below(4) {
        level += 1 + rng.next_below(40);
        level_roots.push((level as u8, random_hash(rng)));
    }
    let opt = |rng: &mut SplitMix64| (rng.next_u64() & 1 == 0).then(|| random_hash(rng));
    Commit {
        parents,
        db_root: random_hash(rng),
        level_roots,
        time_ms: ((rng.next_u64() >> (rng.next_below(63) + 1)) as i64).max(1),
        session: random_hash(rng),
        attribution: opt(rng),
        proposal: opt(rng),
        impact: opt(rng),
        git: (rng.next_u64() & 1 == 0).then(|| random_git(rng)),
    }
}

fn random_attribution(rng: &mut SplitMix64) -> Attribution {
    let n = 1 + rng.next_below(6);
    let mut entries = Vec::new();
    for i in 0..n {
        let field = if rng.next_u64() & 1 == 0 { String::new() } else { format!("f{}", rng.next_below(3)) };
        entries.push(entry(&format!("t{}", rng.next_below(2)), &format!("id{i}"), &field, random_hash(rng)));
    }
    Attribution::new(entries).expect("random attribution")
}

#[test]
fn round_trip_random_objects() {
    let mut rng = SplitMix64::new(0xE2B);
    for _ in 0..2000 {
        let c = random_commit(&mut rng);
        let bytes = c.encode().expect("encode");
        assert_eq!(Commit::decode(&bytes).expect("decode"), c);
        assert_eq!(commit::commit_hash(&bytes).expect("hash"), c.hash().expect("hash"));
        let mut kids = c.parents.clone();
        kids.push(c.db_root);
        kids.extend(c.level_roots.iter().map(|(_, h)| *h));
        kids.extend(c.attribution);
        assert_eq!(commit::commit_children(&bytes).expect("children"), kids);
        let a = random_attribution(&mut rng);
        let ab = a.encode().expect("encode");
        assert_eq!(Attribution::decode(&ab).expect("decode"), a);
        assert_eq!(commit::attribution_hash(&ab).expect("hash"), a.hash().expect("hash"));
    }
}

/// Any byte string the decoder accepts re-encodes to itself, so an object
/// has exactly one encoding.
fn assert_canonical_under_mutation(bytes: &[u8], decode_encode: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    for cut in 0..bytes.len() {
        if let Some(again) = decode_encode(&bytes[..cut]) {
            assert_eq!(again, &bytes[..cut], "truncation to {cut} decodes to another encoding");
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(decode_encode(&longer).is_none(), "trailing byte accepted");
    for i in 0..bytes.len() {
        for bit in 0..8 {
            let mut m = bytes.to_vec();
            m[i] ^= 1 << bit;
            if let Some(again) = decode_encode(&m) {
                assert_eq!(again, m, "flip at byte {i} bit {bit} decodes to another encoding");
            }
        }
    }
}

#[test]
fn objects_have_one_encoding() {
    let roundtrip = |b: &[u8]| Commit::decode(b).ok().map(|c| c.encode().expect("re-encode"));
    assert_canonical_under_mutation(&sample().encode().expect("encode"), &roundtrip);
    assert_canonical_under_mutation(&minimal().encode().expect("encode"), &roundtrip);
    let mut rng = SplitMix64::new(9);
    for _ in 0..20 {
        assert_canonical_under_mutation(&random_commit(&mut rng).encode().expect("encode"), &roundtrip);
    }
    for cut in 0..sample_bytes().len() {
        assert!(Commit::decode(&sample_bytes()[..cut]).is_err(), "truncation to {cut} accepted");
    }
    let attrib = |b: &[u8]| Attribution::decode(b).ok().map(|a| a.encode().expect("re-encode"));
    assert_canonical_under_mutation(&sample_attribution().encode().expect("encode"), &attrib);
    for _ in 0..20 {
        assert_canonical_under_mutation(&random_attribution(&mut rng).encode().expect("encode"), &attrib);
    }
}

#[test]
fn commit_rejections() {
    let enc = |c: &Commit| c.encode().map(|_| ()).map_err(|e| e.code());
    let cases: Vec<(&str, Change, &str)> = vec![
        ("time 0", case(|c| c.time_ms = 0), "Invalid"),
        ("negative time", case(|c| c.time_ms = -1), "Invalid"),
        ("repeated parent", case(|c| c.parents = vec![h(1), h(1)]), "Invalid"),
        ("zero parent", case(|c| c.parents = vec![Hash::ZERO]), "Invalid"),
        ("too many parents", case(|c| c.parents = (1..=65).map(|i| h(i as u8)).collect()), "Limit"),
        ("zero root", case(|c| c.db_root = Hash::ZERO), "Invalid"),
        ("zero session", case(|c| c.session = Hash::ZERO), "Invalid"),
        ("zero attribution", case(|c| c.attribution = Some(Hash::ZERO)), "Invalid"),
        ("zero proposal", case(|c| c.proposal = Some(Hash::ZERO)), "Invalid"),
        ("zero impact", case(|c| c.impact = Some(Hash::ZERO)), "Invalid"),
        ("levels descending", case(|c| c.level_roots = vec![(4, h(4)), (0, h(5))]), "Invalid"),
        ("level repeated", case(|c| c.level_roots = vec![(4, h(4)), (4, h(5))]), "Invalid"),
        ("zero level root", case(|c| c.level_roots = vec![(4, Hash::ZERO)]), "Invalid"),
        (
            "git id 21 bytes",
            case(|c| {
                if let Some(g) = &mut c.git {
                    g.commit = vec![1; 21];
                    g.parents.clear();
                }
            }),
            "Invalid",
        ),
        (
            "git id zero",
            case(|c| {
                if let Some(g) = &mut c.git {
                    g.commit = vec![0; 20];
                }
            }),
            "Invalid",
        ),
        (
            "git parent zero",
            case(|c| {
                if let Some(g) = &mut c.git {
                    g.parents[0] = vec![0; 20];
                }
            }),
            "Invalid",
        ),
        (
            "git parent of another length",
            case(|c| {
                if let Some(g) = &mut c.git {
                    g.parents[0] = vec![1; 32];
                }
            }),
            "Invalid",
        ),
        (
            "too many git parents",
            case(|c| {
                if let Some(g) = &mut c.git {
                    g.parents = vec![vec![1; 20]; commit::MAX_GIT_PARENTS + 1];
                }
            }),
            "Limit",
        ),
    ];
    for (label, change, want) in cases {
        let mut c = sample();
        change(&mut c);
        assert_eq!(enc(&c), Err(want), "{label}");
    }
    let mut c = sample();
    if let Some(g) = &mut c.git {
        g.parents = vec![vec![0x33; 20], vec![0x33; 20]];
    }
    assert!(enc(&c).is_ok(), "git parents may repeat");

    // Stored bytes that break a rule are corrupt.
    let dec = |b: &[u8]| Commit::decode(b).map(|_| ()).map_err(|e| e.code());
    let base = sample_bytes();
    let mut b = base.clone();
    b[0] = 0x02;
    assert_eq!(dec(&b), Err("Corrupt"), "unknown format");
    let mut b = base.clone();
    b.splice(1..2, [0x82, 0x00]);
    assert_eq!(dec(&b), Err("Corrupt"), "non-shortest parent count");
    let mut b = base.clone();
    b[34..66].copy_from_slice(&[1; 32]);
    assert_eq!(dec(&b), Err("Corrupt"), "repeated parent");
    let opt_at = 1 + 1 + 64 + 32 + 1 + 66 + varint_len(1_795_000_000_123) + 32;
    for (offset, label) in [(0, "attribution"), (33, "proposal"), (66, "impact")] {
        let mut b = base.clone();
        b[opt_at + offset] = 2;
        assert_eq!(dec(&b), Err("Corrupt"), "{label} flag 2");
    }
    let git_at = opt_at + 33 + 33 + 1;
    let mut b = base.clone();
    b[git_at + 1] = 21;
    assert_eq!(dec(&b), Err("Corrupt"), "git id length 21");
    let mut b = minimal().encode().expect("encode");
    let time_at = 1 + 1 + 32 + 1;
    b[time_at] = 0;
    assert_eq!(dec(&b), Err("Corrupt"), "time 0");
    let mut b = minimal().encode().expect("encode");
    b.splice(time_at..time_at + 1, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    assert_eq!(dec(&b), Err("Corrupt"), "time above i64::MAX");
}

type Change = Box<dyn Fn(&mut Commit)>;

fn case(f: impl Fn(&mut Commit) + 'static) -> Change {
    Box::new(f)
}

fn varint_len(v: u64) -> usize {
    let mut out = Vec::new();
    varint::encode_u64(v, &mut out);
    out.len()
}

#[test]
fn attribution_rules() {
    let s = h(1);
    let u = h(2);
    let v = h(3);
    let a = Attribution::new(vec![
        entry("t", "b", "", u),
        entry("t", "a", "x", v),
        entry("t", "b", "y", s),
    ])
    .expect("attribution");
    assert_eq!(a.records(), vec![("t", "a"), ("t", "b")]);
    assert_eq!(a.sessions(), vec![s, u, v]);
    a.check_canonical(&s).expect("canonical");
    assert_eq!(a.session_of(&s, "t", "a", ""), s, "record not listed: commit session");
    assert_eq!(a.session_of(&s, "t", "a", "x"), v, "field entry");
    assert_eq!(a.session_of(&s, "t", "a", "z"), s);
    assert_eq!(a.session_of(&s, "t", "b", ""), u, "record entry");
    assert_eq!(a.session_of(&s, "t", "b", "z"), u, "field inherits the record entry");
    assert_eq!(a.session_of(&s, "t", "b", "y"), s, "field entry overrides the record entry");
    assert_eq!(a.session_of(&s, "t", "c", ""), s);
    let redundant = Attribution::new(vec![entry("t", "a", "", s)]).expect("encodes");
    assert!(redundant.check_canonical(&s).is_err(), "record entry naming the commit session");
    let redundant = Attribution::new(vec![entry("t", "a", "", u), entry("t", "a", "x", u)]).expect("encodes");
    assert!(redundant.check_canonical(&s).is_err(), "field entry naming its record's session");

    let code = |r: cretula::Result<Attribution>| r.map(|_| ()).map_err(|e| e.code());
    assert_eq!(code(Attribution::new(Vec::new())), Err("Invalid"), "empty");
    assert_eq!(code(Attribution::new(vec![entry("t", "a", "", u), entry("t", "a", "", v)])), Err("Invalid"), "repeated");
    assert_eq!(code(Attribution::new(vec![entry("t", "a", "", Hash::ZERO)])), Err("Invalid"), "zero session");
    assert_eq!(code(Attribution::new(vec![entry("", "a", "", u)])), Err("Invalid"), "empty table");
    assert_eq!(code(Attribution::new(vec![entry("t", "", "", u)])), Err("Invalid"), "empty id");
    assert_eq!(code(Attribution::new(vec![entry("t", &"i".repeat(513), "", u)])), Err("Invalid"), "long id");
    assert_eq!(code(Attribution::new(vec![entry("t", "a", &"f".repeat(256), u)])), Err("Invalid"), "long field");
    assert_eq!(code(Attribution::new(vec![entry("t", "a\0", "", u)])), Err("Invalid"), "NUL id");
    let unsorted = Attribution {
        entries: vec![entry("t", "b", "", u), entry("t", "a", "", u)],
    };
    assert!(unsorted.encode().is_err(), "unsorted entries");
}

#[test]
fn state_commitment_binds_levels() {
    let c = sample();
    let st = c.state();
    assert_eq!(st.level(4), Some(h(5)));
    assert_eq!(st.level(2), None);
    let signed = st.hash().expect("state");
    // A commit that names the whole database as level 4 has another state.
    let mut forged = c.clone();
    forged.level_roots = vec![(0, h(4)), (4, c.db_root)];
    assert_ne!(forged.state().hash().expect("state"), signed);
    // Same roots under other levels: another state.
    let mut moved = c.clone();
    moved.level_roots = vec![(0, h(4)), (3, h(5))];
    assert_ne!(moved.state().hash().expect("state"), signed);
    // The state ignores everything but roots.
    let mut other = c.clone();
    other.parents = vec![h(9)];
    other.git = None;
    other.time_ms = 5;
    assert_eq!(other.state().hash().expect("state"), signed);
    let bad = State {
        db_root: h(3),
        level_roots: vec![(4, h(5)), (0, h(4))],
    };
    assert!(bad.hash().is_err());
}

#[test]
fn replay_and_local_times() {
    let day = 24 * 3600 * 1000;
    let t = |prev, secs| commit::replay_time(prev, secs).expect("time");
    assert_eq!(t(None, 1_795_000_000), commit::ReplayTime { time_ms: 1_795_000_000_000, clamped: false });
    assert_eq!(t(None, 0), commit::ReplayTime { time_ms: 1, clamped: true }, "first commit at 0");
    assert_eq!(t(None, -5), commit::ReplayTime { time_ms: 1, clamped: true });
    let prev = 1_795_000_000_000;
    assert_eq!(t(Some(prev), 1_795_000_100), commit::ReplayTime { time_ms: prev + 100_000, clamped: false });
    assert_eq!(t(Some(prev), 1_700_000_000), commit::ReplayTime { time_ms: prev + 1, clamped: false }, "clock went back");
    assert_eq!(t(Some(prev), 1_795_000_000), commit::ReplayTime { time_ms: prev + 1, clamped: false }, "same second");
    let far = t(Some(prev), 4_000_000_000);
    assert_eq!(far, commit::ReplayTime { time_ms: prev + 30 * day, clamped: true }, "future time cut at 30 days");
    assert!(!t(Some(prev), (prev + 30 * day) / 1000).clamped, "exactly 30 days");
    assert_eq!(t(Some(prev), i64::MAX).time_ms, prev + 30 * day, "seconds to ms saturates");
    assert_eq!(t(Some(i64::MAX - 1), i64::MAX).time_ms, i64::MAX);
    assert!(commit::replay_time(Some(i64::MAX), 0).is_err(), "no time after i64::MAX");
    assert_eq!(commit::local_time(&[10, 30, 20], 25).expect("local"), 31);
    assert_eq!(commit::local_time(&[10], 25).expect("local"), 25);
    assert_eq!(commit::local_time(&[], -3).expect("local"), 1);
    assert!(commit::local_time(&[i64::MAX], 0).is_err());
}

#[test]
fn db_root_rules() {
    let a = tree(5, 1);
    let b = tree(6, 2);
    let db = DbRoot::new(&[("zeta", b), ("alpha", a)]).expect("db");
    assert_eq!(db.get("alpha"), Some(a));
    assert_eq!(db.get("zeta"), Some(b));
    assert_eq!(db.get("beta"), None);
    assert_eq!(db.children(), vec![a, b]);
    let bytes = db.encode().expect("encode");
    assert_eq!(DbRoot::decode(&bytes).expect("decode"), db);
    assert_eq!(commit::db_object_hash(&bytes).expect("hash"), db.hash().expect("hash"));
    assert_eq!(commit::db_children(&bytes).expect("children"), vec![a, b]);
    let roundtrip = |x: &[u8]| DbRoot::decode(x).ok().map(|d| d.encode().expect("re-encode"));
    assert_canonical_under_mutation(&bytes, &roundtrip);

    let enc = |d: DbRoot| d.encode().map(|_| ()).map_err(|e| e.code());
    let t = |n: &str, h: Hash| (n.to_owned(), h);
    assert_eq!(enc(DbRoot { tables: vec![t("b", a), t("a", b)] }), Err("Invalid"), "descending");
    assert_eq!(enc(DbRoot { tables: vec![t("a", a), t("a", b)] }), Err("Invalid"), "repeated");
    assert_eq!(enc(DbRoot { tables: vec![t("a", prolly::empty_root())] }), Err("Invalid"), "empty tree");
    assert_eq!(enc(DbRoot { tables: vec![t("a", Hash::ZERO)] }), Err("Invalid"), "zero root");
    assert_eq!(enc(DbRoot { tables: vec![t("", a)] }), Err("Invalid"), "empty name");
    assert_eq!(enc(DbRoot { tables: vec![t("a\0b", a)] }), Err("Invalid"), "NUL name");
    assert_eq!(enc(DbRoot { tables: vec![t(&"n".repeat(129), a)] }), Err("Invalid"), "long name");
    assert!(DbRoot::new(&[("a", a), ("a", b)]).is_err(), "repeated in new");
    let mut bad = bytes.clone();
    bad.truncate(bad.len() - 1);
    assert_eq!(DbRoot::decode(&bad).map_err(|e| e.code()), Err("Corrupt"), "truncated");
}

#[test]
fn reference_names() {
    let ok = [
        ("main", RefKind::Main),
        ("proposal/9c1e2b7a04d1", RefKind::Proposal),
        ("proposal/feat/x-1.2_b", RefKind::Proposal),
        ("local-archive/20261118T110640.123Z", RefKind::Archive),
        ("local-archive/20261118T110640.123Z-2", RefKind::Archive),
        ("tag/v1.0", RefKind::Tag),
    ];
    for (name, kind) in ok {
        assert_eq!(commit::ref_kind(name).expect(name), kind, "{name}");
    }
    let long = format!("tag/{}", "x".repeat(252));
    assert_eq!(commit::ref_kind(&long).map_err(|e| e.code()), Err("Limit"));
    assert_eq!(commit::ref_kind(&long[..255]).expect("255 bytes"), RefKind::Tag);
    for name in [
        "",
        "Main",
        "main/x",
        "other/x",
        "proposal/",
        "proposal",
        "proposal//x",
        "proposal/x/",
        "proposal/.hidden",
        "proposal/a..b",
        "proposal/a b",
        "proposal/a:b",
        "proposal/\u{e9}",
        "local-archive/",
        "tag/",
    ] {
        assert!(commit::ref_kind(name).is_err(), "{name:?} accepted");
    }
}

#[test]
fn archive_names() {
    let none = |_: &str| false;
    assert_eq!(commit::archive_name(0, &none).expect("epoch"), "local-archive/19700101T000000.000Z");
    assert_eq!(
        commit::archive_name(1_795_000_000_123, &none).expect("2026"),
        "local-archive/20261118T110640.123Z"
    );
    assert_eq!(
        commit::archive_name(951_782_400_000, &none).expect("leap day"),
        "local-archive/20000229T000000.000Z"
    );
    assert_eq!(
        commit::archive_name(4_102_444_799_999, &none).expect("end of 2099"),
        "local-archive/20991231T235959.999Z"
    );
    let taken = |n: &str| n == "local-archive/19700101T000000.000Z" || n == "local-archive/19700101T000000.000Z-2";
    assert_eq!(commit::archive_name(0, &taken).expect("third"), "local-archive/19700101T000000.000Z-3");
    assert!(commit::archive_name(-1, &none).is_err());
    assert!(commit::archive_name(0, &|_: &str| true).is_err());
    let name = commit::archive_name(i64::MAX, &none).expect("max");
    assert_eq!(commit::ref_kind(&name).expect("valid"), RefKind::Archive);
}

#[cfg(feature = "store")]
mod store {
    use std::collections::{BTreeMap, BTreeSet};

    use cretula::Hash;
    use cretula::ce::Value;
    use cretula::commit::{self, AttribEntry, Attribution, Commit, DB_ROOT_KIND};
    use cretula::hash::sha256::sha256;
    use cretula::hashing::{ObjectRules, StoreNodes, level, write_nodes};
    use cretula::prolly::{self, Node};
    use cretula::record::{self, Field, Record};
    use cretula::storage::mem::MemBackend;
    use cretula::storage::{
        Backend, ReadStore, BackendRead, BackendTxn, Durability, Head, ObjKind, ObjectWalker, Repr, RewritePlan, RewritePurpose,
        ScanStep, SpaceBudget, StepKind, StoreIdentity, WriteClass, reachable,
    };

    type Model = BTreeMap<String, BTreeMap<String, String>>;

    fn backend() -> MemBackend {
        MemBackend::new(commit::engine_config([2; 16], Hash::ZERO)).expect("backend")
    }

    fn budget() -> SpaceBudget {
        SpaceBudget::new(64 << 20)
    }

    fn code<T>(r: cretula::Result<T>) -> Result<(), &'static str> {
        r.map(|_| ()).map_err(|e| e.code())
    }

    fn session(name: &str) -> Hash {
        crate::headers::session_id(name)
    }

    /// A `text` record, or, in `_sessions`, the real header of session
    /// `text`.
    fn record(table: &str, id: &str, text: &str) -> Record {
        if table == commit::SESSIONS_TABLE {
            assert_eq!(id, session(text).to_hex(), "header key is the session id");
            return crate::headers::header_record(text);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&sha256(format!("{table}/{id}/{text}").as_bytes())[..16]);
        Record {
            table: table.into(),
            id: id.into(),
            fields: vec![Field {
                name: "text".into(),
                nonce,
                value: Value::Str(text.into()),
            }],
        }
    }

    fn put_record(txn: &mut dyn BackendTxn, r: &Record) -> Hash {
        let got = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put record");
        assert_eq!(got, r.hash().expect("hash"));
        got
    }

    fn set(m: &mut Model, table: &str, id: &str, text: &str) {
        m.entry(table.into()).or_default().insert(id.into(), text.into());
    }

    fn add_session(m: &mut Model, name: &str) {
        set(m, commit::SESSIONS_TABLE, &session(name).to_hex(), name);
    }

    /// Stores the records and trees of `model` (only rows `keep` accepts)
    /// and its database root object; returns the root.
    fn store_db(txn: &mut dyn BackendTxn, model: &Model, keep: &dyn Fn(&str) -> bool) -> Hash {
        let mut roots: Vec<(String, Hash)> = Vec::new();
        for (table, rows) in model {
            let mut entries = Vec::new();
            for (id, text) in rows.iter().filter(|(_, t)| keep(t)) {
                entries.push((id.clone().into_bytes(), put_record(txn, &record(table, id, text))));
            }
            let up = prolly::build(&entries).expect("build");
            write_nodes(txn, &up.nodes).expect("nodes");
            roots.push((table.clone(), up.root));
        }
        let pairs: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        commit::write_db(txn, &pairs).expect("write db")
    }

    struct Spec<'a> {
        parents: Vec<Hash>,
        time_ms: i64,
        session: Hash,
        attribution: Option<&'a Attribution>,
        impact: Option<Hash>,
    }

    fn spec(parents: Vec<Hash>, time_ms: i64, session: Hash) -> Spec<'static> {
        Spec {
            parents,
            time_ms,
            session,
            attribution: None,
            impact: None,
        }
    }

    fn build_commit(txn: &mut dyn BackendTxn, model: &Model, s: &Spec<'_>) -> Commit {
        let db_root = store_db(txn, model, &|_| true);
        let graded = store_db(txn, model, &|t| t.contains('!'));
        let attribution = s.attribution.map(|a| commit::write_attribution(txn, a).expect("attribution"));
        Commit {
            parents: s.parents.clone(),
            db_root,
            level_roots: vec![(0, db_root), (2, graded)],
            time_ms: s.time_ms,
            session: s.session,
            attribution,
            proposal: None,
            impact: s.impact,
            git: None,
        }
    }

    fn make_commit(txn: &mut dyn BackendTxn, model: &Model, s: &Spec<'_>) -> cretula::Result<Head> {
        let c = build_commit(txn, model, s);
        commit::write_commit(txn, &c)
    }

    fn put_raw(txn: &mut dyn BackendTxn, c: &Commit) -> Head {
        let h = txn.put_object(ObjKind::COMMIT, &c.encode().expect("encode")).expect("put");
        Head {
            txn: 0,
            commit: h,
            db_root: c.db_root,
            time_ms: c.time_ms,
        }
    }

    /// Everything the given commits reach, found without the object walker:
    /// commits through every parent, attributions, database roots through
    /// `read_db`, tree nodes decoded directly.
    fn expected_closure(r: &dyn BackendRead, heads: &[Hash]) -> BTreeSet<Hash> {
        let mut out = BTreeSet::new();
        let mut commits = heads.to_vec();
        while let Some(h) = commits.pop() {
            if !out.insert(h) {
                continue;
            }
            let c = commit::read_commit(r, &h).expect("commit");
            commits.extend(c.parents.iter().copied());
            if let Some(a) = c.attribution {
                commit::read_attribution(r, &a).expect("attribution");
                out.insert(a);
            }
            for db in std::iter::once(c.db_root).chain(c.level_roots.iter().map(|(_, x)| *x)) {
                out.insert(db);
                for (_, root) in commit::read_db(r, &db).expect("db").tables {
                    let mut stack = vec![root];
                    while let Some(n) = stack.pop() {
                        out.insert(n);
                        let o = r.object(&n).expect("read").expect("node present");
                        let node = Node::decode(&o.bytes).expect("node");
                        for (_, child) in node.entries {
                            if node.height == 0 {
                                out.insert(child);
                            } else {
                                stack.push(child);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    struct Chain {
        be: MemBackend,
        /// c1, c2, c3, then the merge of c3 and the side commit.
        c: Vec<Head>,
        side: Hash,
        side_rec: Hash,
        old_a2: Hash,
        b1: Hash,
        orphan: Hash,
        s: Hash,
        model: Model,
    }

    /// c1 -> c2 -> c3 -> m, where m also merges side commit x (off c1) that
    /// nothing else reaches.
    fn chain() -> Chain {
        let mut be = backend();
        let s = session("s1");
        let mut m1 = Model::new();
        set(&mut m1, "alpha", "a1", "one!");
        set(&mut m1, "alpha", "a2", "two");
        set(&mut m1, "alpha", "a3", "three!");
        set(&mut m1, "beta", "b1", "bee");
        add_session(&mut m1, "s1");
        let mut m2 = m1.clone();
        set(&mut m2, "alpha", "a2", "two, edited!");
        set(&mut m2, "alpha", "a4", "four");
        m2.remove("beta");
        set(&mut m2, "gamma", "g1", "gee!");
        let mut m3 = m2.clone();
        m3.get_mut("alpha").expect("alpha").remove("a1");
        set(&mut m3, "gamma", "g2", "gee two");
        let mut side = m1.clone();
        set(&mut side, "alpha", "s9", "side-only!");
        let mut merged = m3.clone();
        set(&mut merged, "alpha", "a5", "five");

        let mut heads: Vec<Head> = Vec::new();
        let mut orphan = Hash::ZERO;
        let mut side_head = Hash::ZERO;
        for (i, (m, t)) in [(&m1, 1_000), (&m2, 2_000), (&m3, 3_000), (&merged, 4_000)].into_iter().enumerate() {
            let mut txn = be.begin(WriteClass::Normal, budget()).expect("begin");
            let mut parents: Vec<Hash> = heads.last().map(|h| vec![h.commit]).unwrap_or_default();
            if i == 1 {
                orphan = put_record(&mut *txn, &record("alpha", "zz", "orphan-secret-xyz"));
            }
            if i == 3 {
                let x = make_commit(&mut *txn, &side, &spec(vec![heads[0].commit], 1_500, s)).expect("side");
                side_head = x.commit;
                parents.push(x.commit);
            }
            let head = make_commit(&mut *txn, m, &spec(parents, t, s)).expect("commit");
            commit::set_ref(&mut *txn, "main", head.commit).expect("main");
            let receipt = txn.commit(head, Durability::Full).expect("commit");
            assert!(receipt.head.same_commit(&head));
            heads.push(receipt.head);
        }
        Chain {
            be,
            c: heads,
            side: side_head,
            side_rec: record("alpha", "s9", "side-only!").hash().expect("hash"),
            old_a2: record("alpha", "a2", "two").hash().expect("hash"),
            b1: record("beta", "b1", "bee").hash().expect("hash"),
            orphan,
            s,
            model: merged,
        }
    }

    #[test]
    fn walker_reaches_every_parent_of_a_merge() {
        let ch = chain();
        let snap = ch.be.snapshot().expect("snapshot");
        let head = ch.c[3];
        assert!(snap.head().same_commit(&head));
        assert_eq!(snap.local().refs.get("main"), Some(&head.commit));
        let reached = reachable(&*snap, &ObjectRules).expect("reachable");
        assert_eq!(reached, expected_closure(&*snap, &[head.commit]));
        for h in [ch.c[0].commit, ch.c[1].commit, ch.c[2].commit, ch.side, ch.side_rec, ch.old_a2, ch.b1] {
            assert!(reached.contains(&h), "{h:?} not reached");
        }
        let mut main_line = Vec::new();
        commit::first_parents(&*snap, &head.commit, &mut |h, _| {
            main_line.push(*h);
            ScanStep::Continue
        })
        .expect("chain");
        assert!(!main_line.contains(&ch.side), "side commit is only a second parent");
        assert!(!reached.contains(&ch.orphan));
        assert!(snap.object(&ch.orphan).expect("read").is_some());
        let walker = cretula::hashing::WalkerWith {
            upper: &cretula::storage::LeafWalker,
        };
        assert_eq!(reachable(&*snap, &walker).expect("reachable"), reached);
        let m = commit::read_commit(&*snap, &head.commit).expect("merge");
        assert_eq!(m.parents, [ch.c[2].commit, ch.side]);
        let graded = commit::read_db(&*snap, &m.level_roots[1].1).expect("graded");
        let alpha = graded.get("alpha").expect("graded alpha");
        let mut ids = Vec::new();
        prolly::scan(&StoreNodes(&*snap), &alpha, None, &mut |k, _| {
            ids.push(String::from_utf8(k.to_vec()).expect("utf8"));
            std::ops::ControlFlow::Continue(())
        })
        .expect("scan");
        assert_eq!(ids, ["a2", "a3"]);
        assert!(ObjectRules.children(ObjKind::COMMIT, Repr::Masked, &[]).is_err());
        assert!(ObjectRules.children(DB_ROOT_KIND, Repr::Masked, &[]).is_err());
        assert!(ObjectRules.children(commit::ATTRIB_KIND, Repr::Full, b"x").is_err());
    }

    #[test]
    fn first_parents_checks_time_and_stops() {
        let mut ch = chain();
        let head = ch.c[3];
        let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
        let base = commit::read_commit(&*txn, &head.commit).expect("head");
        let same = put_raw(
            &mut *txn,
            &Commit {
                parents: vec![head.commit],
                ..base.clone()
            },
        );
        assert_eq!(code(commit::first_parents(&*txn, &same.commit, &mut |_, _| ScanStep::Continue)), Err("Corrupt"));
        let earlier = put_raw(
            &mut *txn,
            &Commit {
                parents: vec![head.commit],
                time_ms: 10,
                ..base.clone()
            },
        );
        assert_eq!(code(commit::first_parents(&*txn, &earlier.commit, &mut |_, _| ScanStep::Continue)), Err("Corrupt"));
        let mut seen = Vec::new();
        commit::first_parents(&*txn, &head.commit, &mut |h, c| {
            seen.push((*h, c.time_ms));
            if seen.len() == 2 { ScanStep::Stop } else { ScanStep::Continue }
        })
        .expect("stop");
        assert_eq!(seen, [(head.commit, 4_000), (ch.c[2].commit, 3_000)]);
        let mut calls = 0;
        commit::first_parents(&*txn, &same.commit, &mut |_, _| {
            calls += 1;
            ScanStep::Stop
        })
        .expect("stop before the bad link");
        assert_eq!(calls, 1);
    }

    /// The decoder makes the backend check heads against commits and the
    /// main parent; time increases along whichever line the head is on.
    #[test]
    fn heads_are_checked_against_commits() {
        let mut ch = chain();
        let head = ch.c[3];
        let snap = ch.be.snapshot().expect("snapshot");
        let c1 = commit::read_commit(&*snap, &ch.c[0].commit).expect("c1");
        let top = commit::read_commit(&*snap, &head.commit).expect("top");
        drop(snap);
        let next = |parents: Vec<Hash>, base: &Commit, time_ms: i64| Commit {
            parents,
            time_ms,
            ..base.clone()
        };
        {
            let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
            let hc = head.commit;
            assert_eq!(code(commit::write_commit(&mut *txn, &next(vec![hc], &top, 4_000))), Err("Invalid"), "same time");
            assert_eq!(code(commit::write_commit(&mut *txn, &next(vec![h9()], &top, 5_000))), Err("Invalid"), "missing parent");
            let no_root = Commit {
                db_root: Hash([8; 32]),
                ..next(vec![hc], &top, 5_000)
            };
            assert_eq!(code(commit::write_commit(&mut *txn, &no_root)), Err("Invalid"), "missing root");
            let earlier = put_raw(&mut *txn, &next(vec![hc], &top, 3_500));
            assert_eq!(code(txn.step(earlier)), Err("Invalid"), "time not increasing");
            assert_eq!(code(commit::publish_step(&mut *txn, earlier)), Err("Invalid"));
            let good = put_raw(&mut *txn, &next(vec![hc], &top, 4_500));
            assert_eq!(code(txn.step(Head { db_root: c1.db_root, ..good })), Err("Invalid"), "root differs");
            assert_eq!(code(txn.step(Head { time_ms: 4_600, ..good })), Err("Invalid"), "time differs");
            let side = put_raw(&mut *txn, &next(vec![ch.c[0].commit], &c1, 5_000));
            assert_eq!(code(txn.step(side)), Err("Invalid"), "does not extend the head");
            // Current head as a second parent only: the backend refuses it too.
            let wrong_main = put_raw(&mut *txn, &next(vec![ch.side, hc], &top, 5_000));
            assert_eq!(code(txn.step(wrong_main)), Err("Invalid"), "main parent is a side line");
            // publish_step checks the main parent itself, before the backend.
            let msg = commit::publish_step(&mut *txn, wrong_main).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(msg.contains("main parent must be the current head"), "{msg}");
            // A raw commit naming a root that is not stored cannot be published.
            let raw_no_root = put_raw(
                &mut *txn,
                &Commit {
                    db_root: Hash([5; 32]),
                    ..next(vec![hc], &top, 5_000)
                },
            );
            assert_eq!(code(commit::publish_step(&mut *txn, raw_no_root)), Err("Invalid"));
            commit::publish_step(&mut *txn, good).expect("good step");
        }
        // Switch to a line off c1 whose times are below the old head's.
        let archive = commit::archive_name(4_000, &|_: &str| false).expect("archive name");
        let (w, v) = {
            let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
            let w = commit::write_commit(&mut *txn, &next(vec![ch.c[0].commit], &c1, 1_200)).expect("w");
            commit::publish_switch(&mut *txn, w, Some(&archive)).expect("switch");
            let v = commit::write_commit(&mut *txn, &next(vec![w.commit], &c1, 1_300)).expect("v");
            let stale = put_raw(&mut *txn, &next(vec![v.commit], &c1, 1_250));
            commit::publish_step(&mut *txn, v).expect("step v: later than w, earlier than the old head");
            assert_eq!(code(txn.step(stale)), Err("Invalid"), "time below v on the new line");
            commit::set_ref(&mut *txn, "main", v.commit).expect("main");
            commit::set_ref(&mut *txn, "proposal/side-1", w.commit).expect("proposal");
            assert_eq!(code(commit::set_ref(&mut *txn, "branch/x", w.commit)), Err("Invalid"));
            assert_eq!(code(commit::set_ref(&mut *txn, "tag/v1", ch.orphan)), Err("Invalid"));
            txn.commit(v, Durability::Full).expect("commit");
            (w, v)
        };
        let snap = ch.be.snapshot().expect("snapshot");
        assert!(snap.head().same_commit(&v));
        assert_eq!(snap.local().refs.get(&archive), Some(&head.commit));
        let reached = reachable(&*snap, &ObjectRules).expect("reachable");
        assert_eq!(reached, expected_closure(&*snap, &[v.commit, w.commit, head.commit]));
        assert!(reached.contains(&head.commit), "archived head kept");
        let mut log = Vec::new();
        snap.log_scan(Default::default(), &mut |rec| {
            log.push((rec.kind, rec.head.commit));
            ScanStep::Continue
        })
        .expect("log");
        let tail: Vec<_> = log.iter().rev().take(3).rev().cloned().collect();
        assert_eq!(
            tail,
            [(StepKind::Switch, w.commit), (StepKind::Extend, v.commit), (StepKind::Publish, v.commit)]
        );
    }

    fn h9() -> Hash {
        Hash([9; 32])
    }

    /// Keys whose level is 0, so no cut falls after them below height 1.
    fn low_keys(n: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while out.len() < n {
            let k = format!("q{i:04}");
            i += 1;
            if level(k.as_bytes()) == 0 {
                out.push(k);
            }
        }
        out
    }

    /// `(x, y, z)` ascending with levels 0, 1, 0: the canonical tree of the
    /// three is leaves `[x, y]`, `[z]` under one root of height 1.
    fn two_leaf_keys() -> (String, String, String) {
        let mut found: Vec<String> = Vec::new();
        let mut i = 0;
        while found.len() < 3 {
            let k = format!("r{i:05}");
            i += 1;
            let want = if found.len() == 1 { 1 } else { 0 };
            if level(k.as_bytes()) == want {
                found.push(k);
            }
        }
        (found[0].clone(), found[1].clone(), found[2].clone())
    }

    /// Publish checks follow typed edges: commit -> commit, commit -> kind 8,
    /// kind 8 -> tree node, node -> node one level down or record of that
    /// table and id, cuts where the rule puts them.
    #[test]
    fn graph_edges_are_typed() {
        let mut ch = chain();
        let head = ch.c[3];
        let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
        let top = commit::read_commit(&*txn, &head.commit).expect("top");
        let sessions_root = commit::read_db(&*txn, &top.db_root).expect("db").get(commit::SESSIONS_TABLE).expect("sessions");
        let keys = low_keys(3);
        let recs: Vec<Hash> = keys.iter().map(|k| put_record(&mut *txn, &record("alpha", k, k))).collect();
        let node = |txn: &mut dyn BackendTxn, height: u8, entries: Vec<(&str, Hash)>| {
            let n = Node {
                height,
                entries: entries.into_iter().map(|(k, h)| (k.as_bytes().to_vec(), h)).collect(),
            };
            txn.put_object(ObjKind::NODE, &n.encode().expect("node")).expect("put node")
        };
        let (ka, kb, kc) = (keys[0].as_str(), keys[1].as_str(), keys[2].as_str());
        let leaf_abc = node(&mut *txn, 0, vec![(ka, recs[0]), (kb, recs[1]), (kc, recs[2])]);
        let leaf_a = node(&mut *txn, 0, vec![(ka, recs[0])]);
        let leaf_bc = node(&mut *txn, 0, vec![(kb, recs[1]), (kc, recs[2])]);
        let bad_cut = node(&mut *txn, 1, vec![(ka, leaf_a), (kc, leaf_bc)]);
        let one_child = node(&mut *txn, 1, vec![(kc, leaf_abc)]);
        let wrong_id = node(&mut *txn, 0, vec![("zz-other", recs[0])]);
        let leaf_to_node = node(&mut *txn, 0, vec![(ka, leaf_a)]);
        let (x, y, z) = two_leaf_keys();
        let (x, y, z) = (x.as_str(), y.as_str(), z.as_str());
        let rx = put_record(&mut *txn, &record("alpha", x, x));
        let ry = put_record(&mut *txn, &record("alpha", y, y));
        let rz = put_record(&mut *txn, &record("alpha", z, z));
        let leaf_xy = node(&mut *txn, 0, vec![(x, rx), (y, ry)]);
        let leaf_z = node(&mut *txn, 0, vec![(z, rz)]);
        let two_leaves = node(&mut *txn, 1, vec![(y, leaf_xy), (z, leaf_z)]);
        let want = prolly::build(&[(x.as_bytes().to_vec(), rx), (y.as_bytes().to_vec(), ry), (z.as_bytes().to_vec(), rz)])
            .expect("build");
        assert_eq!(want.root, two_leaves, "hand-made tree is the canonical one");
        let wrong_height = node(&mut *txn, 2, vec![(y, leaf_xy), (z, leaf_z)]);
        let wrong_last = node(&mut *txn, 1, vec![(x, leaf_xy), (z, leaf_z)]);

        assert_eq!(code(commit::write_db(&mut *txn, &[("alpha", h9())])), Err("Invalid"), "missing table root");
        assert_eq!(code(commit::write_db(&mut *txn, &[("alpha", recs[0])])), Err("Invalid"), "record as table root");

        let try_tree = |txn: &mut dyn BackendTxn, root: Hash| {
            let db = commit::write_db(txn, &[("alpha", root), (commit::SESSIONS_TABLE, sessions_root)]).expect("db");
            let c = Commit {
                parents: vec![head.commit],
                db_root: db,
                level_roots: Vec::new(),
                time_ms: 5_000,
                ..top.clone()
            };
            code(commit::write_commit(txn, &c))
        };
        assert_eq!(try_tree(&mut *txn, leaf_abc), Ok(()), "canonical leaf");
        assert_eq!(try_tree(&mut *txn, two_leaves), Ok(()), "canonical two-level tree");
        assert_eq!(try_tree(&mut *txn, bad_cut), Err("Invalid"), "node ends where no cut falls");
        assert_eq!(try_tree(&mut *txn, one_child), Err("Invalid"), "root with a single child");
        assert_eq!(try_tree(&mut *txn, wrong_id), Err("Invalid"), "leaf names another id");
        assert_eq!(try_tree(&mut *txn, leaf_to_node), Err("Invalid"), "leaf names a node");
        assert_eq!(try_tree(&mut *txn, wrong_height), Err("Invalid"), "child not one level down");
        assert_eq!(try_tree(&mut *txn, wrong_last), Err("Invalid"), "child last key differs");
        // A key below the previous separator, hidden in the right-hand leaf:
        // every other rule holds, but lookups for it would miss.
        let w = (0..)
            .map(|i| format!("a{i:05}"))
            .find(|k| level(k.as_bytes()) == 0)
            .expect("a level-0 key");
        assert!(w.as_str() < x, "w sorts before every key of the left leaf");
        let rw = put_record(&mut *txn, &record("alpha", &w, &w));
        let leaf_wz = node(&mut *txn, 0, vec![(w.as_str(), rw), (z, rz)]);
        let below_bound = node(&mut *txn, 1, vec![(y, leaf_xy), (z, leaf_wz)]);
        assert_eq!(try_tree(&mut *txn, below_bound), Err("Invalid"), "key below its lower bound");

        let base = Commit {
            parents: vec![head.commit],
            time_ms: 5_000,
            ..top.clone()
        };
        let as_node = Commit {
            db_root: leaf_abc,
            ..base.clone()
        };
        assert_eq!(code(commit::write_commit(&mut *txn, &as_node)), Err("Invalid"), "root is a node");
        let parent_db = Commit {
            parents: vec![head.commit, top.db_root],
            ..base.clone()
        };
        assert_eq!(code(commit::write_commit(&mut *txn, &parent_db)), Err("Invalid"), "parent is a database root");
        let level_rec = Commit {
            level_roots: vec![(1, recs[0])],
            ..base.clone()
        };
        assert_eq!(code(commit::write_commit(&mut *txn, &level_rec)), Err("Invalid"), "level root is a record");

        // A raw parent with a bad tree: trusting the main parent skips the
        // unchanged table; the full check does not.
        let bad_db = commit::write_db(&mut *txn, &[("alpha", wrong_id), (commit::SESSIONS_TABLE, sessions_root)]).expect("db");
        let raw_parent = put_raw(
            &mut *txn,
            &Commit {
                db_root: bad_db,
                level_roots: Vec::new(),
                ..base.clone()
            },
        );
        let child = Commit {
            parents: vec![raw_parent.commit],
            db_root: bad_db,
            level_roots: Vec::new(),
            time_ms: 6_000,
            ..top.clone()
        };
        commit::verify_commit(&*txn, &child, true).expect("trusted parent");
        assert_eq!(code(commit::verify_commit(&*txn, &child, false)), Err("Invalid"), "full check");
    }

    fn report_body(n: u32) -> String {
        format!("impact report {n}: 2 records changed, phone +44 20 7946 0000")
    }

    fn report_id(body: &str) -> Hash {
        Hash(sha256(body.as_bytes()))
    }

    /// S changes A, U changes B in one commit; the attribution says so,
    /// survives a rewrite, and the session headers and the impact report are
    /// found through the root, can be masked, and leave every hash as it
    /// was.
    #[test]
    fn attribution_sessions_and_reports() {
        let mut ch = chain();
        let head = ch.c[3];
        let s = ch.s;
        let u_name = "undeclared changes 0123";
        let u = session(u_name);
        let body = report_body(1);
        let report = report_id(&body);
        let mut m5 = ch.model.clone();
        set(&mut m5, "alpha", "a3", "three, by S!");
        set(&mut m5, "gamma", "g1", "gee, by U");
        add_session(&mut m5, u_name);
        set(&mut m5, commit::REPORTS_TABLE, &report.to_hex(), &body);
        let attrib = Attribution::new(vec![AttribEntry {
            table: "gamma".into(),
            id: "g1".into(),
            field: String::new(),
            session: u,
        }])
        .expect("attribution");
        let c5 = {
            let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
            let with = |a: Option<&'static Attribution>, impact| Spec {
                parents: vec![head.commit],
                time_ms: 5_000,
                session: s,
                attribution: a,
                impact,
            };
            let unchanged: &'static Attribution = Box::leak(Box::new(
                Attribution::new(vec![AttribEntry {
                    table: "alpha".into(),
                    id: "a2".into(),
                    field: String::new(),
                    session: u,
                }])
                .expect("a"),
            ));
            assert_eq!(code(make_commit(&mut *txn, &m5, &with(Some(unchanged), Some(report)))), Err("Invalid"), "unchanged record");
            let redundant: &'static Attribution = Box::leak(Box::new(
                Attribution::new(vec![AttribEntry {
                    table: "gamma".into(),
                    id: "g1".into(),
                    field: String::new(),
                    session: s,
                }])
                .expect("a"),
            ));
            assert_eq!(code(make_commit(&mut *txn, &m5, &with(Some(redundant), Some(report)))), Err("Invalid"), "commit session repeated");
            let attrib_static: &'static Attribution = Box::leak(Box::new(attrib.clone()));
            let mut no_u = m5.clone();
            no_u.get_mut(commit::SESSIONS_TABLE).expect("sessions").remove(&u.to_hex());
            assert_eq!(code(make_commit(&mut *txn, &no_u, &with(Some(attrib_static), Some(report)))), Err("Invalid"), "U has no header");
            let mut no_report = m5.clone();
            no_report.remove(commit::REPORTS_TABLE);
            assert_eq!(code(make_commit(&mut *txn, &no_report, &with(Some(attrib_static), Some(report)))), Err("Invalid"), "report missing");
            let c5 = make_commit(&mut *txn, &m5, &with(Some(attrib_static), Some(report))).expect("c5");
            txn.commit(c5, Durability::Full).expect("commit");
            c5
        };
        let check = |be: &MemBackend| {
            let snap = be.snapshot().expect("snapshot");
            let c = commit::read_commit(&*snap, &c5.commit).expect("c5");
            let a = commit::read_attribution(&*snap, &c.attribution.expect("attribution")).expect("attribution");
            assert_eq!(a.session_of(&c.session, "alpha", "a3", ""), s, "S changed A");
            assert_eq!(a.session_of(&c.session, "gamma", "g1", ""), u, "U changed B");
            let by_u: Vec<_> = a.entries.iter().filter(|e| e.session == u).map(|e| (e.table.clone(), e.id.clone())).collect();
            assert_eq!(by_u, [("gamma".to_string(), "g1".to_string())], "reverting U touches B only");
            let db = commit::read_db(&*snap, &c.db_root).expect("db");
            for sess in [s, u] {
                let root = db.get(commit::SESSIONS_TABLE).expect("sessions");
                assert!(prolly::get(&StoreNodes(&*snap), &root, sess.to_hex().as_bytes()).expect("get").is_some());
            }
            let rroot = db.get(commit::REPORTS_TABLE).expect("reports");
            let rh = prolly::get(&StoreNodes(&*snap), &rroot, report.to_hex().as_bytes()).expect("get").expect("report");
            commit::verify_commit(&*snap, &c, false).expect("full check");
            assert_eq!(c.hash().expect("hash"), c5.commit);
            (rh, c.state().hash().expect("state"))
        };
        let (report_rec, state_before) = check(&ch.be);
        {
            let snap = ch.be.snapshot().expect("snapshot");
            let o = snap.object(&report_rec).expect("read").expect("report record");
            let rec = Record::decode(&o.bytes).expect("record");
            assert_eq!(rec.field("text"), Some(&Value::Str(body.clone())));
            assert_eq!(report_id(&body), report, "report checked against its hash");
        }
        rewrite(&mut ch.be);
        assert_eq!(check(&ch.be).1, state_before);
        // Purge the report text and U's header: masked, hashes unchanged.
        {
            let mut txn = ch.be.begin(WriteClass::Remedy, budget()).expect("begin");
            for r in [
                record(commit::REPORTS_TABLE, &report.to_hex(), &body),
                record(commit::SESSIONS_TABLE, &u.to_hex(), u_name),
            ] {
                let masked = record::mask_bytes(&r.encode().expect("encode")).expect("mask");
                txn.mask_object(&r.hash().expect("hash"), &masked).expect("mask");
            }
            let h = txn.head();
            txn.commit(h, Durability::Full).expect("commit");
        }
        let store = ch.be.store();
        assert!(store.raw_contains(b"7946 0000"));
        rewrite(&mut ch.be);
        assert!(!store.raw_contains(b"7946 0000"), "report text gone after the rewrite");
        let (report_rec, state_after) = check(&ch.be);
        assert_eq!(state_after, state_before);
        let snap = ch.be.snapshot().expect("snapshot");
        assert_eq!(snap.object(&report_rec).expect("read").expect("masked").repr, Repr::Masked);
    }

    fn rewrite(be: &mut MemBackend) -> BTreeSet<Hash> {
        let plan = {
            let snap = be.snapshot().expect("snapshot");
            let meta = be.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity {
                    store_uuid: meta.store_uuid,
                    generation: meta.generation,
                    txn: snap.head().txn,
                },
                base_head: snap.head(),
                base_local: snap.local_hash().expect("local hash"),
                keep: reachable(&*snap, &ObjectRules).expect("reachable"),
            }
        };
        let mut m = be.maintain().expect("maintain");
        m.rewrite(&plan, &ObjectRules).expect("rewrite");
        plan.keep
    }

    /// Compaction with the engine walker keeps every reachable object, in
    /// its form, including what only a merge's second parent reaches, and
    /// drops what nothing reaches.
    #[test]
    fn rewrite_keeps_the_reachable_closure() {
        let mut ch = chain();
        let head = ch.c[3];
        let store = ch.be.store();
        let old_a1 = record("alpha", "a1", "one!");
        let a1 = old_a1.hash().expect("hash");
        {
            let mut txn = ch.be.begin(WriteClass::Remedy, budget()).expect("begin");
            let masked = record::mask_bytes(&old_a1.encode().expect("encode")).expect("mask");
            txn.mask_object(&a1, &masked).expect("mask");
            let h = txn.head();
            txn.commit(h, Durability::Full).expect("commit");
        }
        assert!(store.raw_contains(b"orphan-secret-xyz"));
        let before: Vec<(Hash, Repr, ObjKind, Vec<u8>)> = {
            let snap = ch.be.snapshot().expect("snapshot");
            reachable(&*snap, &ObjectRules)
                .expect("reachable")
                .iter()
                .map(|h| {
                    let o = snap.object(h).expect("read").expect("present");
                    (*h, o.repr, o.kind, o.bytes.into_owned())
                })
                .collect()
        };
        let keep = rewrite(&mut ch.be);
        assert!(!store.raw_contains(b"orphan-secret-xyz"), "unreachable record dropped");
        assert!(!store.raw_contains(b"one!"), "masked original dropped");
        assert!(store.raw_contains(b"side-only!"), "second-parent history kept");
        let snap = ch.be.snapshot().expect("snapshot");
        assert_eq!(reachable(&*snap, &ObjectRules).expect("reachable"), keep);
        assert_eq!(keep.len(), before.len());
        for (h, repr, kind, bytes) in &before {
            let o = snap.object(h).expect("read").expect("kept");
            assert_eq!((o.repr, o.kind, o.bytes.as_ref()), (*repr, *kind, bytes.as_slice()));
        }
        assert_eq!(snap.object(&a1).expect("read").expect("a1").repr, Repr::Masked);
        assert!(snap.object(&ch.orphan).expect("read").is_none());
        assert_eq!(expected_closure(&*snap, &[head.commit]), keep);
        for h in [ch.side, ch.side_rec] {
            assert!(keep.contains(&h));
        }
        let side = commit::read_commit(&*snap, &ch.side).expect("side");
        commit::verify_commit(&*snap, &side, false).expect("side still checks");
        drop(snap);
        // The store keeps working on top of the rewritten file.
        let mut txn = ch.be.begin(WriteClass::Normal, budget()).expect("begin");
        let mut m6 = ch.model.clone();
        set(&mut m6, "alpha", "a9", "nine");
        let next = make_commit(&mut *txn, &m6, &spec(vec![head.commit], 6_000, ch.s)).expect("after rewrite");
        txn.commit(next, Durability::Full).expect("commit");
        let snap = ch.be.snapshot().expect("snapshot");
        let c = commit::read_commit(&*snap, &next.commit).expect("c");
        assert_eq!(c.parents, [head.commit]);
    }
}
