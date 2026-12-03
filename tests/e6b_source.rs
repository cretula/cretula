// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SRCS codec, header and snapshot binding, and the ticketed publish gate.
//!
//! The codec and gate cases use synthetic state only. No store, no Git, and
//! no signing bytes. The gate is generic over the ticket, so the positive
//! path runs on a test ticket; the production ticket is
//! `replay::PublishTicket` and has no public constructor. The `real` module
//! at the end replays a synthetic Git history from the root and
//! builds the formal body from the replayed store.

#[cfg(feature = "store")]
mod ci_common;
#[cfg(feature = "store")]
mod e4_common;
#[cfg(feature = "store")]
mod replay_common;
#[cfg(feature = "store")]
mod e6b_support;

use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::frozen::source::{
    Bound, Entry, GitId, HeldSet, Source, TicketFacts, Tree, bind, check_build, check_release_message, check_snapshot_message,
    strict_eq,
};
use cretula::replay::PublishTicket;
use cretula::{Error, Hash};

const VECTORS: &str = include_str!("ref_py/srcs_vectors.json");

struct Ticket {
    state: State,
    hash: Hash,
    git: Vec<u8>,
    policy: [u8; 32],
}

impl TicketFacts for Ticket {
    fn state(&self) -> &State {
        &self.state
    }

    fn state_hash(&self) -> Hash {
        self.hash
    }

    fn git(&self) -> &[u8] {
        &self.git
    }

    fn policy(&self) -> [u8; 32] {
        self.policy
    }
}

fn ticket_for(bound: &Bound) -> Ticket {
    Ticket {
        state: bound.source().state().clone(),
        hash: bound.state_hash(),
        git: bound.source().git().as_bytes().to_vec(),
        policy: *bound.source().policy(),
    }
}

#[test]
fn round_trip_keeps_every_level_and_the_state_hash() {
    let (source, header, snap) = level_source();
    let bytes = source.encode().expect("encode");
    let back = Source::decode(&bytes).expect("decode");
    assert_eq!(back.encode().expect("again"), bytes);
    assert!(strict_eq(&source, &back).is_ok());
    assert_eq!(back.state().level_roots.len(), 2);
    assert_eq!(back.git().as_bytes().len(), 20);
    let bound = bind(&source, header, snap).expect("bind");
    assert_eq!(bound.header_root(), header);
    assert_eq!(bound.snapshot_root(), snap);
    assert_eq!(bound.state_hash(), snap);
    assert_eq!(bound.source().selected_root().expect("root"), header);

    let (db, db_header, db_snap) = db_source();
    let db_bytes = db.encode().expect("db");
    assert_eq!(Source::decode(&db_bytes).expect("db decode").git().as_bytes().len(), 32);
    bind(&db, db_header, db_snap).expect("db bind");
}

#[test]
fn encoded_map_is_exactly_five_keys() {
    let (source, _, _) = level_source();
    let Value::Map(pairs) = ce::decode(&source.encode().expect("encode")).expect("ce") else {
        panic!("srcs was not a map");
    };
    let names: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(names, ["version", "tree", "state", "git", "policy"]);
    assert_eq!(pairs[0].1, Value::Int(1));
    let Value::Map(state) = &pairs[2].1 else {
        panic!("state was not a map");
    };
    assert_eq!(state.len(), 2);
    assert_eq!(state[0].0, "db_root");
    assert_eq!(state[1].0, "level_roots");
}

/// a `version` other than 1 is `Unsupported`, so an older verifier
/// can say what it did not understand; a version that is no integer is still a
/// bad section.
#[test]
fn a_source_version_other_than_one_is_unsupported() {
    let (source, _, _) = level_source();
    let with_version = |version: Value| {
        let Value::Map(mut pairs) = ce::decode(&source.encode().expect("encode")).expect("ce") else {
            panic!("srcs was not a map");
        };
        pairs[0].1 = version;
        ce::encode(&Value::Map(pairs)).expect("re-encode")
    };
    for other in [0, 2, 3, -1, 1 << 40] {
        let err = Source::decode(&with_version(Value::Int(other))).expect_err("another version");
        assert!(matches!(err, Error::Unsupported { supported: (1, 0), .. }), "{other}: {err}");
    }
    let Err(Error::Unsupported { found, .. }) = Source::decode(&with_version(Value::Int(2))) else { panic!("version 2") };
    assert_eq!(found, (2, 0));
    let err = Source::decode(&with_version(Value::Str("1".into()))).expect_err("not an integer");
    assert_eq!(tampered(err), "source section");
    Source::decode(&with_version(Value::Int(1))).expect("version 1 decodes");
}

#[test]
fn level_zero_is_not_the_database() {
    let state = state_of(0x11, &[(0, 0x22)]);
    let snap = state.hash().expect("hash");
    let level = source_with(Tree::Level(0), state.clone(), 20);
    let db = source_with(Tree::Db, state, 20);
    assert_eq!(level.selected_root().expect("level"), blob(0x22));
    assert_eq!(db.selected_root().expect("db"), blob(0x11));
    assert_eq!(tampered(bind(&level, blob(0x11), snap).expect_err("db as level")), "header root");
    bind(&level, blob(0x22), snap).expect("level 0");
    assert_eq!(tampered(strict_eq(&level, &db).expect_err("tree")), "source tree");
}

#[test]
fn missing_level_is_header_root() {
    let source = source_with(Tree::Level(1), state_of(0x11, &[(0, 0x22), (2, 0x33)]), 20);
    let back = Source::decode(&source.encode().expect("encode")).expect("decode");
    assert_eq!(tampered(back.selected_root().expect_err("missing")), "header root");
    let snap = back.state().hash().expect("hash");
    assert_eq!(tampered(bind(&back, blob(0x22), snap).expect_err("bind")), "header root");
}

#[test]
fn header_root_must_equal_the_selected_root() {
    let (source, header, snap) = level_source();
    let other = state_of(0x11, &[(0, 0x22), (2, 0x34)]);
    let moved = source_with(Tree::Level(2), other, 20);
    assert_ne!(moved.selected_root().expect("moved"), header);
    assert_eq!(tampered(bind(&moved, header, snap).expect_err("header")), "header root");
    for byte in [0x11, 0x22, 0x34] {
        assert_eq!(tampered(bind(&source, blob(byte), snap).expect_err("other root")), "header root");
    }
    let (db, db_header, db_snap) = db_source();
    assert_eq!(tampered(bind(&db, blob(0x99), db_snap).expect_err("db header")), "header root");
    bind(&db, db_header, db_snap).expect("db");
}

#[test]
fn wrong_header_is_reported_before_the_snapshot() {
    let (source, header, snap) = level_source();
    let mut bad_header = header;
    bad_header.0[0] ^= 0xff;
    let mut bad_snap = snap;
    bad_snap.0[0] ^= 0xff;
    assert_eq!(tampered(bind(&source, bad_header, bad_snap).expect_err("both")), "header root");
    assert_eq!(tampered(bind(&source, header, bad_snap).expect_err("snap")), "snapshot root");
}

#[test]
fn state_hash_must_match_the_snapshot() {
    let (source, header, snap) = level_source();
    let other = state_of(0x11, &[(0, 0x23), (2, 0x33)]).hash().expect("other");
    assert_ne!(other, snap);
    assert_eq!(tampered(bind(&source, header, other).expect_err("snapshot")), "snapshot root");
}

#[test]
fn zero_root_decodes_and_does_not_bind() {
    let source = source_with(
        Tree::Db,
        State {
            db_root: Hash::ZERO,
            level_roots: Vec::new(),
        },
        20,
    );
    Source::decode(&source.encode().expect("encode")).expect("frame allows zero");
    let err = bind(&source, Hash::ZERO, Hash::ZERO).expect_err("hash");
    assert_eq!(invalid(err), "state roots must not be zero");
}

#[test]
fn strict_eq_names_the_field() {
    let state = state_of(0x11, &[(0, 0x22), (2, 0x33)]);
    let left = source_with(Tree::Level(2), state.clone(), 20);
    assert!(strict_eq(&left, &left).is_ok());
    let other_git = Source::new(Tree::Level(2), state.clone(), GitId::from_oid(&[0x45; 20]).expect("oid"), [0x55; 32]).expect("git");
    assert_eq!(tampered(strict_eq(&left, &other_git).expect_err("git")), "source git");
    let other_policy = Source::new(Tree::Level(2), state, GitId::from_oid(&[0x44; 20]).expect("oid"), [0x56; 32]).expect("policy");
    assert_eq!(tampered(strict_eq(&left, &other_policy).expect_err("policy")), "source policy");
}

#[test]
fn strict_eq_includes_unselected_levels() {
    let left = source_with(Tree::Level(2), state_of(0x11, &[(0, 0x22), (2, 0x33)]), 20);
    let right = source_with(Tree::Level(2), state_of(0x11, &[(0, 0x99), (2, 0x33)]), 20);
    assert_eq!(left.selected_root().expect("left"), right.selected_root().expect("right"));
    assert_eq!(tampered(strict_eq(&left, &right).expect_err("state")), "source state");
}

#[test]
fn every_level_fits_under_the_cap() {
    let levels: Vec<(u8, u8)> = (0u8..=255).map(|level| (level, 0x10)).collect();
    let state = state_of(0x11, &levels);
    let snap = state.hash().expect("hash");
    let source = source_with(Tree::Db, state, 20);
    let bytes = source.encode().expect("encode");
    assert!(bytes.len() <= 12_288, "{}", bytes.len());
    let back = Source::decode(&bytes).expect("decode");
    assert_eq!(back.state().level_roots.len(), 256);
    bind(&source, blob(0x11), snap).expect("bind");
}

#[test]
fn decode_rejects_every_extra_key() {
    let bytes = level_source().0.encode().expect("encode");
    for key in ["as_of_ms", "seen", "created_ms", "extra", "schema"] {
        let extra = rewrite(&bytes, |pairs| pairs.push((key.to_owned(), Value::Int(1))));
        assert_eq!(tampered(Source::decode(&extra).expect_err(key)), "source section", "{key}");
        let inside = rewrite(&bytes, |pairs| {
            let Value::Map(state) = &mut pairs[2].1 else {
                panic!("state");
            };
            state.push((key.to_owned(), Value::Int(1)));
        });
        assert_eq!(tampered(Source::decode(&inside).expect_err(key)), "source section", "{key}");
    }
}

#[test]
fn decode_rejects_a_bad_shape() {
    let bytes = level_source().0.encode().expect("encode");
    let swapped = rewrite(&bytes, |pairs| pairs.swap(3, 4));
    assert_eq!(tampered(Source::decode(&swapped).expect_err("order")), "source section");
    let version = rewrite(&bytes, |pairs| pairs[0].1 = Value::Int(2));
    assert!(matches!(Source::decode(&version).expect_err("version"), Error::Unsupported { found: (2, 0), supported: (1, 0) }), "another version is unsupported");
    let bool_version = rewrite(&bytes, |pairs| pairs[0].1 = Value::Bool(true));
    assert_eq!(tampered(Source::decode(&bool_version).expect_err("version")), "source section");
    let null_state = rewrite(&bytes, |pairs| pairs[2].1 = Value::Null);
    assert_eq!(tampered(Source::decode(&null_state).expect_err("null")), "source section");
    let short_git = rewrite(&bytes, |pairs| pairs[3].1 = Value::Bytes(vec![0x44; 16]));
    assert_eq!(tampered(Source::decode(&short_git).expect_err("git")), "source section");
    let short_policy = rewrite(&bytes, |pairs| pairs[4].1 = Value::Bytes(vec![0x55; 16]));
    assert_eq!(tampered(Source::decode(&short_policy).expect_err("policy")), "source section");
    let mut trailed = bytes;
    trailed.push(0);
    assert_eq!(tampered(Source::decode(&trailed).expect_err("trail")), "source section");
    let unordered = Source::new(
        Tree::Level(2),
        state_of(0x11, &[(2, 0x33), (0, 0x22)]),
        GitId::from_oid(&[0x44; 20]).expect("oid"),
        [0x55; 32],
    );
    assert_eq!(invalid(unordered.expect_err("order")), "state levels must strictly ascend");
}

#[test]
fn over_cap_is_limit_before_decode() {
    assert_eq!(limit(Source::decode(&vec![0; 12_289]).expect_err("len")), ("source section", 12_288));
    assert_eq!(limit(Source::decode(&[0x08, 0x81, 0x02]).expect_err("count")), ("source section", 256));
}

#[test]
fn git_oid_rejects_a_name_or_a_path() {
    for text in ["main", "refs/heads/main", ".", "crates/engine", "repo.git"] {
        assert!(GitId::from_oid(text.as_bytes()).is_err(), "{text}");
        assert!(GitId::from_ref_name(text).is_err(), "{text}");
    }
    assert!(GitId::from_oid(&[0xab; 19]).is_err());
    assert!(GitId::from_oid(&[0xab; 21]).is_err());
    assert!(GitId::from_oid(&[0xab; 33]).is_err());
    assert_eq!(GitId::from_oid(&[0xab; 20]).expect("sha1").as_bytes().len(), 20);
    assert_eq!(GitId::from_oid(&[0xcd; 32]).expect("sha256").as_bytes().len(), 32);
}

#[test]
fn ref_name_is_not_an_oid_even_at_oid_length() {
    let name20 = "abcdefghijabcdefghij";
    assert_eq!(name20.len(), 20);
    assert!(GitId::from_oid(name20.as_bytes()).is_ok());
    assert_eq!(
        invalid(GitId::from_ref_name(name20).expect_err("20")),
        "a branch name or a repository path is not a git object id"
    );
}

#[test]
fn no_ticket_refuses_all_three_entries() {
    let bound = bound_level();
    let none: Option<&Ticket> = None;
    assert_eq!(
        invalid(check_build(none, &bound, HeldSet::none()).expect_err("build")),
        "formal write is closed until a publish ticket is issued"
    );
    assert_eq!(
        invalid(check_snapshot_message(none, &bound, HeldSet::none()).expect_err("snapshot")),
        "snapshot message is closed until a publish ticket is issued"
    );
    assert_eq!(
        invalid(check_release_message(none, &bound, HeldSet::none()).expect_err("release")),
        "release message is closed until a publish ticket is issued"
    );
}

#[test]
fn the_production_ticket_type_fits_the_gate() {
    let bound = bound_level();
    let none: Option<&PublishTicket> = None;
    assert!(check_build(none, &bound, HeldSet::none()).is_err());
    assert!(check_snapshot_message(none, &bound, HeldSet::none()).is_err());
    assert!(check_release_message(none, &bound, HeldSet::none()).is_err());
}

#[test]
fn a_matching_ticket_clears_each_entry() {
    let bound = bound_level();
    let ticket = ticket_for(&bound);
    let build = check_build(Some(&ticket), &bound, HeldSet::none()).expect("build");
    assert_eq!(build.entry(), Entry::Build);
    assert_eq!(build.header_root(), bound.header_root());
    assert_eq!(build.state_hash(), bound.state_hash());
    assert_eq!(
        check_snapshot_message(Some(&ticket), &bound, HeldSet::none()).expect("snapshot").entry(),
        Entry::SnapshotMessage
    );
    assert_eq!(
        check_release_message(Some(&ticket), &bound, HeldSet::none()).expect("release").entry(),
        Entry::ReleaseMessage
    );
}

#[test]
fn a_ticket_for_another_state_is_refused_by_all_three() {
    let bound = bound_level();
    let mut other_state = ticket_for(&bound);
    other_state.state.level_roots[0].1 = blob(0x99);
    let mut other_hash = ticket_for(&bound);
    other_hash.hash.0[0] ^= 1;
    for (ticket, what) in [(&other_state, "ticket state"), (&other_hash, "ticket state hash")] {
        assert_eq!(tampered(check_build(Some(ticket), &bound, HeldSet::none()).expect_err("build")), what);
        assert_eq!(tampered(check_snapshot_message(Some(ticket), &bound, HeldSet::none()).expect_err("snap")), what);
        assert_eq!(tampered(check_release_message(Some(ticket), &bound, HeldSet::none()).expect_err("rel")), what);
    }
}

#[test]
fn any_held_blocks_all_three_even_with_a_matching_ticket() {
    let bound = bound_level();
    let ticket = ticket_for(&bound);
    for count in [1, 2, u64::MAX] {
        let held = HeldSet::from_count(count);
        assert_eq!(pending(check_build(Some(&ticket), &bound, held).expect_err("build")), count);
        assert_eq!(pending(check_snapshot_message(Some(&ticket), &bound, held).expect_err("snap")), count);
        assert_eq!(pending(check_release_message(Some(&ticket), &bound, held).expect_err("rel")), count);
    }
    let none: Option<&Ticket> = None;
    assert_eq!(pending(check_build(none, &bound, HeldSet::from_count(1)).expect_err("no ticket")), 1);
}

struct Case {
    fields: Vec<(String, String)>,
}

impl Case {
    fn get(&self, key: &str) -> &str {
        self.fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("case has no {key}"))
    }

    fn opt(&self, key: &str) -> Option<&str> {
        self.fields.iter().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
    }
}

fn parse_cases(text: &str) -> Vec<Case> {
    let start = text.find("\"cases\": [").expect("cases");
    let bytes = &text.as_bytes()[start..];
    let mut out = Vec::new();
    let mut i = "\"cases\": [".len();
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                i += 1;
                let mut fields = Vec::new();
                loop {
                    while bytes[i] == b' ' || bytes[i] == b'\n' || bytes[i] == b',' {
                        i += 1;
                    }
                    if bytes[i] == b'}' {
                        i += 1;
                        break;
                    }
                    assert_eq!(bytes[i], b'"');
                    let (key, next) = read_string(bytes, i);
                    i = next;
                    assert_eq!(bytes[i], b':');
                    i += 1;
                    while bytes[i] == b' ' {
                        i += 1;
                    }
                    if bytes[i] == b'"' {
                        let (value, next) = read_string(bytes, i);
                        i = next;
                        fields.push((key, value));
                    } else {
                        let begin = i;
                        while !matches!(bytes[i], b',' | b'\n' | b'}') {
                            i += 1;
                        }
                        fields.push((key, String::from_utf8(bytes[begin..i].to_vec()).expect("scalar")));
                    }
                }
                out.push(Case { fields });
            }
            b']' => break,
            _ => i += 1,
        }
    }
    out
}

fn read_string(bytes: &[u8], start: usize) -> (String, usize) {
    let mut i = start + 1;
    while bytes[i] != b'"' {
        assert_ne!(bytes[i], b'\\', "escapes are not used in srcs_vectors.json");
        i += 1;
    }
    (String::from_utf8(bytes[start + 1..i].to_vec()).expect("utf8"), i + 1)
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    ok: bool,
    kind: String,
    what: String,
    max: Option<u64>,
}

fn outcome_of(err: &Error) -> Outcome {
    let (kind, what, max) = match err {
        Error::Limit { what, max } => ("limit", (*what).to_owned(), Some(*max)),
        Error::Tampered { what } => ("tampered", (*what).to_owned(), None),
        Error::Unsupported { supported: (1, 0), .. } => ("unsupported", "source version".to_owned(), None),
        Error::Pending { count } => ("pending", count.to_string(), None),
        Error::Invalid { what } if what.ends_with("until a publish ticket is issued") => ("invalid", "no ticket".to_owned(), None),
        other => panic!("unexpected error {other}"),
    };
    Outcome {
        ok: false,
        kind: kind.to_owned(),
        what,
        max,
    }
}

fn expected_of(case: &Case) -> Outcome {
    if case.get("ok") == "true" {
        return Outcome {
            ok: true,
            kind: String::new(),
            what: String::new(),
            max: None,
        };
    }
    Outcome {
        ok: false,
        kind: case.get("error").to_owned(),
        what: case.get("what").to_owned(),
        max: case.opt("max").map(|m| m.parse().expect("max")),
    }
}

fn check_payload(payload: &[u8], header: Hash) -> Result<Source, Error> {
    let source = Source::decode(payload)?;
    if source.selected_root()? != header {
        return Err(Error::Tampered { what: "header root" });
    }
    Ok(source)
}

fn parse_levels(text: &str) -> Option<Vec<(u8, Hash)>> {
    let mut out = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    for item in text.split(',') {
        let (number, root) = item.split_once(':').expect("level item");
        let number: i64 = number.parse().expect("level number");
        let number = u8::try_from(number).ok()?;
        out.push((number, Hash(unhex(root).try_into().expect("root"))));
    }
    Some(out)
}

fn build_source(case: &Case) -> Option<Source> {
    let tree = match case.get("tree") {
        "db" => Tree::Db,
        other => {
            let number: i64 = other.strip_prefix("level:").expect("tree").parse().expect("level");
            Tree::Level(u8::try_from(number).ok()?)
        }
    };
    let state = State {
        db_root: Hash(unhex(case.get("db")).try_into().expect("db")),
        level_roots: parse_levels(case.get("levels"))?,
    };
    let git = GitId::from_oid(&unhex(case.get("git"))).ok()?;
    let policy: [u8; 32] = unhex(case.get("policy")).try_into().ok()?;
    Source::new(tree, state, git, policy).ok()
}

#[test]
fn python_reference_vectors_agree() {
    let cases = parse_cases(VECTORS);
    assert!(cases.len() >= 70, "{}", cases.len());
    let mut compared = 0;
    for case in &cases {
        let name = case.get("name");
        let expected = expected_of(case);
        match case.get("kind") {
            "raw" => {
                let header = Hash(unhex(case.get("header")).try_into().expect("header"));
                let got = match check_payload(&unhex(case.get("payload")), header) {
                    Ok(_) => Outcome {
                        ok: true,
                        kind: String::new(),
                        what: String::new(),
                        max: None,
                    },
                    Err(err) => outcome_of(&err),
                };
                assert_eq!(got, expected, "{name}");
            }
            "encode" => {
                let header = Hash(unhex(case.get("header")).try_into().expect("header"));
                let Some(source) = build_source(case) else {
                    assert!(!expected.ok, "{name}: python accepted what rust cannot build");
                    compared += 1;
                    continue;
                };
                let step = source.encode().and_then(|bytes| check_payload(&bytes, header).map(|back| (bytes, back)));
                match step {
                    Ok((bytes, back)) => {
                        assert!(expected.ok, "{name}: rust accepted what python refused");
                        assert_eq!(hex(&bytes), case.get("ce"), "{name}");
                        assert_eq!(hex(&back.state().hash().expect("hash").0), case.get("state_hash"), "{name}");
                    }
                    Err(err) => assert_eq!(outcome_of(&err), expected, "{name}"),
                }
            }
            "gate" => {
                let bound = bound_level();
                let mut ticket = ticket_for(&bound);
                let given = match case.get("ticket") {
                    "none" => None,
                    "good" => Some(&ticket),
                    "bad_state" => {
                        ticket.state.db_root = blob(0x98);
                        Some(&ticket)
                    }
                    "bad_hash" => {
                        ticket.hash.0[0] ^= 1;
                        Some(&ticket)
                    }
                    other => panic!("ticket {other}"),
                };
                let held = HeldSet::from_count(case.get("held").parse().expect("held"));
                let result = match case.get("entry") {
                    "build" => check_build(given, &bound, held),
                    "snapshot" => check_snapshot_message(given, &bound, held),
                    "release" => check_release_message(given, &bound, held),
                    other => panic!("entry {other}"),
                };
                let got = match result {
                    Ok(_) => Outcome {
                        ok: true,
                        kind: String::new(),
                        what: String::new(),
                        max: None,
                    },
                    Err(err) => outcome_of(&err),
                };
                assert_eq!(got, expected, "{name}");
            }
            other => panic!("kind {other}"),
        }
        compared += 1;
    }
    assert_eq!(compared, cases.len());
}

fn bound_level() -> Bound {
    let (source, header, snap) = level_source();
    bind(&source, header, snap).expect("bind")
}

fn level_source() -> (Source, Hash, Hash) {
    let state = state_of(0x11, &[(0, 0x22), (2, 0x33)]);
    let snap = state.hash().expect("hash");
    (source_with(Tree::Level(2), state, 20), blob(0x33), snap)
}

fn db_source() -> (Source, Hash, Hash) {
    let state = state_of(0x11, &[]);
    let snap = state.hash().expect("hash");
    (source_with(Tree::Db, state, 32), blob(0x11), snap)
}

fn source_with(tree: Tree, state: State, git_len: usize) -> Source {
    Source::new(tree, state, GitId::from_oid(&vec![0x44; git_len]).expect("oid"), [0x55; 32]).expect("source")
}

fn state_of(db: u8, levels: &[(u8, u8)]) -> State {
    State {
        db_root: blob(db),
        level_roots: levels.iter().map(|(level, byte)| (*level, blob(*byte))).collect(),
    }
}

fn blob(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn rewrite(bytes: &[u8], edit: impl FnOnce(&mut Vec<(String, Value)>)) -> Vec<u8> {
    let Value::Map(mut pairs) = ce::decode(bytes).expect("map") else {
        panic!("map");
    };
    edit(&mut pairs);
    ce::encode(&Value::Map(pairs)).expect("encode")
}

fn tampered(err: Error) -> &'static str {
    match err {
        Error::Tampered { what } => what,
        other => panic!("expected tampered, got {other}"),
    }
}

fn invalid(err: Error) -> String {
    match err {
        Error::Invalid { what } => what,
        other => panic!("expected invalid, got {other}"),
    }
}

fn limit(err: Error) -> (&'static str, u64) {
    match err {
        Error::Limit { what, max } => (what, max),
        other => panic!("expected limit, got {other}"),
    }
}

fn pending(err: Error) -> u64 {
    match err {
        Error::Pending { count } => count,
        other => panic!("expected pending, got {other}"),
    }
}

/// a real `PublishTicket` from a fresh root replay of a synthetic
/// anchored Git history, and the formal body built from the replayed store.
#[cfg(feature = "store")]
mod real {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::ci_common::{Edit, Line, MNT, OWN, Repo, genesis, insert_step, notes};
    use super::e6b_support::*;
    use super::replay_common::T0;
    use super::*;
    use cretula::build::{
        ACCEL_PATH, BundleKey, BundlePick, BundleSpec, DumpSource, FormalBody, FormalSpec, FreezeProfile, PROFILE_PATH, TrustedGit, accel_file,
        build_formal_body, build_pack,
    };
    use cretula::gitsrc::Oid;
    use cretula::crc32c::crc32c;
    use cretula::frozen::pack::{Candidate, bind_release};
    use cretula::frozen::source::{OwnerPoint, PublishedRecord, source_of};
    use cretula::frozen_profile::{ProfileTree, ReleaseProfile};
    use cretula::j1_ci::{self, PublishRequest};
    use cretula::storage::log::StoreSnapshot;
    use cretula::storage::{open_snapshot, vfs::OsVfs};
    use cretula::vtx::{self, Dump};

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(tag: &str) -> Tmp {
        let dir = std::env::temp_dir().join(format!("e6b-source-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        Tmp(dir)
    }

    /// `G` (with a release key and the approved profile `p`), then `A`
    /// (notes `a00000`, `a00001`), then `B` (notes `b00000` to `b00002`),
    /// then `C` (`c00000`).
    fn repo_for(p: &ReleaseProfile) -> Repo {
        let mut line = Line::new(&root_with(p));
        line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
        line.push("B", "A", T0 + 20, &insert_step("ada", "b", 3));
        line.push("C", "B", T0 + 30, &insert_step("ada", "c", 1));
        line.materialize()
    }

    /// The trusted Git side with `main` the commit `main`.
    fn trusted<'a>(repo: &'a Repo, main: &'a Oid) -> TrustedGit<'a> {
        TrustedGit { repo: &repo.dir, main }
    }

    fn profile(columns: &[&str], cut_prefixes: &[&str], cut_fields: &[&str]) -> ReleaseProfile {
        db_profile(columns, cut_prefixes, cut_fields)
    }

    fn built(repo: &Repo, name: &str, record: Option<&PublishedRecord>, out: &Path, spec: &FormalSpec<'_>) -> Result<(PublishTicket, FormalBody), Error> {
        build(repo, name, record, out, spec)
    }

    fn ticket(repo: &Repo, name: &str, previous: Option<&str>, out: &Path) -> PublishTicket {
        let target = oid(repo, name);
        let prev = previous.map(|p| oid(repo, p));
        let trust = super::ci_common::trust_record(previous.is_some());
        j1_ci::publish(&PublishRequest { repo: &repo.dir, oid: &target, main: &target, trust: &trust, previous: prev.as_ref(), out, now_ms: 1, genesis: genesis() })
            .expect("publish")
            .ticket
    }

    fn open_store(file: &Path, tag: &str) -> (Tmp, StoreSnapshot) {
        let dir = tmp(tag);
        fs::copy(file, dir.0.join("mainline.vlog")).expect("copy");
        let snap = open_snapshot(OsVfs, &dir.0, "mainline", j1_ci::backend_config(genesis())).expect("open the published store");
        (dir, snap)
    }

    fn seal(scope: &str, sig: u8) -> Vec<u8> {
        ce::encode(&Value::Map(vec![
            ("scope".to_owned(), Value::Str(scope.to_owned())),
            ("root".to_owned(), Value::Bytes(vec![0x11; 32])),
            ("state".to_owned(), Value::Null),
            ("chain".to_owned(), Value::Str("cretula/v1/seal".to_owned())),
            ("prev".to_owned(), Value::Null),
            ("seq".to_owned(), Value::Int(1)),
            ("actor".to_owned(), Value::Str("owner".to_owned())),
            ("time_ms".to_owned(), Value::Int(1)),
            ("alg".to_owned(), Value::Str("ed25519".to_owned())),
            ("public_key".to_owned(), Value::Bytes(vec![0x22; 32])),
            ("signature".to_owned(), Value::Bytes(vec![sig; 64])),
        ]))
        .expect("seal")
    }

    /// `body || pack_hash || trailer` with structural seals; the frame is
    /// read, not trusted.
    fn file_of(body: &FormalBody) -> Vec<u8> {
        let release = seal("release", 0x09);
        let snapshot = seal("snapshot", 0x0a);
        let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
        let mut trailer = Vec::new();
        trailer.extend_from_slice(b"VTRL");
        trailer.extend_from_slice(&1u16.to_le_bytes());
        trailer.extend_from_slice(&2u16.to_le_bytes());
        trailer.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
        for (kind, bytes) in [(1u16, &release), (2, &snapshot)] {
            trailer.extend_from_slice(&kind.to_le_bytes());
            trailer.extend_from_slice(&u32::try_from(bytes.len()).expect("item").to_le_bytes());
            trailer.extend_from_slice(bytes);
        }
        let crc = crc32c(&trailer);
        trailer.extend_from_slice(&crc.to_le_bytes());
        let mut file = body.body().to_vec();
        file.extend_from_slice(&body.pack_hash().0);
        file.extend_from_slice(&trailer);
        file
    }

    fn section(file: &[u8], kind: u16) -> Option<&[u8]> {
        let count = u32::from_le_bytes(file[84..88].try_into().expect("count")) as usize;
        for index in 0..count {
            let at = 96 + index * 32;
            if u16::from_le_bytes(file[at..at + 2].try_into().expect("kind")) == kind {
                let off = u64::from_le_bytes(file[at + 8..at + 16].try_into().expect("off")) as usize;
                let len = u64::from_le_bytes(file[at + 16..at + 24].try_into().expect("len")) as usize;
                return Some(&file[off..off + len]);
            }
        }
        None
    }

    fn keys_of(bytes: &[u8]) -> Vec<String> {
        let Value::Map(pairs) = ce::decode(bytes).expect("map") else { panic!("map") };
        pairs.into_iter().map(|(key, _)| key).collect()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    #[test]
    fn every_section_is_built_from_the_replayed_rows() {
        let p = profile(&["w"], &["a"], &[]);
        let repo = repo_for(&p);
        let dir = tmp("rows");
        let (t, body) = built(&repo, "B", None, &dir.0.join("s.vlog"), &spec(&p)).expect("formal build");
        let file = file_of(&body);
        let candidate = Candidate::open(&file).expect("formal candidate");
        assert_eq!(candidate.root(), t.state().db_root, "header root is the state's database root");
        assert_eq!(candidate.profile_hash(), p.profile_hash().expect("profile hash"));
        assert_eq!(body.profile_hash(), candidate.profile_hash());
        let bound = bind_release(&file, &candidate, &p).expect("the slice rebuilds from RECS and PROOF");
        let notes_table = bound.contents.tables.iter().find(|table| table.name == "notes").expect("notes");
        let ids: Vec<&str> = notes_table.records.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, ["b00000", "b00001", "b00002"], "rows under the cut prefix are not delivered");
        assert_eq!(notes_table.cut_prefixes, vec!["a".to_owned()]);
        assert!(bound.contents.tables.iter().filter(|table| table.name != "notes").all(|table| table.cut), "a table the profile does not keep is cut whole");
        let src = source_of(&t, Tree::Db).expect("source");
        let srcs = section(body.body(), 13).expect("SRCS");
        assert_eq!(srcs, src.encode().expect("encode").as_slice());
        assert_eq!(keys_of(srcs), ["version", "tree", "state", "git", "policy"]);
        assert_eq!(src.git().as_bytes(), t.git());
        assert_eq!(*src.policy(), t.config().0);
        assert_eq!(src.state(), t.state());
        let reqm = section(body.body(), 15).expect("REQM");
        assert_eq!(keys_of(reqm), ["version", "tree", "tables"], "the profile has exactly three keys");
        assert_eq!(reqm, p.to_ce().expect("ce").as_slice());
        assert!(section(body.body(), 14).is_some_and(|slcw| slcw.len() > 8), "SLCW is a real skeleton");
        let mut dump = DumpSource::new();
        dump.add_dump(Dump {
            table: "notes".to_owned(),
            scope: "all".to_owned(),
            records: notes("b", 3, 1).into_iter().map(|rec| vtx::Record::Live { id: rec.id, fields: rec.fields }).collect(),
        })
        .expect("dump");
        let pack = build_pack(&dump, &FreezeProfile::default()).expect("E6a pack");
        for kind in [1u16, 2, 3, 4, 5, 7, 12] {
            assert_eq!(section(body.body(), kind), section(&pack, kind), "section {kind} is the E6a section of the same rows");
        }
    }

    #[test]
    fn two_independent_replays_build_the_same_body() {
        let p = profile(&["w"], &["a"], &[]);
        let repo = repo_for(&p);
        let dir = tmp("two");
        let (t1, b1) = built(&repo, "B", None, &dir.0.join("one.vlog"), &spec(&p)).expect("one");
        let (t2, b2) = built(&repo, "B", None, &dir.0.join("two.vlog"), &spec(&p)).expect("two");
        assert_eq!(t1.encode(), t2.encode());
        assert_eq!(b1.body(), b2.body());
        assert_eq!(b1.pack_hash(), b2.pack_hash());
        assert_eq!(b1.ticket_bytes(), t1.encode().as_slice(), "the body carries the ticket it was built under");
        assert_eq!(b1.approved_profile(), &p, "and the approved profile of its commit");
        let other = profile(&["w"], &["b"], &[]);
        let repo_other = repo_for(&other);
        let (_, b3) = built(&repo_other, "B", None, &dir.0.join("three.vlog"), &spec(&other)).expect("three");
        assert_eq!(b3.approved_profile(), &other);
        assert_ne!(b1.body(), b3.body(), "another profile is another body");
        assert_ne!(b1.profile_hash(), b3.profile_hash());
    }

    #[test]
    fn a_ticket_builds_only_from_its_own_store() {
        let p = profile(&["w"], &["a"], &[]);
        let repo = repo_for(&p);
        let dir = tmp("own");
        let t_b = ticket(&repo, "B", None, &dir.0.join("b.vlog"));
        let t_a = ticket(&repo, "A", None, &dir.0.join("a.vlog"));
        let (_keep_b, store_b) = open_store(&dir.0.join("b.vlog"), "own-b");
        let (_keep_a, store_a) = open_store(&dir.0.join("a.vlog"), "own-a");
        let main = oid(&repo, "C");
        let g = trusted(&repo, &main);
        let ok = build_formal_body(&t_b, &store_b, &g, &spec(&p), None).expect("its own store");
        assert_eq!(ok.state_hash(), t_b.state_hash());
        assert!(build_formal_body(&t_b, &store_a, &g, &spec(&p), None).is_err(), "the ticket of B on the store of A");
        assert!(build_formal_body(&t_a, &store_b, &g, &spec(&p), None).is_err(), "the ticket of A on the store of B");
        let other = {
            let mut line = Line::new(&root_with(&p));
            line.push("B", "G", T0 + 10, &insert_step("ada", "b", 4));
            line.materialize()
        };
        let t_o = ticket(&other, "B", None, &dir.0.join("o.vlog"));
        assert!(build_formal_body(&t_o, &store_b, &g, &spec(&p), None).is_err(), "the ticket of another history");
        let same_rows = {
            let mut line = Line::new(&root_with(&p));
            line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
            line.push("B", "A", T0 + 21, &insert_step("ada", "b", 3));
            line.materialize()
        };
        let t_s = ticket(&same_rows, "B", None, &dir.0.join("s.vlog"));
        assert_eq!(t_s.state(), t_b.state(), "the fixture reaches the same state");
        assert_ne!(t_s.git(), t_b.git());
        assert!(build_formal_body(&t_s, &store_b, &g, &spec(&p), None).is_err(), "the ticket of the same rows from another commit");
    }

    /// the target of a formal build is on the trusted main's
    /// first-parent chain, whatever the caller of the lower layer says.
    #[test]
    fn the_target_must_be_on_the_trusted_main() {
        let p = profile(&["w"], &[], &[]);
        let repo = repo_for(&p);
        let dir = tmp("onmain");
        let t_b = ticket(&repo, "B", None, &dir.0.join("b.vlog"));
        let (_keep, store_b) = open_store(&dir.0.join("b.vlog"), "onmain-b");
        for (main, ok) in [("A", false), ("G", false), ("B", true), ("C", true)] {
            let main = oid(&repo, main);
            let got = build_formal_body(&t_b, &store_b, &trusted(&repo, &main), &spec(&p), None);
            if ok {
                got.expect("the target is on the chain of main");
            } else {
                assert_eq!(tampered(got.expect_err("main is behind the target")), "the target is not on the trusted main");
            }
        }
    }

    #[test]
    fn the_profile_must_fit_the_tree() {
        let dir = tmp("fit");
        let level = ReleaseProfile { tree: ProfileTree::Level(1), tables: Vec::new() };
        let repo_level = repo_for(&level);
        let err = built(&repo_level, "B", None, &dir.0.join("a.vlog"), &FormalSpec { tree: Tree::Db, ..spec(&level) }).expect_err("a level profile on the database");
        assert!(invalid(err).contains("another tree"));
        let p = profile(&["w"], &[], &[]);
        let repo = repo_for(&p);
        let at_level = FormalSpec { tree: Tree::Level(1), ..spec(&p) };
        assert!(built(&repo, "B", None, &dir.0.join("b.vlog"), &at_level).is_err(), "the state lists no level");
        let at_level = FormalSpec { tree: Tree::Level(0), ..spec(&level) };
        assert!(built(&repo_level, "B", None, &dir.0.join("c.vlog"), &at_level).is_err(), "level 0 is a level, not the database");
    }

    #[test]
    fn a_field_outside_columns_is_refused_and_a_cut_field_is_not_opened() {
        let dir = tmp("cols");
        let none = profile(&[], &[], &[]);
        let err = built(&repo_for(&none), "B", None, &dir.0.join("a.vlog"), &spec(&none)).expect_err("w is not in columns");
        assert!(invalid(err).contains("not in columns"));
        let sealed = profile(&[], &["a"], &["w"]);
        let (_, body) = built(&repo_for(&sealed), "B", None, &dir.0.join("b.vlog"), &spec(&sealed)).expect("w is cut");
        let file = file_of(&body);
        let bound = bind_release(&file, &Candidate::open(&file).expect("open"), &sealed).expect("bind");
        let rows = &bound.contents.tables.iter().find(|table| table.name == "notes").expect("notes").records;
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row.fields.iter().all(|field| field.name() == "w" && field.value().is_none())), "the value stays a commitment");
    }

    // ---------------------------------------------------------------- the approved profile

    /// The approved profile is the file of the target commit at
    /// the fixed path; nothing the caller holds replaces it.
    #[test]
    fn the_approved_profile_is_the_target_commits_own_file() {
        let (p1, p2) = (profile(&["w"], &["a"], &[]), profile(&["w"], &["b"], &[]));
        let mut line = Line::new(&root_with(&p1));
        line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
        let mut change = insert_step("ada", "b", 3);
        change.push(profile_edit(&p2));
        line.push("B", "A", T0 + 20, &change);
        let repo = line.materialize();
        let dir = tmp("h3");
        let (_, at_a) = built(&repo, "A", None, &dir.0.join("a.vlog"), &spec(&p1)).expect("A");
        assert_eq!(at_a.approved_profile(), &p1, "A carries the profile of G");
        let (_, at_b) = built(&repo, "B", None, &dir.0.join("b.vlog"), &spec(&p2)).expect("B");
        assert_eq!(at_b.approved_profile(), &p2, "B carries the profile its own commit changed");
        assert_eq!(at_b.profile_hash(), p2.profile_hash().expect("hash"));
        assert_eq!(section(at_b.body(), 15), Some(p2.to_ce().expect("ce").as_slice()), "REQM is that file");
        assert_ne!(at_a.profile_hash(), at_b.profile_hash());
    }

    #[test]
    fn a_commit_without_a_canonical_profile_file_builds_nothing() {
        let dir = tmp("h3-bad");
        let p = profile(&["w"], &[], &[]);
        let bare = {
            let mut line = Line::new(&[chain_edit()]);
            line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
            line.materialize()
        };
        let err = built(&bare, "B", None, &dir.0.join("none.vlog"), &spec(&p)).expect_err("no profile file");
        assert!(invalid(err).contains("no release profile file"));
        let garbage = {
            let mut line = Line::new(&[chain_edit(), (PROFILE_PATH.to_owned(), Some(b"not a profile".to_vec()))]);
            line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
            line.materialize()
        };
        assert!(built(&garbage, "B", None, &dir.0.join("garbage.vlog"), &spec(&p)).is_err(), "bytes that are not a profile");
        let mut loose = p.to_ce().expect("ce");
        loose.push(0);
        let padded = {
            let mut line = Line::new(&[chain_edit(), (PROFILE_PATH.to_owned(), Some(loose))]);
            line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
            line.materialize()
        };
        assert!(built(&padded, "B", None, &dir.0.join("padded.vlog"), &spec(&p)).is_err(), "a profile that is not the canonical bytes");
    }

    // ---------------------------------------------------------------- the release record

    fn h1_profile() -> ReleaseProfile {
        profile(&["w"], &[], &[])
    }

    fn first_release(repo: &Repo, dir: &Tmp, name: &str, fleet: &mut Fleet) -> PublishedRecord {
        released(repo, name, None, &dir.0, &spec(&h1_profile()), fleet).0
    }

    /// the previous position, the release head
    /// the ticket binds, and the last release all come from one record the
    /// engine verified with its pack. First publish, a normal continuation
    /// (also over an unreleased commit), and an owner point on a live history.
    #[test]
    fn the_record_gives_the_previous_point_the_release_head_and_the_last_release() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("h1");
        let rec_a = first_release(&repo, &dir, "A", &mut fleet(&p));
        let last = rec_a.last().expect("the record of A has a release");
        assert_eq!(last.git().as_bytes(), oid(&repo, "A").as_bytes(), "the source is the one the pack carries");
        assert_eq!(last.seq(), 2);
        assert_eq!(rec_a.release_head(), Some((last.seq(), last.seal_id())));
        let at = |record: Option<&PublishedRecord>, owner: Option<&OwnerPoint>, name: &str, out: &str| {
            built(&repo, name, record, &dir.0.join(out), &FormalSpec { owner_point: owner, ..spec(&p) })
        };
        let (t, body) = at(Some(&rec_a), None, "B", "ok.vlog").expect("B descends from the last release");
        assert_eq!(t.previous(), Some(oid(&repo, "A").as_bytes()), "the previous point is the record's");
        assert_eq!(t.release(), rec_a.release_head(), "the ticket binds the record's head");
        assert_eq!(body.previous(), rec_a.last(), "the body carries the verified last release");
        let (t, _) = at(Some(&rec_a), None, "C", "skip.vlog").expect("C over the unreleased B");
        assert_eq!(t.previous(), Some(oid(&repo, "A").as_bytes()));
        let live = owner_point(oid(&repo, "A").as_bytes(), oid(&repo, "A").as_bytes(), OWN);
        let err = at(Some(&rec_a), Some(&live), "B", "live.vlog").expect_err("an owner point on a live history");
        assert!(invalid(err).contains("rewritten history only"));
        let (t, body) = at(None, None, "B", "fresh.vlog").expect("the first publish");
        assert_eq!((t.previous(), t.release(), body.previous()), (None, None, None));
        let err = at(None, Some(&live), "B", "first-owner.vlog").expect_err("an owner point needs a release");
        assert!(invalid(err).contains("needs a previous release"));
    }

    /// the rewrite decision is made on the trusted main's chain.
    /// A last release that is on main but newer than the target is not a
    /// rewrite: the target is a step back, refused with or without an owner
    /// point; and a target that main has already passed is no trouble when
    /// the last release is its ancestor.
    #[test]
    fn a_target_older_than_the_last_release_is_a_step_back_and_never_a_rewrite() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("back");
        let rec_c = first_release(&repo, &dir, "C", &mut fleet(&p));
        let on_main = |name: &str, main: &str, record: &PublishedRecord, owner: Option<&OwnerPoint>, out: &str| {
            build_on(&repo, name, main, Some(record), &dir.0.join(out), &FormalSpec { owner_point: owner, ..spec(&p) })
        };
        let err = on_main("B", "C", &rec_c, None, "back0.vlog").expect_err("B is older than the last release C");
        assert!(invalid(err).contains("older than the last release"), "a step back, not a missing owner point");
        let (c, a) = (oid(&repo, "C"), oid(&repo, "A"));
        let signed = owner_point(c.as_bytes(), a.as_bytes(), OWN);
        let err = on_main("B", "C", &rec_c, Some(&signed), "back1.vlog").expect_err("an owner-signed point does not make a step back a rewrite");
        assert!(invalid(err).contains("older than the last release"));
        let rec_a = first_release(&repo, &dir, "A", &mut fleet(&p));
        on_main("B", "C", &rec_a, None, "ahead.vlog").expect("main is past the target; the last release is the target's ancestor");
    }

    /// the anti-rollback floor. Once a build ran on the record of B, the
    /// record of A (older, still a valid record) and the first-publish record
    /// are refused before anything is built, and a damaged floor stops.
    #[test]
    fn an_older_record_is_a_rollback_and_the_floor_refuses_it() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("floor");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
        assert_eq!(rec_b.last().expect("B").git().as_bytes(), oid(&repo, "B").as_bytes());
        let floor = fl.floor.clone();
        let on_floor = |record: Option<&PublishedRecord>, out: &str| build_with(&repo, "C", "C", record, &floor, &dir.0.join(out), &spec(&p));
        on_floor(Some(&rec_b), "c-on-b.vlog").expect("the newest record");
        let err = on_floor(Some(&rec_a), "c-on-a.vlog").expect_err("a record behind the floor");
        assert!(invalid(err).contains("trust-release-behind"));
        assert!(!dir.0.join("c-on-a.vlog").exists(), "nothing is built");
        let err = on_floor(None, "c-first.vlog").expect_err("the first-publish record after a release");
        assert!(invalid(err).contains("trust-release-behind"));
        // A record of another release at the floor's place is no record of it.
        let other = first_release(&repo, &dir, "C", &mut fleet(&p));
        assert_eq!(other.release_head().map(|h| h.0), rec_a.release_head().map(|h| h.0), "both at seq 2");
        let at_a = dir.0.join("at-a.floor");
        seed_first_floor(&at_a);
        build_with(&repo, "B", "B", Some(&rec_a), &at_a, &dir.0.join("b-on-a.vlog"), &spec(&p)).expect("the floor reaches A");
        let err = build_with(&repo, "C", "C", Some(&other), &at_a, &dir.0.join("beside.vlog"), &spec(&p)).expect_err("another release at seq 2");
        assert!(invalid(err).contains("trust-release-mismatch"));
        fs::write(&floor, b"not a floor").expect("damage the floor");
        assert_eq!(tampered(on_floor(Some(&rec_b), "c-damaged.vlog").expect_err("a damaged floor")), "publish floor file");
    }

    /// once a release exists, the floor file must be
    /// there. Deleted (or never made at a new path), it is no empty floor:
    /// the build on the older record, and on the newest, stops, and nothing
    /// is built or written.
    #[test]
    fn a_missing_floor_after_a_release_stops_the_build() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("no-floor");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
        let floor = fl.floor.clone();
        build_with(&repo, "C", "C", Some(&rec_b), &floor, &dir.0.join("c-on-b.vlog"), &spec(&p)).expect("the floor reaches B");
        fs::remove_file(&floor).expect("delete the floor");
        for (record, out) in [(&rec_a, "old.vlog"), (&rec_b, "new.vlog")] {
            let err = build_with(&repo, "C", "C", Some(record), &floor, &dir.0.join(out), &spec(&p)).expect_err("no floor file after a release");
            assert!(invalid(err).contains("floor file is missing"));
            assert!(!dir.0.join(out).exists(), "nothing is built");
            assert!(!floor.exists(), "and no floor is made up");
        }
        let fresh = dir.0.join("never-made.floor");
        let err = build_with(&repo, "C", "C", Some(&rec_a), &fresh, &dir.0.join("fresh.vlog"), &spec(&p)).expect_err("a new path is no empty floor");
        assert!(invalid(err).contains("floor file is missing"));
    }

    /// the floor moves only with a published
    /// output. A build on a newer record that fails leaves the floor bytes
    /// as they were; the next published build on it moves them, and never
    /// down.
    #[test]
    fn the_floor_moves_only_with_a_published_output() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("floor-commit");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let floor = fl.floor.clone();
        let before = fs::read(&floor).expect("the floor of the first publish");
        let err = build_with(&repo, "B", "A", Some(&rec_a), &floor, &dir.0.join("off-main.vlog"), &spec(&p)).expect_err("the target is not on the trusted main");
        assert!(invalid(err).contains("refused the ticket"), "a late refusal, after the floor was read");
        assert_eq!(fs::read(&floor).expect("floor"), before, "a failed build leaves the floor");
        build_with(&repo, "B", "B", Some(&rec_a), &floor, &dir.0.join("on-a.vlog"), &spec(&p)).expect("published on A");
        let at_a = fs::read(&floor).expect("floor");
        assert_ne!(at_a, before, "the published build moved the floor to A");
        let err = build_with(&repo, "B", "B", None, &floor, &dir.0.join("first-again.vlog"), &spec(&p)).expect_err("a first publish below the floor");
        assert!(invalid(err).contains("trust-release-behind"));
        assert_eq!(fs::read(&floor).expect("floor"), at_a, "never down");
    }

    /// the floor file is read again just before it is written. When
    /// another writer moved it past the record meanwhile, it is not lowered
    /// and the build is undetermined.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn a_floor_moved_meanwhile_is_never_lowered() {
        std::thread_local! {
            static AHEAD: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
        }
        fn moved(floor: &Path) {
            AHEAD.with(|ahead| fs::copy(ahead.borrow().as_ref().expect("armed"), floor).expect("the other writer"));
        }
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("floor-race");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
        let ahead = dir.0.join("ahead.floor");
        seed_first_floor(&ahead);
        build_with(&repo, "C", "C", Some(&rec_b), &ahead, &dir.0.join("c-on-b.vlog"), &spec(&p)).expect("a floor at B");
        let at_b = fs::read(&ahead).expect("floor");
        AHEAD.with(|slot| *slot.borrow_mut() = Some(ahead.clone()));
        cretula::j1_ci::arm_before_floor_advance(moved);
        let err = build_with(&repo, "C", "C", Some(&rec_a), &fl.floor, &dir.0.join("c-on-a.vlog"), &spec(&p)).expect_err("the floor moved past A meanwhile");
        assert!(invalid(err).contains("undetermined"));
        assert_eq!(fs::read(&fl.floor).expect("floor"), at_b, "not lowered to A");
    }

    /// A1: two builds on one floor, interleaved. The build on the
    /// older record A passed its first check; before it publishes, the build
    /// on B publishes and moves the floor to B. A takes the floor's lock,
    /// checks again, and stops: no output of A, and the floor stays at B.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn an_older_build_passed_while_it_waited_publishes_nothing() {
        std::thread_local! {
            static NEWER: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
        }
        fn newer_published(floor: &Path) {
            NEWER.with(|newer| fs::copy(newer.borrow().as_ref().expect("armed"), floor).expect("the newer build's floor"));
        }
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("floor-interleave");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
        let newer = dir.0.join("newer.floor");
        seed_first_floor(&newer);
        build_with(&repo, "C", "C", Some(&rec_b), &newer, &dir.0.join("c-on-b.vlog"), &spec(&p)).expect("the build on B");
        let at_b = fs::read(&newer).expect("floor");
        NEWER.with(|slot| *slot.borrow_mut() = Some(newer.clone()));
        cretula::j1_ci::arm_before_floor_lock(newer_published);
        let out = dir.0.join("c-on-a.vlog");
        let err = build_with(&repo, "C", "C", Some(&rec_a), &fl.floor, &out, &spec(&p)).expect_err("A was passed while it waited");
        assert!(invalid(err).contains("trust-release-behind"));
        assert!(!out.exists(), "the older build published nothing");
        assert_eq!(fs::read(&fl.floor).expect("floor"), at_b, "the floor stays at B");
        assert!(!lock_of(&fl.floor).exists(), "the lock went");
    }

    fn lock_of(floor: &Path) -> PathBuf {
        let mut name = floor.file_name().expect("name").to_os_string();
        name.push(".lock");
        floor.with_file_name(name)
    }

    /// A1: a floor whose lock is taken (another build publishing, or
    /// one that crashed) publishes nothing: `Busy`, the floor and the lock
    /// as they were. Once the lock is gone, the build publishes.
    #[test]
    fn a_taken_floor_lock_is_busy_and_publishes_nothing() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("floor-lock");
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let before = fs::read(&fl.floor).expect("floor");
        let lock = lock_of(&fl.floor);
        fs::write(&lock, b"pid 1\n").expect("another build's lock");
        let out = dir.0.join("b-on-a.vlog");
        let err = build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &out, &spec(&p)).expect_err("the lock is taken");
        let Error::Busy { what } = &err else { panic!("expected busy, got {err}") };
        assert!(what.contains("delete it by hand"), "{what}");
        assert!(!out.exists(), "nothing is published");
        assert_eq!(fs::read(&fl.floor).expect("floor"), before, "the floor is as it was");
        assert_eq!(fs::read(&lock).expect("lock"), b"pid 1\n", "another build's lock is not ours to remove");
        fs::remove_file(&lock).expect("the operator deletes it");
        build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &out, &spec(&p)).expect("the lock is free");
        assert!(out.exists());
        assert!(!lock.exists(), "the lock went");
        assert_ne!(fs::read(&fl.floor).expect("floor"), before, "and the floor moved to A");
    }

    /// a record opens only when its pack verifies in full and is the
    /// record's release head.
    #[test]
    fn a_record_opens_only_with_its_own_verified_pack() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("record");
        let mut fl = fleet(&p);
        let (rec_a, _, file_a) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let (rec_b, _, file_b) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
        let open = |trust: &[u8], pack: Option<&[u8]>| PublishedRecord::open(&device_cfg(), trust.to_vec(), pack.map(<[u8]>::to_vec), &fl.inputs);
        open(rec_b.trust(), Some(&file_b)).expect("the record of B");
        assert_eq!(tampered(open(rec_b.trust(), Some(&file_a)).expect_err("the pack of A for the record of B")), "previous release record");
        assert!(invalid(open(rec_b.trust(), None).expect_err("no pack")).contains("its pack is needed"));
        assert!(invalid(open(&first_trust(), Some(&file_a)).expect_err("a pack without a release")).contains("carries no pack"));
        assert!(open(rec_b.trust(), Some(&flip_selftest(&file_b))).is_err(), "a pack that does not verify in full");
        let other_profile = inputs_of(&profile(&["w"], &["a"], &[]));
        assert!(
            PublishedRecord::open(&device_cfg(), rec_b.trust().to_vec(), Some(file_b.clone()), &other_profile).is_err(),
            "a pack that does not deliver the app's profile"
        );
    }

    #[test]
    fn a_rewritten_history_needs_an_owner_signed_point() {
        let p = h1_profile();
        let repo = repo_for(&p);
        let dir = tmp("rewrite");
        let rec_a = first_release(&repo, &dir, "A", &mut fleet(&p));
        let rewritten = {
            let mut line = Line::new(&root_with(&p));
            line.push("A", "G", T0 + 11, &insert_step("ada", "a", 2));
            line.push("B", "A", T0 + 21, &insert_step("ada", "b", 3));
            line.materialize()
        };
        let (old, new) = (oid(&repo, "A"), oid(&rewritten, "A"));
        assert_ne!(old, new);
        let run = |owner: Option<&OwnerPoint>, out: &str| built(&rewritten, "B", Some(&rec_a), &dir.0.join(out), &FormalSpec { owner_point: owner, ..spec(&p) });
        let err = run(None, "r0.vlog").expect_err("no owner point");
        assert!(invalid(err).contains("history rewrite"));
        let signed_by = |signer: u8| owner_point(old.as_bytes(), new.as_bytes(), signer);
        assert_eq!(tampered(run(Some(&signed_by(MNT)), "r1.vlog").expect_err("a maintainer is not the owner")), "owner point role");
        assert_eq!(tampered(run(Some(&signed_by(REL)), "r2.vlog").expect_err("a release key is not the owner")), "owner point role");
        let stranger = owner_point(old.as_bytes(), new.as_bytes(), 0x66);
        assert_eq!(tampered(run(Some(&stranger), "r3.vlog").expect_err("an unknown key")), "owner point role");
        let other_point = owner_point(old.as_bytes(), &[0x66; 20], OWN);
        let forged = OwnerPoint::new(other_point.published().clone(), GitId::from_oid(new.as_bytes()).expect("oid"), other_point.signature().clone());
        assert_eq!(tampered(run(Some(&forged), "r4.vlog").expect_err("a signature over another point")), "owner point signature");
        let unsigned = OwnerPoint::new(
            GitId::from_oid(old.as_bytes()).expect("oid"),
            GitId::from_oid(new.as_bytes()).expect("oid"),
            cretula::evidence::Sig::ed25519([0x22; 32], [0; 64]),
        );
        assert_eq!(tampered(run(Some(&unsigned), "r5.vlog").expect_err("no signature")), "owner point signature");
        let wrong_published = owner_point(&[0x66; 20], new.as_bytes(), OWN);
        assert_eq!(tampered(run(Some(&wrong_published), "r6.vlog").expect_err("another last id")), "owner point published");
        let wrong_point = owner_point(old.as_bytes(), &[0x66; 20], OWN);
        assert!(invalid(run(Some(&wrong_point), "r7.vlog").expect_err("a point off the replayed chain")).contains("refused the ticket"));
        let (t, _) = run(Some(&signed_by(OWN)), "r8.vlog").expect("the owner signed both ends");
        assert_eq!(t.previous(), Some(new.as_bytes()), "the previous point is the owner's point");
    }

    // ---------------------------------------------------------------- cut fields and the partition

    /// A history `G`, `S` (three tagged notes, an accelerator file when
    /// `freeze` is given), with the approved profile `p` at the root.
    fn tagged_repo(p: &ReleaseProfile, secret: &str, freeze: Option<&FreezeProfile>) -> Repo {
        let mut edits = tagged_step("ada", "s", 3, secret);
        if let Some(freeze) = freeze {
            edits.push(accel_edit(freeze));
        }
        let mut line = Line::new(&root_with(p));
        line.push("S", "G", T0 + 10, &edits);
        line.materialize()
    }

    #[test]
    fn a_cut_field_never_becomes_the_partition_and_no_name_table_shows_it() {
        let secret = "SECRET-LANG-";
        let mut freeze = FreezeProfile::default();
        freeze.generation = 3;
        freeze.partition_field = "lang".to_owned();
        let dir = tmp("h2");
        let kept = profile(&["lang", "w"], &[], &[]);
        let (_, body) = built(&tagged_repo(&kept, secret, Some(&freeze)), "S", None, &dir.0.join("k.vlog"), &spec(&kept)).expect("a kept column may partition");
        assert!(contains(body.body(), secret.as_bytes()), "control: a kept column is in the name and partition tables");
        let cut = profile(&["w"], &[], &["lang"]);
        let err = built(&tagged_repo(&cut, secret, Some(&freeze)), "S", None, &dir.0.join("c.vlog"), &spec(&cut)).expect_err("a cut field as the partition");
        assert!(invalid(err).contains("partition field"));
        let (_, plain) = built(&tagged_repo(&cut, secret, None), "S", None, &dir.0.join("p.vlog"), &spec(&cut)).expect("the cut field stays a commitment");
        assert!(!contains(plain.body(), secret.as_bytes()), "no section of the body, the name and partition tables included, holds a cut value");
        let unlisted = profile(&["w"], &[], &[]);
        let err = built(&tagged_repo(&unlisted, secret, Some(&freeze)), "S", None, &dir.0.join("u.vlog"), &spec(&unlisted)).expect_err("a field that is no kept column");
        assert!(invalid(err).contains("partition field"));
    }

    // ---------------------------------------------------------------- accelerator settings and replacement objects

    fn generation_of(body: &FormalBody) -> u64 {
        u64::from_le_bytes(body.body()[12..20].try_into().expect("generation"))
    }

    fn git(repo: &Repo, args: &[&str], input: Option<&[u8]>) -> String {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&repo.dir)
            .args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("git");
        if let Some(input) = input {
            child.stdin.take().expect("stdin").write_all(input).expect("write");
        }
        let out = child.wait_with_output().expect("git output");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("text").trim().to_owned()
    }

    fn accel_history() -> (Repo, FreezeProfile, FreezeProfile) {
        let mut one = FreezeProfile::default();
        one.generation = 5;
        one.bundles = vec![BundleSpec {
            name: "top".to_owned(),
            keys: vec![BundleKey { key: "k".to_owned(), items: vec![BundlePick { table: "notes".to_owned(), id: "b00000".to_owned(), field: "w".to_owned() }] }],
        }];
        let mut two = FreezeProfile::default();
        two.generation = 6;
        let mut line = Line::new(&root_with(&profile(&["w"], &[], &[])));
        let rows = insert_step("ada", "b", 3);
        let with = |file: Edit| {
            let mut e = rows.clone();
            e.push(file);
            e
        };
        line.push("B1", "G", T0 + 10, &with(accel_edit(&one)));
        line.push("B2", "G", T0 + 10, &with(accel_edit(&two)));
        line.push("B3", "G", T0 + 10, &with((ACCEL_PATH.to_owned(), Some(b"not an accelerator file".to_vec()))));
        line.push("B4", "G", T0 + 10, &rows);
        (line.materialize(), one, two)
    }

    #[test]
    fn the_accelerator_settings_are_the_target_commits_own() {
        let (repo, _, _) = accel_history();
        let dir = tmp("m1");
        let p = profile(&["w"], &[], &[]);
        let (_, b1) = built(&repo, "B1", None, &dir.0.join("1a.vlog"), &spec(&p)).expect("B1");
        let (_, b1_again) = built(&repo, "B1", None, &dir.0.join("1b.vlog"), &spec(&p)).expect("B1 again");
        assert_eq!(b1.body(), b1_again.body(), "one commit, one accelerator source, one body");
        assert_eq!(generation_of(&b1), 5);
        assert!(section(b1.body(), 6).is_some(), "the file's bundle is in the body");
        let (_, b2) = built(&repo, "B2", None, &dir.0.join("2.vlog"), &spec(&p)).expect("B2");
        assert_eq!(generation_of(&b2), 6, "another commit, its own file");
        let (_, b4) = built(&repo, "B4", None, &dir.0.join("4.vlog"), &spec(&p)).expect("B4");
        assert_eq!(generation_of(&b4), cretula::build::FORMAL_GENERATION, "no file: the program constants");
        assert!(section(b4.body(), 6).is_none());
        let err = built(&repo, "B3", None, &dir.0.join("3.vlog"), &spec(&p)).expect_err("a file that is not the canonical encoding is used, not skipped");
        assert!(invalid(err).contains("canonical"), "the constants never stand in for a bad file");
        let mut cuts = FreezeProfile::default();
        cuts.drop_tables = vec!["notes".to_owned()];
        assert!(accel_file(&cuts).is_err(), "an accelerator file carries no cut");
        let mut proofless = FreezeProfile::default();
        proofless.proof = false;
        assert!(accel_file(&proofless).is_err());
    }

    /// the accelerator and profile files are read without the
    /// replacement objects of the repository (the Git reader's settings): a
    /// replacement of the blob changes neither the file nor the body.
    #[test]
    fn a_replacement_object_does_not_change_the_files_the_build_reads() {
        let (repo, one, two) = accel_history();
        let dir = tmp("m1-replace");
        let p = profile(&["w"], &[], &[]);
        let (_, before) = built(&repo, "B1", None, &dir.0.join("a.vlog"), &spec(&p)).expect("B1");
        let original = git(&repo, &["rev-parse", &format!("{}:{ACCEL_PATH}", repo.hex("B1"))], None);
        let other = git(&repo, &["hash-object", "-w", "--stdin"], Some(&accel_file(&two).expect("two")));
        git(&repo, &["replace", "-f", &original, &other], None);
        assert_eq!(
            git(&repo, &["cat-file", "blob", &format!("{}:{ACCEL_PATH}", repo.hex("B1"))], None).len(),
            accel_file(&two).expect("two").len(),
            "control: Git itself reads the replacement"
        );
        let (_, after) = built(&repo, "B1", None, &dir.0.join("b.vlog"), &spec(&p)).expect("B1 after the replacement");
        assert_eq!(generation_of(&after), 5, "the committed file, not its replacement");
        assert_eq!(before.body(), after.body());
        assert_ne!(accel_file(&one).expect("one"), accel_file(&two).expect("two"));
        let profile_blob = git(&repo, &["rev-parse", &format!("{}:{PROFILE_PATH}", repo.hex("B1"))], None);
        let wide = profile(&["w", "x"], &[], &[]);
        let wide_blob = git(&repo, &["hash-object", "-w", "--stdin"], Some(&wide.to_ce().expect("ce")));
        git(&repo, &["replace", "-f", &profile_blob, &wide_blob], None);
        let (_, again) = built(&repo, "B1", None, &dir.0.join("c.vlog"), &spec(&p)).expect("B1 after the profile replacement");
        assert_eq!(again.approved_profile(), &p, "the committed profile, not its replacement");
    }
}
