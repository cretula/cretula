// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of commit objects, database roots, and
//! attribution objects.
//!
//! Every sample is fed only through the public decode and read functions
//! (`Commit::decode`, `commit_hash`, `commit_children`, `DbRoot::decode`,
//! `db_object_hash`, `db_children`, `Attribution::decode`,
//! `attribution_hash`, `read_commit`, `read_db`, `read_attribution`).
//! Seeds are fixed `SplitMix64` streams. A decoded value must re-encode
//! to the same bytes and stay inside the module caps. A failure is
//! `Error::Corrupt` or `Error::Limit` with one of the parser's own names.
//! A count or a byte length past a cap is `Error::Limit`. A name, order,
//! or framing fault is `Error::Corrupt`.

#![allow(clippy::too_many_lines)]

use std::borrow::Cow;
use std::hint::black_box;
use std::time::{Duration, Instant};

use cretula::commit::{
    self, AttribEntry, Attribution, Commit, DbRoot, GitSource, FORMAT, MAX_ATTRIB_LEN, MAX_COMMIT_LEN, MAX_DB_LEN,
    MAX_GIT_PARENTS, MAX_PARENTS,
};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{MAX_ID_LEN, MAX_NAME_LEN, MAX_TABLE_LEN};
use cretula::storage::{
    self, BackendRead, KeyRange, Kv, LocalState, Obj, ObjKind, Repr, ScanStep, StepId, StepRecord,
};
use cretula::varint;
use cretula::{Error, Hash};

const SEED_LEGAL: u64 = 0xC071_7001;
const SEED_POOL: u64 = 0xC071_7010;
const SEED_FUZZ: u64 = 0xC071_7F22;
const RANDOM_VARIANTS: u64 = 100_000;
const KEY: Hash = Hash([0xA5; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Commit,
    Db,
    Attrib,
}

enum Force {
    None,
    Limit(&'static str, usize),
    Corrupt(&'static str),
}

struct Store<'a> {
    local: LocalState,
    kind: ObjKind,
    repr: Repr,
    bytes: &'a [u8],
    present: bool,
}

impl BackendRead for Store<'_> {
    fn head(&self) -> cretula::storage::Head {
        cretula::storage::Head::EMPTY
    }

    fn local(&self) -> &LocalState {
        &self.local
    }

    fn local_hash(&self) -> cretula::Result<Hash> {
        Ok(Hash::ZERO)
    }

    fn object(&self, h: &Hash) -> cretula::Result<Option<Obj<'_>>> {
        if !self.present || *h != KEY {
            return Ok(None);
        }
        Ok(Some(Obj {
            repr: self.repr,
            kind: self.kind,
            bytes: Cow::Borrowed(self.bytes),
        }))
    }

    fn kv_get(&self, _space: Kv, _key: &[u8]) -> cretula::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn kv_scan(
        &self,
        _space: Kv,
        _range: KeyRange<'_>,
        _f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep,
    ) -> cretula::Result<()> {
        Ok(())
    }

    fn log_scan(
        &self,
        _from: StepId,
        _f: &mut dyn FnMut(&StepRecord) -> ScanStep,
    ) -> cretula::Result<()> {
        Ok(())
    }
}

fn reader(kind: ObjKind, bytes: &[u8]) -> Store<'_> {
    Store {
        local: LocalState::default(),
        kind,
        repr: Repr::Full,
        bytes,
        present: true,
    }
}

fn known_limit(what: &str, max: u64) -> bool {
    let want = match what {
        "commit length" => MAX_COMMIT_LEN,
        "commit parents" => MAX_PARENTS,
        "git parents" => MAX_GIT_PARENTS,
        "database root length" => MAX_DB_LEN,
        "attribution length" => MAX_ATTRIB_LEN,
        _ => return false,
    };
    max == want as u64
}

fn known_corrupt(what: &str) -> bool {
    const ALL: &[&str] = &[
        "commit is truncated",
        "bad varint",
        "length does not fit",
        "unknown commit format",
        "commit parent is zero",
        "commit parent repeats",
        "commit database root is zero",
        "commit level root is zero",
        "commit level roots must ascend by level",
        "commit time is out of range",
        "commit time must be at least 1",
        "commit session is zero",
        "commit attribution is zero",
        "commit proposal is zero",
        "commit impact report is zero",
        "commit option flag must be 0 or 1",
        "git id must be 20 or 32 bytes",
        "git id is zero",
        "commit has trailing bytes",
        "attribution is truncated",
        "unknown attribution format",
        "an attribution without entries is left out",
        "attribution text is not utf-8",
        "table name must be 1 to 128 bytes without NUL",
        "record id must be 1 to 512 bytes without NUL",
        "field name must be at most 255 bytes without NUL",
        "attribution session is zero",
        "attribution entries must be unique and ascending",
        "attribution has trailing bytes",
        "database root is truncated",
        "table name is not utf-8",
        "table names must be unique and ascending",
        "table root is zero",
        "an empty table is left out of the database root",
    ];
    ALL.contains(&what)
}

fn assert_known(err: &Error) {
    match err {
        Error::Corrupt { page: None, what } if known_corrupt(what) => {}
        Error::Limit { what, max } if known_limit(what, *max) => {}
        other => panic!("unclassified decode error: {other}"),
    }
}

fn same_err(a: &Error, b: &Error) -> bool {
    match (a, b) {
        (Error::Corrupt { page: pa, what: wa }, Error::Corrupt { page: pb, what: wb }) => pa == pb && wa == wb,
        (Error::Limit { what: wa, max: ma }, Error::Limit { what: wb, max: mb }) => wa == wb && ma == mb,
        _ => false,
    }
}

fn expect_limit(err: Error, what: &str, max: usize) {
    match err {
        Error::Limit { what: got, max: m } => {
            assert_eq!(got, what);
            assert_eq!(m, max as u64);
        }
        other => panic!("expected limit {what} {max}, got {other}"),
    }
}

fn expect_corrupt(err: Error, what: &str) {
    match err {
        Error::Corrupt { page: None, what: got } => assert_eq!(got, what),
        other => panic!("expected corrupt {what}, got {other}"),
    }
}

fn assert_not_limit(err: Error) {
    match err {
        Error::Limit { what, max } => panic!("exact cap was rejected as limit {what} {max}"),
        other => assert_known(&other),
    }
}

fn numbered(tag: u8, n: u64) -> Hash {
    let mut raw = [0u8; 32];
    raw[0] = tag.max(1);
    raw[1] = 0x5A;
    raw[8..16].copy_from_slice(&n.to_le_bytes());
    Hash(raw)
}

fn table_root(i: u64) -> Hash {
    let mut h = numbered(3, i);
    if h == Hash::ZERO || h == prolly::empty_root() {
        h.0[31] ^= 0xFF;
    }
    h
}

fn push_hash(out: &mut Vec<u8>, byte: u8) {
    out.extend(std::iter::repeat_n(byte, 32));
}

fn push_str(out: &mut Vec<u8>, text: &str) {
    varint::encode_u64(text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn bare_commit() -> Vec<u8> {
    let bytes = Commit {
        parents: Vec::new(),
        db_root: Hash([3; 32]),
        level_roots: Vec::new(),
        time_ms: 1,
        session: Hash([6; 32]),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    }
    .encode()
    .expect("bare commit");
    assert_eq!(bytes.first().copied(), Some(FORMAT));
    assert_eq!(bytes.get(1).copied(), Some(0));
    assert_eq!(bytes.len(), 72);
    assert_eq!(&bytes[68..], &[0, 0, 0, 0]);
    bytes
}

fn commit_with_parents(n: usize) -> Vec<u8> {
    let mut out = vec![FORMAT];
    varint::encode_u64(n as u64, &mut out);
    for i in 0..n {
        let mut raw = [0u8; 32];
        raw[0] = 1;
        raw[1] = (i & 0xFF) as u8;
        raw[2] = ((i >> 8) & 0xFF) as u8;
        raw[3] = 0xA5;
        out.extend_from_slice(&raw);
    }
    push_hash(&mut out, 3);
    out.push(0);
    out.push(1);
    push_hash(&mut out, 6);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

fn git_commit(n_parents: usize) -> Vec<u8> {
    let mut out = bare_commit();
    let last = out.len() - 1;
    out[last] = 1;
    out.push(20);
    let mut id = vec![0x11; 20];
    id[0] = 1;
    out.extend_from_slice(&id);
    varint::encode_u64(n_parents as u64, &mut out);
    for i in 0..n_parents {
        let mut parent = vec![0x22; 20];
        parent[0] = 1;
        parent[1] = (i & 0xFF) as u8;
        parent[2] = ((i >> 8) & 0xFF) as u8;
        parent[3] = ((i >> 16) & 0xFF) as u8;
        out.extend_from_slice(&parent);
    }
    out
}

fn repeat_noncanonical(buf: &mut Vec<u8>, at: usize) {
    if at < buf.len() {
        buf.splice(at..at + 1, [0x80, 0x00]);
    } else {
        buf.extend_from_slice(&[0x80, 0x00]);
    }
}

fn legal_levels(rng: &mut SplitMix64) -> Vec<(u8, Hash)> {
    let mut out = Vec::new();
    let mut level: u16 = 0;
    let n = rng.next_below(5);
    for i in 0..n {
        level += 1 + rng.next_below(30) as u16;
        if level > u16::from(u8::MAX) {
            break;
        }
        out.push((level as u8, numbered(4, i)));
    }
    out
}

fn legal_git(rng: &mut SplitMix64) -> GitSource {
    let len = if rng.next_u64() & 1 == 0 { 20 } else { 32 };
    let mut commit_id = vec![0u8; len];
    for byte in &mut commit_id {
        *byte = rng.next_u64() as u8;
    }
    commit_id[0] |= 1;
    let n = rng.next_below(4) as usize;
    let mut parents = Vec::with_capacity(n);
    for _ in 0..n {
        let mut parent = vec![0u8; len];
        for byte in &mut parent {
            *byte = rng.next_u64() as u8;
        }
        parent[0] |= 1;
        parents.push(parent);
    }
    GitSource {
        commit: commit_id,
        parents,
    }
}

fn legal_commit(rng: &mut SplitMix64) -> Commit {
    let n = rng.next_below(9) as usize;
    let parents = (0..n).map(|i| numbered(1, i as u64)).collect();
    let opt = |rng: &mut SplitMix64, tag: u8| {
        if rng.next_u64() & 1 == 0 {
            Some(numbered(tag, rng.next_u64()))
        } else {
            None
        }
    };
    Commit {
        parents,
        db_root: numbered(2, rng.next_u64()),
        level_roots: legal_levels(rng),
        time_ms: 1 + i64::try_from(rng.next_u64() >> 1).unwrap_or(0),
        session: numbered(6, rng.next_u64()),
        attribution: opt(rng, 8),
        proposal: opt(rng, 7),
        impact: opt(rng, 9),
        git: (rng.next_u64() & 1 == 0).then(|| legal_git(rng)),
    }
}

fn legal_attribution(rng: &mut SplitMix64) -> Attribution {
    let n = 1 + rng.next_below(6);
    let mut entries = Vec::new();
    for i in 0..n {
        let field = if rng.next_u64() & 1 == 0 {
            String::new()
        } else {
            format!("f{i}")
        };
        entries.push(AttribEntry {
            table: format!("t{:02}", rng.next_below(3)),
            id: format!("id{i:04}"),
            field,
            session: numbered(8, i),
        });
    }
    Attribution::new(entries).expect("legal attribution")
}

fn legal_db(rng: &mut SplitMix64) -> DbRoot {
    let n = rng.next_below(6) as usize;
    let tables = (0..n).map(|i| (format!("n{i:02}"), table_root(i as u64))).collect();
    DbRoot { tables }
}

fn fixed_attribution() -> Vec<u8> {
    Attribution::new(vec![
        AttribEntry {
            table: "alpha".into(),
            id: "a1".into(),
            field: String::new(),
            session: numbered(8, 1),
        },
        AttribEntry {
            table: "alpha".into(),
            id: "a1".into(),
            field: "text".into(),
            session: numbered(8, 2),
        },
        AttribEntry {
            table: "表".into(),
            id: "b".into(),
            field: String::new(),
            session: numbered(8, 3),
        },
    ])
    .expect("fixed attribution")
    .encode()
    .expect("encode")
}

fn fixed_db() -> Vec<u8> {
    DbRoot {
        tables: vec![("a".into(), table_root(1)), ("表".into(), table_root(2))],
    }
    .encode()
    .expect("fixed db")
}

fn one_entry_attrib() -> Vec<u8> {
    let mut out = vec![FORMAT, 1];
    push_str(&mut out, "t");
    push_str(&mut out, "id");
    push_str(&mut out, "");
    push_hash(&mut out, 9);
    out
}

fn one_table_db() -> Vec<u8> {
    let mut out = Vec::new();
    push_str(&mut out, "t");
    push_hash(&mut out, 4);
    out
}

fn assert_commit_caps(c: &Commit, len: usize) {
    assert!(len <= MAX_COMMIT_LEN);
    assert!(c.parents.len() <= MAX_PARENTS);
    assert!(c.parents.iter().all(|p| *p != Hash::ZERO));
    let mut seen = c.parents.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), c.parents.len());
    assert_ne!(c.db_root, Hash::ZERO);
    assert_ne!(c.session, Hash::ZERO);
    assert!(c.time_ms >= 1);
    let mut prev_level: Option<u8> = None;
    for (level, root) in &c.level_roots {
        assert_ne!(*root, Hash::ZERO);
        if let Some(prev) = prev_level {
            assert!(prev < *level);
        }
        prev_level = Some(*level);
    }
    for hash in [c.attribution, c.proposal, c.impact].into_iter().flatten() {
        assert_ne!(hash, Hash::ZERO);
    }
    if let Some(git) = &c.git {
        assert!(git.commit.len() == 20 || git.commit.len() == 32);
        assert!(git.parents.len() <= MAX_GIT_PARENTS);
        assert!(git.commit.iter().any(|b| *b != 0));
        for parent in &git.parents {
            assert_eq!(parent.len(), git.commit.len());
            assert!(parent.iter().any(|b| *b != 0));
        }
    }
}

fn assert_db_caps(db: &DbRoot, len: usize) {
    assert!(len <= MAX_DB_LEN);
    let empty = prolly::empty_root();
    let mut prev: Option<&str> = None;
    for (name, root) in &db.tables {
        assert!(!name.is_empty() && name.len() <= MAX_TABLE_LEN && !name.contains('\0'));
        if let Some(before) = prev {
            assert!(before.as_bytes() < name.as_bytes());
        }
        prev = Some(name.as_str());
        assert_ne!(*root, Hash::ZERO);
        assert_ne!(*root, empty);
    }
}

fn assert_attrib_caps(a: &Attribution, len: usize) {
    assert!(len <= MAX_ATTRIB_LEN);
    assert!(!a.entries.is_empty());
    let mut prev: Option<(&[u8], &[u8], &[u8])> = None;
    for entry in &a.entries {
        assert!(!entry.table.is_empty() && entry.table.len() <= MAX_TABLE_LEN && !entry.table.contains('\0'));
        assert!(!entry.id.is_empty() && entry.id.len() <= MAX_ID_LEN && !entry.id.contains('\0'));
        assert!(entry.field.len() <= MAX_NAME_LEN && !entry.field.contains('\0'));
        assert_ne!(entry.session, Hash::ZERO);
        let key = (entry.table.as_bytes(), entry.id.as_bytes(), entry.field.as_bytes());
        if let Some(before) = prev {
            assert!(before < key);
        }
        prev = Some(key);
    }
}

fn check_commit(bytes: &[u8]) {
    let bytes = black_box(bytes);
    let read = commit::read_commit(&reader(ObjKind::COMMIT, bytes), &KEY);
    match Commit::decode(bytes) {
        Ok(c) => {
            assert_commit_caps(&c, bytes.len());
            assert_eq!(c.encode().expect("re-encode"), bytes);
            assert_eq!(commit::commit_hash(bytes).expect("hash"), c.hash().expect("hash"));
            assert_eq!(commit::commit_children(bytes).expect("children"), c.children());
            assert_eq!(read.expect("read commit"), c);
        }
        Err(err) => {
            assert_known(&err);
            assert!(same_err(&err, &commit::commit_hash(bytes).expect_err("hash")));
            assert!(same_err(&err, &commit::commit_children(bytes).expect_err("children")));
            assert!(same_err(&err, &read.expect_err("read commit")));
        }
    }
}

fn check_db(bytes: &[u8]) {
    let bytes = black_box(bytes);
    let read = commit::read_db(&reader(ObjKind::DB_ROOT, bytes), &KEY);
    match DbRoot::decode(bytes) {
        Ok(db) => {
            assert_db_caps(&db, bytes.len());
            assert_eq!(db.encode().expect("re-encode"), bytes);
            assert_eq!(commit::db_object_hash(bytes).expect("hash"), db.hash().expect("hash"));
            assert_eq!(commit::db_children(bytes).expect("children"), db.children());
            assert_eq!(read.expect("read db"), db);
        }
        Err(err) => {
            assert_known(&err);
            assert!(same_err(&err, &commit::db_object_hash(bytes).expect_err("hash")));
            assert!(same_err(&err, &commit::db_children(bytes).expect_err("children")));
            assert!(same_err(&err, &read.expect_err("read db")));
        }
    }
}

fn check_attrib(bytes: &[u8]) {
    let bytes = black_box(bytes);
    let read = commit::read_attribution(&reader(ObjKind::ATTRIB, bytes), &KEY);
    match Attribution::decode(bytes) {
        Ok(a) => {
            assert_attrib_caps(&a, bytes.len());
            assert_eq!(a.encode().expect("re-encode"), bytes);
            assert_eq!(commit::attribution_hash(bytes).expect("hash"), a.hash().expect("hash"));
            let _ = black_box((a.records().len(), a.sessions().len()));
            assert_eq!(read.expect("read attribution"), a);
        }
        Err(err) => {
            assert_known(&err);
            assert!(same_err(&err, &commit::attribution_hash(bytes).expect_err("hash")));
            assert!(same_err(&err, &read.expect_err("read attribution")));
        }
    }
}

fn check_kind(kind: Kind, bytes: &[u8]) {
    match kind {
        Kind::Commit => check_commit(bytes),
        Kind::Db => check_db(bytes),
        Kind::Attrib => check_attrib(bytes),
    }
}

fn decode_err(kind: Kind, bytes: &[u8]) -> Error {
    match kind {
        Kind::Commit => Commit::decode(bytes).err(),
        Kind::Db => DbRoot::decode(bytes).err(),
        Kind::Attrib => Attribution::decode(bytes).err(),
    }
    .expect("forced corruption was accepted")
}

fn check_forced(kind: Kind, bytes: &[u8], force: Force) {
    match force {
        Force::None => {}
        Force::Limit(what, max) => expect_limit(decode_err(kind, bytes), what, max),
        Force::Corrupt(what) => expect_corrupt(decode_err(kind, bytes), what),
    }
    check_kind(kind, bytes);
}

fn overlong_name(kind: Kind) -> Vec<u8> {
    let mut name = vec![b'a'; MAX_TABLE_LEN + 1];
    let mut out = Vec::new();
    if kind == Kind::Attrib {
        out.extend_from_slice(&[FORMAT, 1]);
    }
    varint::encode_u64(name.len() as u64, &mut out);
    out.append(&mut name);
    if kind == Kind::Attrib {
        push_str(&mut out, "id");
        push_str(&mut out, "");
        push_hash(&mut out, 9);
    } else {
        push_hash(&mut out, 4);
    }
    out
}

fn pool() -> Vec<(Kind, Vec<u8>)> {
    let mut rng = SplitMix64::new(SEED_POOL);
    let mut out = Vec::new();
    for _ in 0..16 {
        let bytes = legal_commit(&mut rng).encode().expect("pool commit");
        assert_eq!(bytes[0], FORMAT);
        assert!(bytes[1] < 0x80);
        Commit::decode(&bytes).expect("pool commit decodes");
        out.push((Kind::Commit, bytes));
    }
    out.push((Kind::Commit, bare_commit()));
    for _ in 0..8 {
        let bytes = legal_attribution(&mut rng).encode().expect("pool attrib");
        assert_eq!(bytes[0], FORMAT);
        assert!(bytes[1] < 0x80);
        out.push((Kind::Attrib, bytes));
    }
    out.push((Kind::Attrib, fixed_attribution()));
    out.push((Kind::Attrib, one_entry_attrib()));
    for _ in 0..8 {
        let bytes = legal_db(&mut rng).encode().expect("pool db");
        DbRoot::decode(&bytes).expect("pool db decodes");
        out.push((Kind::Db, bytes));
    }
    out.push((Kind::Db, fixed_db()));
    out.push((Kind::Db, one_table_db()));
    out.push((Kind::Db, Vec::new()));
    out
}

fn mutate(kind: Kind, scratch: &mut Vec<u8>, mode: u64, rng: &mut SplitMix64) -> Force {
    match mode {
        0 => {
            let n = rng.next_below(scratch.len() as u64 + 1) as usize;
            scratch.truncate(n);
            Force::None
        }
        1 => {
            if scratch.is_empty() {
                scratch.push(rng.next_u64() as u8);
            }
            let flips = 1 + rng.next_below(3);
            for _ in 0..flips {
                let at = rng.next_below(scratch.len() as u64) as usize;
                let bit = rng.next_below(8);
                scratch[at] ^= 1 << bit;
            }
            Force::None
        }
        2 => {
            if scratch.is_empty() {
                scratch.push(rng.next_u64() as u8);
            } else if matches!(kind, Kind::Commit | Kind::Attrib) && scratch.len() > 1 {
                scratch[1] = rng.next_u64() as u8;
            } else {
                scratch[0] = rng.next_u64() as u8;
            }
            Force::None
        }
        3 => {
            let at = rng.next_below(scratch.len() as u64 + 1) as usize;
            let n = 1 + rng.next_below(4);
            for _ in 0..n {
                scratch.insert(at, rng.next_u64() as u8);
            }
            Force::None
        }
        4 => {
            if scratch.is_empty() {
                scratch.extend_from_slice(&[1, 1]);
                return Force::None;
            }
            let start = rng.next_below(scratch.len() as u64) as usize;
            let len = 1 + rng.next_below((scratch.len() - start) as u64) as usize;
            let dup = scratch[start..start + len].to_vec();
            let at = rng.next_below(scratch.len() as u64 + 1) as usize;
            scratch.splice(at..at, dup);
            Force::None
        }
        5 => match kind {
            Kind::Commit => {
                scratch[1] = u8::try_from(MAX_PARENTS + 1).expect("parent cap fits one byte");
                Force::Limit("commit parents", MAX_PARENTS)
            }
            Kind::Db | Kind::Attrib => {
                *scratch = overlong_name(kind);
                Force::Corrupt("table name must be 1 to 128 bytes without NUL")
            }
        },
        _ => {
            let at = if kind == Kind::Db { 0 } else { 1 };
            repeat_noncanonical(scratch, at);
            Force::Corrupt("bad varint")
        }
    }
}

fn padded(bytes: &[u8], len: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize(len, 0);
    out
}

fn returns_within(label: &str, body: impl FnOnce()) {
    let started = Instant::now();
    body();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{label} did not return within 2s"
    );
}

#[test]
fn legal_objects_round_trip_byte_for_byte() {
    let mut rng = SplitMix64::new(SEED_LEGAL);
    let mut variants = 0u64;
    for _ in 0..1_500 {
        let commit = legal_commit(&mut rng);
        let bytes = commit.encode().expect("encode commit");
        assert_eq!(Commit::decode(&bytes).expect("decode commit"), commit);
        check_commit(&bytes);
        variants += 1;
        let attrib = legal_attribution(&mut rng);
        let bytes = attrib.encode().expect("encode attrib");
        assert_eq!(Attribution::decode(&bytes).expect("decode attrib"), attrib);
        check_attrib(&bytes);
        variants += 1;
        let db = legal_db(&mut rng);
        let bytes = db.encode().expect("encode db");
        assert_eq!(DbRoot::decode(&bytes).expect("decode db"), db);
        check_db(&bytes);
        variants += 1;
    }
    check_db(&[]);
    check_db(&fixed_db());
    check_attrib(&fixed_attribution());
    check_commit(&bare_commit());
    variants += 4;
    assert!(variants >= 4_000, "legal variants {variants}");
}

#[test]
fn object_caps_bind_the_store_config() {
    let cfg = commit::engine_config([4; 16], Hash([5; 32]));
    cfg.validate().expect("engine config");
    assert!(cfg.limits.validate().is_ok());
    assert!(cfg.commits.is_some());
    for (kind, max) in [
        (ObjKind::COMMIT, MAX_COMMIT_LEN),
        (ObjKind::DB_ROOT, MAX_DB_LEN),
        (ObjKind::ATTRIB, MAX_ATTRIB_LEN),
    ] {
        assert_eq!(kind.max_len(Repr::Full), max);
        assert!(storage::check_object(kind, Repr::Full, max).is_ok());
        expect_limit(
            storage::check_object(kind, Repr::Full, max + 1).expect_err("over object cap"),
            "object length",
            max,
        );
    }
}

const _: () = assert!(MAX_PARENTS < 127, "the one-byte parent probe assumes the cap fits");

#[test]
fn parent_count_above_the_cap_is_limit() {
    let mut short = bare_commit();
    short[1] = u8::try_from(MAX_PARENTS + 1).expect("byte");
    expect_limit(
        Commit::decode(&short).expect_err("short parent cap"),
        "commit parents",
        MAX_PARENTS,
    );
    check_commit(&short);

    let at_cap = commit_with_parents(MAX_PARENTS);
    assert!(at_cap.len() <= MAX_COMMIT_LEN);
    check_commit(&at_cap);
    assert_eq!(Commit::decode(&at_cap).expect("64 parents").parents.len(), MAX_PARENTS);

    let over = commit_with_parents(MAX_PARENTS + 1);
    assert!(over.len() <= MAX_COMMIT_LEN);
    expect_limit(Commit::decode(&over).expect_err("65 parents"), "commit parents", MAX_PARENTS);
    check_commit(&over);
}

#[test]
fn git_parent_count_above_the_cap_is_limit() {
    let at_cap = git_commit(MAX_GIT_PARENTS);
    assert!(at_cap.len() <= MAX_COMMIT_LEN);
    check_commit(&at_cap);
    let decoded = Commit::decode(&at_cap).expect("git cap");
    let git = decoded.git.expect("git");
    assert_eq!(git.parents.len(), MAX_GIT_PARENTS);

    let over = git_commit(MAX_GIT_PARENTS + 1);
    assert!(over.len() <= MAX_COMMIT_LEN);
    expect_limit(Commit::decode(&over).expect_err("git over"), "git parents", MAX_GIT_PARENTS);
    check_commit(&over);

    let mut short = git_commit(0);
    assert_eq!(short.last().copied(), Some(0));
    let mut enc = Vec::new();
    varint::encode_u64((MAX_GIT_PARENTS + 1) as u64, &mut enc);
    let last = short.len() - 1;
    short.splice(last.., enc);
    expect_limit(
        Commit::decode(&short).expect_err("short git cap"),
        "git parents",
        MAX_GIT_PARENTS,
    );
}

#[test]
fn commit_longer_than_the_cap_is_limit() {
    let bare = bare_commit();
    assert_not_limit(Commit::decode(&padded(&bare, MAX_COMMIT_LEN)).expect_err("exact commit cap"));
    let over = padded(&bare, MAX_COMMIT_LEN + 1);
    expect_limit(Commit::decode(&over).expect_err("commit len"), "commit length", MAX_COMMIT_LEN);
    check_commit(&over);
    returns_within("commit length cap", || {
        expect_limit(
            Commit::decode(black_box(&over)).expect_err("again"),
            "commit length",
            MAX_COMMIT_LEN,
        );
    });
}

#[test]
fn database_root_longer_than_the_cap_is_limit() {
    let db = one_table_db();
    assert_not_limit(DbRoot::decode(&padded(&db, MAX_DB_LEN)).expect_err("exact db cap"));
    let over = padded(&db, MAX_DB_LEN + 1);
    expect_limit(DbRoot::decode(&over).expect_err("db len"), "database root length", MAX_DB_LEN);
    check_db(&over);
}

#[test]
fn attribution_longer_than_the_cap_is_limit() {
    let attrib = one_entry_attrib();
    assert_not_limit(Attribution::decode(&padded(&attrib, MAX_ATTRIB_LEN)).expect_err("exact attrib cap"));
    let over = padded(&attrib, MAX_ATTRIB_LEN + 1);
    expect_limit(
        Attribution::decode(&over).expect_err("attrib len"),
        "attribution length",
        MAX_ATTRIB_LEN,
    );
    check_attrib(&over);
}

#[test]
fn huge_counts_return_without_hanging() {
    returns_within("huge parent count", || {
        let mut bytes = vec![FORMAT];
        varint::encode_u64(50_000_000, &mut bytes);
        bytes.push(0);
        expect_limit(Commit::decode(black_box(&bytes)).expect_err("parents"), "commit parents", MAX_PARENTS);
    });
    returns_within("huge attribution count", || {
        let mut bytes = vec![FORMAT];
        varint::encode_u64(50_000_000, &mut bytes);
        bytes.push(0);
        let err = Attribution::decode(black_box(&bytes)).expect_err("attrib count");
        assert_known(&err);
    });
    returns_within("huge database name", || {
        let mut bytes = Vec::new();
        varint::encode_u64(50_000_000, &mut bytes);
        bytes.push(0);
        let err = DbRoot::decode(black_box(&bytes)).expect_err("db name");
        assert_known(&err);
    });
}

#[test]
fn structural_commit_corruption_is_classified() {
    let bare = bare_commit();
    check_commit(&bare);

    let mut repeated = commit_with_parents(2);
    let parent = repeated[2..34].to_vec();
    repeated[34..66].copy_from_slice(&parent);
    expect_corrupt(Commit::decode(&repeated).expect_err("repeat"), "commit parent repeats");

    let mut zero_parent = commit_with_parents(1);
    zero_parent[2..34].fill(0);
    expect_corrupt(Commit::decode(&zero_parent).expect_err("zero parent"), "commit parent is zero");

    let mut zero_db = bare.clone();
    zero_db[2..34].fill(0);
    expect_corrupt(Commit::decode(&zero_db).expect_err("zero db"), "commit database root is zero");

    let mut levels = bare.clone();
    let mut body = vec![2];
    body.push(1);
    body.extend(std::iter::repeat_n(4u8, 32));
    body.push(1);
    body.extend(std::iter::repeat_n(5u8, 32));
    levels.splice(34..35, body);
    expect_corrupt(
        Commit::decode(&levels).expect_err("levels"),
        "commit level roots must ascend by level",
    );

    let mut zero_level = bare.clone();
    let mut body = vec![1, 2];
    body.extend(std::iter::repeat_n(0u8, 32));
    zero_level.splice(34..35, body);
    expect_corrupt(Commit::decode(&zero_level).expect_err("zero level"), "commit level root is zero");

    let mut time = bare.clone();
    time[35] = 0;
    expect_corrupt(Commit::decode(&time).expect_err("time 0"), "commit time must be at least 1");

    let mut huge_time = bare.clone();
    let mut enc = Vec::new();
    varint::encode_u64(1_u64 << 63, &mut enc);
    assert_eq!(enc.len(), 10);
    huge_time.splice(35..36, enc);
    expect_corrupt(
        Commit::decode(&huge_time).expect_err("time range"),
        "commit time is out of range",
    );

    let mut flag = bare.clone();
    flag[68] = 2;
    expect_corrupt(Commit::decode(&flag).expect_err("flag"), "commit option flag must be 0 or 1");

    let mut trailing = bare.clone();
    trailing.push(0);
    expect_corrupt(Commit::decode(&trailing).expect_err("trail"), "commit has trailing bytes");

    let mut unknown = bare.clone();
    unknown[0] = 2;
    expect_corrupt(Commit::decode(&unknown).expect_err("format"), "unknown commit format");

    let mut overlong = bare.clone();
    repeat_noncanonical(&mut overlong, 1);
    expect_corrupt(Commit::decode(&overlong).expect_err("varint"), "bad varint");

    let mut inserted = bare.clone();
    inserted.insert(10, 0x7F);
    check_commit(&inserted);
    let mut duplicated = bare.clone();
    let piece = duplicated[0..4].to_vec();
    duplicated.splice(20..20, piece);
    check_commit(&duplicated);

    let mut git = bare.clone();
    git[71] = 1;
    git.push(21);
    expect_corrupt(Commit::decode(&git).expect_err("id len"), "git id must be 20 or 32 bytes");

    let mut zero_git = bare;
    zero_git[71] = 1;
    zero_git.push(20);
    zero_git.extend(std::iter::repeat_n(0u8, 20));
    expect_corrupt(Commit::decode(&zero_git).expect_err("zero git"), "git id is zero");

    let mut variants = 0u64;
    let sample = commit_with_parents(2);
    for cut in 0..=sample.len() {
        check_commit(&sample[..cut]);
        variants += 1;
    }
    for index in 0..sample.len() {
        for bit in 0..8 {
            let mut flipped = sample.clone();
            flipped[index] ^= 1 << bit;
            check_commit(&flipped);
            variants += 1;
        }
    }
    assert!(variants >= 500, "commit structural variants {variants}");
}

#[test]
fn structural_db_and_attribution_corruption_is_classified() {
    check_db(&[]);
    check_db(&one_table_db());
    check_attrib(&one_entry_attrib());

    let mut descending = Vec::new();
    push_str(&mut descending, "b");
    push_hash(&mut descending, 4);
    push_str(&mut descending, "a");
    push_hash(&mut descending, 5);
    expect_corrupt(
        DbRoot::decode(&descending).expect_err("order"),
        "table names must be unique and ascending",
    );

    let mut dup = Vec::new();
    push_str(&mut dup, "a");
    push_hash(&mut dup, 4);
    push_str(&mut dup, "a");
    push_hash(&mut dup, 5);
    expect_corrupt(DbRoot::decode(&dup).expect_err("dup"), "table names must be unique and ascending");

    let mut empty_name = Vec::new();
    empty_name.push(0);
    push_hash(&mut empty_name, 4);
    expect_corrupt(
        DbRoot::decode(&empty_name).expect_err("empty name"),
        "table name must be 1 to 128 bytes without NUL",
    );

    let mut nul_name = Vec::new();
    push_str(&mut nul_name, "a\0b");
    push_hash(&mut nul_name, 4);
    expect_corrupt(
        DbRoot::decode(&nul_name).expect_err("nul"),
        "table name must be 1 to 128 bytes without NUL",
    );

    let mut bad_utf8 = vec![1, 0xFF];
    bad_utf8.extend(std::iter::repeat_n(4u8, 32));
    expect_corrupt(DbRoot::decode(&bad_utf8).expect_err("utf8"), "table name is not utf-8");

    let mut zero_root = one_table_db();
    let start = zero_root.len() - 32;
    zero_root[start..].fill(0);
    expect_corrupt(DbRoot::decode(&zero_root).expect_err("zero root"), "table root is zero");

    let mut empty_tree = one_table_db();
    let start = empty_tree.len() - 32;
    empty_tree[start..].copy_from_slice(&prolly::empty_root().0);
    expect_corrupt(
        DbRoot::decode(&empty_tree).expect_err("empty tree"),
        "an empty table is left out of the database root",
    );

    expect_corrupt(
        DbRoot::decode(&overlong_name(Kind::Db)).expect_err("long name"),
        "table name must be 1 to 128 bytes without NUL",
    );
    let mut overlong_len = one_table_db();
    repeat_noncanonical(&mut overlong_len, 0);
    expect_corrupt(DbRoot::decode(&overlong_len).expect_err("db varint"), "bad varint");

    let mut cut = one_table_db();
    cut.truncate(cut.len() - 3);
    expect_corrupt(DbRoot::decode(&cut).expect_err("cut"), "database root is truncated");

    expect_corrupt(
        Attribution::decode(&[FORMAT, 0]).expect_err("empty attrib"),
        "an attribution without entries is left out",
    );
    expect_corrupt(
        Attribution::decode(&[2, 1]).expect_err("attrib format"),
        "unknown attribution format",
    );
    expect_corrupt(
        Attribution::decode(&overlong_name(Kind::Attrib)).expect_err("attrib name"),
        "table name must be 1 to 128 bytes without NUL",
    );

    let mut long_id = vec![FORMAT, 1];
    push_str(&mut long_id, "t");
    let id = vec![b'i'; MAX_ID_LEN + 1];
    varint::encode_u64(id.len() as u64, &mut long_id);
    long_id.extend_from_slice(&id);
    push_str(&mut long_id, "");
    push_hash(&mut long_id, 9);
    expect_corrupt(
        Attribution::decode(&long_id).expect_err("id"),
        "record id must be 1 to 512 bytes without NUL",
    );

    let mut long_field = vec![FORMAT, 1];
    push_str(&mut long_field, "t");
    push_str(&mut long_field, "id");
    let field = vec![b'f'; MAX_NAME_LEN + 1];
    varint::encode_u64(field.len() as u64, &mut long_field);
    long_field.extend_from_slice(&field);
    push_hash(&mut long_field, 9);
    expect_corrupt(
        Attribution::decode(&long_field).expect_err("field"),
        "field name must be at most 255 bytes without NUL",
    );

    let mut unsorted = vec![FORMAT, 2];
    push_str(&mut unsorted, "b");
    push_str(&mut unsorted, "1");
    push_str(&mut unsorted, "");
    push_hash(&mut unsorted, 9);
    push_str(&mut unsorted, "a");
    push_str(&mut unsorted, "1");
    push_str(&mut unsorted, "");
    push_hash(&mut unsorted, 8);
    expect_corrupt(
        Attribution::decode(&unsorted).expect_err("order"),
        "attribution entries must be unique and ascending",
    );

    let mut dup_entry = vec![FORMAT, 2];
    for _ in 0..2 {
        push_str(&mut dup_entry, "a");
        push_str(&mut dup_entry, "1");
        push_str(&mut dup_entry, "");
        push_hash(&mut dup_entry, 9);
    }
    expect_corrupt(
        Attribution::decode(&dup_entry).expect_err("dup entry"),
        "attribution entries must be unique and ascending",
    );

    let mut zero_session = one_entry_attrib();
    let start = zero_session.len() - 32;
    zero_session[start..].fill(0);
    expect_corrupt(
        Attribution::decode(&zero_session).expect_err("session"),
        "attribution session is zero",
    );

    let mut trailing = one_entry_attrib();
    trailing.push(0);
    expect_corrupt(
        Attribution::decode(&trailing).expect_err("trail"),
        "attribution has trailing bytes",
    );

    let bad_text = vec![FORMAT, 1, 1, 0xFF];
    expect_corrupt(
        Attribution::decode(&bad_text).expect_err("utf8"),
        "attribution text is not utf-8",
    );

    let mut overlong = one_entry_attrib();
    repeat_noncanonical(&mut overlong, 1);
    expect_corrupt(Attribution::decode(&overlong).expect_err("varint"), "bad varint");

    let mut inserted = one_table_db();
    inserted.insert(0, 0x01);
    check_db(&inserted);
    let mut duplicated = one_entry_attrib();
    let piece = duplicated[0..3].to_vec();
    duplicated.splice(4..4, piece);
    check_attrib(&duplicated);

    let mut variants = 3u64;
    for sample in [one_table_db(), Vec::new()] {
        for cut in 0..=sample.len() {
            check_db(&sample[..cut]);
            variants += 1;
        }
    }
    let attrib = one_entry_attrib();
    for cut in 0..=attrib.len() {
        check_attrib(&attrib[..cut]);
        variants += 1;
    }
    for index in 0..attrib.len() {
        for bit in 0..8 {
            let mut flipped = attrib.clone();
            flipped[index] ^= 1 << bit;
            check_attrib(&flipped);
            variants += 1;
        }
    }
    assert!(variants >= 400, "db and attrib structural variants {variants}");
}

#[test]
fn read_rejects_a_missing_or_wrong_object() {
    let bytes = bare_commit();
    let missing = Store {
        local: LocalState::default(),
        kind: ObjKind::COMMIT,
        repr: Repr::Full,
        bytes: &bytes,
        present: false,
    };
    match commit::read_commit(&missing, &KEY) {
        Err(Error::NotFound) => {}
        other => panic!("missing commit: {other:?}"),
    }
    let wrong = reader(ObjKind::BLOB, &bytes);
    expect_corrupt(
        commit::read_commit(&wrong, &KEY).expect_err("kind"),
        "object is not a commit",
    );
    let masked = Store {
        local: LocalState::default(),
        kind: ObjKind::COMMIT,
        repr: Repr::Masked,
        bytes: &bytes,
        present: true,
    };
    expect_corrupt(
        commit::read_commit(&masked, &KEY).expect_err("masked"),
        "object is not a commit",
    );
    let db = one_table_db();
    let as_commit = reader(ObjKind::COMMIT, &db);
    expect_corrupt(commit::read_db(&as_commit, &KEY).expect_err("db kind"), "object is not a database root");
    let attrib = one_entry_attrib();
    let as_db = reader(ObjKind::DB_ROOT, &attrib);
    expect_corrupt(
        commit::read_attribution(&as_db, &KEY).expect_err("attrib kind"),
        "object is not an attribution",
    );
    check_commit(&bytes);
    check_db(&db);
    check_attrib(&attrib);
}

#[test]
fn random_corruption_stays_inside_the_decoder_rules() {
    let samples = pool();
    let mut rng = SplitMix64::new(SEED_FUZZ);
    let mut scratch = Vec::new();
    for round in 0..RANDOM_VARIANTS {
        let (kind, bytes) = &samples[usize::try_from(round % samples.len() as u64).expect("index")];
        scratch.clear();
        scratch.extend_from_slice(bytes);
        let force = mutate(*kind, &mut scratch, round % 8, &mut rng);
        check_forced(*kind, &scratch, force);
    }
}
