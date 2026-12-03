// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Fixed-seed corpus and the invariants the oracle must keep.
//!
//! Event time is fixed at 1_000_000 so expiry does not depend on the seed.
//! The seed only mixes content hashes. Marker rows are a function of the
//! index, so seed 200 and seed 10_000 share the same status checks.

use super::eval::interpret;
use super::model::{
    Actor, Anchor, Batch, Body, Bound, Claim, ClaimNeed, Cmp, Cond, Field, GradeBook, Hid, Item,
    Level, Pin, Policy, PolicySlot, Reason, Record, ReleaseKey, RevokeKind, RowKind, Scope, Seal,
    Seg, Session, Sig, Snapshot, Subject, Target, Truth, UpRow, UpState, Val, hex_id, hid, hid_mix,
};
use super::{GradeEngine, Oracle};

/// Seed for the 200-row run.
pub const SEED_200: u64 = 0x5630_3100_0000_00C8;
/// Seed for the 10_000-row run.
pub const SEED_10K: u64 = 0x5630_3100_0000_2710;
/// Engine event time of every generated snapshot.
pub const AS_OF_MS: i64 = 1_000_000;

/// A generated snapshot plus the ids the sample checks name.
#[derive(Clone, Debug)]
pub struct Generated {
    /// The snapshot.
    pub snap: Snapshot,
    /// How many business rows were asked for.
    pub rows: usize,
    /// Unsigned claim saved by a same-actor batch seal. It counts.
    pub batch_only: Hid,
    /// Revoked key, no batch and no carry. It does not count.
    pub revoked: Hid,
    /// Revoked key re-covered by the actor's current batch seal. It counts.
    pub revoked_batched: Hid,
    /// Confirm with `expires_ms` already past.
    pub expired: Hid,
    /// Counting audit whose body is hidden.
    pub hidden: Hid,
    /// Audit ended by a retract.
    pub retracted: Hid,
    /// Audit whose session was reverted.
    pub reverted: Hid,
    /// No signature and no batch.
    pub unsigned: Hid,
    /// Revoked key re-covered by an owner carry.
    pub carried: Hid,
    /// Confirm with no expiry. It counts.
    pub open_confirm: Hid,
    /// Owner purge. It counts.
    pub purge: Hid,
    /// Owner void. It counts.
    pub voided: Hid,
    /// Release seal past the cut.
    pub past_cut: Hid,
}

/// Build `rows` records. `rows` must be at least 30 for [`check_sample`].
#[must_use]
pub fn generate(seed: u64, rows: usize) -> Generated {
    let mut snap = Snapshot::empty();
    snap.as_of_ms = AS_OF_MS;
    snap.actors = vec![
        actor("a0", "f0", "author", &[1], &[]),
        actor("a1", "f1", "reviewer", &[2], &[5]),
        actor("a2", "f2", "checker", &[3], &[]),
        actor("a3", "f3", "author", &[], &[4]),
    ];
    snap.anchor = Anchor {
        owners: vec![9],
        release: vec![
            ReleaseKey {
                id: 7,
                revoked: false,
                cut: None,
                kind: RevokeKind::Retired,
            },
            ReleaseKey {
                id: 8,
                revoked: true,
                cut: Some((2, hid(801))),
                kind: RevokeKind::Retired,
            },
        ],
        ..Anchor::default()
    };
    snap.policy = PolicySlot::Ready(sample_policy());
    for i in 0..rows {
        push_row(&mut snap, seed, i);
    }
    push_globals(&mut snap, seed);
    Generated {
        snap,
        rows,
        batch_only: cid(2),
        revoked: cid(3),
        revoked_batched: cid(4),
        expired: hid(400_005),
        hidden: cid(6),
        retracted: cid(7),
        reverted: cid(8),
        unsigned: cid(1),
        carried: hid(9),
        open_confirm: hid(11),
        purge: hid(500_023),
        voided: hid(600_029),
        past_cut: hid(803),
    }
}

fn actor(name: &str, family: &str, role: &str, keys: &[u32], revoked: &[u32]) -> Actor {
    Actor {
        name: name.to_string(),
        family: family.to_string(),
        role: role.to_string(),
        keys: keys.to_vec(),
        revoked_keys: revoked.to_vec(),
    }
}

fn cid(i: usize) -> Hid {
    hid(100_000 + i as u64)
}

fn sample_policy() -> Policy {
    let flag = Cond::Field {
        path: vec![Seg {
            name: "flag".to_string(),
            each: false,
        }],
        cmp: Cmp::Eq(Val::Bool(true)),
    };
    let audit = Cond::Claim(Box::new(ClaimNeed {
        kind: "audit".to_string(),
        bound: Bound::Content,
        eq: vec![("result".to_string(), Val::Str("pass".to_string()))],
        spec_eq: None,
        family_not_writer: true,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    }));
    Policy {
        version: 1,
        levels: vec![
            Level {
                id: 0,
                name: "L0".to_string(),
                require: None,
            },
            Level {
                id: 1,
                name: "L1".to_string(),
                require: Some(flag),
            },
            Level {
                id: 2,
                name: "L2".to_string(),
                require: Some(audit),
            },
        ],
        flags: Vec::new(),
        consts: Vec::new(),
    }
}

fn push_row(snap: &mut Snapshot, seed: u64, i: usize) {
    let id = format!("r{i}");
    let hash = hid_mix(seed, 10_000 + i as u64);
    let session = hid(800_000 + i as u64);
    snap.records.push(Record {
        table: "item".to_string(),
        id: id.clone(),
        hash,
        readable: !i.is_multiple_of(17),
        fields: vec![
            (
                "flag".to_string(),
                Field::Value(Val::Bool(i.is_multiple_of(2))),
            ),
            ("n".to_string(), Field::Value(Val::Int((i % 7) as i64))),
        ],
        refs: Vec::new(),
        refs_unreadable: Vec::new(),
        pins: Vec::new(),
        pins_unreadable: false,
    });
    snap.sessions.push(Session {
        id: session,
        actor: "a0".to_string(),
        touched: vec![("item".to_string(), id.clone())],
    });
    let pattern = i % 11;
    if pattern == 8 {
        snap.reverts.push(super::model::Revert { session });
    }
    let (actor_name, sig, readable) = match pattern {
        1 | 2 => ("a1", Sig::None, true),
        3 => ("a3", Sig::Ok { key: 4 }, true),
        4 => ("a1", Sig::Ok { key: 5 }, true),
        6 => ("a1", Sig::Ok { key: 2 }, false),
        9 => ("a1", Sig::Bad { key: 2 }, true),
        _ => ("a1", Sig::Ok { key: 2 }, true),
    };
    let claim_id = cid(i);
    snap.claims.push(audit_claim(
        claim_id, actor_name, sig, &id, hash, session, readable,
    ));
    if pattern == 2 || pattern == 4 {
        let root = hid(200_000 + i as u64);
        snap.batches.push(Batch {
            root,
            actor: "a1".to_string(),
            claims: vec![claim_id],
            sessions: Vec::new(),
            items: Vec::new(),
        });
        snap.seals.push(batch_seal(hid(300_000 + i as u64), root));
    }
    if pattern == 5 {
        snap.claims.push(confirm_claim(
            hid(400_000 + i as u64),
            &id,
            hash,
            session,
            Some(500),
        ));
    }
    if pattern == 7 {
        snap.claims
            .push(retract_claim(hid(700_000 + i as u64), claim_id, session));
    }
}

fn audit_claim(
    id: Hid,
    actor: &str,
    sig: Sig,
    row: &str,
    hash: Hid,
    session: Hid,
    readable: bool,
) -> Claim {
    Claim {
        id,
        kind: "audit".to_string(),
        subject: Subject::Version {
            table: "item".to_string(),
            id: row.to_string(),
            hash,
        },
        actor: actor.to_string(),
        valid_ms: 10,
        first_seen_ms: 10,
        body: Body::Fields(vec![("result".to_string(), Val::Str("pass".to_string()))]),
        session,
        supersedes: None,
        sig,
        readable,
        kind_hidden: false,
        record_hash: id,
        spec: None,
        canonical: true,
    }
}

fn confirm_claim(id: Hid, row: &str, hash: Hid, session: Hid, expires: Option<i64>) -> Claim {
    let mut fields = Vec::new();
    if let Some(ms) = expires {
        fields.push(("expires_ms".to_string(), Val::Int(ms)));
    }
    fields.push(("result".to_string(), Val::Str("pass".to_string())));
    Claim {
        id,
        kind: "confirm".to_string(),
        subject: Subject::Version {
            table: "item".to_string(),
            id: row.to_string(),
            hash,
        },
        actor: "a1".to_string(),
        valid_ms: 20,
        first_seen_ms: 20,
        body: Body::Fields(fields),
        session,
        supersedes: None,
        sig: Sig::Ok { key: 2 },
        readable: true,
        kind_hidden: false,
        record_hash: id,
        spec: None,
        canonical: true,
    }
}

fn retract_claim(id: Hid, target: Hid, session: Hid) -> Claim {
    Claim {
        id,
        kind: "retract".to_string(),
        subject: Subject::Claim(target),
        actor: "a1".to_string(),
        valid_ms: 30,
        first_seen_ms: 30,
        body: Body::Fields(vec![("reason".to_string(), Val::Str("wrong".to_string()))]),
        session,
        supersedes: Some(target),
        sig: Sig::Ok { key: 2 },
        readable: true,
        kind_hidden: false,
        record_hash: id,
        spec: None,
        canonical: true,
    }
}

fn batch_seal(id: Hid, root: Hid) -> Seal {
    Seal {
        id,
        scope: Scope::Batch,
        root,
        actor: "a1".to_string(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 2 },
        on_chain: false,
    }
}

fn push_globals(snap: &mut Snapshot, seed: u64) {
    let hash = snap
        .records
        .iter()
        .find(|row| row.id == "r1")
        .map(|row| row.hash)
        .unwrap_or(hid_mix(seed, 1));
    push_carry(snap, hash);
    push_purge(snap);
    push_void(snap);
    push_release(snap);
    if let Some(row) = snap.records.iter_mut().find(|row| row.id == "r10") {
        row.pins.push(Pin {
            table: "item".to_string(),
            id: "r0".to_string(),
            hash: hid(1),
        });
        row.refs.push(("source".to_string(), vec!["k".to_string()]));
    }
    snap.upstream.push(UpRow {
        table: "item".to_string(),
        id: "r0".to_string(),
        state: UpState::Absent,
    });
}

fn push_carry(snap: &mut Snapshot, hash: Hid) {
    snap.claims.push(Claim {
        id: hid(9),
        kind: "note".to_string(),
        subject: Subject::Version {
            table: "item".to_string(),
            id: "r1".to_string(),
            hash,
        },
        actor: "a3".to_string(),
        valid_ms: 40,
        first_seen_ms: 40,
        body: Body::Fields(vec![("result".to_string(), Val::Str("pass".to_string()))]),
        session: hid(8_000_009),
        supersedes: None,
        sig: Sig::Ok { key: 4 },
        readable: true,
        kind_hidden: false,
        record_hash: hid(9_000),
        spec: None,
        canonical: true,
    });
    snap.sessions.push(Session {
        id: hid(8_000_009),
        actor: "a3".to_string(),
        touched: Vec::new(),
    });
    let root = hid(70);
    snap.batches.push(Batch {
        root,
        actor: "owner".to_string(),
        claims: Vec::new(),
        sessions: Vec::new(),
        items: vec![Item {
            table: "_claims".to_string(),
            row: hid(9),
            hash: hid(9_000),
        }],
    });
    snap.seals.push(Seal {
        id: hid(71),
        scope: Scope::Carry,
        root,
        actor: "owner".to_string(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 9 },
        on_chain: false,
    });
    snap.claims
        .push(confirm_claim(hid(11), "r1", hash, hid(8_000_011), None));
    snap.sessions.push(Session {
        id: hid(8_000_011),
        actor: "a1".to_string(),
        touched: Vec::new(),
    });
}

fn push_purge(snap: &mut Snapshot) {
    if !snap.records.iter().any(|row| row.id == "r23") {
        return;
    }
    let hash = snap
        .records
        .iter()
        .find(|row| row.id == "r23")
        .map(|row| row.hash)
        .unwrap_or(hid(1));
    snap.claims.push(Claim {
        id: hid(500_023),
        kind: "purge".to_string(),
        subject: Subject::Change(hid(23)),
        actor: "owner".to_string(),
        valid_ms: 50,
        first_seen_ms: 50,
        body: Body::Purge {
            reason: "privacy".to_string(),
            targets: vec![Target {
                table: "item".to_string(),
                id: "r23".to_string(),
                hash,
            }],
        },
        session: hid(8_000_023),
        supersedes: None,
        sig: Sig::Ok { key: 9 },
        readable: true,
        kind_hidden: false,
        record_hash: hid(500_023),
        spec: None,
        canonical: true,
    });
}

fn push_void(snap: &mut Snapshot) {
    if !snap.records.iter().any(|row| row.id == "r29") {
        return;
    }
    let key = format!("audit:{}", hex_id(hid(29)));
    snap.claims.push(Claim {
        id: hid(600_029),
        kind: "void".to_string(),
        subject: Subject::Key {
            ns: "void".to_string(),
            key,
        },
        actor: "owner".to_string(),
        valid_ms: 60,
        first_seen_ms: 60,
        body: Body::Fields(Vec::new()),
        session: hid(8_000_029),
        supersedes: None,
        sig: Sig::Ok { key: 9 },
        readable: true,
        kind_hidden: false,
        record_hash: hid(600_029),
        spec: None,
        canonical: true,
    });
}

fn push_release(snap: &mut Snapshot) {
    snap.seals.push(release_seal(hid(800), 1, None, 8, true));
    snap.seals
        .push(release_seal(hid(801), 2, Some(hid(800)), 8, true));
    snap.seals
        .push(release_seal(hid(802), 3, Some(hid(801)), 7, true));
    snap.seals.push(release_seal(hid(803), 9, None, 8, false));
    snap.seals.push(Seal {
        id: hid(850),
        scope: Scope::Snapshot,
        root: hid(1),
        actor: "owner".to_string(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 9 },
        on_chain: false,
    });
}

fn release_seal(id: Hid, seq: u64, prev: Option<Hid>, key: u32, on_chain: bool) -> Seal {
    Seal {
        id,
        scope: Scope::Release,
        root: id,
        actor: "release".to_string(),
        seq,
        prev,
        chain_release: true,
        bad_scope: false,
        sig: Sig::Ok { key },
        on_chain,
    }
}

/// Shuffle, dead claims, and a signature made after revocation leave levels put.
pub fn self_check(snap: &Snapshot) -> Result<(), String> {
    let mut oracle = Oracle;
    let first = oracle.grade_all(snap);
    if let Some(fault) = first.fault {
        return Err(format!("fault {fault}"));
    }
    let second = oracle.grade_all(snap);
    if first != second {
        return Err("grading the same snapshot twice disagreed".to_string());
    }
    let mut shuffled = snap.clone();
    shuffle(&mut shuffled.claims, 0xA11C_E000);
    shuffle(&mut shuffled.records, 0xBEEF);
    let third = oracle.grade_all(&shuffled);
    if first != third {
        return Err("shuffling claims or records changed the grade".to_string());
    }
    let Some(row) = snap.records.iter().find(|row| !row.table.starts_with('_')) else {
        return Ok(());
    };
    let mut extra = snap.clone();
    let dead = hid(u64::MAX - 3);
    extra.claims.push(plain_audit(dead, "a1", Sig::None, row));
    let fourth = oracle.grade_all(&extra);
    if first.rows != fourth.rows {
        return Err("an unsigned claim changed levels".to_string());
    }
    expect_reason(&fourth, dead, Some(Reason::Unsigned))?;
    let mut late = snap.clone();
    let signed_late = hid(u64::MAX - 4);
    late.claims
        .push(plain_audit(signed_late, "a1", Sig::Ok { key: 5 }, row));
    let fifth = oracle.grade_all(&late);
    if first.rows != fifth.rows {
        return Err("a claim signed by a revoked key changed levels".to_string());
    }
    expect_reason(&fifth, signed_late, Some(Reason::KeyRevoked))?;
    Ok(())
}

fn plain_audit(id: Hid, actor: &str, sig: Sig, row: &Record) -> Claim {
    Claim {
        id,
        kind: "audit".to_string(),
        subject: Subject::Version {
            table: row.table.clone(),
            id: row.id.clone(),
            hash: row.hash,
        },
        actor: actor.to_string(),
        valid_ms: 70,
        first_seen_ms: 70,
        body: Body::Fields(vec![("result".to_string(), Val::Str("pass".to_string()))]),
        session: hid(8_000_070),
        supersedes: None,
        sig,
        readable: true,
        kind_hidden: false,
        record_hash: id,
        spec: None,
        canonical: true,
    }
}

/// Hand checks for the fixed index markers. `rows` must be at least 30.
pub fn check_sample(g: &Generated) -> Result<(), String> {
    if g.rows < 30 {
        return Err("sample needs at least 30 rows".to_string());
    }
    let book = interpret(&g.snap);
    if let Some(fault) = book.fault {
        return Err(format!("sample fault {fault}"));
    }
    if !book.graded || !book.chain_ok {
        return Err("sample did not grade or the release chain failed".to_string());
    }
    expect_reason(&book, g.batch_only, None)?;
    expect_reason(&book, g.revoked, Some(Reason::KeyRevoked))?;
    expect_reason(&book, g.revoked_batched, None)?;
    expect_reason(&book, g.expired, Some(Reason::ConfirmationExpired))?;
    expect_reason(&book, g.hidden, None)?;
    expect_reason(&book, g.retracted, Some(Reason::Retracted))?;
    expect_reason(&book, g.reverted, Some(Reason::SessionReverted))?;
    expect_reason(&book, g.unsigned, Some(Reason::Unsigned))?;
    expect_reason(&book, g.carried, None)?;
    expect_reason(&book, g.open_confirm, None)?;
    expect_reason(&book, g.purge, None)?;
    expect_reason(&book, g.voided, None)?;
    expect_level(&book, "r0", None)?;
    expect_level(&book, "r2", Some((2, None)))?;
    expect_level(&book, "r4", Some((2, None)))?;
    expect_level(&book, "r6", Some((1, Some(Truth::Unknown))))?;
    expect_level(&book, "r8", Some((1, Some(Truth::Fail))))?;
    let past = book
        .seals
        .iter()
        .find(|seal| seal.id == g.past_cut)
        .ok_or("missing past-cut seal")?;
    if past.cut_allows || past.effective {
        return Err("a seal past the revocation cut was admitted".to_string());
    }
    let head = book
        .seals
        .iter()
        .find(|seal| seal.id == hid(802))
        .ok_or("missing chain head")?;
    if !head.cut_allows {
        return Err("current release head was not admitted".to_string());
    }
    let snap_seal = book
        .seals
        .iter()
        .find(|seal| seal.id == hid(850))
        .ok_or("missing snapshot seal")?;
    if !snap_seal.effective {
        return Err("owner snapshot seal did not count".to_string());
    }
    Ok(())
}

fn expect_reason(book: &GradeBook, id: Hid, reason: Option<Reason>) -> Result<(), String> {
    let Some(grade) = book.claims.iter().find(|row| row.id == id) else {
        return Err(format!("missing claim {id}"));
    };
    let counts = reason.is_none();
    if grade.counts != counts || grade.reason != reason {
        let got = grade.reason.map(Reason::code).unwrap_or("counts");
        let want = reason.map(Reason::code).unwrap_or("counts");
        return Err(format!("claim {id} reason {got}, want {want}"));
    }
    Ok(())
}

fn expect_level(
    book: &GradeBook,
    id: &str,
    want: Option<(u8, Option<Truth>)>,
) -> Result<(), String> {
    let Some(row) = book.rows.iter().find(|row| row.id == id) else {
        return Err(format!("missing row {id}"));
    };
    let got = match &row.kind {
        RowKind::Unreadable => None,
        RowKind::Level { level, stop, .. } => Some((*level, stop.map(|stop| stop.truth))),
    };
    if got != want {
        return Err(format!("row {id} level {got:?}, want {want:?}"));
    }
    Ok(())
}

/// Order-independent digest of levels. Same rows, same digest.
#[must_use]
pub fn row_digest(book: &GradeBook) -> u64 {
    let mut acc = 0xcbf2_9ce4_8422_2325u64;
    for row in &book.rows {
        acc = mix(acc, row.table.as_bytes());
        acc = mix(acc, row.id.as_bytes());
        match &row.kind {
            RowKind::Unreadable => acc = mix(acc, &[255]),
            RowKind::Level { level, stop, .. } => {
                acc = mix(acc, &[*level]);
                acc = mix(acc, &[stop.map(|stop| stop.truth as u8).unwrap_or(0)]);
            }
        }
    }
    acc
}

fn mix(acc: u64, bytes: &[u8]) -> u64 {
    let mut acc = acc;
    for byte in bytes {
        acc ^= *byte as u64;
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    acc
}

fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut state = seed | 1;
    for index in (1..items.len()).rev() {
        state = splitmix(state);
        let pick = (state as usize) % (index + 1);
        items.swap(index, pick);
    }
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
