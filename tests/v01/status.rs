// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Which claims and seals count.
//!
//! Order for a claim is fixed: malformed, unknown actor, bad signature,
//! unsigned, key revoked, reverted session, then an effective retract or
//! correction, then confirm expiry. A same-actor Batch seal covers a claim
//! that has no single signature, and it also re-covers a revoked key.
//! Owner claims never take a batch. Carry re-covers a revoked key only when
//! the claim's own signature math passed and the key used to belong to that
//! actor. `_suspends` is not read.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{
    Anchor, Batch, Body, Claim, ClaimGrade, Hid, Item, Reason, RevokeKind, Scope, Seal, SealGrade,
    Sig, Snapshot, Subject, Target, Val,
};

pub struct Judged {
    pub structural: Option<&'static str>,
    pub reasons: Vec<Option<Reason>>,
    pub claims: Vec<ClaimGrade>,
    pub seals: Vec<SealGrade>,
    pub chain_ok: bool,
}

struct KeyRec {
    who: Who,
    revoked: bool,
    cut: Option<(u64, Hid)>,
    leaked: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum Who {
    Actor(String),
    Owner,
    Maintainer,
    Release,
    Automation,
}

struct Keys {
    map: BTreeMap<u32, KeyRec>,
    poisoned: BTreeSet<u32>,
    actors: BTreeSet<String>,
    known_role: BTreeSet<String>,
}

pub fn judge(snap: &Snapshot) -> Judged {
    if let Some(fault) = structural(snap) {
        return Judged {
            structural: Some(fault),
            reasons: Vec::new(),
            claims: Vec::new(),
            seals: Vec::new(),
            chain_ok: false,
        };
    }
    let keys = index_keys(snap);
    let batches = index_batches(snap);
    let by_id = index_claims(snap);
    let covers = covers(snap, &keys, &batches, &by_id);
    let mut pre = Vec::with_capacity(snap.claims.len());
    for claim in &snap.claims {
        pre.push(base_reason(snap, claim, &keys, &by_id, &covers));
    }
    let terms = terminators(snap, &pre);
    let mut reasons = pre.clone();
    for (index, claim) in snap.claims.iter().enumerate() {
        if reasons[index].is_some() {
            continue;
        }
        if let Some(reason) = terminated(snap, claim, &terms) {
            reasons[index] = Some(reason);
            continue;
        }
        if expired(snap, claim) {
            reasons[index] = Some(Reason::ConfirmationExpired);
        }
    }
    let mut claims = Vec::with_capacity(snap.claims.len());
    for (index, claim) in snap.claims.iter().enumerate() {
        let reason = reasons[index];
        claims.push(ClaimGrade {
            id: claim.id,
            counts: reason.is_none(),
            reason,
        });
    }
    claims.sort_by_key(|row| row.id);
    let (seals, chain_ok) = judge_seals(snap, &keys, &batches);
    Judged {
        structural: None,
        reasons,
        claims,
        seals,
        chain_ok,
    }
}

fn structural(snap: &Snapshot) -> Option<&'static str> {
    if dup_hid(snap.claims.iter().map(|row| row.id)) {
        return Some("duplicate-claim");
    }
    if dup_hid(snap.seals.iter().map(|row| row.id)) {
        return Some("duplicate-seal");
    }
    if dup_hid(snap.batches.iter().map(|row| row.root)) {
        return Some("duplicate-batch");
    }
    let mut rows = BTreeSet::new();
    for row in &snap.records {
        if !rows.insert((row.table.as_str(), row.id.as_str())) {
            return Some("duplicate-record");
        }
    }
    let mut names = BTreeSet::new();
    for actor in &snap.actors {
        if !names.insert(actor.name.as_str()) {
            return Some("duplicate-actor");
        }
    }
    None
}

fn dup_hid(ids: impl Iterator<Item = Hid>) -> bool {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            return true;
        }
    }
    false
}

fn index_claims(snap: &Snapshot) -> BTreeMap<Hid, usize> {
    snap.claims
        .iter()
        .enumerate()
        .map(|(index, claim)| (claim.id, index))
        .collect()
}

fn index_batches(snap: &Snapshot) -> BTreeMap<Hid, &Batch> {
    snap.batches
        .iter()
        .map(|batch| (batch.root, batch))
        .collect()
}

fn index_keys(snap: &Snapshot) -> Keys {
    let mut keys = Keys {
        map: BTreeMap::new(),
        poisoned: BTreeSet::new(),
        actors: BTreeSet::new(),
        known_role: BTreeSet::new(),
    };
    note_anchor(&mut keys, &snap.anchor);
    for actor in &snap.actors {
        if reserved_actor(&actor.name) || !is_code(&actor.name) {
            for id in actor.keys.iter().chain(actor.revoked_keys.iter()) {
                poison_unless_anchor(&mut keys, *id);
            }
            continue;
        }
        for id in &actor.keys {
            note_role(
                &mut keys,
                *id,
                Who::Actor(actor.name.clone()),
                false,
                None,
                false,
            );
        }
        for id in &actor.revoked_keys {
            note_role(
                &mut keys,
                *id,
                Who::Actor(actor.name.clone()),
                true,
                None,
                false,
            );
        }
    }
    for rec in keys.map.values() {
        if let Who::Actor(name) = &rec.who {
            keys.actors.insert(name.clone());
        }
    }
    for name in ["owner", "maintainer", "release", "automation"] {
        keys.known_role.insert(name.to_string());
    }
    keys
}

fn reserved_actor(name: &str) -> bool {
    matches!(
        name,
        "owner" | "maintainer" | "release" | "automation" | "unattributed"
    )
}

fn note_anchor(keys: &mut Keys, anchor: &Anchor) {
    for id in &anchor.owners {
        note_role(keys, *id, Who::Owner, false, None, false);
    }
    for id in &anchor.owner_revoked {
        note_role(keys, *id, Who::Owner, true, None, false);
    }
    if !anchor.owners.is_empty() || !anchor.owner_revoked.is_empty() {
        keys.known_role.insert("owner".to_string());
    }
    for id in &anchor.maintainers {
        note_role(keys, *id, Who::Maintainer, false, None, false);
    }
    for id in &anchor.maintainer_revoked {
        note_role(keys, *id, Who::Maintainer, true, None, false);
    }
    if !anchor.maintainers.is_empty() || !anchor.maintainer_revoked.is_empty() {
        keys.known_role.insert("maintainer".to_string());
    }
    for key in &anchor.release {
        let cut = if key.revoked { key.cut } else { None };
        let leaked = key.revoked && key.kind == RevokeKind::Compromised;
        note_role(keys, key.id, Who::Release, key.revoked, cut, leaked);
    }
    if !anchor.release.is_empty() {
        keys.known_role.insert("release".to_string());
    }
    for id in &anchor.automation {
        note_role(keys, *id, Who::Automation, false, None, false);
    }
    for id in &anchor.automation_revoked {
        note_role(keys, *id, Who::Automation, true, None, false);
    }
    if !anchor.automation.is_empty() || !anchor.automation_revoked.is_empty() {
        keys.known_role.insert("automation".to_string());
    }
}

enum Note {
    Insert,
    Merge,
    Keep,
    Poison,
}

fn note_role(
    keys: &mut Keys,
    id: u32,
    who: Who,
    revoked: bool,
    cut: Option<(u64, Hid)>,
    leaked: bool,
) {
    if keys.poisoned.contains(&id) {
        return;
    }
    let note = match keys.map.get(&id) {
        None => Note::Insert,
        Some(prev) if prev.who == who => Note::Merge,
        Some(prev) if anchor_who(&prev.who) && matches!(who, Who::Actor(_)) => Note::Keep,
        Some(_) => Note::Poison,
    };
    match note {
        Note::Insert => {
            keys.map.insert(
                id,
                KeyRec {
                    who,
                    revoked,
                    cut,
                    leaked,
                },
            );
        }
        Note::Merge => {
            let prev = keys.map.get_mut(&id).expect("key just found");
            prev.revoked |= revoked;
            prev.leaked |= leaked;
            if prev.cut.is_none() {
                prev.cut = cut;
            }
        }
        Note::Keep => {}
        Note::Poison => {
            keys.map.remove(&id);
            keys.poisoned.insert(id);
        }
    }
}

fn anchor_who(who: &Who) -> bool {
    !matches!(who, Who::Actor(_))
}

fn poison_unless_anchor(keys: &mut Keys, id: u32) {
    if keys.map.get(&id).is_some_and(|rec| anchor_who(&rec.who)) {
        return;
    }
    keys.map.remove(&id);
    keys.poisoned.insert(id);
}

struct Covers {
    batch: BTreeSet<Hid>,
    carry: BTreeSet<Hid>,
}

fn covers(
    snap: &Snapshot,
    keys: &Keys,
    batches: &BTreeMap<Hid, &Batch>,
    by_id: &BTreeMap<Hid, usize>,
) -> Covers {
    let mut batch = BTreeSet::new();
    let mut carry_seals = Vec::new();
    for seal in &snap.seals {
        if batch_seal_ok(seal, keys, batches)
            && let Some(row) = batches.get(&seal.root)
            && (seal.actor != "automation" || automation_owns(snap, by_id, row))
        {
            for id in &row.claims {
                let same = by_id
                    .get(id)
                    .is_some_and(|index| snap.claims[*index].actor == seal.actor);
                if same && seal.actor != "owner" {
                    batch.insert(*id);
                }
            }
        }
        if carry_seal_ok(seal, keys) {
            carry_seals.push(seal);
        }
    }
    Covers {
        batch,
        carry: carry_ids(snap, keys, batches, &carry_seals),
    }
}

fn batch_seal_ok(seal: &Seal, keys: &Keys, batches: &BTreeMap<Hid, &Batch>) -> bool {
    if seal.scope != Scope::Batch
        || seal.bad_scope
        || seal.chain_release
        || seal.seq != 0
        || seal.prev.is_some()
    {
        return false;
    }
    if !batch_actor_ok(&seal.actor) {
        return false;
    }
    let Some(batch) = batches.get(&seal.root) else {
        return false;
    };
    batch.actor == seal.actor && key_current(keys, seal.sig, &seal.actor)
}

fn batch_actor_ok(actor: &str) -> bool {
    actor == "maintainer" || actor == "automation" || !reserved_actor(actor)
}

fn automation_owns(snap: &Snapshot, by_id: &BTreeMap<Hid, usize>, batch: &Batch) -> bool {
    batch.claims.iter().all(|id| {
        by_id
            .get(id)
            .is_some_and(|index| snap.claims[*index].actor == "automation")
    })
}

fn carry_seal_ok(seal: &Seal, keys: &Keys) -> bool {
    seal.scope == Scope::Carry
        && !seal.bad_scope
        && !seal.chain_release
        && seal.seq == 0
        && seal.prev.is_none()
        && seal.actor == "owner"
        && key_current(keys, seal.sig, "owner")
}

fn carry_ids(
    snap: &Snapshot,
    keys: &Keys,
    batches: &BTreeMap<Hid, &Batch>,
    seals: &[&Seal],
) -> BTreeSet<Hid> {
    let mut out = BTreeSet::new();
    for seal in seals {
        let Some(batch) = batches.get(&seal.root) else {
            continue;
        };
        if batch.actor != "owner" || !carry_batch_clean(snap, batch) {
            continue;
        }
        for item in &batch.items {
            if let Some(id) = carry_item(snap, keys, item) {
                out.insert(id);
            }
        }
    }
    out
}

fn carry_batch_clean(snap: &Snapshot, batch: &Batch) -> bool {
    if !batch.claims.is_empty() || !batch.sessions.is_empty() {
        return false;
    }
    for item in &batch.items {
        if item.table != "_claims" && item.table != "_grants" {
            return false;
        }
        if item.table == "_claims"
            && snap
                .claims
                .iter()
                .any(|claim| claim.id == item.row && claim.kind == "purge")
        {
            return false;
        }
    }
    true
}

fn carry_item(snap: &Snapshot, keys: &Keys, item: &Item) -> Option<Hid> {
    if item.table != "_claims" {
        return None;
    }
    let claim = snap.claims.iter().find(|claim| claim.id == item.row)?;
    if claim.record_hash != item.hash || claim.kind == "purge" {
        return None;
    }
    let key = match claim.sig {
        Sig::Ok { key } => key,
        Sig::None | Sig::Bad { .. } => return None,
    };
    match keys.map.get(&key) {
        Some(rec) if who_is(&rec.who, &claim.actor) => Some(claim.id),
        _ => None,
    }
}

fn key_current(keys: &Keys, sig: Sig, actor: &str) -> bool {
    let Sig::Ok { key } = sig else {
        return false;
    };
    matches!(
        keys.map.get(&key),
        Some(rec) if !rec.revoked && who_is(&rec.who, actor)
    )
}

fn who_is(who: &Who, actor: &str) -> bool {
    match who {
        Who::Actor(name) => name == actor,
        Who::Owner => actor == "owner",
        Who::Maintainer => actor == "maintainer",
        Who::Release => actor == "release",
        Who::Automation => actor == "automation",
    }
}

fn base_reason(
    snap: &Snapshot,
    claim: &Claim,
    keys: &Keys,
    by_id: &BTreeMap<Hid, usize>,
    covers: &Covers,
) -> Option<Reason> {
    if let Some(reason) = shape_reason(snap, claim, by_id) {
        return Some(reason);
    }
    if !actor_known(keys, &claim.actor) {
        return Some(Reason::UnknownActor);
    }
    if let Some(reason) = signature_reason(claim, keys, covers) {
        return Some(reason);
    }
    if snap.reverts.iter().any(|row| row.session == claim.session) {
        return Some(Reason::SessionReverted);
    }
    None
}

fn actor_known(keys: &Keys, name: &str) -> bool {
    keys.actors.contains(name) || keys.known_role.contains(name)
}

fn signature_reason(claim: &Claim, keys: &Keys, covers: &Covers) -> Option<Reason> {
    let batched = covers.batch.contains(&claim.id);
    match claim.sig {
        Sig::Bad { .. } => Some(Reason::BadSignature),
        Sig::Ok { key } => match keys.map.get(&key) {
            Some(rec) if who_is(&rec.who, &claim.actor) && !rec.revoked => None,
            Some(rec) if who_is(&rec.who, &claim.actor) && rec.revoked => {
                if batched || covers.carry.contains(&claim.id) {
                    None
                } else {
                    Some(Reason::KeyRevoked)
                }
            }
            _ => Some(Reason::BadSignature),
        },
        Sig::None => {
            if batched {
                None
            } else {
                Some(Reason::Unsigned)
            }
        }
    }
}

fn shape_reason(snap: &Snapshot, claim: &Claim, by_id: &BTreeMap<Hid, usize>) -> Option<Reason> {
    if !claim.canonical
        || claim.valid_ms < 1
        || claim.first_seen_ms < 1
        || !is_name(&claim.kind)
        || !is_actor(&claim.actor)
    {
        return Some(Reason::Malformed);
    }
    if claim.actor == "automation" && !matches!(claim.kind.as_str(), "confirm" | "retract") {
        return Some(Reason::Malformed);
    }
    if !domain_ok(claim)
        || !body_shape(claim)
        || !confirm_shape(claim)
        || !void_shape(claim)
        || !purge_shape(claim)
    {
        return Some(Reason::Malformed);
    }
    if points_at_retract(snap, claim, by_id) || !supersedes_shape(snap, claim, by_id) {
        return Some(Reason::Malformed);
    }
    None
}

fn body_shape(claim: &Claim) -> bool {
    let Body::Fields(fields) = &claim.body else {
        return claim.kind == "purge";
    };
    if fields.len() > 32 {
        return false;
    }
    fields.windows(2).all(|pair| pair[0].0 < pair[1].0)
        && fields.iter().all(|(name, _)| is_name(name))
}

fn confirm_shape(claim: &Claim) -> bool {
    if claim.kind != "confirm" {
        return true;
    }
    match expiry_of(claim) {
        Expiry::Bad => false,
        Expiry::At(ms) if claim.actor == "automation" => automation_window(claim.first_seen_ms, ms),
        Expiry::Never if claim.actor == "automation" => false,
        Expiry::Never | Expiry::At(_) | Expiry::NotConfirm => true,
    }
}

/// `first_seen_ms < expires_ms <= first_seen_ms + 30 days`.
/// `first_seen_ms` is the event time of the claim's first appearance.
fn automation_window(event_ms: i64, expires_ms: i64) -> bool {
    const MAX_MS: i64 = 30 * 24 * 60 * 60 * 1000;
    expires_ms > event_ms && expires_ms <= event_ms.saturating_add(MAX_MS)
}

enum Expiry {
    NotConfirm,
    Never,
    At(i64),
    Bad,
}

fn expiry_of(claim: &Claim) -> Expiry {
    if claim.kind != "confirm" {
        return Expiry::NotConfirm;
    }
    let Body::Fields(fields) = &claim.body else {
        return Expiry::Bad;
    };
    match fields.iter().find(|(name, _)| name == "expires_ms") {
        None => Expiry::Never,
        Some((_, Val::Int(ms))) if *ms >= 1 => Expiry::At(*ms),
        Some(_) => Expiry::Bad,
    }
}

fn expired(snap: &Snapshot, claim: &Claim) -> bool {
    match expiry_of(claim) {
        Expiry::At(ms) => snap.as_of_ms >= ms,
        Expiry::Never | Expiry::NotConfirm | Expiry::Bad => false,
    }
}

fn purge_shape(claim: &Claim) -> bool {
    if claim.kind != "purge" {
        return !matches!(claim.body, Body::Purge { .. });
    }
    let Body::Purge { reason, targets } = &claim.body else {
        return false;
    };
    claim.actor == "owner"
        && matches!(claim.subject, Subject::Change(_))
        && reason_code(reason)
        && (1..=4096).contains(&targets.len())
        && targets_sorted(targets)
}

fn targets_sorted(targets: &[Target]) -> bool {
    targets.windows(2).all(|pair| pair[0] < pair[1])
}

fn void_shape(claim: &Claim) -> bool {
    if claim.kind != "void" {
        return true;
    }
    let Subject::Key { ns, key } = &claim.subject else {
        return false;
    };
    if claim.actor != "owner" || ns != "void" {
        return false;
    }
    let Some((kind, id)) = key.split_once(':') else {
        return false;
    };
    is_name(kind)
        && id.len() == 64
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn points_at_retract(snap: &Snapshot, claim: &Claim, by_id: &BTreeMap<Hid, usize>) -> bool {
    let Some(target) = claim.supersedes else {
        return false;
    };
    by_id
        .get(&target)
        .is_some_and(|index| snap.claims[*index].kind == "retract")
}

fn supersedes_shape(snap: &Snapshot, claim: &Claim, by_id: &BTreeMap<Hid, usize>) -> bool {
    if claim.kind == "retract" {
        return retract_shape(snap, claim, by_id);
    }
    let Some(target_id) = claim.supersedes else {
        return true;
    };
    let Some(index) = by_id.get(&target_id) else {
        return true;
    };
    let target = &snap.claims[*index];
    claim.kind == target.kind && claim.subject == target.subject && claim.actor == target.actor
}

fn retract_shape(snap: &Snapshot, claim: &Claim, by_id: &BTreeMap<Hid, usize>) -> bool {
    let Subject::Claim(id) = claim.subject else {
        return false;
    };
    if claim.supersedes != Some(id) {
        return false;
    }
    let Body::Fields(fields) = &claim.body else {
        return false;
    };
    if fields.len() != 1 || fields[0].0 != "reason" {
        return false;
    }
    let Val::Str(code) = &fields[0].1 else {
        return false;
    };
    if !reason_code(code) {
        return false;
    }
    let Some(index) = by_id.get(&id) else {
        return true;
    };
    let target = &snap.claims[*index];
    if target.kind == "purge" {
        claim.actor == "owner"
    } else {
        claim.actor == target.actor || claim.actor == "owner"
    }
}

fn terminators(snap: &Snapshot, pre: &[Option<Reason>]) -> BTreeMap<Hid, Vec<usize>> {
    let mut out: BTreeMap<Hid, Vec<usize>> = BTreeMap::new();
    for (index, other) in snap.claims.iter().enumerate() {
        if pre[index].is_some() {
            continue;
        }
        if let Some(target) = other.supersedes {
            out.entry(target).or_default().push(index);
        }
    }
    out
}

fn terminated(snap: &Snapshot, claim: &Claim, terms: &BTreeMap<Hid, Vec<usize>>) -> Option<Reason> {
    let indexes = terms.get(&claim.id)?;
    let mut superseded = false;
    for index in indexes {
        let other = &snap.claims[*index];
        if other.id == claim.id {
            continue;
        }
        if retracts(other, claim) {
            return Some(Reason::Retracted);
        }
        if corrects(other, claim) {
            superseded = true;
        }
    }
    superseded.then_some(Reason::Superseded)
}

fn retracts(other: &Claim, claim: &Claim) -> bool {
    other.kind == "retract"
        && other.subject == Subject::Claim(claim.id)
        && other.supersedes == Some(claim.id)
}

fn corrects(other: &Claim, claim: &Claim) -> bool {
    other.kind != "retract"
        && other.supersedes == Some(claim.id)
        && other.kind == claim.kind
        && other.subject == claim.subject
        && other.actor == claim.actor
}

fn is_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn is_actor(text: &str) -> bool {
    text != "unattributed" && is_code(text)
}

fn reason_code(text: &str) -> bool {
    text.len() <= 32
        && text
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase()))
}

fn domain_ok(claim: &Claim) -> bool {
    if zero(claim.id) || zero(claim.session) || zero(claim.record_hash) {
        return false;
    }
    if claim.supersedes.is_some_and(zero) {
        return false;
    }
    if !subject_ok(&claim.subject) {
        return false;
    }
    match &claim.body {
        Body::Fields(fields) => fields.iter().all(|(_, value)| value_ok(value, true)),
        Body::Purge { targets, .. } => targets
            .iter()
            .all(|target| record_key_ok(&target.table, &target.id) && !zero(target.hash)),
    }
}

fn zero(id: Hid) -> bool {
    id.0 == [0; 32]
}

fn record_key_ok(table: &str, id: &str) -> bool {
    (1..=128).contains(&table.len())
        && !table.contains('\0')
        && (1..=512).contains(&id.len())
        && !id.contains('\0')
}

fn subject_ok(subject: &Subject) -> bool {
    match subject {
        Subject::Version { table, id, hash } => record_key_ok(table, id) && !zero(*hash),
        Subject::Key { ns, key } => record_key_ok(ns, key),
        Subject::Claim(id) | Subject::Batch(id) | Subject::Change(id) => !zero(*id),
    }
}

fn value_ok(value: &Val, top: bool) -> bool {
    match value {
        Val::Null | Val::Bool(_) | Val::Int(_) => true,
        Val::Bytes(bytes) => bytes.len() <= 64,
        Val::Str(text) => is_code(text),
        Val::List(items) => {
            top && items.len() <= 256 && items.iter().all(|item| value_ok(item, false))
        }
        Val::Map(_) => false,
    }
}

fn is_code(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-'))
}

fn judge_seals(
    snap: &Snapshot,
    keys: &Keys,
    batches: &BTreeMap<Hid, &Batch>,
) -> (Vec<SealGrade>, bool) {
    let mut grades = Vec::with_capacity(snap.seals.len());
    for seal in &snap.seals {
        let cut_allows = release_cut_allows(seal, keys);
        let effective = match seal.scope {
            Scope::Release => cut_allows && release_pinned(snap, keys, seal),
            Scope::Batch => batch_seal_ok(seal, keys, batches),
            Scope::Carry => carry_effective(snap, seal, keys, batches),
            Scope::Snapshot => snapshot_seal_ok(seal, keys),
        };
        grades.push(SealGrade {
            id: seal.id,
            effective,
            cut_allows,
        });
    }
    let chain_ok = release_chain_ok(snap, keys, &grades);
    grades.sort_by_key(|row| row.id);
    (grades, chain_ok)
}

fn carry_effective(
    snap: &Snapshot,
    seal: &Seal,
    keys: &Keys,
    batches: &BTreeMap<Hid, &Batch>,
) -> bool {
    if !carry_seal_ok(seal, keys) {
        return false;
    }
    matches!(
        batches.get(&seal.root),
        Some(batch) if batch.actor == "owner" && carry_batch_clean(snap, batch)
    )
}

fn snapshot_seal_ok(seal: &Seal, keys: &Keys) -> bool {
    seal.scope == Scope::Snapshot
        && !seal.bad_scope
        && !seal.chain_release
        && seal.seq == 0
        && seal.prev.is_none()
        && matches!(seal.actor.as_str(), "owner" | "maintainer")
        && key_current(keys, seal.sig, &seal.actor)
}

fn release_cut_allows(seal: &Seal, keys: &Keys) -> bool {
    if seal.scope != Scope::Release || seal.bad_scope || !seal.chain_release || seal.seq == 0 {
        return false;
    }
    let Sig::Ok { key } = seal.sig else {
        return false;
    };
    let Some(rec) = keys.map.get(&key) else {
        return false;
    };
    if rec.who != Who::Release {
        return false;
    }
    if rec.revoked {
        match rec.cut {
            None => return false,
            Some((seq, id)) if seal.seq > seq || (seal.seq == seq && seal.id != id) => {
                return false;
            }
            Some(_) => {}
        }
    }
    !cut_mismatch(keys, seal)
}

fn cut_mismatch(keys: &Keys, seal: &Seal) -> bool {
    keys.map.values().any(|rec| {
        rec.who == Who::Release
            && rec
                .cut
                .is_some_and(|(seq, id)| seal.seq == seq && seal.id != id)
    })
}

fn release_chain_ok(snap: &Snapshot, keys: &Keys, grades: &[SealGrade]) -> bool {
    let mut rows: Vec<&Seal> = snap
        .seals
        .iter()
        .filter(|seal| seal.scope == Scope::Release && seal.on_chain)
        .collect();
    if rows.is_empty() {
        return true;
    }
    rows.sort_by_key(|seal| (seal.seq, seal.id));
    if !links_from_one(&rows, grades) || !compromised_pinned(&rows, keys) {
        return false;
    }
    let Some(head) = rows.last() else {
        return false;
    };
    current_release_head(keys, head) && !head_withdrawn(snap, head)
}

fn links_from_one(rows: &[&Seal], grades: &[SealGrade]) -> bool {
    let mut prev = None;
    let mut expect = 1u64;
    for seal in rows {
        let allows = grades
            .iter()
            .any(|grade| grade.id == seal.id && grade.cut_allows);
        if !allows
            || seal.seq != expect
            || seal.prev != prev
            || !seal.chain_release
            || seal.bad_scope
        {
            return false;
        }
        prev = Some(seal.id);
        let Some(next) = expect.checked_add(1) else {
            return false;
        };
        expect = next;
    }
    true
}

fn current_release_head(keys: &Keys, head: &Seal) -> bool {
    let Sig::Ok { key } = head.sig else {
        return false;
    };
    matches!(
        keys.map.get(&key),
        Some(rec) if rec.who == Who::Release && !rec.revoked
    )
}

fn head_withdrawn(snap: &Snapshot, head: &Seal) -> bool {
    head.seq < snap.anchor.release_floor
        || snap
            .anchor
            .withdrawn
            .iter()
            .any(|(seq, id)| *seq == head.seq && *id == head.id)
}

/// A compromised seal stands when it is the first seal, a later seal is signed
/// by a release key that did not leak, or the path reaches a cut at or after it.
fn compromised_pinned(rows: &[&Seal], keys: &Keys) -> bool {
    let Some(first) = rows.first() else {
        return true;
    };
    let Some(last) = rows.last() else {
        return true;
    };
    let mut vouched = vec![false; rows.len()];
    let mut later = false;
    for (index, seal) in rows.iter().enumerate().rev() {
        vouched[index] = later;
        later |= release_not_leaked(keys, seal);
    }
    rows.iter().enumerate().all(|(index, seal)| {
        let pinned =
            index == 0 || vouched[index] || cut_reached(keys, seal.seq, first.seq, last.seq);
        !leaked_signer(keys, seal) || pinned
    })
}

/// A non-leaked seal is pinned by its own cut rules. A leaked seal counts only
/// on the on-chain path, and only when that path pins it.
fn release_pinned(snap: &Snapshot, keys: &Keys, seal: &Seal) -> bool {
    if !leaked_signer(keys, seal) {
        return true;
    }
    let mut rows: Vec<&Seal> = snap
        .seals
        .iter()
        .filter(|row| row.scope == Scope::Release && row.on_chain)
        .collect();
    rows.sort_by_key(|row| (row.seq, row.id));
    let Some(index) = rows.iter().position(|row| row.id == seal.id) else {
        return false;
    };
    let Some(first) = rows.first() else {
        return false;
    };
    let Some(last) = rows.last() else {
        return false;
    };
    let later_honest = rows
        .iter()
        .skip(index + 1)
        .any(|row| release_not_leaked(keys, row));
    index == 0 || later_honest || cut_reached(keys, seal.seq, first.seq, last.seq)
}

fn release_not_leaked(keys: &Keys, seal: &Seal) -> bool {
    let Sig::Ok { key } = seal.sig else {
        return false;
    };
    matches!(
        keys.map.get(&key),
        Some(rec) if rec.who == Who::Release && !rec.leaked
    )
}

fn leaked_signer(keys: &Keys, seal: &Seal) -> bool {
    let Sig::Ok { key } = seal.sig else {
        return false;
    };
    matches!(keys.map.get(&key), Some(rec) if rec.leaked)
}

fn cut_reached(keys: &Keys, seq: u64, first: u64, last: u64) -> bool {
    keys.map.values().any(|rec| {
        rec.who == Who::Release
            && rec
                .cut
                .is_some_and(|(cut, _)| cut >= seq && first <= cut && cut <= last)
    })
}

pub fn family_of<'a>(snap: &'a Snapshot, actor: &str) -> Option<&'a str> {
    if reserved_actor(actor) {
        return None;
    }
    snap.actors
        .iter()
        .find(|row| row.name == actor)
        .map(|row| row.family.as_str())
}

pub fn role_of<'a>(snap: &'a Snapshot, actor: &str) -> Option<&'a str> {
    snap.actors
        .iter()
        .find(|row| row.name == actor)
        .map(|row| row.role.as_str())
}
