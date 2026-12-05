// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Inputs and step-before materials of the formal read-only local gate.

use std::collections::{BTreeMap, BTreeSet};

use super::{GATED_TABLES, Key, Levels, Materialized, Snapshot, Version, WriteOp, authorization, grant};
use super::gate::{self, CitedGrant, Extras, Judgement, StepView};
use crate::ce::Value;
use crate::commit::{self, DbRoot};
use crate::evidence::{self, GateStamp, SignedClaim, Table, TrustView};
use crate::grade::{self, RowGrade, Status};
use crate::j1_state::ObjectCode;
use crate::j1_step::{self, GateView};
use crate::record::Record;
use crate::replay;
use crate::session::{Session, SessionKind, UNATTRIBUTED_ACTOR};
use crate::storage::{BackendRead, RewriteState};
use crate::systables::{self, Revert, SignedGrant, SystemRecord};
use crate::{Error, Hash, Result};

/// Exact versions of one ordered local operation. Records contain their
/// original field nonces. An absent after version declares a deletion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalOperation {
    /// The table and record id shared by both versions.
    pub key: Key,
    /// The exact full version expected in the operation's parent.
    pub before: Option<Record>,
    /// The exact full version to place in the candidate.
    pub after: Option<Record>,
}

/// Fixed material of an ordinary write, as expanded from a proposal or
/// assembled from a prior read. The engine rechecks all pins against disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalInput {
    /// New ordinary session header, including its fixed nonces.
    pub header: Record,
    /// Content id of the header.
    pub session_id: Hash,
    /// Ordered, explicit operations from the source material.
    pub operations: Vec<LocalOperation>,
    /// Original engine parent on which the operations were expanded.
    pub source_base: Hash,
    /// Proposal content digest committed to by the header, when present.
    pub proposal_hash: Option<Hash>,
    /// Previously accepted grant cited by the header, when present.
    pub grant: Option<Hash>,
}

/// The relevant basis for repeating a preview in a write transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalBase {
    /// Identity from the engine-opened store.
    pub store_uuid: [u8; 16],
    /// Genesis anchor fixed when the store was created.
    pub genesis_anchor: Hash,
    /// Current working commit.
    pub head: Hash,
    /// Engine commit of the replayed Git cursor.
    pub main: Hash,
    /// Full reference names in ascending order, including missing refs.
    pub refs: BTreeMap<String, Option<Hash>>,
    /// Verified J1 state object at main.
    pub replay_state: Hash,
    /// Effective step-before gate root.
    pub gate: Hash,
    /// Commitment to the held record versions.
    pub held_digest: Hash,
    /// Current purge or rewrite progress.
    pub rewrite: RewriteState,
}

/// The exact basis and canonical CE a later transaction has to recheck.
#[derive(Clone, Copy, Debug)]
pub struct LocalIntent<'a> {
    /// The complete basis recorded by the preview.
    pub base: &'a LocalBase,
    /// Canonical report CE.
    pub report_body: &'a [u8],
    /// Domain-separated hash of that CE.
    pub report_hash: Hash,
}

/// The CE value of `base`, every field by name in ascending order: what the
/// purge plan's version 2 preimage commits to.
pub(super) fn base_value(base: &LocalBase) -> Value {
    let bytes = |h: &Hash| Value::Bytes(h.0.to_vec());
    let rewrite = match &base.rewrite {
        RewriteState::None => Value::Str("none".to_owned()),
        RewriteState::Masked { purge_id, plan_hash } => {
            Value::List(vec![Value::Str("masked".to_owned()), bytes(purge_id), bytes(plan_hash)])
        }
        RewriteState::Rewriting { purge_id, pending_file, source } => Value::List(vec![
            Value::Str("rewriting".to_owned()),
            bytes(purge_id),
            Value::Str(pending_file.clone()),
            Value::Bytes(source.store_uuid.to_vec()),
            Value::Bytes(source.generation.to_be_bytes().to_vec()),
            Value::Bytes(source.txn.to_be_bytes().to_vec()),
        ]),
    };
    let refs = base
        .refs
        .iter()
        .map(|(name, target)| Value::List(vec![Value::Str(name.clone()), target.as_ref().map_or(Value::Null, bytes)]))
        .collect();
    Value::Map(vec![
        ("gate".to_owned(), bytes(&base.gate)),
        ("genesis_anchor".to_owned(), bytes(&base.genesis_anchor)),
        ("head".to_owned(), bytes(&base.head)),
        ("held_digest".to_owned(), bytes(&base.held_digest)),
        ("main".to_owned(), bytes(&base.main)),
        ("refs".to_owned(), Value::List(refs)),
        ("replay_state".to_owned(), bytes(&base.replay_state)),
        ("rewrite".to_owned(), rewrite),
        ("store_uuid".to_owned(), Value::Bytes(base.store_uuid.to_vec())),
    ])
}

pub(super) struct LocalRead {
    pub base: LocalBase,
    pub view: StepView,
    pub held: BTreeSet<Hash>,
}

/// The store id of the view `r` itself: a view without one is not
/// planned on.
pub(super) fn view_uuid(r: &dyn BackendRead) -> Result<[u8; 16]> {
    r.store_uuid().ok_or_else(|| Error::invalid("the view names no store identity: no formal local plan on it"))
}

/// The first relevant reference whose presence or value differs, over the
/// names of both maps. A name one map lacks differs from a name the other
/// holds as absent (`Some(None)`): materials list absent refs. `stage`
/// names a stage's own reference: only its one exception passes, absent
/// before and naming a candidate now (whether it is this candidate is
/// decided under the writer lock); any other change of it differs.
pub(super) fn ref_difference(
    want: &BTreeMap<String, Option<Hash>>, got: &BTreeMap<String, Option<Hash>>, stage: Option<&str>,
) -> Option<String> {
    let names: BTreeSet<&String> = want.keys().chain(got.keys()).collect();
    names
        .into_iter()
        .find(|n| {
            let (w, g) = (want.get(*n), got.get(*n));
            let staged = Some(n.as_str()) == stage && w == Some(&None) && matches!(g, Some(Some(_)));
            !staged && w != g
        })
        .map(|n| format!("base.refs.{n}"))
}

/// The relevant references of a formal step with `proposal_ref`: that one
/// name, present or known absent.
pub(super) fn relevant_refs(r: &dyn BackendRead, proposal_ref: &str) -> BTreeMap<String, Option<Hash>> {
    BTreeMap::from([(proposal_ref.to_owned(), r.local().refs.get(proposal_ref).copied())])
}

/// E3: the base fields read one at a time from the one view `r`, before
/// the full trusted read, compared in `gate::base_difference`'s order
/// (`store_uuid`, `genesis_anchor`, `head`, `main`, `replay_state`, `gate`,
/// `held_digest`, `rewrite`, `refs`): the first field that provably
/// differs (`base.<field>`, `base.refs.<name>`). A field that cannot be
/// told from these reads (the gate of a head no association names) is left
/// to the full read; a read or decode error is returned as it is. The
/// values only compare: planning still needs the full read.
pub(super) fn base_drift(
    r: &dyn BackendRead, want: &LocalBase, proposal_ref: &str, stage: Option<&str>,
) -> Result<Option<String>> {
    base_drift_refs(r, want, &relevant_refs(r, proposal_ref), stage)
}

/// Every reference of the store, by name: the relevant references of a
/// purge, whose plan rests on the whole store.
pub(super) fn all_refs(r: &dyn BackendRead) -> BTreeMap<String, Option<Hash>> {
    r.local().refs.iter().map(|(name, target)| (name.clone(), Some(*target))).collect()
}

/// [`base_drift`] with the relevant references `got` read from `r`.
pub(super) fn base_drift_refs(
    r: &dyn BackendRead, want: &LocalBase, got: &BTreeMap<String, Option<Hash>>, stage: Option<&str>,
) -> Result<Option<String>> {
    let at = |name: &str| Ok(Some(format!("base.{name}")));
    if view_uuid(r)? != want.store_uuid {
        return at("store_uuid");
    }
    if let Some(genesis) = r.genesis_anchor()
        && genesis != want.genesis_anchor
    {
        return at("genesis_anchor");
    }
    let head = r.head().commit;
    if head != want.head {
        return at("head");
    }
    let main = r.local().refs.get(commit::MAIN).copied();
    if main != Some(want.main) {
        return at("main");
    }
    let Some(pending) = r.local().pending else { return at("replay_state") };
    if replay::state_ref(r, &pending)?.0 != Some(want.replay_state) {
        return at("replay_state");
    }
    let gate = match replay::local_gate_state(r, &pending)? {
        None if head == want.main => Some(replay::read_state(r, &want.replay_state)?.gate),
        Some(local) if local.replay_state == want.replay_state && local.main == want.main && local.head == head => Some(local.gate),
        _ => None,
    };
    if gate.is_some_and(|g| g != want.gate) {
        return at("gate");
    }
    if grade::holds_digest(&replay::held_versions(r)?) != want.held_digest {
        return at("held_digest");
    }
    if r.local().rewrite != want.rewrite {
        return at("rewrite");
    }
    Ok(ref_difference(&want.refs, got, stage))
}

pub(super) fn read(r: &dyn BackendRead, proposal_ref: String) -> Result<LocalRead> {
    read_refs(r, relevant_refs(r, &proposal_ref))
}

/// [`read`] with the relevant references `refs` read from `r`.
pub(super) fn read_refs(r: &dyn BackendRead, refs: BTreeMap<String, Option<Hash>>) -> Result<LocalRead> {
    let unavailable = || Error::invalid("no verified J1 base and effective state for this head");
    let store_uuid = view_uuid(r)?;
    let genesis = r.genesis_anchor().filter(|h| *h != Hash::ZERO).ok_or_else(unavailable)?;
    // The same check a narrow entry makes before it starts the local gate
    // on a clean `main` (`replay::gate_on`).
    let (replay_state, state, main) = replay::trusted_main(r)?.ok_or_else(unavailable)?;
    let pending = r.local().pending.ok_or_else(unavailable)?;
    let head = r.head();
    let gate = match replay::local_gate_state(r, &pending)? {
        None if head.commit == main => state.gate,
        Some(local) if local.replay_state == replay_state && local.main == main && local.head == head.commit => {
            // The association names this head, so every step since `main`
            // moved it through the engine's line switch: formal writes, and
            // the narrow entries that move it with them or start it on a
            // clean `main` (a session header, an undelete, a purge).
            let mut cursor = head.commit;
            while cursor != main {
                let commit = commit::read_commit(r, &cursor)?;
                if commit.git.is_some() {
                    return Err(unavailable());
                }
                cursor = *commit.parents.first().ok_or_else(unavailable)?;
            }
            local.gate
        }
        _ => return Err(unavailable()),
    };
    let held = replay::held_versions(r)?;
    let view = GateView::load(r, &gate, &genesis, None)?.step_view();
    if view.trust.is_none() {
        return Err(unavailable());
    }
    for v in view.controls.values() {
        if v.readable().is_none() || held.contains(&v.hash()?) {
            return Err(unavailable());
        }
    }
    Ok(LocalRead {
        base: LocalBase {
            store_uuid, genesis_anchor: genesis, head: head.commit, main, refs, replay_state, gate,
            held_digest: grade::holds_digest(&held), rewrite: r.local().rewrite.clone(),
        },
        view,
        held,
    })
}

pub(super) fn proposal_ref(id: Hash) -> String {
    format!("proposal/{}", &id.to_hex()[..12])
}

pub(super) fn operations(r: &dyn BackendRead, input: &LocalInput, db: &DbRoot, held: &BTreeSet<Hash>) -> Result<Vec<WriteOp>> {
    let s = Session::from_record(&input.header)?;
    if s.kind != SessionKind::Work || s.actor == UNATTRIBUTED_ACTOR || s.id()? != input.session_id
        || input.header.id != input.session_id.to_hex() || s.proposal_hash != input.proposal_hash || s.grant != input.grant
    {
        return Err(Error::invalid("local input does not match an ordinary session header"));
    }
    if !crate::history::history(r, commit::SESSIONS_TABLE, &input.header.id)?.is_empty() {
        return Err(Error::invalid("the session header was already used"));
    }
    let mut touch = BTreeSet::new();
    let mut deletes = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut ops = Vec::new();
    for op in &input.operations {
        let (table, id) = &op.key;
        if (table.starts_with('_') && !GATED_TABLES.contains(&table.as_str()))
            || (table == super::GUARD_TABLE && id == "freeze")
            || !seen.insert(op.key.clone())
        {
            return Err(Error::invalid("reserved or duplicate local operation key"));
        }
        for rec in [&op.before, &op.after].into_iter().flatten() {
            if rec.table != *table || rec.id != *id {
                return Err(Error::invalid("local operation record does not match its key"));
            }
            rec.hash()?;
        }
        if let (Some(before), Some(after)) = (&op.before, &op.after) {
            for field in &after.fields {
                if let Some(old) = before.fields.iter().find(|old| old.name == field.name) {
                    let same = super::ce_bytes(&old.value)? == super::ce_bytes(&field.value)?;
                    if same != (old.nonce == field.nonce) {
                        return Err(Error::invalid("local operation violates field nonce continuity"));
                    }
                }
            }
        }
        let actual = crate::trash::tree_version(r, db, table, id)?;
        if actual.is_some_and(|v| held.contains(&v)) || actual != op.before.as_ref().map(Record::hash).transpose()? {
            return Err(Error::Stale);
        }
        let key = op.key.clone();
        let write = match (&op.before, &op.after) {
            (None, Some(after)) => WriteOp::Insert(key, Version::Full(after.clone())),
            (Some(before), Some(after)) if before != after => WriteOp::Replace(key, Version::Full(after.clone())),
            (Some(_), None) => WriteOp::Delete(key),
            _ => return Err(Error::invalid("local operation does not change a record")),
        };
        if op.after.is_some() {
            touch.insert(op.key.clone());
        } else {
            deletes.insert(op.key.clone());
        }
        ops.push(write);
    }
    if !touch.into_iter().eq(s.touched) || !deletes.into_iter().eq(s.deletes.into_iter().map(|d| (d.table, d.id))) {
        return Err(Error::invalid("local operations do not match touched and deletes"));
    }
    Ok(ops)
}

fn grade_levels(r: &dyn BackendRead, read: &LocalRead, step: &Materialized, time_ms: i64) -> Result<Option<Levels>> {
    let rows = step.rows.iter().filter(|row| !row.table.starts_with('_') && row.before.is_some());
    let mut levels = Levels::new();
    if rows.clone().next().is_none() {
        return Ok(Some(levels));
    }
    let head = r.head();
    let usable = |stamp: &grade::Stamp| {
        stamp.db_root == head.db_root && stamp.as_of_ms == head.time_ms
            && stamp.rule_version == grade::RULE_VERSION && stamp.next_due_ms > time_ms
            && stamp.holds_digest == read.base.held_digest
            && read.view.trust.as_ref().map(TrustView::view_id) == Some(stamp.view_id)
    };
    let Some(stamp) = grade::read_stamp(r)? else { return Ok(None) };
    if !usable(&stamp) {
        return Ok(None);
    }
    // The file's stamp and rows only as checked in this process
    // (`check_stamp`): a regrade replaces a table that differs.
    let checked = grade::store::check_stamp(r, stamp)?;
    let stamp = checked.stamp();
    if !usable(stamp) {
        return Ok(None);
    }
    let mut policies = read.view.controls.iter().filter(|((t, _), _)| t == grade::POLICY_TABLE);
    let policy = policies.next().and_then(|(_, v)| v.readable());
    match (stamp.status, policy) {
        (Status::Off, None) if gate::head_db(r)?.get(grade::POLICY_TABLE).is_none() => return Ok(Some(levels)),
        (Status::Ready, Some(policy)) if policies.next().is_none() => {
            let Some(Value::Bytes(bytes)) = policy.field(grade::POLICY_FIELD) else { return Ok(None) };
            if crate::rules::Policy::decode(bytes).ok().map(|p| p.spec_hash()) != Some(stamp.policy_spec_hash) {
                return Ok(None);
            }
        }
        _ => return Ok(None),
    }
    for row in rows {
        let Some(before) = row.before.as_ref().and_then(Version::readable) else { return Ok(None) };
        let old = before.hash()?;
        let level = match checked.row(r, &row.table, &row.id)? {
            Some(RowGrade::Graded { hash, level, .. }) if old == hash => level,
            _ => return Ok(None),
        };
        let kept = row.after.as_ref().and_then(Version::readable).is_some_and(|after| {
            before.fields.iter().map(|f| (&f.name, &f.value)).eq(after.fields.iter().map(|f| (&f.name, &f.value)))
        });
        levels.insert((row.table.clone(), row.id.clone()), (level, if kept { level } else { 0 }));
    }
    Ok(Some(levels))
}

pub(super) fn extras(r: &dyn BackendRead, read: &LocalRead, db: &DbRoot, step: &Materialized, t: i64,
                     window: &[crate::j1_events::StoredEvent]) -> Result<Extras> {
    let mut rate = Vec::new();
    for event in window.iter().filter(|event| event.actor == step.nominal.actor) {
        rate.push((
            i64::try_from(event.event_ms).map_err(|_| Error::invalid("event time is too large"))?,
            i64::try_from(event.score).map_err(|_| Error::invalid("event score is too large"))?,
        ));
    }
    // While a raw `_reverts` row is not the one in force, the raw
    // grade's levels are not the gate's: A1 and A7 unverified.
    let levels = if gate::markers_diverge(r, &read.base.gate, &read.held)? { None } else { grade_levels(r, read, step, t)? };
    Ok(Extras {
        levels,
        rate: Some(rate),
        drift: replay::local_drift(r, &read.base.gate, db, &read.held, &read.view, t)?,
        materials: super::invariant::Materials { scan_limit: super::invariant::SCAN_LIMIT, ..Default::default() },
        ..Extras::default()
    })
}

pub(super) struct GrantRead {
    id: Hash,
    usage: crate::j1_state::GrantUsage,
    standing: Option<(SignedGrant, GateStamp)>,
    missing: bool,
    voided: bool,
}

impl GrantRead {
    pub(super) fn cited(&self) -> CitedGrant<'_> {
        let found = match &self.standing {
            Some((signed, stamp)) => grant::Found::Present { grant: &signed.grant, trust: grant::Trust::Stamp(stamp) },
            None if self.missing => grant::Found::Missing,
            None => grant::Found::Unreadable,
        };
        CitedGrant { id: self.id, found, voided: self.voided, before: self.usage }
    }
}

pub(super) fn grant(r: &dyn BackendRead, read: &LocalRead, db: &DbRoot, id: Hash, t: i64) -> Result<GrantRead> {
    let gate = &read.base.gate;
    let usage = replay::grant_usage(r, gate, &id)?;
    let hash = crate::trash::tree_version(r, db, systables::GRANTS_TABLE, &id.to_hex())?;
    let mut out = GrantRead { id, usage, standing: None, missing: hash.is_none(), voided: false };
    if let Some(h) = hash
        && let Some(rec) = gate::version_of(r, &read.held, &h)?.readable()
        && let Ok(signed) = SignedGrant::from_record(rec)
        && signed.id()? == id
        && let Some(stamp) = j1_step::stored_stamp(r, gate, ObjectCode::Grant, &id)?.filter(|s| s.event_ms < t)
    {
        let stamp = j1_step::gate_stamp_of(&stamp);
        if (stamp.counts && stamp.reason.is_none())
            || stamp.reason.is_some_and(|c| [grant::GRANT_UNSIGNED, grant::GRANT_BAD_SIGNATURE, grant::GRANT_ROLE].contains(&c))
        {
            let history = ClaimHistory::read(r, read, db)?;
            let table = history.table()?;
            let judge = evidence::Judge::new(read.view.trust.as_ref().expect("verified view"), &table);
            out.voided = replay::grant_voided(&signed.grant, &usage)
                || history.claims.iter().any(|(cid, (c, _, seen, counted))| {
                    *counted && seen.is_some_and(|at| at < t)
                        && evidence::void_object(&c.claim) == Some((ObjectCode::Grant.code(), id))
                        && judge.status(cid, t).is_none()
                });
            out.standing = Some((signed, stamp));
        }
    }
    Ok(out)
}

type ClaimRow = (SignedClaim, Hash, Option<i64>, bool);

struct ClaimHistory {
    claims: BTreeMap<Hash, ClaimRow>,
    reverted: BTreeSet<Hash>,
}

impl ClaimHistory {
    fn read(r: &dyn BackendRead, read: &LocalRead, db: &DbRoot) -> Result<Self> {
        let mut rows = Snapshot::new();
        gate::read_table(r, db, systables::CLAIMS_TABLE, &read.held, &mut rows)?;
        let mut claims = BTreeMap::new();
        for ((_, key), v) in rows {
            let rec = v.readable().ok_or_else(|| Error::invalid("claim standing is unreadable"))?;
            let c = SignedClaim::from_record(rec)?;
            let id = c.claim.id()?;
            if key != id.to_hex() {
                return Err(Error::invalid("claim is stored under another id"));
            }
            let hash = rec.hash()?;
            let stamp = j1_step::stored_stamp(r, &read.base.gate, ObjectCode::Claim, &id)?;
            let seen = match &stamp {
                Some(s) => Some(s.event_ms),
                None => match crate::history::history(r, systables::CLAIMS_TABLE, &key)?.iter()
                    .find(|v| v.version == Some(hash)) {
                    Some(v) => crate::history::commit_at(r, v.seq)?.map(|entry| entry.time_ms),
                    None => None,
                }
            };
            claims.insert(id, (c, hash, seen, stamp.is_some_and(|s| s.counts())));
        }
        // The markers in force, never the raw rows: a marker of an
        // unreleased step voids no testimony.
        let reverts = gate::rows_in_force(r, &read.base.gate, systables::REVERTS_TABLE, &read.held)?;
        let reverted = reverts.values().map(|v| {
            let rec = v.readable().ok_or_else(|| Error::invalid("claim session standing is unreadable"))?;
            Ok(Revert::from_record(rec)?.session)
        }).collect::<Result<_>>()?;
        Ok(Self { claims, reverted })
    }

    fn table(&self) -> Result<Table<'_>> {
        let mut table = Table::new();
        for (id, (c, hash, seen, counted)) in &self.claims {
            // Only accepted retract/void rows may change the standing of
            // another claim. Other claim kinds still supply the history.
            if !matches!(c.claim.kind.as_str(), "retract" | "void") || *counted {
                table.claim(c, *hash)?;
                if let Some(t) = seen {
                    table.first_seen(*id, *t);
                }
            }
        }
        for id in &self.reverted {
            table.revert(*id);
        }
        Ok(table)
    }
}

pub(super) fn confirmations(
    r: &dyn BackendRead, read: &LocalRead, judged: &Judgement, claims: &[SignedClaim], t: i64,
) -> Result<(gate::States, authorization::Approval)> {
    if claims.is_empty() {
        return Ok((Vec::new(), authorization::approval(&judged.event, &[])));
    }
    let history = ClaimHistory::read(r, read, &gate::head_db(r)?)?;
    let table = history.table()?;
    let trust = read.view.trust.as_ref().expect("verified view");
    let horizon = replay::claim_future_horizon(t)?;
    let mut states = BTreeMap::new();
    let mut ok = Vec::new();
    for c in claims {
        let id = c.claim.id()?;
        if c.claim.kind != "confirm" || states.contains_key(&id) {
            return Err(Error::invalid("expected distinct confirm claims"));
        }
        let stored = history.claims.get(&id);
        let first = stored.and_then(|(_, _, seen, _)| *seen);
        let standing = if c.claim.valid_ms > horizon {
            "claim-future"
        } else if !judged.signers_known {
            "confirm-self"
        } else if stored.is_some_and(|(old, _, _, _)| old != c) {
            "stored-claim-mismatch"
        } else if stored.is_some_and(|(_, _, seen, counted)| !counted || seen.is_none_or(|at| at >= t)) {
            "stored-claim-unverified"
        } else {
            let at = authorization::Arrival {
                gate: trust, candidate: None, table: &table, event_ms: first.unwrap_or(t), t_ms: t, ci: false,
            };
            let result = authorization::judge_confirmation(&judged.event, &at, c)?;
            ok.extend(result.candidate);
            result.standing.code()
        };
        states.insert(id, standing);
    }
    Ok((states.into_iter().map(|(id, state)| (Some(id), state)).collect(),
        authorization::approval(&judged.event, &ok)))
}
