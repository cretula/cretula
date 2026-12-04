// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Incremental maintenance of table `0x0E5D`.
//!
//! The stored stamp must describe the parent head (or the head itself) and
//! be ready, and the process must still hold what the maintenance that
//! wrote it decoded and judged ([`store::Warm`], bound to that stamp, the
//! anchor, and the store). The step is incremental only when, between the two roots,
//! `_claims`, `_batches`, `_seals` (batch and carry seals; snapshot and
//! release seals may also go), and `_sessions` only gained rows that read,
//! business rows changed in any way, the held set, trust view, and policy
//! are unchanged, no system row of the parent is unreadable, and the new
//! time is before `next_due_ms`. Anything else is a full recompute.
//!
//! Only the new system rows are decoded. The claims whose status may change
//! are the new ones, those a new batch, a batch listing a new claim, or a
//! new batch or carry seal lists, and every claim connected to those by
//! subject or `supersedes`; only they are judged, once, over the rows their
//! status reads ([`super::TableSet::around`]). The records recomputed are
//! the changed business rows, the records that pin them (a reverse pin
//! index kept in memory by database root), the records the new sessions
//! touch or whose adoptions name them, and the records those claims reach
//! (a claim's subject; a key's records from the `_ref:` postings). Each is
//! graded with the new facts and writers and compared with the grade the
//! warm base holds for it; the difference is written. Level trees are
//! updated from their cached nodes.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use super::store::{self, Maintained, Path, PoolNodes, Warm};
use super::{
    AnchorInput, Body, ClaimRow, Ctx, Graded, KEY_CACHE, Options, Row, RowGrade, Snap, Stamp, Status, TableSet, check_sigs,
    claim_items, grade_one, holds_digest, is_business, judge_set, pins_of, row_key, seen_digest, tag_entries,
};
use crate::commit::{self, DbRoot, State};
use crate::diff::{self, Change};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{self, AUTOMATION, Batch, Scope, Seal, SigCache, SignedClaim, sig_cache_key};
use crate::hashing::StoreNodes;
use crate::prolly::{self, NodeSource};
use crate::record::Record;
use crate::rules::View;
use crate::session::Session;
use crate::storage::{BackendRead, BackendTxn, ObjKind, Repr};
use crate::systables::{self, SystemRecord, parse_hex};

/// What [`step`] did.
pub(super) enum Done {
    /// The table is up to date.
    Written(Maintained),
    /// A full recompute is needed; why.
    Full(&'static str),
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn read_row(r: &dyn BackendRead, h: &Hash) -> Result<Row> {
    let o = r.object(h)?.ok_or_else(|| corrupt("tree leaf names a missing record"))?;
    if o.kind != ObjKind::RECORD {
        return Err(corrupt("tree leaf does not name a record"));
    }
    Ok(Row {
        hash: *h,
        body: match o.repr {
            Repr::Full => Body::Full(Arc::new(Record::decode(&o.bytes)?)),
            Repr::Masked => Body::Masked,
        },
    })
}

/// Tree nodes read once per step: many lookups share the upper nodes.
struct Memo<'a> {
    r: &'a dyn BackendRead,
    nodes: std::cell::RefCell<HashMap<Hash, Vec<u8>>>,
}

impl<'a> Memo<'a> {
    fn new(r: &'a dyn BackendRead) -> Memo<'a> {
        Memo {
            r,
            nodes: std::cell::RefCell::new(HashMap::new()),
        }
    }
}

impl NodeSource for Memo<'_> {
    fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>> {
        if let Some(b) = self.nodes.borrow().get(h) {
            return Ok(Cow::Owned(b.clone()));
        }
        let b = StoreNodes(self.r).node(h)?.into_owned();
        self.nodes.borrow_mut().insert(*h, b.clone());
        Ok(Cow::Owned(b))
    }
}

fn lookup(nodes: &Memo<'_>, db: &DbRoot, table: &str, id: &str) -> Result<Option<Hash>> {
    match db.get(table) {
        Some(root) => prolly::get(nodes, &root, id.as_bytes()),
        None => Ok(None),
    }
}

/// The stored version `h` of a `_seals` row when it is a readable snapshot
/// or release seal (not a grading input); `None` for a batch or carry seal
/// or anything that does not read.
fn settled_seal(r: &dyn BackendRead, h: &Hash, holds: &BTreeSet<Hash>) -> Result<Option<Seal>> {
    if holds.contains(h) {
        return Ok(None);
    }
    let row = read_row(r, h)?;
    Ok(match &row.body {
        Body::Full(rec) => Seal::from_record(rec).ok().filter(|s| !matches!(s.scope, Scope::Batch | Scope::Carry)),
        Body::Masked => None,
    })
}

/// Rows of `keys` in `db`, plus the targets of their direct pins.
fn load_rows(r: &dyn BackendRead, nodes: &Memo<'_>, db: &DbRoot, keys: &BTreeSet<(String, String)>) -> Result<Snap> {
    let mut tables: BTreeMap<String, BTreeMap<String, Row>> = BTreeMap::new();
    let mut targets: BTreeSet<(String, String)> = BTreeSet::new();
    for (t, id) in keys {
        if let Some(h) = lookup(nodes, db, t, id)? {
            let row = read_row(r, &h)?;
            if let Body::Full(rec) = &row.body
                && let View::Ready(pins) = pins_of(rec)
            {
                targets.extend(pins.into_iter().map(|p| (p.table, p.id)));
            }
            tables.entry(t.clone()).or_default().insert(id.clone(), row);
        }
    }
    for (t, id) in targets {
        if tables.get(&t).is_some_and(|m| m.contains_key(&id)) {
            continue;
        }
        if let Some(h) = lookup(nodes, db, &t, &id)? {
            tables.entry(t).or_default().insert(id, read_row(r, &h)?);
        }
    }
    Ok(Snap {
        tables,
        roots: BTreeMap::new(),
    })
}

/// One incremental step, or the reason it cannot be one.
pub(super) fn step(txn: &mut dyn BackendTxn, old: &Stamp, opts: &Options, anchor: Option<AnchorInput>) -> Result<Done> {
    let head = txn.head();
    if head.time_ms < old.as_of_ms {
        return Ok(Done::Full("time-went-back"));
    }
    if head.time_ms >= old.next_due_ms {
        return Ok(Done::Full("next-due"));
    }
    let Some(old_pins) = store::cached_pins(&old.db_root) else {
        return Ok(Done::Full("no-pin-index"));
    };
    let mut old_levels = Vec::with_capacity(old.levels.len());
    for (l, root) in &old.levels {
        match store::cached_level(root) {
            Some(db) => old_levels.push((*l, db)),
            None => return Ok(Done::Full("no-level-nodes")),
        }
    }
    let Some(mut warm) = store::take_warm(&*txn, old, anchor.as_ref())? else {
        return Ok(Done::Full("no-warm-base"));
    };
    let plan = {
        let r: &dyn BackendRead = &*txn;
        match plan(r, old, &head, &old_pins, &mut warm, opts)? {
            Ok(p) => p,
            Err(why) => return Ok(Done::Full(why)),
        }
    };
    if plan.max_level + 1 != old_levels.len() {
        return Ok(Done::Full("policy-levels"));
    }
    // Level trees.
    let mut levels = Vec::with_capacity(old_levels.len());
    for (l, db) in &old_levels {
        let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
        for ((t, id), row) in &plan.rows {
            let member = match row {
                Some(RowGrade::Graded { hash, level, .. }) if level >= l => Some(*hash),
                _ => None,
            };
            per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), member);
        }
        let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
        let mut nodes = Vec::new();
        for (t, edits) in per {
            let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
            let up = match prolly::apply(&PoolNodes, &root, &edits) {
                Ok(u) => u,
                Err(Error::NotFound) => return Ok(Done::Full("no-level-nodes")),
                Err(e) => return Err(e),
            };
            nodes.extend(up.nodes);
            tables.insert(t, up.root);
        }
        let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let ndb = DbRoot::new(&pairs)?;
        let root = ndb.hash()?;
        store::remember_level(&ndb, root, &nodes);
        levels.push((*l, root));
    }
    let stamp = Stamp {
        db_root: head.db_root,
        view_id: old.view_id,
        holds_digest: old.holds_digest,
        seen_digest: plan.seen_digest,
        as_of_ms: head.time_ms,
        next_due_ms: plan.next_due_ms,
        rule_version: super::RULE_VERSION,
        policy_spec_hash: old.policy_spec_hash,
        status: Status::Ready,
        state_hash: State {
            db_root: head.db_root,
            level_roots: levels.clone(),
        }
        .hash()?,
        levels,
    };
    let mut writes = 0;
    for (k, v) in &plan.writes {
        match v {
            Some(v) => store::put(txn, k, v)?,
            None => store::del(txn, k)?,
        }
        writes += 1;
    }
    let enc = stamp.encode();
    if store::get(&*txn, &[super::KEY_STAMP])?.as_deref() != Some(enc.as_slice()) {
        store::put(txn, &[super::KEY_STAMP], &enc)?;
        writes += 1;
    }
    store::remember_pins(head.db_root, plan.pins);
    warm.stamp = stamp;
    store::put_warm(warm);
    Ok(Done::Written(Maintained {
        path: Path::Incremental(plan.rows.keys().cloned().collect()),
        status: Status::Ready,
        writes,
        verifications: plan.verifications,
    }))
}

struct Plan {
    rows: BTreeMap<(String, String), Option<RowGrade>>,
    writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    seen_digest: Hash,
    next_due_ms: i64,
    max_level: usize,
    pins: Arc<store::PinIndex>,
    verifications: usize,
}

/// The new rows of the grading system tables, decoded.
#[derive(Default)]
struct Added {
    claims: Vec<ClaimRow>,
    batches: Vec<(Hash, Batch)>,
    seals: Vec<(Hash, Seal)>,
    sessions: Vec<(Hash, Session)>,
}

#[allow(clippy::too_many_lines)]
fn plan(
    r: &dyn BackendRead,
    old: &Stamp,
    head: &crate::storage::Head,
    old_pins: &Arc<store::PinIndex>,
    warm: &mut Warm,
    opts: &Options,
) -> Result<std::result::Result<Plan, &'static str>> {
    let old_db = commit::read_db(r, &old.db_root)?;
    let new_db = commit::read_db(r, &head.db_root)?;
    let holds = crate::replay::held_versions(r)?;
    if holds_digest(&holds) != old.holds_digest {
        return Ok(Err("holds"));
    }
    if warm.sys.reverts_unknown || warm.sys.cover_unknown || warm.sys.writers_unknown {
        return Ok(Err("unreadable-system-row"));
    }
    let empty = prolly::empty_root();
    let mut biz: BTreeMap<(String, String), (Option<Hash>, Option<Hash>)> = BTreeMap::new();
    let mut new_rows: Vec<(&'static str, Hash, Hash)> = Vec::new();
    let mut settled_gone: Vec<(Hash, Seal)> = Vec::new();
    for td in diff::diff_tables(&old_db, &new_db) {
        let t = td.table.as_str();
        if matches!(
            t,
            super::POLICY_TABLE | super::ACTORS_TABLE | systables::REVERTS_TABLE | systables::ADOPTS_TABLE | "_schema"
        ) {
            return Ok(Err("rule-or-trust-table"));
        }
        let table: &'static str = match t {
            systables::CLAIMS_TABLE => systables::CLAIMS_TABLE,
            systables::BATCHES_TABLE => systables::BATCHES_TABLE,
            systables::SEALS_TABLE => systables::SEALS_TABLE,
            systables::SESSIONS_TABLE => systables::SESSIONS_TABLE,
            _ if is_business(t) => "",
            _ => continue,
        };
        let a = td.change.before().unwrap_or(empty);
        let b = td.change.after().unwrap_or(empty);
        for kd in diff::diff_tree(&StoreNodes(r), &a, &b)? {
            let id = String::from_utf8(kd.key).map_err(|_| corrupt("record id is not UTF-8"))?;
            if table.is_empty() {
                biz.insert((t.to_owned(), id), (kd.change.before(), kd.change.after()));
                continue;
            }
            let Some(rid) = parse_hex(&id) else { return Ok(Err("system-id")) };
            match kd.change {
                Change::Added(h) => new_rows.push((table, rid, h)),
                Change::Removed(h) if table == systables::SEALS_TABLE => match settled_seal(r, &h, &holds)? {
                    Some(s) => settled_gone.push((rid, s)),
                    None => return Ok(Err("grading-row-removed")),
                },
                Change::Changed { before, after } if table == systables::SEALS_TABLE => {
                    match (settled_seal(r, &before, &holds)?, settled_seal(r, &after, &holds)?) {
                        (Some(s), Some(_)) => {
                            settled_gone.push((rid, s));
                            new_rows.push((table, rid, after));
                        }
                        _ => return Ok(Err("grading-row-changed")),
                    }
                }
                Change::Removed(_) => return Ok(Err("grading-row-removed")),
                Change::Changed { .. } => return Ok(Err("grading-row-changed")),
            }
        }
    }

    // Decode the new system rows, and only those.
    let mut added = Added::default();
    for (t, rid, h) in &new_rows {
        let row = read_row(r, h)?;
        let rec = match &row.body {
            Body::Full(rec) if !holds.contains(h) => rec,
            _ if *t == systables::CLAIMS_TABLE => return Ok(Err("unreadable-new-claim")),
            _ => return Ok(Err("unreadable-system-row")),
        };
        match *t {
            systables::CLAIMS_TABLE => match SignedClaim::from_record(rec) {
                Ok(c) => added.claims.push(ClaimRow {
                    id: *rid,
                    record_hash: *h,
                    claim: c,
                }),
                Err(_) => return Ok(Err("unreadable-new-claim")),
            },
            systables::BATCHES_TABLE => match Batch::from_record(rec) {
                Ok(b) => added.batches.push((*rid, b)),
                Err(_) => return Ok(Err("unreadable-system-row")),
            },
            systables::SEALS_TABLE => match Seal::from_record(rec) {
                Ok(s) => added.seals.push((*rid, s)),
                Err(_) => return Ok(Err("unreadable-system-row")),
            },
            _ => match Session::from_record(rec) {
                Ok(s) => added.sessions.push((*rid, s)),
                Err(_) => return Ok(Err("unreadable-system-row")),
            },
        }
    }

    // First event times and expiries of the new claims.
    let wanted: Vec<(String, Hash)> = added
        .claims
        .iter()
        .filter(|c| c.claim.claim.kind == "confirm" && c.claim.claim.actor == AUTOMATION)
        .map(|c| (c.id.to_hex(), c.id))
        .collect();
    let mut seen_new = warm.seen.clone();
    for (id, ms) in store::seen_for(r, wanted, true)? {
        if ms >= 1 {
            seen_new.insert(id, ms);
        }
    }
    let mut next_due_ms = old.next_due_ms;
    for c in &added.claims {
        if let Some(Some(e)) = c.claim.claim.confirm_expiry()
            && e > head.time_ms
        {
            next_due_ms = next_due_ms.min(e);
        }
    }

    // Signatures of the new claims and seals: the stored cache, else the
    // arithmetic.
    let new_ok = {
        let mut jobs: Vec<(&evidence::Sig, Vec<u8>)> = Vec::new();
        for c in &added.claims {
            if let (Some(sig), Ok(msg)) = (&c.claim.sig, c.claim.claim.signing_message()) {
                jobs.push((sig, msg));
            }
        }
        for (_, s) in &added.seals {
            if let Ok(msg) = s.signing_message() {
                jobs.push((&s.sig, msg));
            }
        }
        let cache = &warm.cache;
        check_sigs(&jobs, &|k| cache.contains(k), opts.threads)
    };
    let (new_ok, verifications) = new_ok;
    store::note_verified(&new_ok);
    let gone: Vec<Hash> = settled_gone
        .iter()
        .filter_map(|(_, s)| s.signing_message().ok().map(|m| sig_cache_key(&s.sig, &m)))
        .collect();

    // The new rows join the system.
    let added_sessions: BTreeSet<Hash> = added.sessions.iter().map(|(id, _)| *id).collect();
    let added_claims: BTreeSet<Hash> = added.claims.iter().map(|c| c.id).collect();
    let mut touched_batches: BTreeSet<Hash> = added.batches.iter().map(|(id, _)| *id).collect();
    let grading_seals: Vec<Hash> = added
        .seals
        .iter()
        .filter(|(_, s)| matches!(s.scope, Scope::Batch | Scope::Carry))
        .map(|(_, s)| s.root)
        .collect();
    for (id, _) in &settled_gone {
        warm.sys.remove_seal(id);
    }
    warm.sys.readable.extend(new_rows.iter().map(|(_, _, h)| *h));
    for c in added.claims {
        warm.sys.add_claim(c);
    }
    for (id, b) in added.batches {
        warm.sys.add_batch(id, b);
    }
    for (id, s) in added.seals {
        warm.sys.add_seal(id, s);
    }
    for (id, s) in added.sessions {
        warm.sys.add_session(id, s);
    }
    let sys = &warm.sys;

    // The claims whose status may change: the new ones, those a touched
    // batch lists, and every claim connected to them.
    for c in &added_claims {
        touched_batches.extend(sys.ix.listing.get(c).into_iter().flatten().copied());
    }
    touched_batches.extend(grading_seals.into_iter().filter(|root| sys.batches.contains_key(root)));
    let mut stack: Vec<Hash> = added_claims.iter().copied().collect();
    for b in &touched_batches {
        if let Some(batch) = sys.batches.get(b) {
            stack.extend(batch.claims.iter().copied().chain(claim_items(batch)));
        }
    }
    // The records to recompute.
    let mut affected: BTreeSet<(String, String)> = biz.keys().cloned().collect();
    for k in biz.keys() {
        if let Some(p) = old_pins.get(k) {
            affected.extend(p.iter().cloned());
        }
    }
    for sid in &added_sessions {
        if let Some(s) = sys.sessions.get(sid) {
            affected.extend(s.touched.iter().filter(|(t, _)| is_business(t)).cloned());
        }
        for a in sys.ix.adopt_sessions.get(sid).into_iter().flatten() {
            if let Some(ad) = sys.adopts.get(a)
                && is_business(&ad.table)
            {
                affected.insert((ad.table.clone(), ad.id.clone()));
            }
        }
    }
    let mut judged: BTreeSet<Hash> = BTreeSet::new();
    // Records by external key, from the parent's grades this process holds
    // (never the file's `_ref:` tags, which anyone who can write it can
    // change); built at the first key claim.
    let mut by_ref: Option<HashMap<&str, Vec<&(String, String)>>> = None;
    while let Some(cid) = stack.pop() {
        if !judged.insert(cid) {
            continue;
        }
        stack.extend(sys.ix.pointing.get(&cid).into_iter().flatten().copied());
        let Some(c) = sys.claims.get(&cid) else { continue };
        let cl = &c.claim.claim;
        if let Some(t) = cl.supersedes {
            stack.push(t);
        }
        match &cl.subject {
            evidence::Subject::Version { table, id, .. } => {
                if is_business(table) {
                    affected.insert((table.clone(), id.clone()));
                }
            }
            evidence::Subject::Key { ns, key } => {
                let index = by_ref.get_or_insert_with(|| {
                    let mut m: HashMap<&str, Vec<&(String, String)>> = HashMap::new();
                    for (k, g) in &warm.graded {
                        for (tag, _) in &g.tags {
                            if tag.starts_with("_ref:") {
                                m.entry(tag.as_str()).or_default().push(k);
                            }
                        }
                    }
                    m
                });
                if let Some(ks) = index.get(format!("_ref:{ns}:{key}").as_str()) {
                    affected.extend(ks.iter().map(|k| (*k).clone()));
                }
            }
            evidence::Subject::Claim(t) => stack.push(*t),
            evidence::Subject::Batch(_) => return Ok(Err("batch-subject-claim")),
            evidence::Subject::Change(_) => {}
        }
    }

    // Grade them with the new facts and writers; the parent's grades are
    // the ones the table holds.
    let memo = Memo::new(r);
    let new_snap = load_rows(r, &memo, &new_db, &affected)?;
    // Judge the claims reached, once, over the rows their status reads.
    if !judged.is_empty() {
        let set = TableSet::around(sys, &judged);
        let run_keys: Vec<Hash> = set
            .signed(sys)
            .into_iter()
            .map(|(sig, msg)| sig_cache_key(sig, &msg))
            .filter(|k| warm.cache.contains(k) || new_ok.contains(k))
            .collect();
        let run = Arc::new(SigCache::with(run_keys));
        let facts = judge_set(sys, &set, &judged, &warm.view, &seen_new, head.time_ms, &run);
        for (k, f) in facts {
            warm.facts.insert(k, f);
        }
    }
    let cx = Ctx {
        snap: &new_snap,
        holds: &holds,
        policy: &warm.policy,
        facts: &warm.facts,
        actors: &warm.actors,
        sys: &warm.sys,
    };
    let mut rows = BTreeMap::new();
    let mut writes: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    let mut graded: Vec<((String, String), Option<Graded>)> = Vec::with_capacity(affected.len());
    for (t, id) in &affected {
        let key = (t.clone(), id.clone());
        let n: Option<Graded> = grade_one(&cx, t, id).map(|(_, g)| g);
        let o = warm.graded.get(&key);
        let rk = row_key(t, id);
        match (&n, o) {
            (Some(g), Some(p)) if g.row == p.row => {}
            (Some(g), _) => writes.push((rk, Some(g.row.encode()))),
            (None, Some(_)) => writes.push((rk, None)),
            (None, None) => {}
        }
        let tn = n.as_ref().map(|g| tag_entries(t, id, &g.tags)).unwrap_or_default();
        let to = o.map(|g| tag_entries(t, id, &g.tags)).unwrap_or_default();
        for (k, v) in &tn {
            if to.get(k) != Some(v) {
                writes.push((k.clone(), Some(v.clone())));
            }
        }
        for k in to.keys() {
            if !tn.contains_key(k) {
                writes.push((k.clone(), None));
            }
        }
        rows.insert(key.clone(), n.as_ref().map(|g| g.row));
        graded.push((key, n));
    }
    for (key, n) in graded {
        match n {
            Some(g) => {
                warm.graded.insert(key, g);
            }
            None => {
                warm.graded.remove(&key);
            }
        }
    }
    let max_level = warm.policy.levels().len() - 1;
    // The verification cache keys.
    for k in &gone {
        if warm.cache.remove(k) {
            let mut key = vec![KEY_CACHE];
            key.extend_from_slice(&k.0);
            writes.push((key, None));
        }
    }
    for k in &new_ok {
        if warm.cache.insert(*k) {
            let mut key = vec![KEY_CACHE];
            key.extend_from_slice(&k.0);
            writes.push((key, Some(vec![0x01])));
        }
    }
    // The reverse pin index of the new root.
    let pins = if biz.is_empty() {
        Arc::clone(old_pins)
    } else {
        let mut idx = (**old_pins).clone();
        for (key, (before, after)) in &biz {
            for (h, add) in [(before, false), (after, true)] {
                let Some(h) = h else { continue };
                if let Body::Full(rec) = &read_row(r, h)?.body
                    && let View::Ready(ps) = pins_of(rec)
                {
                    for p in ps {
                        let set = idx.entry((p.table, p.id)).or_default();
                        if add {
                            set.insert(key.clone());
                        } else {
                            set.remove(key);
                        }
                    }
                }
            }
        }
        Arc::new(idx)
    };
    let seen_digest = seen_digest(&seen_new);
    warm.seen = seen_new;
    Ok(Ok(Plan {
        rows,
        writes,
        seen_digest,
        next_due_ms,
        max_level,
        pins,
        verifications,
    }))
}
