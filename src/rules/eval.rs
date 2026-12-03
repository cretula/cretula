// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Three-valued evaluation. Claim lists, refs, pins, and writer families are
//! sorted before they affect a reason, so input order is not part of the result.

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::ce::Value;
use crate::digest::Hash;

use super::ast::{Bound, ClaimCond, Cmp, Cond, OpenCond, Path, PerRefCond, Policy, Seg};
use super::{
    ActorFamily, ClaimFact, ClaimsView, FlagWhy, LevelWhy, NodeWhy, Outcome, RecordView, Slot, Subject, Target,
    Truth, UpstreamView, View, Why, Writers, CODE_ABSENT, CODE_FAIL, CODE_MISMATCH, CODE_PASS, CODE_STALE,
    CODE_LIMIT, CODE_UNKNOWN, CODE_UNREAD, POLICY_MAX_SCAN,
};

/// Grades one record with one policy.
///
/// `policy == None` is a snapshot with no `_policy` row ([`Outcome::Off`]).
/// More than one policy is the caller's error: this function takes at most one.
///
/// The record view, claims view, and upstream view are the whole input. The
/// same values on another thread produce an equal [`Outcome`].
#[must_use]
pub fn grade(
    record: &dyn RecordView,
    claims: &dyn ClaimsView,
    upstream: &dyn UpstreamView,
    policy: Option<&Policy>,
) -> Outcome {
    let Some(policy) = policy else {
        return Outcome::Off;
    };
    if !record.readable() {
        return Outcome::Unreadable;
    }
    let mut cx = Cx {
        record,
        claims,
        upstream,
        policy,
        pool: None,
        writers: None,
    };
    let mut why = Why {
        level: 0,
        name: policy.levels()[0].name.clone(),
        levels: Vec::new(),
        flags: Vec::new(),
    };
    for level in policy.levels().iter().skip(1) {
        let Some(require) = level.require.as_ref() else {
            continue;
        };
        let node = eval(&mut cx, require);
        let passed = node.truth == Truth::Pass;
        why.levels.push(LevelWhy { id: level.id, name: level.name.clone(), node });
        if !passed {
            break;
        }
        why.level = level.id;
        why.name = level.name.clone();
    }
    for (name, cond) in policy.flags() {
        why.flags.push(FlagWhy { name: name.clone(), node: eval(&mut cx, cond) });
    }
    Outcome::Graded(why)
}

struct Cx<'a> {
    record: &'a dyn RecordView,
    claims: &'a dyn ClaimsView,
    upstream: &'a dyn UpstreamView,
    policy: &'a Policy,
    pool: Option<Pool>,
    writers: Option<View<Writers>>,
}

enum Pool {
    /// Shared by every condition of one grade.
    Ready(Rc<[ClaimFact]>),
    Unreadable,
    Limit,
    Ambiguous,
}

fn eval(cx: &mut Cx<'_>, cond: &Cond) -> NodeWhy {
    match cond {
        Cond::All(xs) => combine("all", true, xs.iter().map(|child| eval(cx, child)).collect()),
        Cond::Any(xs) => combine("any", false, xs.iter().map(|child| eval(cx, child)).collect()),
        Cond::Not(inner) => negate(eval(cx, inner)),
        Cond::Implies(a, b) => imply(eval(cx, a), eval(cx, b)),
        Cond::Field { path, cmp } => eval_field(cx, path, cmp),
        Cond::NoField { path, eq } => eval_no_field(cx, path, eq),
        Cond::Count { path, ge, le } => eval_count(cx, path, *ge, *le),
        Cond::Claim(c) => eval_claim(cx, c),
        Cond::PerRef(c) => eval_per_ref(cx, c),
        Cond::NotClaim { kind } => eval_not_claim(cx, kind),
        Cond::NoOpen(c) => eval_open(cx, c),
        Cond::UpstreamStale => eval_upstream(cx),
    }
}

fn combine(op: &'static str, all: bool, children: Vec<NodeWhy>) -> NodeWhy {
    let truth = if all {
        if children.iter().any(|child| child.truth == Truth::Fail) {
            Truth::Fail
        } else if children.iter().any(|child| child.truth == Truth::Limit) {
            Truth::Limit
        } else if children.iter().any(|child| child.truth == Truth::Unknown) {
            Truth::Unknown
        } else {
            Truth::Pass
        }
    } else if children.iter().any(|child| child.truth == Truth::Pass) {
        Truth::Pass
    } else if children.iter().any(|child| child.truth == Truth::Limit) {
        Truth::Limit
    } else if children.iter().any(|child| child.truth == Truth::Unknown) {
        Truth::Unknown
    } else {
        Truth::Fail
    };
    finish(NodeWhy {
        op,
        truth,
        code: truth.code(),
        claims: Vec::new(),
        notes: Vec::new(),
        children,
    })
}

fn negate(child: NodeWhy) -> NodeWhy {
    let truth = match child.truth {
        Truth::Pass => Truth::Fail,
        Truth::Fail => Truth::Pass,
        Truth::Unknown => Truth::Unknown,
        Truth::Limit => Truth::Limit,
    };
    finish(NodeWhy {
        op: "not",
        truth,
        code: truth.code(),
        claims: Vec::new(),
        notes: Vec::new(),
        children: vec![child],
    })
}

fn imply(a: NodeWhy, b: NodeWhy) -> NodeWhy {
    let not_a = match a.truth {
        Truth::Pass => Truth::Fail,
        Truth::Fail => Truth::Pass,
        other => other,
    };
    let truth = if not_a == Truth::Pass || b.truth == Truth::Pass {
        Truth::Pass
    } else if not_a == Truth::Limit || b.truth == Truth::Limit {
        Truth::Limit
    } else if not_a == Truth::Unknown || b.truth == Truth::Unknown {
        Truth::Unknown
    } else {
        Truth::Fail
    };
    finish(NodeWhy {
        op: "implies",
        truth,
        code: truth.code(),
        claims: Vec::new(),
        notes: Vec::new(),
        children: vec![a, b],
    })
}

enum PathOut {
    Values(Vec<Value>),
    Unreadable,
    Limit,
}

fn values_at(record: &dyn RecordView, path: &Path) -> PathOut {
    let Some(first) = path.segs.first() else {
        return PathOut::Values(Vec::new());
    };
    match record.field(&first.name) {
        Slot::Missing => PathOut::Values(Vec::new()),
        Slot::Unreadable => PathOut::Unreadable,
        Slot::Value(value) => {
            let mut out = Vec::new();
            if first.each {
                if let Value::List(items) = &value {
                    for item in items {
                        descend(item, &path.segs[1..], &mut out);
                    }
                }
            } else {
                descend(&value, &path.segs[1..], &mut out);
            }
            if out.len() > POLICY_MAX_SCAN {
                PathOut::Limit
            } else {
                PathOut::Values(out)
            }
        }
    }
}

fn descend(value: &Value, segs: &[Seg], out: &mut Vec<Value>) {
    if out.len() > POLICY_MAX_SCAN {
        return;
    }
    let Some(seg) = segs.first() else {
        out.push(value.clone());
        return;
    };
    let Value::Map(pairs) = value else {
        return;
    };
    let Some((_, child)) = pairs.iter().find(|(key, _)| key == &seg.name) else {
        return;
    };
    if seg.each {
        if let Value::List(items) = child {
            for item in items {
                descend(item, &segs[1..], out);
            }
        }
    } else {
        descend(child, &segs[1..], out);
    }
}

fn eval_field(cx: &Cx<'_>, path: &Path, cmp: &Cmp) -> NodeWhy {
    match values_at(cx.record, path) {
        PathOut::Unreadable => unread("field"),
        PathOut::Limit => limited("field"),
        PathOut::Values(values) => {
            if values.is_empty() {
                noted("field", Truth::Fail, CODE_FAIL, "missing")
            } else if values.iter().all(|value| holds(cmp, value)) {
                NodeWhy::leaf("field", Truth::Pass, CODE_PASS)
            } else {
                noted("field", Truth::Fail, CODE_MISMATCH, "mismatch")
            }
        }
    }
}

fn holds(cmp: &Cmp, value: &Value) -> bool {
    match cmp {
        Cmp::Eq(want) => value == want,
        Cmp::Ne(want) => value != want,
    }
}

fn eval_no_field(cx: &Cx<'_>, path: &Path, eq: &Value) -> NodeWhy {
    match values_at(cx.record, path) {
        PathOut::Unreadable => unread("nofield"),
        PathOut::Limit => limited("nofield"),
        PathOut::Values(values) => {
            if values.iter().any(|value| value == eq) {
                noted("nofield", Truth::Fail, CODE_MISMATCH, "mismatch")
            } else {
                NodeWhy::leaf("nofield", Truth::Pass, CODE_PASS)
            }
        }
    }
}

fn eval_count(cx: &Cx<'_>, path: &Path, ge: u32, le: u32) -> NodeWhy {
    match values_at(cx.record, path) {
        PathOut::Unreadable => unread("count"),
        PathOut::Limit => limited("count"),
        PathOut::Values(values) => {
            let n = values.len() as u32;
            if n >= ge && n <= le {
                NodeWhy::leaf("count", Truth::Pass, CODE_PASS)
            } else {
                noted("count", Truth::Fail, CODE_FAIL, "count")
            }
        }
    }
}

fn eval_upstream(cx: &Cx<'_>) -> NodeWhy {
    let pins = match cx.record.pins() {
        View::Unreadable => return unread("upstream"),
        View::Ready(pins) => pins,
    };
    if pins.len() > POLICY_MAX_SCAN {
        return limited("upstream");
    }
    let mut pins = pins;
    pins.sort();
    let mut notes = Vec::new();
    for pin in &pins {
        match cx.upstream.content_hash(&pin.table, &pin.id) {
            Target::Hash(hash) if hash == pin.content_hash => {}
            Target::Hash(_) => notes.push(format!("mismatch:{}:{}", pin.table, pin.id)),
            Target::Absent => notes.push(format!("absent:{}:{}", pin.table, pin.id)),
            Target::Unreadable => notes.push(format!("unread:{}:{}", pin.table, pin.id)),
        }
    }
    if notes.is_empty() {
        NodeWhy::leaf("upstream", Truth::Fail, CODE_FAIL)
    } else {
        finish(NodeWhy {
            op: "upstream",
            truth: Truth::Pass,
            code: CODE_STALE,
            claims: Vec::new(),
            notes,
            children: Vec::new(),
        })
    }
}

fn eval_claim(cx: &mut Cx<'_>, cond: &ClaimCond) -> NodeWhy {
    if cond.family_not_writer && writer_block(cx).is_some() {
        return writer_unknown("claim");
    }
    let pool = match clone_pool(cx) {
        Pool::Ready(pool) => pool,
        other => return pool_from(&other, "claim"),
    };
    let bans = ban_from(&pool, cond.not_in_batch_with.as_deref());
    let writers = writers_clone(cx);
    let mut actors = BTreeSet::new();
    let mut families = BTreeSet::new();
    let mut cited = Vec::new();
    let mut incomplete = false;
    for claim in pool.iter() {
        match classify_record_claim(cx, claim, &cond.kind, cond.bound, &cond.eq, cond.spec_eq.as_deref(), &bans.ids)
        {
            Class::No => {}
            Class::Maybe => incomplete = true,
            Class::Yes => {
                if cond.family_not_writer {
                    match outside_writers(cx, &claim.actor, writers.as_ref()) {
                        Outside::No => {}
                        Outside::Maybe => incomplete = true,
                        Outside::Yes(family) => {
                            actors.insert(claim.actor.clone());
                            if let Some(family) = family {
                                families.insert(family);
                            }
                            cited.push(claim.id);
                        }
                    }
                } else {
                    actors.insert(claim.actor.clone());
                    if cond.distinct_families.is_some()
                        && let ActorFamily::Named(family) = cx.claims.family(&claim.actor)
                    {
                        families.insert(family);
                    }
                    cited.push(claim.id);
                }
            }
        }
    }
    let actors_ok = actors.len() >= cond.count_ge as usize;
    let families_ok = match cond.distinct_families {
        None => true,
        Some(n) => families.len() >= n as usize,
    };
    // A hidden ban can disqualify the claims that made this Pass. A result
    // that is already Fail stays Fail: the ban can only remove candidates.
    let truth = if actors_ok && families_ok {
        if bans.poisoned { Truth::Unknown } else { Truth::Pass }
    } else if incomplete {
        Truth::Unknown
    } else {
        Truth::Fail
    };
    let code = if actors_ok && families_ok && bans.poisoned {
        CODE_UNREAD
    } else if truth == Truth::Unknown && incomplete {
        CODE_UNKNOWN
    } else {
        truth.code()
    };
    finish(NodeWhy { op: "claim", truth, code, claims: cited, notes: Vec::new(), children: Vec::new() })
}

fn eval_per_ref(cx: &mut Cx<'_>, cond: &PerRefCond) -> NodeWhy {
    let keys = match cx.record.refs(&cond.ns) {
        View::Unreadable => return unread("perref"),
        View::Ready(keys) => keys,
    };
    let mut keys = keys;
    keys.sort();
    keys.dedup();
    // Zero keys is vacuously true. The writer set is only used to filter claims.
    if keys.is_empty() {
        return NodeWhy::leaf("perref", Truth::Pass, CODE_PASS);
    }
    if cond.family_not_writer && writer_block(cx).is_some() {
        return writer_unknown("perref");
    }
    let pool = match clone_pool(cx) {
        Pool::Ready(pool) => pool,
        other => return pool_from(&other, "perref"),
    };
    let bans = ban_from(&pool, cond.not_in_batch_with.as_deref());
    let writers = writers_clone(cx);
    let mut children = Vec::new();
    for key in &keys {
        children.push(one_key(cx, cond, &pool, key, &bans, writers.as_ref()));
    }
    let truth = if children.iter().any(|child| child.truth == Truth::Fail) {
        Truth::Fail
    } else if children.iter().any(|child| child.truth == Truth::Limit) {
        Truth::Limit
    } else if children.iter().any(|child| child.truth == Truth::Unknown) {
        Truth::Unknown
    } else {
        Truth::Pass
    };
    finish(NodeWhy {
        op: "perref",
        truth,
        code: truth.code(),
        claims: Vec::new(),
        notes: Vec::new(),
        children,
    })
}

fn one_key(
    cx: &Cx<'_>,
    cond: &PerRefCond,
    pool: &[ClaimFact],
    key: &str,
    bans: &Bans,
    writers: Option<&BTreeSet<String>>,
) -> NodeWhy {
    let mut best: Option<&ClaimFact> = None;
    for claim in pool {
        if !claim.counts || !claim.readable {
            continue;
        }
        if claim.kind.as_deref() != Some(cond.kind.as_str()) {
            continue;
        }
        let Subject::Key { ns, key: claim_key } = &claim.subject else {
            continue;
        };
        if ns != &cond.ns || claim_key != key {
            continue;
        }
        if !pairs_match(claim, &cond.eq) || !spec_match(cx, claim, cond.spec_eq.as_deref()) {
            continue;
        }
        if hits_batch(claim, &bans.ids) {
            continue;
        }
        if cond.family_not_writer {
            match outside_writers(cx, &claim.actor, writers) {
                Outside::No | Outside::Maybe => continue,
                Outside::Yes(_) => {}
            }
        }
        let replace = match best {
            None => true,
            Some(prev) => (claim.valid_ms, claim.id) > (prev.valid_ms, prev.id),
        };
        if replace {
            best = Some(claim);
        }
    }
    // No readable qualified claim. A counting hidden claim of this kind, or of
    // an unread kind, can still exist, so the absence is not definite.
    if best.is_none() && pool.iter().any(|claim| hides(claim, &[cond.kind.as_str()])) {
        return unread("key");
    }
    let Some(best) = best else {
        return noted("key", Truth::Fail, CODE_ABSENT, &format!("absent:{key}"));
    };
    let got = body_get(best, "result");
    if got == Some(&cond.result) {
        // Pass would raise the level. A counting unreadable claim of this
        // kind, or of an unread kind, may be newer. A hidden batch ban may
        // disqualify this claim. A mismatch below stays Fail.
        if bans.poisoned || pool.iter().any(|claim| hidden_target(claim, cond.kind.as_str())) {
            return unread("key");
        }
        finish(NodeWhy {
            op: "key",
            truth: Truth::Pass,
            code: CODE_PASS,
            claims: vec![best.id],
            notes: vec![format!("key:{key}")],
            children: Vec::new(),
        })
    } else {
        finish(NodeWhy {
            op: "key",
            truth: Truth::Fail,
            code: CODE_MISMATCH,
            claims: vec![best.id],
            notes: vec![format!("key:{key}")],
            children: Vec::new(),
        })
    }
}

fn eval_not_claim(cx: &mut Cx<'_>, kind: &str) -> NodeWhy {
    let pool = match clone_pool(cx) {
        Pool::Ready(pool) => pool,
        other => return pool_from(&other, "notclaim"),
    };
    let mut found = false;
    let mut poisoned = false;
    let mut cited = Vec::new();
    for claim in pool.iter() {
        if !claim.counts {
            continue;
        }
        if !claim.readable || claim.kind.is_none() {
            if hides(claim, &[kind]) {
                poisoned = true;
            }
            continue;
        }
        if claim.kind.as_deref() == Some(kind) && binds(cx.record, claim, Bound::Any) {
            found = true;
            cited.push(claim.id);
        }
    }
    if found {
        finish(NodeWhy {
            op: "notclaim",
            truth: Truth::Fail,
            code: CODE_FAIL,
            claims: cited,
            notes: Vec::new(),
            children: Vec::new(),
        })
    } else if poisoned {
        unread("notclaim")
    } else {
        NodeWhy::leaf("notclaim", Truth::Pass, CODE_PASS)
    }
}

fn eval_open(cx: &mut Cx<'_>, cond: &OpenCond) -> NodeWhy {
    let pool = match clone_pool(cx) {
        Pool::Ready(pool) => pool,
        other => return pool_from(&other, "noopen"),
    };
    let mut opens = Vec::new();
    let mut poisoned = false;
    for claim in pool.iter() {
        if !claim.counts {
            continue;
        }
        if !claim.readable || claim.kind.is_none() {
            // Only a hidden open blocks Pass. A hidden close does not erase a
            // finding that was actually read.
            if hides(claim, &[cond.open.as_str()]) {
                poisoned = true;
            }
            continue;
        }
        if claim.kind.as_deref() == Some(cond.open.as_str())
            && binds(cx.record, claim, Bound::Any)
            && severity_selected(claim, &cond.severity_in)
        {
            opens.push(claim);
        }
    }
    let mut cited = Vec::new();
    let mut failed = false;
    for open in &opens {
        cited.push(open.id);
        let mut closed = false;
        for claim in pool.iter() {
            if !claim.readable || !claim.counts || claim.kind.as_deref() != Some(cond.close.as_str()) {
                continue;
            }
            let Subject::Claim(id) = &claim.subject else {
                continue;
            };
            if *id != open.id {
                continue;
            }
            let Some(role) = cx.claims.role(&claim.actor) else {
                continue;
            };
            if cond.close_roles.iter().any(|item| item == &role) {
                closed = true;
                cited.push(claim.id);
                break;
            }
        }
        if !closed {
            failed = true;
        }
    }
    // A seen unclosed finding is Fail even when another claim is unreadable.
    let truth = if failed {
        Truth::Fail
    } else if poisoned {
        Truth::Unknown
    } else {
        Truth::Pass
    };
    let code = if truth == Truth::Unknown { CODE_UNREAD } else { truth.code() };
    finish(NodeWhy { op: "noopen", truth, code, claims: cited, notes: Vec::new(), children: Vec::new() })
}

fn severity_selected(claim: &ClaimFact, severity_in: &[Value]) -> bool {
    match body_get(claim, "severity") {
        Some(value) => severity_in.iter().any(|item| item == value),
        None => false,
    }
}

enum Class {
    Yes,
    No,
    Maybe,
}

fn classify_record_claim(
    cx: &Cx<'_>,
    claim: &ClaimFact,
    kind: &str,
    bound: Bound,
    eq: &[(String, Value)],
    spec_eq: Option<&str>,
    banned: &BTreeSet<Hash>,
) -> Class {
    if !claim.counts {
        return Class::No;
    }
    if !claim.readable || claim.kind.is_none() {
        return if hides(claim, &[kind]) { Class::Maybe } else { Class::No };
    }
    if claim.kind.as_deref() != Some(kind) || !binds(cx.record, claim, bound) {
        return Class::No;
    }
    if !pairs_match(claim, eq) || !spec_match(cx, claim, spec_eq) || hits_batch(claim, banned) {
        return Class::No;
    }
    Class::Yes
}

/// Counting and unreadable, and the kind is `kind` or was not read.
/// Time and subject were not read, so this claim may be a newer one on the key.
fn hidden_target(claim: &ClaimFact, kind: &str) -> bool {
    if !claim.counts || claim.readable {
        return false;
    }
    match claim.kind.as_deref() {
        None => true,
        Some(got) => got == kind,
    }
}

/// A counting claim can still be one of `kinds`: its kind was not read, or it
/// is unreadable and the kind matches. A known other kind, and `counts == false`,
/// do not block a negative condition.
fn hides(claim: &ClaimFact, kinds: &[&str]) -> bool {
    if !claim.counts || (claim.readable && claim.kind.is_some()) {
        return false;
    }
    match claim.kind.as_deref() {
        None => true,
        Some(got) => kinds.contains(&got),
    }
}

fn binds(record: &dyn RecordView, claim: &ClaimFact, bound: Bound) -> bool {
    let Subject::Version { table, id, content_hash } = &claim.subject else {
        return false;
    };
    if table != record.table() || id != record.id() {
        return false;
    }
    bound == Bound::Any || *content_hash == record.content_hash()
}

fn pairs_match(claim: &ClaimFact, eq: &[(String, Value)]) -> bool {
    eq.iter().all(|(name, want)| body_get(claim, name) == Some(want))
}

fn spec_match(cx: &Cx<'_>, claim: &ClaimFact, spec_eq: Option<&str>) -> bool {
    let Some(name) = spec_eq else {
        return true;
    };
    match (claim.spec.as_ref(), cx.policy.consts().get(name)) {
        (Some(got), Some(want)) => got == want,
        _ => false,
    }
}

fn hits_batch(claim: &ClaimFact, banned: &BTreeSet<Hash>) -> bool {
    claim.batches.iter().any(|id| banned.contains(id))
}

fn body_get<'a>(claim: &'a ClaimFact, name: &str) -> Option<&'a Value> {
    claim.body.iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

struct Bans {
    ids: BTreeSet<Hash>,
    /// A counting claim of this kind is masked, or its kind was not read.
    /// The batch it names cannot be checked, so a Pass is not safe.
    poisoned: bool,
}

fn ban_from(pool: &[ClaimFact], kind: Option<&str>) -> Bans {
    let Some(kind) = kind else {
        return Bans { ids: BTreeSet::new(), poisoned: false };
    };
    let mut ids = BTreeSet::new();
    let mut poisoned = false;
    for claim in pool {
        if !claim.counts {
            continue;
        }
        if !claim.readable || claim.kind.is_none() {
            poisoned |= hides(claim, &[kind]);
            continue;
        }
        if claim.kind.as_deref() != Some(kind) {
            continue;
        }
        if let Subject::Batch(id) = &claim.subject {
            ids.insert(*id);
        }
    }
    Bans { ids, poisoned }
}

enum Outside {
    Yes(Option<String>),
    No,
    Maybe,
}

fn outside_writers(cx: &Cx<'_>, actor: &str, writers: Option<&BTreeSet<String>>) -> Outside {
    let Some(set) = writers else {
        return Outside::Maybe;
    };
    match cx.claims.family(actor) {
        ActorFamily::Named(family) => {
            if set.contains(&family) {
                Outside::No
            } else {
                Outside::Yes(Some(family))
            }
        }
        // No family name is outside every named writer set.
        ActorFamily::Unattributed | ActorFamily::Missing => Outside::Yes(None),
    }
}

fn writers_clone(cx: &Cx<'_>) -> Option<BTreeSet<String>> {
    match cx.writers.as_ref() {
        Some(View::Ready(Writers::Families(set))) => Some(set.clone()),
        _ => None,
    }
}

/// `Some` when a writer qualifier cannot be applied.
fn writer_block(cx: &mut Cx<'_>) -> Option<Truth> {
    if cx.writers.is_none() {
        cx.writers = Some(cx.claims.writers(cx.record.table(), cx.record.id()));
    }
    match cx.writers.as_ref() {
        Some(View::Ready(Writers::Families(_))) => None,
        _ => Some(Truth::Unknown),
    }
}

fn clone_pool(cx: &mut Cx<'_>) -> Pool {
    if cx.pool.is_none() {
        cx.pool = Some(load_pool(cx.claims));
    }
    match cx.pool.as_ref() {
        Some(Pool::Ready(pool)) => Pool::Ready(Rc::clone(pool)),
        Some(Pool::Unreadable) => Pool::Unreadable,
        Some(Pool::Limit) => Pool::Limit,
        Some(Pool::Ambiguous) | None => Pool::Ambiguous,
    }
}

fn load_pool(claims: &dyn ClaimsView) -> Pool {
    let View::Ready(list) = claims.load() else {
        return Pool::Unreadable;
    };
    if list.len() > POLICY_MAX_SCAN {
        return Pool::Limit;
    }
    let mut list = list;
    for claim in &mut list {
        if !tidy(claim) {
            return Pool::Ambiguous;
        }
    }
    list.sort_by(|a, b| a.id.cmp(&b.id).then(a.valid_ms.cmp(&b.valid_ms)).then(a.actor.cmp(&b.actor)));
    let mut out: Vec<ClaimFact> = Vec::with_capacity(list.len());
    for claim in list {
        if let Some(prev) = out.last()
            && prev.id == claim.id
        {
            if prev != &claim {
                return Pool::Ambiguous;
            }
            continue;
        }
        out.push(claim);
    }
    Pool::Ready(out.into())
}

fn tidy(claim: &mut ClaimFact) -> bool {
    claim.body.sort_by(|a, b| a.0.cmp(&b.0));
    let mut body = Vec::with_capacity(claim.body.len());
    let mut ok = true;
    for pair in claim.body.drain(..) {
        if let Some((prev, value)) = body.last()
            && prev == &pair.0
        {
            if value != &pair.1 {
                ok = false;
            }
            continue;
        }
        body.push(pair);
    }
    claim.body = body;
    claim.batches.sort();
    claim.batches.dedup();
    ok
}

fn pool_from(pool: &Pool, op: &'static str) -> NodeWhy {
    match pool {
        Pool::Limit => limited(op),
        Pool::Ambiguous => ambiguous(op),
        Pool::Ready(_) | Pool::Unreadable => unread(op),
    }
}

fn writer_unknown(op: &'static str) -> NodeWhy {
    noted(op, Truth::Unknown, CODE_UNKNOWN, "writer-family")
}

fn unread(op: &'static str) -> NodeWhy {
    noted(op, Truth::Unknown, CODE_UNREAD, "unread")
}

fn limited(op: &'static str) -> NodeWhy {
    NodeWhy::leaf(op, Truth::Limit, CODE_LIMIT)
}

fn ambiguous(op: &'static str) -> NodeWhy {
    noted(op, Truth::Unknown, CODE_UNKNOWN, "duplicate-claim")
}

fn noted(op: &'static str, truth: Truth, code: &'static str, note: &str) -> NodeWhy {
    finish(NodeWhy {
        op,
        truth,
        code,
        claims: Vec::new(),
        notes: vec![note.to_owned()],
        children: Vec::new(),
    })
}

fn finish(mut node: NodeWhy) -> NodeWhy {
    node.claims.sort();
    node.claims.dedup();
    node.notes.sort();
    node.notes.dedup();
    node
}

