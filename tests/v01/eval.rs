// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Strong Kleene rules and the level a record reaches.
//!
//! Level = the step before the first requirement that is not pass. Unknown
//! stops the climb the same way fail does. Empty `All` is pass. Empty `Any`
//! is fail. `Not` of limit stays limit. Fail absorbs limit inside `All`.
//! Pass absorbs limit inside `Any`. A masked record is not in any level.
//! This module does not call the engine.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{
    Body, Bound, CODE_ABSENT, CODE_MISMATCH, CODE_STALE, CODE_UNREAD, Claim, ClaimNeed, Cmp, Cond,
    Field, GradeBook, OpenNeed, PerNeed, Policy, PolicySlot, Record, RowGrade, RowKind, SCAN, Seg,
    Snapshot, Stop, Subject, Truth, Val,
};
use super::status::{self, family_of, role_of};

struct Node {
    truth: Truth,
    code: &'static str,
}

struct Cx<'a> {
    snap: &'a Snapshot,
    reasons: &'a [Option<super::model::Reason>],
    consts: BTreeMap<&'a str, &'a [u8]>,
    by_rec: BTreeMap<(String, String), Vec<usize>>,
    by_key: BTreeMap<(String, String), Vec<usize>>,
    by_claim: BTreeMap<super::model::Hid, Vec<usize>>,
    member: BTreeMap<super::model::Hid, Vec<super::model::Hid>>,
    bans: BTreeMap<String, BTreeSet<super::model::Hid>>,
    writers: BTreeMap<(String, String), Writers>,
}

#[derive(Clone)]
enum Writers {
    Families(BTreeSet<String>),
    Unknown,
}

/// Grade every business row. Claim and seal grades are filled even when the
/// policy is missing, as long as the snapshot structure is sound.
#[must_use]
pub fn interpret(snap: &Snapshot) -> GradeBook {
    let judged = status::judge(snap);
    if let Some(fault) = judged.structural {
        return GradeBook::failed(fault);
    }
    let mut book = GradeBook {
        fault: None,
        graded: false,
        rows: Vec::new(),
        claims: judged.claims,
        seals: judged.seals,
        chain_ok: judged.chain_ok,
    };
    let policy = match &snap.policy {
        PolicySlot::Absent => return book,
        PolicySlot::Broken(fault) => {
            book.fault = Some(fault);
            return book;
        }
        PolicySlot::Ready(policy) => policy,
    };
    if let Err(fault) = validate(policy) {
        book.fault = Some(fault);
        return book;
    }
    let cx = Cx::build(snap, &judged.reasons, policy);
    let mut levels: Vec<usize> = (0..policy.levels.len()).collect();
    levels.sort_by_key(|index| policy.levels[*index].id);
    let mut flag_order: Vec<usize> = (0..policy.flags.len()).collect();
    flag_order.sort_by(|a, b| policy.flags[*a].0.cmp(&policy.flags[*b].0));
    for record in snap
        .records
        .iter()
        .filter(|row| !row.table.starts_with('_'))
    {
        book.rows
            .push(grade_row(&cx, policy, record, &levels, &flag_order));
    }
    book.rows
        .sort_by(|a, b| (&a.table, &a.id).cmp(&(&b.table, &b.id)));
    book.graded = true;
    book
}

fn grade_row(
    cx: &Cx<'_>,
    policy: &Policy,
    record: &Record,
    levels: &[usize],
    flag_order: &[usize],
) -> RowGrade {
    if !record.readable {
        return RowGrade {
            table: record.table.clone(),
            id: record.id.clone(),
            kind: RowKind::Unreadable,
            flags: Vec::new(),
        };
    }
    let writers = writers_for(cx, &record.table, &record.id);
    let mut level = policy.levels[levels[0]].id;
    let mut name = policy.levels[levels[0]].name.clone();
    let mut stop = None;
    for index in levels.iter().skip(1) {
        let step = &policy.levels[*index];
        let Some(require) = &step.require else {
            continue;
        };
        let node = eval(cx, record, &writers, require);
        if node.truth != Truth::Pass {
            stop = Some(Stop {
                at: step.id,
                truth: node.truth,
                code: node.code,
            });
            break;
        }
        level = step.id;
        name.clone_from(&step.name);
    }
    let mut flags = Vec::with_capacity(flag_order.len());
    for index in flag_order {
        let (flag_name, cond) = &policy.flags[*index];
        let node = eval(cx, record, &writers, cond);
        flags.push(super::model::FlagGrade {
            name: flag_name.clone(),
            truth: node.truth,
            code: node.code,
        });
    }
    RowGrade {
        table: record.table.clone(),
        id: record.id.clone(),
        kind: RowKind::Level { level, name, stop },
        flags,
    }
}

fn validate(policy: &Policy) -> Result<(), &'static str> {
    if policy.version != 1 {
        return Err("policy-version");
    }
    if policy.levels.is_empty() || policy.levels.len() > 16 {
        return Err("policy-levels");
    }
    let mut ids: Vec<u8> = policy.levels.iter().map(|level| level.id).collect();
    ids.sort_unstable();
    if ids
        .iter()
        .enumerate()
        .any(|(index, id)| *id as usize != index)
    {
        return Err("policy-levels");
    }
    let mut seen_const = BTreeSet::new();
    for (name, _) in &policy.consts {
        if name.is_empty() || !seen_const.insert(name.as_str()) {
            return Err("policy-const");
        }
    }
    let mut nodes = 0usize;
    for level in &policy.levels {
        if level.name.is_empty() || level.name.len() > 64 || level.name.contains('\0') {
            return Err("policy-name");
        }
        if level.id == 0 && level.require.is_some() {
            return Err("policy-level0");
        }
        if level.id != 0 && level.require.is_none() {
            return Err("policy-level");
        }
        if let Some(require) = &level.require {
            walk(require, 1, &mut nodes, policy)?;
        }
    }
    let mut seen_flag = BTreeSet::new();
    for (name, cond) in &policy.flags {
        if name.is_empty() || name.len() > 64 || !seen_flag.insert(name.as_str()) {
            return Err("policy-flag");
        }
        walk(cond, 1, &mut nodes, policy)?;
    }
    Ok(())
}

fn walk(cond: &Cond, depth: usize, nodes: &mut usize, policy: &Policy) -> Result<(), &'static str> {
    if depth > 16 || *nodes >= 256 {
        return Err(if depth > 16 {
            "policy-depth"
        } else {
            "policy-nodes"
        });
    }
    *nodes += 1;
    match cond {
        Cond::All(xs) | Cond::Any(xs) => {
            for child in xs {
                walk(child, depth + 1, nodes, policy)?;
            }
        }
        Cond::Not(inner) => walk(inner, depth + 1, nodes, policy)?,
        Cond::Implies(left, right) => {
            walk(left, depth + 1, nodes, policy)?;
            walk(right, depth + 1, nodes, policy)?;
        }
        Cond::Field { path, .. } | Cond::NoField { path, .. } | Cond::Count { path, .. } => {
            if !path_ok(path) {
                return Err("policy-path");
            }
        }
        Cond::Claim(need) => spec_name(policy, need.spec_eq.as_deref())?,
        Cond::PerRef(need) => spec_name(policy, need.spec_eq.as_deref())?,
        Cond::NotClaim { .. } | Cond::NoOpen(_) | Cond::Upstream => {}
    }
    Ok(())
}

fn spec_name(policy: &Policy, name: Option<&str>) -> Result<(), &'static str> {
    match name {
        None => Ok(()),
        Some(name) if policy.consts.iter().any(|(got, _)| got == name) => Ok(()),
        Some(_) => Err("policy-const"),
    }
}

fn path_ok(path: &[Seg]) -> bool {
    (1..=8).contains(&path.len())
        && path.iter().all(|seg| {
            !seg.name.is_empty()
                && seg.name.len() <= 255
                && !seg.name.contains('\0')
                && !seg.name.contains('[')
                && !seg.name.contains(']')
        })
}

impl<'a> Cx<'a> {
    fn build(
        snap: &'a Snapshot,
        reasons: &'a [Option<super::model::Reason>],
        policy: &'a Policy,
    ) -> Self {
        let mut cx = Self {
            snap,
            reasons,
            consts: policy.const_map(),
            by_rec: BTreeMap::new(),
            by_key: BTreeMap::new(),
            by_claim: BTreeMap::new(),
            member: BTreeMap::new(),
            bans: BTreeMap::new(),
            writers: index_writers(snap),
        };
        for (index, claim) in snap.claims.iter().enumerate() {
            match &claim.subject {
                Subject::Version { table, id, .. } => {
                    cx.by_rec
                        .entry((table.clone(), id.clone()))
                        .or_default()
                        .push(index);
                }
                Subject::Key { ns, key } => {
                    cx.by_key
                        .entry((ns.clone(), key.clone()))
                        .or_default()
                        .push(index);
                }
                Subject::Claim(id) => cx.by_claim.entry(*id).or_default().push(index),
                Subject::Batch(root) => {
                    if cx.reasons[index].is_none() && !hidden(claim) {
                        cx.bans.entry(claim.kind.clone()).or_default().insert(*root);
                    }
                }
                Subject::Change(_) => {}
            }
        }
        for batch in &snap.batches {
            for id in &batch.claims {
                cx.member.entry(*id).or_default().push(batch.root);
            }
        }
        cx
    }
}

fn hidden(claim: &Claim) -> bool {
    !claim.readable || claim.kind_hidden
}

fn counts_at(cx: &Cx<'_>, index: usize) -> bool {
    matches!(cx.reasons.get(index), Some(None))
}

fn index_writers(snap: &Snapshot) -> BTreeMap<(String, String), Writers> {
    let reverted: BTreeSet<_> = snap.reverts.iter().map(|row| row.session).collect();
    let mut names: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for session in &snap.sessions {
        if reverted.contains(&session.id) {
            continue;
        }
        for (table, id) in &session.touched {
            names
                .entry((table.clone(), id.clone()))
                .or_default()
                .insert(session.actor.clone());
        }
    }
    for adopt in &snap.adopts {
        names
            .entry((adopt.table.clone(), adopt.id.clone()))
            .or_default()
            .insert(adopt.to_actor.clone());
    }
    names
        .into_iter()
        .map(|(key, set)| (key, families_from(snap, &set)))
        .collect()
}

fn families_from(snap: &Snapshot, names: &BTreeSet<String>) -> Writers {
    let mut families = BTreeSet::new();
    for name in names {
        if name == "unattributed" {
            return Writers::Unknown;
        }
        match family_of(snap, name) {
            Some(family) if family != "unattributed" && !family.is_empty() => {
                families.insert(family.to_string());
            }
            _ => return Writers::Unknown,
        }
    }
    Writers::Families(families)
}

fn writers_for(cx: &Cx<'_>, table: &str, id: &str) -> Writers {
    cx.writers
        .get(&(table.to_string(), id.to_string()))
        .cloned()
        .unwrap_or_else(|| Writers::Families(BTreeSet::new()))
}

fn eval(cx: &Cx<'_>, record: &Record, writers: &Writers, cond: &Cond) -> Node {
    match cond {
        Cond::All(xs) => all_of(
            xs.iter()
                .map(|child| eval(cx, record, writers, child))
                .collect(),
        ),
        Cond::Any(xs) => any_of(
            xs.iter()
                .map(|child| eval(cx, record, writers, child))
                .collect(),
        ),
        Cond::Not(inner) => negate(eval(cx, record, writers, inner)),
        Cond::Implies(left, right) => imply(
            eval(cx, record, writers, left),
            eval(cx, record, writers, right),
        ),
        Cond::Field { path, cmp } => eval_field(record, path, cmp),
        Cond::NoField { path, eq } => eval_nofield(record, path, eq),
        Cond::Count { path, ge, le } => eval_count(record, path, *ge, *le),
        Cond::Claim(need) => eval_claim(cx, record, writers, need),
        Cond::PerRef(need) => eval_perref(cx, record, writers, need),
        Cond::NotClaim { kind } => eval_notclaim(cx, record, kind),
        Cond::NoOpen(need) => eval_open(cx, record, need),
        Cond::Upstream => eval_upstream(cx, record),
    }
}

fn leaf(truth: Truth, code: &'static str) -> Node {
    Node { truth, code }
}

fn all_of(children: Vec<Node>) -> Node {
    if children.iter().any(|child| child.truth == Truth::Fail) {
        leaf(Truth::Fail, Truth::Fail.code())
    } else if children.iter().any(|child| child.truth == Truth::Limit) {
        leaf(Truth::Limit, Truth::Limit.code())
    } else if children.iter().any(|child| child.truth == Truth::Unknown) {
        leaf(Truth::Unknown, Truth::Unknown.code())
    } else {
        leaf(Truth::Pass, Truth::Pass.code())
    }
}

fn any_of(children: Vec<Node>) -> Node {
    if children.iter().any(|child| child.truth == Truth::Pass) {
        leaf(Truth::Pass, Truth::Pass.code())
    } else if children.iter().any(|child| child.truth == Truth::Limit) {
        leaf(Truth::Limit, Truth::Limit.code())
    } else if children.iter().any(|child| child.truth == Truth::Unknown) {
        leaf(Truth::Unknown, Truth::Unknown.code())
    } else {
        leaf(Truth::Fail, Truth::Fail.code())
    }
}

fn negate(child: Node) -> Node {
    let truth = match child.truth {
        Truth::Pass => Truth::Fail,
        Truth::Fail => Truth::Pass,
        other => other,
    };
    leaf(truth, truth.code())
}

fn imply(left: Node, right: Node) -> Node {
    let not_left = match left.truth {
        Truth::Pass => Truth::Fail,
        Truth::Fail => Truth::Pass,
        other => other,
    };
    any_of(vec![leaf(not_left, not_left.code()), right])
}

enum PathOut {
    Values(Vec<Val>),
    Unreadable,
    Limit,
}

fn values_at(record: &Record, path: &[Seg]) -> PathOut {
    let Some(first) = path.first() else {
        return PathOut::Values(Vec::new());
    };
    let Some((_, field)) = record.fields.iter().find(|(name, _)| name == &first.name) else {
        return PathOut::Values(Vec::new());
    };
    let Field::Value(value) = field else {
        return PathOut::Unreadable;
    };
    let mut out = Vec::new();
    if first.each {
        if let Val::List(items) = value {
            for item in items {
                descend(item, &path[1..], &mut out);
            }
        }
    } else {
        descend(value, &path[1..], &mut out);
    }
    if out.len() > SCAN {
        PathOut::Limit
    } else {
        PathOut::Values(out)
    }
}

fn descend(value: &Val, segs: &[Seg], out: &mut Vec<Val>) {
    if out.len() > SCAN {
        return;
    }
    let Some(seg) = segs.first() else {
        out.push(value.clone());
        return;
    };
    let Val::Map(pairs) = value else {
        return;
    };
    let Some((_, child)) = pairs.iter().find(|(key, _)| key == &seg.name) else {
        return;
    };
    if seg.each {
        if let Val::List(items) = child {
            for item in items {
                descend(item, &segs[1..], out);
            }
        }
    } else {
        descend(child, &segs[1..], out);
    }
}

fn eval_field(record: &Record, path: &[Seg], cmp: &Cmp) -> Node {
    match values_at(record, path) {
        PathOut::Unreadable => leaf(Truth::Unknown, CODE_UNREAD),
        PathOut::Limit => leaf(Truth::Limit, Truth::Limit.code()),
        PathOut::Values(values) if values.is_empty() => leaf(Truth::Fail, Truth::Fail.code()),
        PathOut::Values(values) if values.iter().all(|value| holds(cmp, value)) => {
            leaf(Truth::Pass, Truth::Pass.code())
        }
        PathOut::Values(_) => leaf(Truth::Fail, CODE_MISMATCH),
    }
}

fn holds(cmp: &Cmp, value: &Val) -> bool {
    match cmp {
        Cmp::Eq(want) => value == want,
        Cmp::Ne(want) => value != want,
    }
}

fn eval_nofield(record: &Record, path: &[Seg], eq: &Val) -> Node {
    match values_at(record, path) {
        PathOut::Unreadable => leaf(Truth::Unknown, CODE_UNREAD),
        PathOut::Limit => leaf(Truth::Limit, Truth::Limit.code()),
        PathOut::Values(values) if values.iter().any(|value| value == eq) => {
            leaf(Truth::Fail, CODE_MISMATCH)
        }
        PathOut::Values(_) => leaf(Truth::Pass, Truth::Pass.code()),
    }
}

fn eval_count(record: &Record, path: &[Seg], ge: u32, le: u32) -> Node {
    match values_at(record, path) {
        PathOut::Unreadable => leaf(Truth::Unknown, CODE_UNREAD),
        PathOut::Limit => leaf(Truth::Limit, Truth::Limit.code()),
        PathOut::Values(values) => {
            let n = u32::try_from(values.len()).unwrap_or(u32::MAX);
            if n >= ge && n <= le {
                leaf(Truth::Pass, Truth::Pass.code())
            } else {
                leaf(Truth::Fail, Truth::Fail.code())
            }
        }
    }
}

fn pool<'a>(cx: &'a Cx<'_>, record: &Record) -> Result<&'a [usize], Node> {
    if cx.snap.claims_unreadable {
        return Err(leaf(Truth::Unknown, CODE_UNREAD));
    }
    let Some(list) = cx.by_rec.get(&(record.table.clone(), record.id.clone())) else {
        return Ok(&[]);
    };
    if list.len() > SCAN {
        Err(leaf(Truth::Limit, Truth::Limit.code()))
    } else {
        Ok(list)
    }
}

fn eval_claim(cx: &Cx<'_>, record: &Record, writers: &Writers, need: &ClaimNeed) -> Node {
    if need.family_not_writer && matches!(writers, Writers::Unknown) {
        return leaf(Truth::Unknown, Truth::Unknown.code());
    }
    let list = match pool(cx, record) {
        Ok(list) => list,
        Err(node) => return node,
    };
    let banned = need
        .not_in_batch_with
        .as_ref()
        .and_then(|kind| cx.bans.get(kind));
    let mut actors = BTreeSet::new();
    let mut families = BTreeSet::new();
    let mut maybe = false;
    for index in list {
        match class_claim(cx, record, *index, need, banned) {
            Class::No => {}
            Class::Maybe => maybe = true,
            Class::Yes => {
                let claim = &cx.snap.claims[*index];
                if need.family_not_writer && !outside(cx.snap, writers, &claim.actor) {
                    continue;
                }
                actors.insert(claim.actor.as_str());
                if let Some(family) = named_family(cx.snap, &claim.actor) {
                    families.insert(family.to_string());
                }
            }
        }
    }
    let actors_ok = actors.len() >= need.count_ge as usize;
    let families_ok = need
        .distinct_families
        .is_none_or(|n| families.len() >= n as usize);
    if actors_ok && families_ok {
        if ban_poisoned(cx, need.not_in_batch_with.as_deref()) {
            leaf(Truth::Unknown, CODE_UNREAD)
        } else {
            leaf(Truth::Pass, Truth::Pass.code())
        }
    } else if maybe {
        leaf(Truth::Unknown, Truth::Unknown.code())
    } else if actors.is_empty() {
        leaf(Truth::Fail, CODE_ABSENT)
    } else {
        leaf(Truth::Fail, Truth::Fail.code())
    }
}

enum Class {
    Yes,
    No,
    Maybe,
}

fn class_claim(
    cx: &Cx<'_>,
    record: &Record,
    index: usize,
    need: &ClaimNeed,
    banned: Option<&BTreeSet<super::model::Hid>>,
) -> Class {
    let claim = &cx.snap.claims[index];
    if !counts_at(cx, index) {
        return Class::No;
    }
    if hidden(claim) {
        return if hides_kind(claim, &[need.kind.as_str()]) {
            Class::Maybe
        } else {
            Class::No
        };
    }
    if claim.kind != need.kind || !binds(claim, record, need.bound) {
        return Class::No;
    }
    if !need
        .eq
        .iter()
        .all(|(name, want)| body_has(claim, name, want))
        || !spec_ok(cx, claim, need.spec_eq.as_deref())
    {
        return Class::No;
    }
    if let Some(banned) = banned
        && hit_batch(cx, claim.id, banned)
    {
        return Class::No;
    }
    Class::Yes
}

fn hides_kind(claim: &Claim, kinds: &[&str]) -> bool {
    if claim.kind_hidden {
        return true;
    }
    kinds.iter().any(|kind| *kind == claim.kind)
}

fn binds(claim: &Claim, record: &Record, bound: Bound) -> bool {
    let Subject::Version { table, id, hash } = &claim.subject else {
        return false;
    };
    if table != &record.table || id != &record.id {
        return false;
    }
    match bound {
        Bound::Content => hash == &record.hash,
        Bound::Any => true,
    }
}

fn body_has(claim: &Claim, name: &str, want: &Val) -> bool {
    let Body::Fields(fields) = &claim.body else {
        return false;
    };
    fields
        .iter()
        .any(|(got, value)| got == name && value == want)
}

fn body_get<'a>(claim: &'a Claim, name: &str) -> Option<&'a Val> {
    let Body::Fields(fields) = &claim.body else {
        return None;
    };
    fields
        .iter()
        .find(|(got, _)| got == name)
        .map(|(_, value)| value)
}

fn spec_ok(cx: &Cx<'_>, claim: &Claim, spec_eq: Option<&str>) -> bool {
    let Some(name) = spec_eq else {
        return true;
    };
    let Some(want) = cx.consts.get(name) else {
        return false;
    };
    claim
        .spec
        .as_ref()
        .is_some_and(|got| got.as_slice() == *want)
}

fn hit_batch(cx: &Cx<'_>, claim: super::model::Hid, banned: &BTreeSet<super::model::Hid>) -> bool {
    cx.member
        .get(&claim)
        .is_some_and(|roots| roots.iter().any(|root| banned.contains(root)))
}

fn outside(snap: &Snapshot, writers: &Writers, actor: &str) -> bool {
    let Writers::Families(set) = writers else {
        return false;
    };
    match named_family(snap, actor) {
        Some(family) => !set.contains(family),
        None => true,
    }
}

fn named_family<'a>(snap: &'a Snapshot, actor: &str) -> Option<&'a str> {
    match family_of(snap, actor) {
        Some(family) if family != "unattributed" && !family.is_empty() => Some(family),
        _ => None,
    }
}

fn eval_perref(cx: &Cx<'_>, record: &Record, writers: &Writers, need: &PerNeed) -> Node {
    if record.refs_unreadable.iter().any(|ns| ns == &need.ns) {
        return leaf(Truth::Unknown, CODE_UNREAD);
    }
    let keys = record
        .refs
        .iter()
        .find(|(ns, _)| ns == &need.ns)
        .map(|(_, keys)| keys.as_slice())
        .unwrap_or(&[]);
    if keys.is_empty() {
        return leaf(Truth::Pass, Truth::Pass.code());
    }
    if cx.snap.claims_unreadable {
        return leaf(Truth::Unknown, CODE_UNREAD);
    }
    if need.family_not_writer && matches!(writers, Writers::Unknown) {
        return leaf(Truth::Unknown, Truth::Unknown.code());
    }
    let mut children = Vec::new();
    for key in keys {
        children.push(one_key(cx, writers, need, key));
    }
    let truth_node = all_of(
        children
            .iter()
            .map(|child| leaf(child.truth, child.code))
            .collect(),
    );
    if truth_node.truth == Truth::Pass && ban_poisoned(cx, need.not_in_batch_with.as_deref()) {
        return leaf(Truth::Unknown, CODE_UNREAD);
    }
    if truth_node.truth == Truth::Fail && children.iter().any(|child| child.code == CODE_MISMATCH) {
        leaf(Truth::Fail, CODE_MISMATCH)
    } else if truth_node.truth == Truth::Fail
        && children.iter().any(|child| child.code == CODE_ABSENT)
    {
        leaf(Truth::Fail, CODE_ABSENT)
    } else if truth_node.truth == Truth::Unknown
        && children.iter().any(|child| child.code == CODE_UNREAD)
    {
        leaf(Truth::Unknown, CODE_UNREAD)
    } else {
        truth_node
    }
}

fn one_key(cx: &Cx<'_>, writers: &Writers, need: &PerNeed, key: &str) -> Node {
    let Some(list) = cx.by_key.get(&(need.ns.clone(), key.to_string())) else {
        return if pass_poisoned(cx, need) {
            leaf(Truth::Unknown, CODE_UNREAD)
        } else {
            leaf(Truth::Fail, CODE_ABSENT)
        };
    };
    if list.len() > SCAN {
        return leaf(Truth::Limit, Truth::Limit.code());
    }
    let banned = need
        .not_in_batch_with
        .as_ref()
        .and_then(|kind| cx.bans.get(kind));
    let mut best: Option<usize> = None;
    for index in list {
        if !per_yes(cx, writers, need, key, *index, banned) {
            continue;
        }
        let claim = &cx.snap.claims[*index];
        let replace = match best {
            None => true,
            Some(prev) => {
                let old = &cx.snap.claims[prev];
                (claim.valid_ms, claim.id) > (old.valid_ms, old.id)
            }
        };
        if replace {
            best = Some(*index);
        }
    }
    let Some(index) = best else {
        return if pass_poisoned(cx, need) {
            leaf(Truth::Unknown, CODE_UNREAD)
        } else {
            leaf(Truth::Fail, CODE_ABSENT)
        };
    };
    let got = body_get(&cx.snap.claims[index], "result");
    if got.is_some_and(|value| value == &need.result) {
        if pass_poisoned(cx, need) {
            leaf(Truth::Unknown, CODE_UNREAD)
        } else {
            leaf(Truth::Pass, Truth::Pass.code())
        }
    } else {
        leaf(Truth::Fail, CODE_MISMATCH)
    }
}

/// A counting hidden claim of this kind (or of an unread kind) must not let
/// the condition pass. Its subject is not readable, so it is not required to
/// be a batch. A readable ban still excludes only the named batch.
fn ban_poisoned(cx: &Cx<'_>, kind: Option<&str>) -> bool {
    let Some(kind) = kind else {
        return false;
    };
    cx.snap.claims.iter().enumerate().any(|(index, claim)| {
        if !counts_at(cx, index) || !hidden(claim) {
            return false;
        }
        claim.kind_hidden || claim.kind == kind
    })
}

/// A hidden counting claim of this kind, or one whose kind was not read,
/// blocks both a passing PerRef and a claim that the key is absent.
/// The subject of a hidden claim is not used.
fn pass_poisoned(cx: &Cx<'_>, need: &PerNeed) -> bool {
    cx.snap.claims.iter().enumerate().any(|(index, claim)| {
        if !counts_at(cx, index) || !hidden(claim) {
            return false;
        }
        claim.kind_hidden || claim.kind == need.kind
    })
}

fn per_yes(
    cx: &Cx<'_>,
    writers: &Writers,
    need: &PerNeed,
    key: &str,
    index: usize,
    banned: Option<&BTreeSet<super::model::Hid>>,
) -> bool {
    let claim = &cx.snap.claims[index];
    if !counts_at(cx, index) || hidden(claim) || claim.kind != need.kind {
        return false;
    }
    let Subject::Key { ns, key: got } = &claim.subject else {
        return false;
    };
    if ns != &need.ns || got != key {
        return false;
    }
    if !need
        .eq
        .iter()
        .all(|(name, want)| body_has(claim, name, want))
        || !spec_ok(cx, claim, need.spec_eq.as_deref())
    {
        return false;
    }
    if let Some(banned) = banned
        && hit_batch(cx, claim.id, banned)
    {
        return false;
    }
    if need.family_not_writer && !outside(cx.snap, writers, &claim.actor) {
        return false;
    }
    true
}

fn eval_notclaim(cx: &Cx<'_>, record: &Record, kind: &str) -> Node {
    let list = match pool(cx, record) {
        Ok(list) => list,
        Err(node) => return node,
    };
    let mut found = false;
    let mut poisoned = false;
    for index in list {
        let claim = &cx.snap.claims[*index];
        if !counts_at(cx, *index) {
            continue;
        }
        if hidden(claim) {
            if hides_kind(claim, &[kind]) {
                poisoned = true;
            }
            continue;
        }
        if claim.kind == kind && binds(claim, record, Bound::Any) {
            found = true;
        }
    }
    if found {
        leaf(Truth::Fail, Truth::Fail.code())
    } else if poisoned {
        leaf(Truth::Unknown, CODE_UNREAD)
    } else {
        leaf(Truth::Pass, Truth::Pass.code())
    }
}

fn eval_open(cx: &Cx<'_>, record: &Record, need: &OpenNeed) -> Node {
    let list = match pool(cx, record) {
        Ok(list) => list,
        Err(node) => return node,
    };
    let mut opens = Vec::new();
    let mut poisoned = false;
    for index in list {
        let claim = &cx.snap.claims[*index];
        if !counts_at(cx, *index) {
            continue;
        }
        if hidden(claim) {
            if hides_kind(claim, &[need.open.as_str()]) {
                poisoned = true;
            }
            continue;
        }
        if claim.kind == need.open
            && binds(claim, record, Bound::Any)
            && severity_in(claim, &need.severity_in)
        {
            opens.push(*index);
        }
    }
    let mut failed = false;
    for open_index in &opens {
        if !closed(cx, need, cx.snap.claims[*open_index].id) {
            failed = true;
        }
    }
    if failed {
        leaf(Truth::Fail, Truth::Fail.code())
    } else if poisoned {
        leaf(Truth::Unknown, CODE_UNREAD)
    } else {
        leaf(Truth::Pass, Truth::Pass.code())
    }
}

fn severity_in(claim: &Claim, wanted: &[Val]) -> bool {
    body_get(claim, "severity").is_some_and(|value| wanted.iter().any(|item| item == value))
}

fn closed(cx: &Cx<'_>, need: &OpenNeed, open_id: super::model::Hid) -> bool {
    let Some(list) = cx.by_claim.get(&open_id) else {
        return false;
    };
    list.iter().any(|index| {
        let claim = &cx.snap.claims[*index];
        if !counts_at(cx, *index) || hidden(claim) || claim.kind != need.close {
            return false;
        }
        let Subject::Claim(id) = claim.subject else {
            return false;
        };
        if id != open_id {
            return false;
        }
        role_of(cx.snap, &claim.actor)
            .is_some_and(|role| need.close_roles.iter().any(|item| item == role))
    })
}

fn eval_upstream(cx: &Cx<'_>, record: &Record) -> Node {
    if record.pins_unreadable {
        return leaf(Truth::Unknown, CODE_UNREAD);
    }
    if record.pins.len() > SCAN {
        return leaf(Truth::Limit, Truth::Limit.code());
    }
    if record.pins.is_empty() {
        return leaf(Truth::Fail, Truth::Fail.code());
    }
    let stale = record
        .pins
        .iter()
        .any(|pin| match upstream_state(cx, &pin.table, &pin.id) {
            Some(super::model::UpState::Hash(hash)) => hash != pin.hash,
            _ => true,
        });
    if stale {
        leaf(Truth::Pass, CODE_STALE)
    } else {
        leaf(Truth::Fail, Truth::Fail.code())
    }
}

fn upstream_state(cx: &Cx<'_>, table: &str, id: &str) -> Option<super::model::UpState> {
    cx.snap
        .upstream
        .iter()
        .find(|row| row.table == table && row.id == id)
        .map(|row| row.state)
}
