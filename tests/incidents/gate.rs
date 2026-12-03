// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The T7 gate behind the incident scripts.
//!
//! Each case runs on its own in-memory store. The start records, the
//! `_guard` rows the policy maps to (FORMAT ), and the groups `table ×
//! zone` (FORMAT ) land as one raw commit; `history` lands as raw commits
//! (earlier writes the script does not judge). A `propose` or `preview`
//! step goes through `gate::preview` and, for `mode: apply`, `gate::apply`
//! with the step's own confirmations. Actions the gate has no entry for in
//! this loader (revert, restore, git replay, adoption, suspension, freeze,
//! dump conversion) are not run and say so; a case stops at the first
//! state it cannot build, and its later steps are not run either.
//!
//! Signing keys are the RFC 8032 §7.1 TEST 1 (owner) and TEST 2
//! (maintainer) vectors the README names; every other signer gets a key
//! derived from its name. All of them are public test values.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value as Ce;
use cretula::commit::{self, Commit, DbRoot};
use cretula::evidence::{
    ActorKey, AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, verify_anchor_chain,
};
use cretula::guard::authorization::{self, Event, Facts, StepSigners};
use cretula::guard::gate::{self, Extras, HeadView, Intent, Options, Preview, Refusal, Request};
use cretula::guard::hard_reject::{self, HardClass};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{
    self, ConfirmBody, DriftGroup, DriftInput, Entry, GroupKey, GuardRow, Levels, Metric, OpArgs, Report, Review,
    Severity, Verdict, Version, WriteOp, dim_project, dominant_script,
};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::{Deletion, Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, Durability, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::{vtp, vtx};

use super::engine::{GuardEngine, GuardOutcome, GuardRequest};
use super::exit;
use super::norm;
use super::simhash_oracle as oracle;
use super::fill::{expand_id, fill_template};
use super::model::{map_at, scalar_at, Case, HistoryOp, Scenario, Step, Value, VtxField};

/// T0: the start state lands at this engine time; each later commit is one
/// second on (FORMAT ).
pub const T0: i64 = 1_700_000_000_000;

/// RFC 8032 §7.1 TEST 1 secret key: the scripts' owner (public key
/// `d75a9801…511a`).
const OWNER_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
/// RFC 8032 §7.1 TEST 2 secret key: the scripts' maintainer (public key
/// `3d4017c3…660c`).
const MAINT_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
/// RFC 8032 §7.1 TEST 3 secret key: the scripts' baseline `_actors` role
/// key (public key `fc51cd8e…8025`, FORMAT ).
pub const ROLE_SEED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
/// RFC 8032 §7.1 TEST 1024 secret key: the key a proposal adds to
/// `_actors` (public key `278117fc…426e`, FORMAT ).
pub const NEW_KEY_SEED: &str = "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5";
/// RFC 8032 §7.1 TEST SHA(abc) secret key: the proposer's own baseline
/// `_actors` key (`clerk-1` in `confirm_stale_ci.scn`; public key
/// `ec172b93…e2bf`, FORMAT ).
pub const PROPOSER_SEED: &str = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42";

/// Every fixture secret whose public key a script may name.
fn fixture_seeds() -> [[u8; 32]; 5] {
    [hex32(OWNER_SEED), hex32(MAINT_SEED), hex32(ROLE_SEED), hex32(NEW_KEY_SEED), hex32(PROPOSER_SEED)]
}

/// Tables whose script records are policy encodings (FORMAT ), mapped to
/// engine rows instead of being stored as they are.
const POLICY_TABLES: &[&str] = &["_guard", "_policy", "_schema"];
/// The script's one `_guard` record.
const GUARD_MAIN: &str = "guard:main";

pub fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

fn named_seed(name: &str) -> [u8; 32] {
    match name {
        "owner" => hex32(OWNER_SEED),
        "maintainer" => hex32(MAINT_SEED),
        _ => sha256(format!("incidents/key/{name}").as_bytes()),
    }
}

pub fn public(seed: &[u8; 32]) -> [u8; 32] {
    crate::e4_common::public_key(seed)
}

fn nonce_of(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

/// Deterministic nonces: the scripts' results must not depend on the
/// operating system's random source.
struct Nonces {
    tag: String,
    i: u64,
}

impl Nonces {
    fn new(tag: &str) -> Self {
        Self { tag: tag.to_owned(), i: 0 }
    }

    fn next(&mut self) -> [u8; 16] {
        self.i += 1;
        nonce_of(&format!("incidents/{}/{}", self.tag, self.i))
    }
}

fn hex(h: &Hash) -> String {
    h.to_hex()
}

fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::High => "high",
        Severity::Critical => "critical",
        Severity::Reject => "reject",
        _ => "none",
    }
}

fn verdict_name(v: &Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Confirm(_) => "needs_confirmation",
        Verdict::Reject => "reject",
    }
}

/// Fifths of a point as the scripts write them: 5501 is `1100.2`.
fn fifths(n: i64) -> String {
    if n % 5 == 0 { (n / 5).to_string() } else { format!("{}.{}", n / 5, (n % 5) * 2) }
}

fn severity_of(text: &str) -> Option<Severity> {
    match text {
        "low" => Some(Severity::Low),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// The exit classes of a report: an invariant reject is 3, any other reject
/// 4, a confirmation 2, allow 0.
pub fn report_classes(report: &Report) -> Vec<i64> {
    let mut out = Vec::new();
    for r in &report.reasons {
        if r.effective == Severity::Reject {
            out.push(match hard_reject::hard_class(r.instance.code()) {
                Some(HardClass::Invariant) => exit::INVARIANT,
                _ => exit::REJECT,
            });
        }
    }
    match report.verdict {
        Verdict::Reject if out.is_empty() => out.push(exit::REJECT),
        Verdict::Confirm(_) => out.push(exit::CONFIRM),
        Verdict::Allow => out.push(exit::ALLOW),
        _ => {}
    }
    out
}

// ---------------------------------------------------------------- values

fn ce_text(v: &Ce) -> String {
    match v {
        Ce::Str(s) => s.clone(),
        Ce::Int(n) => n.to_string(),
        Ce::Bool(b) => b.to_string(),
        Ce::Null => "null".to_owned(),
        Ce::Num(n) => n.clone(),
        Ce::Ref(r) => r.clone(),
        other => format!("{other:?}"),
    }
}

/// A script value whose quotes the scenario parser dropped: an integer
/// when the base value of the same path is one (or, with no base, when it
/// reads as one), text otherwise.
fn typed(value: &str, like: Option<&Ce>) -> Ce {
    match (like, value.parse::<i64>()) {
        (Some(Ce::Int(_)), Ok(n)) => Ce::Int(n),
        (None, Ok(n)) => Ce::Int(n),
        _ => Ce::Str(value.to_owned()),
    }
}

fn simple_path(path: &str) -> Option<Vec<&str>> {
    if path.contains('[') {
        return None;
    }
    Some(path.split('.').collect())
}

fn get_path<'a>(rec: &'a Record, path: &str) -> Option<&'a Ce> {
    if let Some(f) = rec.fields.iter().find(|f| f.name == path) {
        return Some(&f.value);
    }
    let segs = simple_path(path)?;
    let mut cur = &rec.fields.iter().find(|f| f.name == segs[0])?.value;
    for seg in &segs[1..] {
        let Ce::Map(pairs) = cur else { return None };
        cur = &pairs.iter().find(|(k, _)| k == seg)?.1;
    }
    Some(cur)
}

fn set_in(value: &mut Ce, segs: &[&str], new: Option<Ce>) -> Result<(), String> {
    let Ce::Map(pairs) = value else {
        return Err("path goes through a value that is not a map".to_owned());
    };
    let at = pairs.iter().position(|(k, _)| k == segs[0]);
    if segs.len() == 1 {
        match (at, new) {
            (Some(i), Some(v)) => pairs[i].1 = v,
            (None, Some(v)) => pairs.push((segs[0].to_owned(), v)),
            (Some(i), None) => {
                pairs.remove(i);
            }
            (None, None) => return Err("removing a missing path".to_owned()),
        }
        return Ok(());
    }
    let i = match at {
        Some(i) => i,
        None => {
            pairs.push((segs[0].to_owned(), Ce::Map(Vec::new())));
            pairs.len() - 1
        }
    };
    set_in(&mut pairs[i].1, &segs[1..], new)
}

/// Top-level `(name, value)` pairs after setting (or, with `None`,
/// removing) `path`. A path with list elements is not handled here.
fn with_path(fields: &[(String, Ce)], path: &str, new: Option<Ce>) -> Result<Vec<(String, Ce)>, String> {
    let mut out = fields.to_vec();
    if let Some(i) = out.iter().position(|(n, _)| n == path) {
        match new {
            Some(v) => out[i].1 = v,
            None => {
                out.remove(i);
            }
        }
        return Ok(out);
    }
    let segs = simple_path(path).ok_or_else(|| format!("path `{path}` has list elements"))?;
    if segs.len() == 1 {
        match new {
            Some(v) => out.push((path.to_owned(), v)),
            None => return Err(format!("removing missing field `{path}`")),
        }
        return Ok(out);
    }
    let i = match out.iter().position(|(n, _)| n == segs[0]) {
        Some(i) => i,
        None => {
            out.push((segs[0].to_owned(), Ce::Map(Vec::new())));
            out.len() - 1
        }
    };
    set_in(&mut out[i].1, &segs[1..], new)?;
    Ok(out)
}

fn pairs_of(rec: &Record) -> Vec<(String, Ce)> {
    rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect()
}

/// A record from pairs: a field equal to the one of `prev` keeps its nonce.
fn build(table: &str, id: &str, pairs: Vec<(String, Ce)>, prev: Option<&Record>, nonces: &mut Nonces) -> Result<Record, String> {
    Record::from_values(table, id, pairs, prev, &mut || Ok(nonces.next())).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- text expansion

fn attr<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!(" {key}=");
    let Some(at) = line.find(&needle) else {
        return "";
    };
    line[at + needle.len()..].split_whitespace().next().unwrap_or("")
}

fn range_of(line: &str) -> Result<(u64, u64), String> {
    let from = attr(line, "from").parse().map_err(|_| format!("bad from in `{line}`"))?;
    let to = attr(line, "to").parse().map_err(|_| format!("bad to in `{line}`"))?;
    Ok((from, to))
}

fn trimmed_lines(raw: &str) -> Vec<&str> {
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.iter().position(|l| !l.trim().is_empty()).unwrap_or(lines.len());
    lines[start..].to_vec()
}

/// `repeat` blocks of a vtx block expanded to records (FORMAT ).
fn expand_vtx(raw: &str) -> Result<String, String> {
    let lines = trimmed_lines(raw);
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("repeat ") {
            let (from, to) = range_of(line)?;
            let template = attr(line, "id");
            i += 1;
            let mut body = Vec::new();
            while i < lines.len() && lines[i] != "end" {
                body.push(lines[i]);
                i += 1;
            }
            i += 1;
            for n in from..=to {
                let id = fill_template(template, n);
                out.push_str(&format!("record {id}\n"));
                for row in &body {
                    out.push_str(&expand_id(row, n, &id));
                    out.push('\n');
                }
                out.push_str("end\n");
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
        i += 1;
    }
    Ok(out)
}

/// `vtp_repeat` blocks expanded to sections (FORMAT ), one blank line
/// before each section.
fn expand_vtp(raw: &str) -> Result<String, String> {
    let lines = trimmed_lines(raw);
    let Some(header) = lines.first() else {
        return Err("empty proposal".to_owned());
    };
    let mut sections: Vec<String> = Vec::new();
    let mut i = 1;
    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        if line.starts_with("vtp_repeat ") {
            let action = attr(line, "action");
            let (from, to) = range_of(line)?;
            let template = attr(line, "id");
            i += 1;
            if action == "delete" {
                let reason = attr(line, "reason");
                for n in from..=to {
                    sections.push(format!("delete {} reason={reason}\nend\n", fill_template(template, n)));
                }
                continue;
            }
            let mut body = Vec::new();
            while i < lines.len() && lines[i] != "end" {
                body.push(lines[i]);
                i += 1;
            }
            i += 1;
            for n in from..=to {
                let id = fill_template(template, n);
                let mut s = String::new();
                if action != "claim" {
                    s.push_str(&format!("{action} {id}\n"));
                }
                for row in &body {
                    s.push_str(&expand_id(row, n, &id));
                    s.push('\n');
                }
                s.push_str("end\n");
                sections.push(s);
            }
            continue;
        }
        let mut s = String::new();
        while i < lines.len() {
            s.push_str(lines[i]);
            s.push('\n');
            i += 1;
            if lines[i - 1] == "end" {
                break;
            }
        }
        sections.push(s);
    }
    let mut out = format!("{header}\n");
    for s in sections {
        out.push('\n');
        out.push_str(&s);
    }
    Ok(out)
}

// ---------------------------------------------------------------- the store

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("commit").db_root).expect("db")
}

fn read_record(r: &dyn BackendRead, table: &str, id: &str) -> Option<Record> {
    let root = head_db(r).get(table)?;
    let v = prolly::get(&StoreNodes(r), &root, id.as_bytes()).ok()??;
    let o = r.object(&v).ok()??;
    Record::decode(&o.bytes).ok()
}

fn read_table(r: &dyn BackendRead, table: &str) -> BTreeMap<String, Hash> {
    let mut out = BTreeMap::new();
    let Some(root) = head_db(r).get(table) else { return out };
    let _ = prolly::scan(&StoreNodes(r), &root, None, &mut |k, v| {
        out.insert(String::from_utf8_lossy(k).into_owned(), *v);
        std::ops::ControlFlow::Continue(())
    });
    out
}

fn header_of(actor: &str, tag: &str, started_ms: i64) -> Session {
    Session {
        actor: actor.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: format!("history:{tag}"),
        instruction_hash: Hash(sha256(tag.as_bytes())),
        tool: "incidents".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms,
    }
}

/// One raw commit of session `by`: what earlier stages wrote, not judged.
fn raw_commit(b: &mut MemBackend, by: &str, edits: &[(String, String, Option<Record>)]) -> Result<(), String> {
    let err = |e: cretula::error::Error| e.to_string();
    let time = {
        let s = b.snapshot().map_err(err)?;
        s.head().time_ms.max(T0 - 1000) + 1000
    };
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).map_err(err)?;
    let db = head_db(&*txn);
    let session = header_of(by, &format!("{by}/{time}"), time);
    let mut nonces = Nonces::new(&format!("raw-header/{by}/{time}"));
    let hdr = session.to_record(&mut || Ok(nonces.next())).map_err(err)?;
    let mut all: Vec<(String, String, Option<Record>)> = edits.to_vec();
    all.push(("_sessions".to_owned(), hdr.id.clone(), Some(hdr)));
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, r) in &all {
        let v = match r {
            Some(r) => Some(txn.put_object(ObjKind::RECORD, &r.encode().map_err(err)?).map_err(err)?),
            None => None,
        };
        per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).map_err(err)?;
        write_nodes(&mut *txn, &up.nodes).map_err(err)?;
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> =
        tables.iter().filter(|(_, x)| **x != prolly::empty_root()).map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).map_err(err)?;
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: time,
        session: session.id().map_err(err)?,
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let hd = commit::write_commit(&mut *txn, &c).map_err(err)?;
    history::step(&mut *txn, hd).map_err(err)?;
    let hd = txn.head();
    txn.commit(hd, Durability::Full).map_err(err)?;
    Ok(())
}

/// The `_actors` keys of the head, read from the engine's row format.
fn actors_of(r: &dyn BackendRead) -> Vec<ActorKey> {
    let mut out = Vec::new();
    for id in read_table(r, "_actors").keys() {
        let Some(rec) = read_record(r, "_actors", id) else { continue };
        let Some(Ce::List(keys)) = rec.field("keys") else { continue };
        for k in keys {
            if let Ce::Bytes(b) = k
                && let Ok(key) = PublicKey::from_bytes(b)
            {
                out.push(ActorKey {
                    actor: id.clone(),
                    key,
                    revoked: false,
                });
            }
        }
    }
    out
}

/// A script `_actors` row (`family`, `role`, `keys[]` as OpenSSH lines,
/// `since`; FORMAT, `{ family, role, keys[], since, revoked }`) as
/// the engine's row: `keys` as key bytes, an empty `revoked`, then `role`,
/// `family`, and `since` as the script writes them. Any other field is
/// dropped (named in the notes).
fn actor_pairs(pairs: &[(String, Ce)], notes: &mut Vec<String>) -> Result<Vec<(String, Ce)>, String> {
    let mut keys = Vec::new();
    let mut kept = Vec::new();
    for (name, value) in pairs {
        match (name.as_str(), value) {
            ("keys", Ce::List(items)) => {
                for item in items {
                    let Ce::Str(line) = item else { return Err("an _actors key is not text".to_owned()) };
                    let raw = ssh_key_bytes(line).ok_or_else(|| format!("_actors key `{line}` is not an ssh-ed25519 line"))?;
                    keys.push(Ce::Bytes(PublicKey::Ed25519(raw).bytes()));
                }
            }
            ("role" | "family" | "since", v) => kept.push((name.clone(), v.clone())),
            (other, _) => {
                let note = format!("_actors field `{other}` has no engine field; dropped");
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
        }
    }
    kept.sort_by_key(|(name, _)| ["role", "family", "since"].iter().position(|n| n == name));
    let mut out = vec![("keys".to_owned(), Ce::List(keys)), ("revoked".to_owned(), Ce::List(Vec::new()))];
    out.extend(kept);
    Ok(out)
}

fn trust_view(actors: &[ActorKey]) -> TrustView {
    let owner = PublicKey::Ed25519(public(&named_seed("owner")));
    let maint = PublicKey::Ed25519(public(&named_seed("maintainer")));
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![owner],
        maintainer_keys: vec![maint],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = s0.signing_message().expect("anchor message");
    s0.sigs = vec![sig_over(&named_seed("owner"), &msg)];
    let id0 = s0.id().expect("anchor id");
    let anchor = verify_anchor_chain(&[s0], &id0, None).expect("anchor chain").latest();
    TrustView::new(anchor, actors, Hash([0x77; 32]))
}

fn sig_over(seed: &[u8; 32], msg: &[u8]) -> Sig {
    Sig::ed25519(public(seed), crate::e4_common::sshsig_sign(seed, NAMESPACE, msg))
}

// ---------------------------------------------------------------- policy

/// `invariant.min_count.<t>.<dim>`, `invariant.unique.<t>.<field>`, and
/// `invariant.forbid_field.<t>` as engine rules (FORMAT ). A rule the
/// engine's closed rule set cannot hold is left out and named.
fn policy_rule(key: &str, value: &str) -> Result<Option<Rule>, String> {
    let Some(rest) = key.strip_prefix("invariant.") else {
        return Ok(None);
    };
    let parts: Vec<&str> = rest.splitn(3, '.').collect();
    let rule = match parts.as_slice() {
        ["min_count", table, dim] => Rule {
            id: format!("min-count-{table}-{dim}"),
            table: (*table).to_owned(),
            strength: Strength::Hard,
            kind: RuleKind::MinCount {
                dims: vec![(*dim).to_owned()],
                min: value.trim().parse().map_err(|_| format!("min_count `{value}` is not an integer"))?,
                required: Vec::new(),
            },
        },
        ["unique", table, field] => {
            let mut scope: Vec<String> = value.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
            scope.sort();
            Rule {
                id: format!("unique-{table}-{}", field.replace('.', "-")),
                table: (*table).to_owned(),
                strength: Strength::Hard,
                kind: RuleKind::Unique {
                    field: (*field).to_owned(),
                    scope,
                },
            }
        }
        ["forbid_field", table] => Rule {
            id: format!("forbid-{table}-{}", value.trim()),
            table: (*table).to_owned(),
            strength: Strength::Hard,
            kind: RuleKind::ForbidField {
                field: value.trim().to_owned(),
            },
        },
        _ => return Err(format!("policy key `{key}` has no engine rule")),
    };
    rule.check().map_err(|e| format!("policy `{key}` is not an engine rule: {e}"))?;
    Ok(Some(rule))
}

/// `grade <id>: <n>` and `grade <first>..<last> = <n>` premise lines
/// (FORMAT ) as id to level. A range runs over the trailing number of
/// two ids that differ only there, with its width.
fn premise_grades(premise: &BTreeMap<String, Value>) -> Result<BTreeMap<String, u8>, String> {
    let mut out = BTreeMap::new();
    for (key, value) in premise {
        let Some(rest) = key.strip_prefix("grade ") else { continue };
        let (ids, level) = match value {
            Value::Scalar(v) if !v.is_empty() => (rest.trim(), v.trim()),
            _ => {
                let (ids, level) = rest.split_once(" = ").ok_or_else(|| format!("premise `{key}` has no level"))?;
                (ids.trim(), level.trim())
            }
        };
        let level: u8 = level.parse().map_err(|_| format!("premise `{key}`: level `{level}` is not a number"))?;
        let Some((first, last)) = ids.split_once("..") else {
            out.insert(ids.to_owned(), level);
            continue;
        };
        let digits = |s: &str| s.len() - s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let width = digits(first);
        let prefix = &first[..first.len() - width];
        if width == 0 || digits(last) != width || &last[..last.len() - width] != prefix {
            return Err(format!("premise `{key}`: `{ids}` is not a numbered range"));
        }
        let (from, to): (u64, u64) = (
            first[prefix.len()..].parse().map_err(|_| format!("premise `{key}`: bad range"))?,
            last[prefix.len()..].parse().map_err(|_| format!("premise `{key}`: bad range"))?,
        );
        for n in from..=to {
            out.insert(format!("{prefix}{n:0width$}"), level);
        }
    }
    Ok(out)
}

fn guard_record(row: &GuardRow, nonces: &mut Nonces) -> Result<Record, String> {
    let fields = row.fields().map_err(|e| e.to_string())?;
    build("_guard", row.id(), fields, None, nonces)
}

// ---------------------------------------------------------------- the engine

#[derive(Default)]
pub struct GateEngine {
    case: Option<CaseState>,
    /// Scenario-level notes: policy the engine cannot hold.
    pub notes: Vec<String>,
}

struct CaseState {
    store: MemBackend,
    /// id to table, from the start, history, and steps.
    tables: BTreeMap<String, String>,
    /// The release at T0 (FORMAT ): `(table, zone)` to id and hash.
    seal: BTreeMap<(String, Vec<String>), BTreeMap<String, Hash>>,
    seal_root: Hash,
    /// Group dimensions per user table: `zone`, and `lang` where the table
    /// has it (FORMAT groups by zone; gives A6 `zone,lang`, and the
    /// engine reads one `groups` row for both).
    zoned: BTreeMap<String, Vec<String>>,
    scripts: BTreeMap<String, BTreeSet<String>>,
    /// Public ssh key text of each `_actors` id in the start state.
    actor_keys: BTreeMap<String, String>,
    /// Why the case cannot go on.
    blocked: Option<String>,
    /// The store right after the start state, for `pre-merge` digests.
    pre: Option<MemBackend>,
    /// The head right after the start state (`expected_base: T0`).
    t0_head: Hash,
    /// Landed levels of the `premise` (FORMAT ), by id: the script's own
    /// ladder, or the default 0 to 4 one when it writes no `levels`
    /// (README "政策"). Every other record is D0.
    grades: BTreeMap<String, u8>,
    /// J1's Git arm: the A14 window leaves a replay under E8 left for
    /// the case's actor-attributed history, as `(actor, event_ms, fifths)`.
    /// Empty without such history.
    j1_rate: Vec<super::j1::Leaf>,
}

fn store_new() -> Result<MemBackend, String> {
    MemBackend::new(replay::engine_config([0x77; 16], Hash::ZERO)).map_err(|e| e.to_string())
}

/// Raw edits of one commit: `(table, id, record or deletion)`.
type Edits = Vec<(String, String, Option<Record>)>;

/// The start state of a scenario as raw edits (records, the groups row,
/// and the policy rows) and the user tables grouped by zone.
fn start_edits(
    scenario: &Scenario,
    tables: &mut BTreeMap<String, String>,
    actor_keys: &mut BTreeMap<String, String>,
    notes: &mut Vec<String>,
) -> Result<(Edits, BTreeMap<String, Vec<String>>), String> {
    let mut edits = Vec::new();
    let mut zoned = BTreeSet::new();
    let mut langs = BTreeSet::new();
    let mut policy: Vec<(String, String)> = Vec::new();
    for doc in &scenario.start {
        let text = expand_vtx(&doc.raw)?;
        let dump = vtx::parse_loose(&text).map_err(|e| format!("start vtx: {e}"))?;
        for r in &dump.records {
            let Some(rec) = r.to_record(&dump.table) else { continue };
            if POLICY_TABLES.contains(&dump.table.as_str()) {
                if rec.id == GUARD_MAIN {
                    for f in &rec.fields {
                        flatten_policy(&f.name, &f.value, &mut policy);
                    }
                } else {
                    notes.push(format!("start record {}:{} is a policy row the loader does not map", dump.table, rec.id));
                }
                continue;
            }
            if dump.table == "_actors" {
                if let Some(Ce::List(keys)) = get_path(&rec, "keys")
                    && let Some(Ce::Str(k)) = keys.first()
                {
                    actor_keys.insert(rec.id.clone(), k.clone());
                }
                let pairs = actor_pairs(&pairs_of(&rec), notes)?;
                let row = build("_actors", &rec.id, pairs, None, &mut Nonces::new(&format!("actor/{}", rec.id)))?;
                tables.insert(row.id.clone(), dump.table.clone());
                edits.push((dump.table.clone(), row.id.clone(), Some(row)));
                continue;
            }
            if !dump.table.starts_with('_') && get_path(&rec, "zone").is_some() {
                zoned.insert(dump.table.clone());
                if get_path(&rec, "lang").is_some() {
                    langs.insert(dump.table.clone());
                }
            }
            tables.insert(rec.id.clone(), dump.table.clone());
            edits.push((dump.table.clone(), rec.id.clone(), Some(rec)));
        }
    }
    for (key, value) in &scenario.policy {
        if let Value::Scalar(v) = value {
            policy.push((key.clone(), v.clone()));
        }
    }
    let mut nonces = Nonces::new("policy");
    let dims: BTreeMap<String, Vec<String>> = zoned
        .iter()
        .map(|t| {
            let mut d = vec!["zone".to_owned(), "lang".to_owned()];
            if !langs.contains(t) {
                d.pop();
            }
            (t.clone(), d)
        })
        .collect();
    let groups: Vec<(String, Vec<String>)> = dims.iter().map(|(t, d)| (t.clone(), d.clone())).collect();
    if !groups.is_empty() {
        let rec = guard_record(&GuardRow::Groups(groups), &mut nonces)?;
        edits.push(("_guard".to_owned(), rec.id.clone(), Some(rec)));
    }
    let mut seen = BTreeSet::new();
    for (key, value) in policy {
        if key.starts_with("schema.") || key.starts_with("level") || key == "levels" || key == "dimension" {
            notes.push(format!("policy `{key}` is D2 (propose check or grading); not mapped"));
            continue;
        }
        match policy_rule(&key, &value) {
            Ok(Some(rule)) => {
                if seen.insert(rule.id.clone()) {
                    let rec = guard_record(&GuardRow::invariant(rule), &mut nonces)?;
                    edits.push(("_guard".to_owned(), rec.id.clone(), Some(rec)));
                }
            }
            Ok(None) => notes.push(format!("policy `{key}` is not mapped")),
            Err(e) => notes.push(e),
        }
    }
    Ok((edits, dims))
}

fn flatten_policy(prefix: &str, value: &Ce, out: &mut Vec<(String, String)>) {
    match value {
        Ce::Map(pairs) => {
            for (k, v) in pairs {
                flatten_policy(&format!("{prefix}.{k}"), v, out);
            }
        }
        other => out.push((prefix.to_owned(), ce_text(other))),
    }
}

impl CaseState {
    fn table_of(&self, id: &str) -> Option<String> {
        if let Some(t) = self.tables.get(id) {
            return Some(t.clone());
        }
        let prefix = id.split(':').next().unwrap_or("");
        if self.tables.values().any(|t| t == prefix) || prefix.starts_with('_') {
            return Some(prefix.to_owned());
        }
        None
    }

    fn now(&self) -> i64 {
        let s = self.store.snapshot().expect("snapshot");
        s.head().time_ms.max(T0 - 1000) + 1000
    }

    fn record(&self, id: &str) -> Option<Record> {
        let table = self.table_of(id)?;
        let s = self.store.snapshot().ok()?;
        read_record(&*s, &table, id)
    }

    fn history(&mut self, op: &HistoryOp) -> Result<(), String> {
        match op {
            HistoryOp::Write { session, id, field, value, grant, .. } => {
                if grant.is_some() {
                    return Err("history write under a grant: grant use is not wired into the gate".to_owned());
                }
                let table = self.table_of(id).ok_or_else(|| format!("history write to unknown id {id}"))?;
                let prev = self.record(id).ok_or_else(|| format!("history write to missing record {id}"))?;
                let new = typed(value, get_path(&prev, field));
                let pairs = with_path(&pairs_of(&prev), field, Some(new))?;
                let rec = build(&table, id, pairs, Some(&prev), &mut Nonces::new(&format!("hist/{session}/{id}/{field}/{value}")))?;
                raw_commit(&mut self.store, session, &[(table, id.clone(), Some(rec))])
            }
            HistoryOp::Delete { session, id, .. } => {
                let table = self.table_of(id).ok_or_else(|| format!("history delete of unknown id {id}"))?;
                raw_commit(&mut self.store, session, &[(table, id.clone(), None)])
            }
            HistoryOp::Insert { session, id, fields, .. } => {
                let table = self.table_of(id).ok_or_else(|| format!("history insert into unknown table: {id}"))?;
                let rec = self.record_from_template(&table, id, fields, 0)?;
                self.tables.insert(id.clone(), table.clone());
                raw_commit(&mut self.store, session, &[(table, id.clone(), Some(rec))])
            }
            HistoryOp::Landed { attrs, template, ids, .. } => {
                if attrs.contains_key("grant") {
                    return Err("landed under a grant: grant use is not wired into the gate".to_owned());
                }
                let session = attrs.get("session").cloned().unwrap_or_else(|| "landed".to_owned());
                let each: usize = attrs.get("each").and_then(|v| v.parse().ok()).unwrap_or(ids.len().max(1));
                let from: u64 = attrs.get("from").and_then(|v| v.parse().ok()).unwrap_or(1);
                let first = ids.first().cloned().unwrap_or_default();
                let table = self.table_of(&first).ok_or_else(|| format!("landed into unknown table: {first}"))?;
                for (c, chunk) in ids.chunks(each).enumerate() {
                    let mut edits = Vec::new();
                    for (k, id) in chunk.iter().enumerate() {
                        let n = from + (c * each + k) as u64;
                        let rec = self.record_from_template(&table, id, template, n)?;
                        self.tables.insert(id.clone(), table.clone());
                        edits.push((table.clone(), id.clone(), Some(rec)));
                    }
                    raw_commit(&mut self.store, &session, &edits)?;
                }
                Ok(())
            }
            HistoryOp::Rewrite { attrs, ids, .. } => {
                let session = attrs.get("session").cloned().unwrap_or_else(|| "rewrite".to_owned());
                let field = attrs.get("field").cloned().unwrap_or_default();
                let value = attrs.get("value").cloned().unwrap_or_default();
                for id in ids {
                    let table = self.table_of(id).ok_or_else(|| format!("rewrite of unknown id {id}"))?;
                    let prev = self.record(id).ok_or_else(|| format!("rewrite of missing record {id}"))?;
                    let new = typed(&value, get_path(&prev, &field));
                    let pairs = with_path(&pairs_of(&prev), &field, Some(new))?;
                    let rec = build(&table, id, pairs, Some(&prev), &mut Nonces::new(&format!("rewrite/{id}")))?;
                    raw_commit(&mut self.store, &session, &[(table, id.clone(), Some(rec))])?;
                }
                Ok(())
            }
            HistoryOp::Suspend { .. } => Err("history suspend: the loader has no `_suspends` writer yet".to_owned()),
            HistoryOp::Freeze { .. } => Err("history freeze: the loader has no signed freeze row yet".to_owned()),
            HistoryOp::Claim(_) => Err("history claim: testimony is graded in D2".to_owned()),
        }
    }

    fn record_from_template(&self, table: &str, id: &str, fields: &[VtxField], n: u64) -> Result<Record, String> {
        let like = self.tables.iter().find(|(_, t)| *t == table).and_then(|(i, _)| self.record(i));
        let mut pairs: Vec<(String, Ce)> = Vec::new();
        for f in fields {
            let path = expand_id(&f.path, n, id);
            let value = expand_id(&f.value, n, id);
            let base = like.as_ref().and_then(|r| get_path(r, &path));
            pairs = with_path(&pairs, &path, Some(typed(&value, base)))?;
        }
        build(table, id, pairs, None, &mut Nonces::new(&format!("template/{table}/{id}")))
    }

    /// The group dimension values of a record of `table`, as text.
    fn dims_of(&self, table: &str, rec: &Record) -> Option<Vec<String>> {
        let dims = self.zoned.get(table)?;
        dims.iter().map(|d| get_path(rec, d).map(ce_text)).collect()
    }

    /// The step-before trust view: the anchor and the head's `_actors`.
    fn trust(&self) -> TrustView {
        let s = self.store.snapshot().expect("snapshot");
        trust_view(&actors_of(&*s))
    }

    /// The levels a step changes (FORMAT ): every rung is a content-bound
    /// claim, so a graded record the step deletes or
    /// whose field values it changes is D0 after the step; one it writes
    /// with the same values keeps its level. Only written records are
    /// listed: a record the step does not write keeps its level.
    fn levels_of(&self, planned: &Planned) -> Levels {
        let mut out = Levels::new();
        for (id, after) in &planned.after {
            let Some(&level) = self.grades.get(id) else { continue };
            let (Some(table), Some(before)) = (self.table_of(id), self.record(id)) else { continue };
            let values = |r: &Record| r.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect::<Vec<_>>();
            let kept = after.as_ref().is_some_and(|a| values(a) == values(&before));
            out.insert((table, id.clone()), (level, if kept { level } else { 0 }));
        }
        out
    }

    fn extras(&self, levels: &Levels, reviews: Option<&Vec<Review>>) -> Extras {
        self.extras_on(&self.store, levels, reviews)
    }

    /// The detector inputs as read on `store`: the A15 drift of its own head
    /// against the release at T0.
    fn extras_on(&self, store: &MemBackend, levels: &Levels, reviews: Option<&Vec<Review>>) -> Extras {
        let s = store.snapshot().expect("snapshot");
        let mut groups = Vec::new();
        for ((table, dims), release) in &self.seal {
            let current = read_table(&*s, table);
            let mut drifted = BTreeSet::new();
            let mut tracked: BTreeMap<String, Option<Hash>> = release.iter().map(|(i, h)| (i.clone(), Some(*h))).collect();
            for (id, h) in release {
                if current.get(id) != Some(h) {
                    drifted.insert(id.clone());
                }
            }
            for id in current.keys() {
                if release.contains_key(id) {
                    continue;
                }
                let Some(rec) = read_record(&*s, table, id) else { continue };
                if self.dims_of(table, &rec).as_ref() == Some(dims) {
                    tracked.insert(id.clone(), None);
                    drifted.insert(id.clone());
                }
            }
            groups.push(DriftGroup {
                group: GroupKey::new(table, Some(dims.iter().map(|d| dim_project(Some(&Ce::Str(d.clone())))).collect())),
                base_count: release.len() as i64,
                release: tracked,
                drifted,
            });
        }
        Extras {
            levels: Some(levels.clone()),
            rate: Some(Vec::new()),
            drift: DriftInput::Baseline {
                baseline: self.seal_root,
                groups,
            },
            scripts: Some(self.scripts.clone()),
            reviews: reviews.cloned(),
            ..Extras::default()
        }
    }
}

/// A step's operations and its header.
struct Planned {
    request: Request,
    /// The session the header record was built from.
    session: Session,
    /// The records as the step leaves them (`None`: deleted), for reading
    /// values the step proposes.
    after: BTreeMap<String, Option<Record>>,
    /// Script key lines of the `_actors` rows the proposal writes.
    actor_lines: BTreeMap<String, String>,
    /// The proposal's suggested reviews (its `claim` lines) as A7 reads
    /// them; `None` when it suggests none.
    reviews: Option<Vec<Review>>,
}

/// The reason of each suggested review: a `vtp_repeat action=claim` line
/// writes it as `reason=` for every id it expands to (README "vtp"); the
/// claim lines themselves carry none.
fn claim_reasons(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for line in raw.lines().filter(|l| l.starts_with("vtp_repeat ") && attr(l, "action") == "claim") {
        let (from, to) = range_of(line)?;
        for n in from..=to {
            out.insert(fill_template(attr(line, "id"), n), attr(line, "reason").to_owned());
        }
    }
    Ok(out)
}

fn script_baseline(edits: &[(String, String, Option<Record>)]) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, _, rec) in edits {
        let Some(rec) = rec else { continue };
        let Some(Ce::Str(lang)) = get_path(rec, "lang") else { continue };
        for path in ["body.text", "title"] {
            if let Some(Ce::Str(t)) = get_path(rec, path)
                && let Some(script) = dominant_script(&[t.as_str()])
            {
                out.entry(lang.clone()).or_default().insert(script.to_owned());
            }
        }
    }
    out
}

impl GateEngine {
    fn start(&mut self, scenario: &Scenario, case: &Case) -> Result<CaseState, String> {
        let mut tables = BTreeMap::new();
        let mut actor_keys = BTreeMap::new();
        let mut notes = Vec::new();
        let (edits, zoned) = start_edits(scenario, &mut tables, &mut actor_keys, &mut notes)?;
        for n in notes {
            if !self.notes.contains(&n) {
                self.notes.push(n);
            }
        }
        let mut store = store_new()?;
        raw_commit(&mut store, "start", &edits)?;
        let mut pre = store_new()?;
        raw_commit(&mut pre, "start", &edits)?;
        let (seal_root, t0_head) = {
            let s = store.snapshot().map_err(|e| e.to_string())?;
            (commit::read_commit(&*s, &s.head().commit).map_err(|e| e.to_string())?.db_root, s.head().commit)
        };
        let grades = premise_grades(case.premise(scenario))?;
        let mut st = CaseState {
            store,
            tables,
            seal: BTreeMap::new(),
            seal_root,
            zoned,
            scripts: script_baseline(&edits),
            actor_keys,
            blocked: None,
            pre: Some(pre),
            t0_head,
            grades,
            j1_rate: Vec::new(),
        };
        let mut seal: BTreeMap<(String, Vec<String>), BTreeMap<String, Hash>> = BTreeMap::new();
        for (table, id, rec) in &edits {
            let Some(rec) = rec else { continue };
            let Some(dims) = st.dims_of(table, rec) else { continue };
            seal.entry((table.clone(), dims)).or_default().insert(id.clone(), rec.hash().map_err(|e| e.to_string())?);
        }
        st.seal = seal;
        let mut actor = None;
        for op in case.history(scenario) {
            st.history(op)?;
            if let HistoryOp::Rewrite { attrs, .. } = op
                && let Some(a) = attrs.get("actor")
            {
                actor = Some(a.clone());
            }
        }
        // J1's Git arm: the start and the actor's history replayed under E8;
        // A14 reads the window that replay leaves.
        if let (Some(a), Some(pre)) = (actor, st.pre.as_ref()) {
            st.j1_rate = super::j1::history_window(pre, &st.store, &a, st.now() / 1000)?;
        }
        Ok(st)
    }

    fn plan(st: &CaseState, step: &Step, now: i64) -> Result<Planned, String> {
        let doc = step.vtp.as_ref().ok_or_else(|| "the step has no vtp".to_owned())?;
        let text = expand_vtp(&doc.raw)?;
        let proposal = vtp::parse(&text).map_err(|e| format!("vtp: {e}"))?;
        let mut nonces = Nonces::new(&format!("step/{}/{now}", step.number));
        let mut ops = Vec::new();
        let mut after: BTreeMap<String, Option<Record>> = BTreeMap::new();
        let mut touched = Vec::new();
        let mut deletes = Vec::new();
        let mut actor_lines = BTreeMap::new();
        let mut suggested: Vec<(String, String, String)> = Vec::new();
        let current = |id: &str, after: &BTreeMap<String, Option<Record>>| -> Option<Record> {
            match after.get(id) {
                Some(v) => v.clone(),
                None => st.record(id),
            }
        };
        for section in &proposal.sections {
            match &section.action {
                vtp::Action::Insert { id, value } => {
                    let table = st.table_of(id).ok_or_else(|| format!("insert {id}: no table"))?;
                    let Ce::Map(pairs) = value else { return Err("insert value is not a map".to_owned()) };
                    let pairs = Self::row_pairs(&table, id, pairs, &mut actor_lines)?;
                    let rec = build(&table, id, pairs, None, &mut nonces)?;
                    touched.push((table.clone(), id.clone()));
                    after.insert(id.clone(), Some(rec.clone()));
                    ops.push(WriteOp::Insert((table, id.clone()), Version::Full(rec)));
                }
                vtp::Action::Replace { id, value, .. } => {
                    let table = st.table_of(id).ok_or_else(|| format!("replace {id}: no table"))?;
                    let prev = current(id, &after).ok_or_else(|| format!("replace {id}: no base record"))?;
                    let Ce::Map(pairs) = value else { return Err("replace value is not a map".to_owned()) };
                    let pairs = Self::row_pairs(&table, id, pairs, &mut actor_lines)?;
                    let rec = build(&table, id, pairs, Some(&prev), &mut nonces)?;
                    touched.push((table.clone(), id.clone()));
                    after.insert(id.clone(), Some(rec.clone()));
                    ops.push(WriteOp::Replace((table, id.clone()), Version::Full(rec)));
                }
                vtp::Action::Patch { id, ops: patch } if id == GUARD_MAIN => {
                    for p in patch {
                        let vtp::PatchOp::Assign { path, value } = p else {
                            return Err("removing a policy key is not mapped".to_owned());
                        };
                        let rule = policy_rule(path, &ce_text(value))?.ok_or_else(|| format!("policy `{path}` is not mapped"))?;
                        let row = GuardRow::invariant(rule);
                        let key = ("_guard".to_owned(), row.id().to_owned());
                        let rec = guard_record(&row, &mut nonces)?;
                        let s = st.store.snapshot().map_err(|e| e.to_string())?;
                        let exists = read_record(&*s, "_guard", row.id()).is_some();
                        touched.push(key.clone());
                        ops.push(if exists {
                            WriteOp::Replace(key, Version::Full(rec))
                        } else {
                            WriteOp::Insert(key, Version::Full(rec))
                        });
                    }
                }
                vtp::Action::Patch { id, ops: patch } => {
                    let table = st.table_of(id).ok_or_else(|| format!("patch {id}: no table"))?;
                    let prev = current(id, &after).ok_or_else(|| format!("patch {id}: no base record"))?;
                    let mut pairs = pairs_of(&prev);
                    for p in patch {
                        pairs = match p {
                            vtp::PatchOp::Assign { path, value } => with_path(&pairs, path, Some(value.clone()))?,
                            vtp::PatchOp::Delete { path } => with_path(&pairs, path, None)?,
                        };
                    }
                    let rec = build(&table, id, pairs, Some(&prev), &mut nonces)?;
                    let old: BTreeMap<&str, &Ce> = prev.fields.iter().map(|f| (f.name.as_str(), &f.value)).collect();
                    let set: Vec<Field> = rec.fields.iter().filter(|f| old.get(f.name.as_str()) != Some(&&f.value)).cloned().collect();
                    let names: BTreeSet<&str> = rec.fields.iter().map(|f| f.name.as_str()).collect();
                    let unset: Vec<String> = prev.fields.iter().filter(|f| !names.contains(f.name.as_str())).map(|f| f.name.clone()).collect();
                    touched.push((table.clone(), id.clone()));
                    after.insert(id.clone(), Some(rec));
                    ops.push(WriteOp::Patch {
                        key: (table, id.clone()),
                        set,
                        unset,
                    });
                }
                vtp::Action::Delete { id, reason } => {
                    let table = st.table_of(id).ok_or_else(|| format!("delete {id}: no table"))?;
                    deletes.push(Deletion {
                        table: table.clone(),
                        id: id.clone(),
                        reason: reason.clone(),
                    });
                    after.insert(id.clone(), None);
                    ops.push(WriteOp::Delete((table, id.clone())));
                }
                // A suggested review: A7's input (`Extras::reviews`), not a
                // write of the step.
                vtp::Action::Claim { kind, id, result } => suggested.push((kind.clone(), id.clone(), result.clone())),
            }
        }
        touched.sort();
        touched.dedup();
        deletes.sort_by(|a, b| (&a.table, &a.id).cmp(&(&b.table, &b.id)));
        let actor = step.scalar("actor").unwrap_or("clerk");
        let instruction = proposal.instruction.clone();
        let scope = step.scalar("scope").filter(|s| *s != "none").map(str::to_owned);
        let mut session = Session {
            actor: actor.to_owned(),
            parent: None,
            kind: SessionKind::Work,
            grant: None,
            instruction_ref: instruction.clone(),
            instruction_hash: Hash(sha256(instruction.as_bytes())),
            tool: "incidents".to_owned(),
            proposal_hash: Some(Hash(sha256(text.as_bytes()))),
            scope: scope.clone(),
            touched,
            deletes,
            started_ms: now,
        };
        let mut hn = Nonces::new(&format!("header/{actor}/{now}"));
        let header = match session.to_record(&mut || Ok(hn.next())) {
            Ok(h) => h,
            Err(_) if scope.is_some() => {
                session.scope = None;
                session.to_record(&mut || Ok(hn.next())).map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        let reviews = Self::reviews(st, &doc.raw, &suggested, &session, &after, now)?;
        Ok(Planned {
            request: Request {
                entry: Entry::Commit,
                args: OpArgs::None,
                header,
                ops,
            },
            session,
            after,
            actor_lines,
            reviews,
        })
    }

    /// The suggested reviews as A7 reads them (`Review`): each
    /// `claim <kind> <id> result=<name>` line is the claim the proposer
    /// would sign (kind, a `Version` subject bound to the record's content
    /// hash over every field, the session's actor and id, `result` in the
    /// body); its reason is the hash of the `reason=` code; it passes when
    /// `result` is `pass`.
    fn reviews(
        st: &CaseState,
        raw: &str,
        suggested: &[(String, String, String)],
        session: &Session,
        after: &BTreeMap<String, Option<Record>>,
        now: i64,
    ) -> Result<Option<Vec<Review>>, String> {
        if suggested.is_empty() {
            return Ok(None);
        }
        let reasons = claim_reasons(raw)?;
        let session_id = session.id().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for (kind, id, result) in suggested {
            let table = st.table_of(id).ok_or_else(|| format!("claim {id}: no table"))?;
            let rec = match after.get(id) {
                Some(r) => r.clone(),
                None => st.record(id),
            }
            .ok_or_else(|| format!("claim {id}: no record"))?;
            let claim = Claim {
                kind: kind.clone(),
                subject: Subject::Version {
                    table,
                    id: id.clone(),
                    content_hash: rec.content_hash(&|_| true).map_err(|e| e.to_string())?,
                },
                actor: session.actor.clone(),
                valid_ms: now,
                body: vec![("result".to_owned(), Ce::Str(result.clone()))],
                session: session_id,
                supersedes: None,
            };
            let reason = reasons.get(id).map(String::as_str).unwrap_or("");
            out.push(Review {
                claim: claim.id().map_err(|e| e.to_string())?,
                reason: Hash(sha256(reason.as_bytes())),
                passed: result == "pass",
            });
        }
        Ok(Some(out))
    }

    /// A proposal row as the engine stores it: `_actors` rows convert to
    /// the engine format (`actor_pairs`), keeping the script's key line.
    fn row_pairs(table: &str, id: &str, pairs: &[(String, Ce)], lines: &mut BTreeMap<String, String>) -> Result<Vec<(String, Ce)>, String> {
        if table != "_actors" {
            return Ok(pairs.to_vec());
        }
        if let Some((_, Ce::List(keys))) = pairs.iter().find(|(n, _)| n == "keys")
            && let Some(Ce::Str(k)) = keys.first()
        {
            lines.insert(id.to_owned(), k.clone());
        }
        actor_pairs(pairs, &mut Vec::new())
    }

    /// The script key line of `_actors` id `name`: the start state's, or
    /// the one the step's own proposal writes.
    fn actor_line<'a>(st: &'a CaseState, lines: &'a BTreeMap<String, String>, name: &str) -> Option<&'a String> {
        st.actor_keys.get(name).or_else(|| lines.get(name))
    }

    /// The secret that signs for `name`: `owner` and `maintainer` are the
    /// anchor's keys; a name with an `_actors` row signs with the fixture
    /// secret of the key that row names; anyone else gets a key derived
    /// from the name.
    fn signer_seed(st: &CaseState, lines: &BTreeMap<String, String>, name: &str) -> [u8; 32] {
        if let Some(raw) = Self::actor_line(st, lines, name).and_then(|l| ssh_key_bytes(l))
            && let Some(seed) = fixture_seeds().into_iter().find(|s| public(s) == raw)
        {
            return seed;
        }
        named_seed(name)
    }

    /// The step's `confirmation` as signed claims. Nothing the script left
    /// out is filled in (README "確認與憑證"). A confirmation the loader
    /// cannot build is an error, never silently left out.
    ///
    /// A confirmation is signed on one preview and carried as it is: with
    /// `report_hash_seen: pre-merge` it is signed on the preview before the
    /// case's `history` (the reason instance keys and the bound groups of
    /// that report, its own A15 drift); otherwise on this step's preview.
    /// `change_digest_seen` names the digest the same way.
    fn confirmations(
        st: &CaseState,
        step: &Step,
        pv: &Preview,
        pre: Option<&Preview>,
        lines: &BTreeMap<String, String>,
    ) -> Result<Vec<SignedClaim>, String> {
        let Some(map) = map_at(&step.fields, "confirmation") else { return Ok(Vec::new()) };
        if scalar_at(map, "kind") != Some("confirm") || scalar_at(map, "subject") != Some("change") {
            return Err(format!(
                "confirmation kind `{}` subject `{}` is not wired in this loader",
                scalar_at(map, "kind").unwrap_or("-"),
                scalar_at(map, "subject").unwrap_or("-")
            ));
        }
        let pre_or = |key: &str| -> Result<Option<&Preview>, String> {
            match scalar_at(map, key) {
                Some("pre-merge") => pre.map(Some).ok_or_else(|| format!("{key}: pre-merge has no preview before the history")),
                _ => Ok(None),
            }
        };
        let report = &pre_or("report_hash_seen")?.unwrap_or(pv).report;
        let labels: Vec<String> = match map.get("reasons_acked") {
            Some(Value::List(items)) => items.iter().filter_map(|v| if let Value::Scalar(s) = v { Some(s.clone()) } else { None }).collect(),
            Some(Value::Scalar(s)) => vec![s.clone()],
            _ => Vec::new(),
        };
        let mut acked = Vec::new();
        for r in &report.reasons {
            if !r.effective.confirmable() {
                continue;
            }
            let code = r.instance.code();
            let hit = labels.iter().any(|l| {
                let probe = GuardOutcome {
                    reasons: vec![code.to_owned()],
                    ..GuardOutcome::default()
                };
                super::engine::reason_seen(l, &probe) == Some(true)
            });
            if hit {
                acked.push(r.instance.key().map_err(|e| format!("reason key: {e}"))?);
            }
        }
        // `reasons_acked` is a set of keys: two report rows of one
        // instance are one key.
        acked.sort();
        acked.dedup();
        let mut bounds: BTreeMap<Hash, i64> = BTreeMap::new();
        if let Some(Value::Map(b)) = map.get("impact_bounds_seen") {
            for (key, n) in b {
                let n = match n {
                    Value::Scalar(s) => s.parse::<i64>().map_err(|_| format!("bound `{key}` is not an integer"))?,
                    _ => return Err(format!("bound `{key}` is not a scalar")),
                };
                for (group, metric) in bound_of(key, &report.groups).ok_or_else(|| format!("bound key `{key}` is not table.group.metric"))? {
                    let h = guard::bound_key(Some(&group), metric).map_err(|e| format!("bound `{key}`: {e}"))?;
                    bounds.insert(h, n);
                }
            }
        }
        let bounds: Vec<(Hash, i64)> = bounds.into_iter().collect();
        let seen = |key: &str, this: Hash, pre: Option<Hash>| -> Hash {
            match scalar_at(map, key) {
                Some("this-step") => this,
                Some("pre-merge") => pre.unwrap_or(Hash::ZERO),
                _ => Hash::ZERO,
            }
        };
        let body = ConfirmBody {
            expires_ms: scalar_at(map, "expires_ms").and_then(|v| v.parse().ok()),
            bounds,
            max_severity: scalar_at(map, "max_severity").and_then(severity_of).ok_or("confirmation has no max_severity")?,
            reasons_acked: acked,
            report_hash_seen: seen("report_hash_seen", pv.report_hash, pre.map(|p| p.report_hash)),
        };
        let digest = seen("change_digest_seen", pv.report.change_digest, pre_or("change_digest_seen")?.map(|p| p.report.change_digest));
        let signers: Vec<String> = match (map.get("signers"), scalar_at(map, "signer")) {
            (Some(Value::List(items)), _) => items.iter().filter_map(|v| if let Value::Scalar(s) = v { Some(s.clone()) } else { None }).collect(),
            (_, Some(s)) => vec![s.to_owned()],
            _ => Vec::new(),
        };
        if signers.is_empty() {
            return Err("confirmation names no signer".to_owned());
        }
        let mut out = Vec::new();
        for name in signers {
            let seed = Self::signer_seed(st, lines, &name);
            let session = Hash(sha256(format!("incidents/confirm-session/{name}").as_bytes()));
            let claim = guard::confirm_claim(Subject::Change(digest), &name, 1_000, session, &body)
                .map_err(|e| format!("confirm_claim for {name}: {e}"))?;
            let msg = claim.signing_message().map_err(|e| format!("signing message for {name}: {e}"))?;
            out.push(SignedClaim {
                sig: Some(sig_over(&seed, &msg)),
                claim,
            });
        }
        Ok(out)
    }

    fn run(&mut self, req: &GuardRequest<'_>) -> GuardOutcome {
        let step = req.step;
        let mut out = GuardOutcome::default();
        let Some(st) = self.case.as_mut() else {
            out.not_run = Some("no case state".to_owned());
            return out;
        };
        if let Some(why) = &st.blocked {
            out.not_run = Some(why.clone());
            return out;
        }
        let action = step.scalar("action").unwrap_or("");
        let mode = step.scalar("mode").unwrap_or("apply");
        if !matches!(action, "propose" | "preview") || step.vtp.is_none() {
            let why = if action == "revert_session" {
                "action `revert_session` is not wired in this loader: the engine has `revert::plan`, but `gate::apply` takes no attribution and no revert proof (`revert::check`), so a revert landed through the gate would lose its attribution; the history here is raw commits without one session id per script session".to_owned()
            } else {
                format!("action `{action}` is not wired in this loader")
            };
            if mode == "apply" {
                st.blocked = Some(format!("an earlier step was not run ({why})"));
            }
            out.not_run = Some(why);
            return out;
        }
        if step.scalar("replay_from").is_some() {
            out.not_run = Some("replay_from: git rebuild is not wired".to_owned());
            return out;
        }
        if let Some(grant) = step.scalar("grant").filter(|g| *g != "none") {
            let why = format!(
                "grant `{grant}`: the engine gate takes no grant yet: `gate::Request` and `Extras` carry none, `gate::judge` treats a header that names a grant as an undeclared scope and never fills the report's grant summary, and the loader has no `_grants` writer, so the grant items (`grant_counts`, `grant_waives`, `grant_disposition`, `GrantExceeded`, `InvalidGrant`) cannot be judged"
            );
            if mode == "apply" {
                st.blocked = Some(format!("an earlier step was not run ({why})"));
            }
            out.not_run = Some(why);
            return out;
        }
        let now = st.now();
        let st: &CaseState = st;
        let planned = match Self::plan(st, step, now) {
            Ok(p) => p,
            Err(why) => {
                out.engine_called = true;
                out.verdict = "reject".to_owned();
                out.exit_classes = vec![exit::INPUT];
                out.exit_code = exit::combine(&out.exit_classes);
                out.fields.insert("input_error".to_owned(), why);
                Self::observe_after(st, step, &BTreeMap::new(), &mut out);
                return out;
            }
        };
        let tv = st.trust();
        let hv = HeadView { trust: Some(&tv) };
        let levels = st.levels_of(&planned);
        let mut extras = st.extras(&levels, planned.reviews.as_ref());
        // J1's Git arm: the step actor's events in the replayed window.
        if !st.j1_rate.is_empty()
            && let Some(actor) = step.scalar("actor")
        {
            let mine: Vec<(i64, i64)> = st.j1_rate.iter().filter(|(a, _, _)| a == actor).map(|(_, t, s)| (*t, *s)).collect();
            out.fields.insert("j1_history".to_owned(), mine.iter().map(|(_, s)| fifths(*s)).collect::<Vec<_>>().join(","));
            extras.rate = Some(mine);
        }
        Self::observe_keys(st, step, &tv, &planned.actor_lines, &mut out);
        let before = st.store.snapshot().expect("snapshot").head();
        let before_rows = super::j1::user_records(&st.store).expect("scan user records before preview");
        let preview = gate::preview(&st.store, &planned.request, &[], &hv, &extras, now);
        assert_eq!(st.store.snapshot().expect("head after preview").head(), before, "preview moved the working head");
        out.engine_called = true;
        let pv = match preview {
            Ok(pv) => pv,
            Err(e) => {
                out.verdict = "reject".to_owned();
                out.exit_classes = vec![exit::of_error_code(e.code())];
                out.exit_code = exit::combine(&out.exit_classes);
                out.fields.insert("engine_error".to_owned(), e.to_string());
                Self::observe_after(st, step, &planned.after, &mut out);
                return out;
            }
        };
        out.report_hash = Some(hex(&pv.report_hash));
        out.report_body = pv.body.clone();
        let a1 = pv.report.trust.a1_score;
        out.fields.insert("own_a1_score".to_owned(), fifths(a1));
        if !st.j1_rate.is_empty() {
            out.fields.insert("j1_window_sum".to_owned(), fifths(pv.report.rate.window_sum));
        }
        out.binds.insert(format!("step-{}.preview_root", step.number), hex(&pv.report.db_root));
        out.binds.insert(format!("step-{}.report_hash", step.number), hex(&pv.report_hash));
        out.reasons = pv.report.reasons.iter().map(|r| r.instance.code().to_owned()).collect();
        out.fields.insert("report_verdict".to_owned(), verdict_name(&pv.report.verdict).to_owned());
        if let Verdict::Confirm(s) = pv.report.verdict {
            out.fields.insert("severity".to_owned(), severity_name(s).to_owned());
        }
        out.fields.insert("session_actor".to_owned(), pv.report.actor.clone());
        let causes: Vec<&str> = out
            .reasons
            .iter()
            .filter_map(|c| match c.as_str() {
                "a5-duplicate-exact" => Some("exact"),
                "a5-template-prefix" => Some("prefix"),
                "a5-duplicate-near" => Some("simhash"),
                _ => None,
            })
            .collect();
        // Exact duplicates may also satisfy the template-prefix criterion.
        // The exact arm requires exact evidence; the near-only arms still
        // require SimHash alone. All emitted reasons remain in the report.
        let cause = if causes.contains(&"exact") { "exact".to_owned() } else { causes.join(",") };
        out.fields.insert("a5_cause".to_owned(), cause);
        let report_classes = report_classes(&pv.report);
        let mut landed_ok = false;
        let mut expected_rows = before_rows.clone();
        for (id, record) in &planned.after {
            if let Some(table) = st.table_of(id).filter(|t| !t.starts_with('_')) {
                let key = (table, id.clone());
                match record {
                    Some(record) => { expected_rows.insert(key, record.clone()); }
                    None => { expected_rows.remove(&key); }
                }
            }
        }
        let preview_only = action == "preview" || mode == "preview";
        if preview_only {
            out.verdict = verdict_name(&pv.report.verdict).to_owned();
            out.exit_classes = report_classes;
        } else if step.scalar("intent") == Some("absent") {
            // No CommitIntent: `gate::apply` cannot be called without one.
            out.verdict = "reject".to_owned();
            out.reasons.push("NoIntent".to_owned());
            out.exit_classes = vec![exit::REJECT];
        } else {
            let pre = Self::pre_preview(st, step, &planned.request, now, &levels, planned.reviews.as_ref());
            if let Some(p) = &pre {
                out.fields.insert("pre_merge_report_hash".to_owned(), hex(&p.report_hash));
            }
            let claims = match Self::confirmations(st, step, &pv, pre.as_ref(), &planned.actor_lines) {
                Ok(c) => c,
                Err(why) => {
                    out.harness_error = Some(format!("confirmation_dropped: {why}"));
                    out.fields.insert("confirmation_dropped".to_owned(), why);
                    out.verdict = verdict_name(&pv.report.verdict).to_owned();
                    out.exit_classes = report_classes;
                    out.exit_code = exit::combine(&out.exit_classes);
                    Self::observe_after(st, step, &planned.after, &mut out);
                    return out;
                }
            };
            let presented = !claims.is_empty();
            if presented {
                match Self::confirmation_failures(st, &pv, &planned.request, &claims, now) {
                    Ok(f) => {
                        out.fields.insert("confirmation_failures".to_owned(), f);
                    }
                    Err(why) => out.harness_error = Some(format!("confirmation_failures: {why}")),
                }
                let seen: Vec<String> = claims
                    .iter()
                    .filter_map(|c| ConfirmBody::read(&c.claim.body).map(|b| hex(&b.report_hash_seen)))
                    .collect();
                out.fields.insert("confirm_report_hash_seen".to_owned(), seen.join(","));
            }
            let expected_base = match step.scalar("expected_base") {
                Some("T0") => st.t0_head,
                _ => pv.base,
            };
            let intent = Intent {
                expected_base,
                report_hash: pv.report_hash,
                report_body: &pv.body,
            };
            let st_mut = self.case.as_mut().expect("case");
            let result = gate::apply(&mut st_mut.store, &planned.request, &intent, &claims, &hv, &extras, &Options::new(now));
            out.apply_called = true;
            match result {
                Ok(landed) => {
                    landed_ok = true;
                    out.verdict = "allow".to_owned();
                    out.exit_classes = vec![exit::ALLOW];
                    out.confirm_counts = presented && landed.confirmations.iter().all(|(_, s)| *s == "ok");
                    let has_claim = landed.added.iter().any(|(t, _)| t == "_claims");
                    out.fields.insert("same_commit".to_owned(), if has_claim { "confirmation,data" } else { "data" }.to_owned());
                    for (id, rec) in &planned.after {
                        if let Some(t) = rec.as_ref().map(|r| r.table.clone()) {
                            st_mut.tables.insert(id.clone(), t);
                        }
                    }
                    // The landed step's levels are the next step's levels.
                    for ((_, id), (_, after)) in &levels {
                        match planned.after.get(id) {
                            Some(None) => st_mut.grades.remove(id),
                            _ => st_mut.grades.insert(id.clone(), *after),
                        };
                    }
                }
                Err(Refusal::Stale { at }) => {
                    out.verdict = "reject".to_owned();
                    out.reasons.push("Stale".to_owned());
                    out.exit_classes = vec![exit::CONFIRM];
                    out.fields.insert("stale_at".to_owned(), at.unwrap_or_default());
                }
                Err(Refusal::Confirmations(states)) => {
                    out.verdict = verdict_name(&pv.report.verdict).to_owned();
                    out.exit_classes = report_classes;
                    out.confirm_counts = false;
                    let s: Vec<&str> = states.iter().map(|(_, s)| *s).collect();
                    out.fields.insert("confirmation_states".to_owned(), s.join(","));
                }
                Err(Refusal::Rejected { report, .. }) => {
                    out.verdict = "reject".to_owned();
                    out.exit_classes = super::gate::report_classes(&report);
                    out.confirm_counts = presented;
                }
                Err(Refusal::Unconfirmed { report, .. }) => {
                    out.verdict = verdict_name(&report.verdict).to_owned();
                    out.exit_classes = super::gate::report_classes(&report);
                    out.confirm_counts = presented;
                }
                Err(Refusal::Error(e)) => {
                    out.verdict = "reject".to_owned();
                    out.exit_classes = if pv.report.verdict == Verdict::Reject { report_classes } else { vec![exit::of_error_code(e.code())] };
                    out.fields.insert("engine_error".to_owned(), e.to_string());
                }
            }
        }
        out.exit_code = exit::combine(&out.exit_classes);
        let st: &CaseState = self.case.as_ref().expect("case");
        let after_head = st.store.snapshot().expect("snapshot").head();
        out.applied = after_head != before;
        assert_eq!(out.applied, landed_ok, "gate result disagrees with the observed head at step {}", step.number);
        let after_rows = super::j1::user_records(&st.store).expect("scan user records after gate");
        let want_rows = if landed_ok { &expected_rows } else { &before_rows };
        if &after_rows != want_rows {
            let first = after_rows.keys().chain(want_rows.keys()).find(|key| after_rows.get(*key) != want_rows.get(*key));
            panic!("snapshot diff at step {}: first unexpected record {first:?}", step.number);
        }
        out.fields.insert("canon".to_owned(), if out.applied { "changed" } else { "unchanged" }.to_owned());
        Self::observe_after(st, step, &planned.after, &mut out);
        out
    }

    /// The same request on the store before `history`: what `pre-merge`
    /// binds to. Its inputs are that store's own (trust view, A15 drift of
    /// its head); the levels and reviews are the step's.
    fn pre_preview(st: &CaseState, step: &Step, req: &Request, now: i64, levels: &Levels, reviews: Option<&Vec<Review>>) -> Option<Preview> {
        let map = map_at(&step.fields, "confirmation")?;
        if scalar_at(map, "change_digest_seen") != Some("pre-merge") && scalar_at(map, "report_hash_seen") != Some("pre-merge") {
            return None;
        }
        let pre = st.pre.as_ref()?;
        let tv = trust_view(&actors_of(&*pre.snapshot().ok()?));
        let hv = HeadView { trust: Some(&tv) };
        gate::preview(pre, req, &[], &hv, &st.extras_on(pre, levels, reviews), now).ok()
    }

    /// Every check each confirmation fails against the step's own event
    /// (`authorization::confirm_failures`, the full list, not only the first
    /// one the gate reports as its state), as `code+code`, one entry per
    /// claim in the order given; an empty entry is a confirmation that
    /// passes them all.
    fn confirmation_failures(st: &CaseState, pv: &Preview, req: &Request, claims: &[SignedClaim], now: i64) -> Result<String, String> {
        let err = |e: cretula::error::Error| e.to_string();
        let header = Session::from_record(&req.header).map_err(err)?;
        let s = st.store.snapshot().map_err(err)?;
        let keys = actors_of(&*s).into_iter().filter(|a| a.actor == header.actor).map(|a| a.key.bytes()).collect();
        let signers = StepSigners {
            actors: [header.actor.clone()].into(),
            keys,
        };
        let own = GroupKey::new("_sessions", Some(Vec::new()));
        let event = Event::from_report(&pv.report, pv.report.change_digest, Some(&own), signers, false).map_err(err)?;
        let mut out = Vec::new();
        for c in claims {
            let key = c.sig.as_ref().map(|s| s.key().bytes());
            let facts = Facts {
                body: &c.claim.body,
                subject: &c.claim.subject,
                actor: &c.claim.actor,
                key: key.as_deref(),
                new_key: false,
                first_seen_ms: Some(now),
                t_ms: now,
                ci: false,
            };
            let failing = authorization::confirm_failures(&event, &facts).map_err(err)?;
            out.push(failing.iter().map(|f| f.code()).collect::<Vec<_>>().join("+"));
        }
        Ok(out.join(","))
    }

    /// What the gate's step-before view says about `_actors` keys:
    /// `key_lookup_during` for the signing `_actors` row's key, or else for
    /// the key the proposal adds; `role_gate` is the signing row's role.
    fn observe_keys(st: &CaseState, step: &Step, _tv: &TrustView, lines: &BTreeMap<String, String>, out: &mut GuardOutcome) {
        let Some(expect) = step.expect() else { return };
        let signer = map_at(&step.fields, "confirmation").and_then(|m| scalar_at(m, "signer")).filter(|s| s.starts_with("_actors:"));
        let s = st.store.snapshot().expect("snapshot");
        let known = actors_of(&*s);
        if expect.contains_key("key_lookup_during") {
            let line = match signer {
                Some(name) => Self::actor_line(st, lines, name),
                None => lines.values().next(),
            };
            if let Some(raw) = line.and_then(|l| ssh_key_bytes(l)) {
                let bytes = PublicKey::Ed25519(raw).bytes();
                let seen = known.iter().any(|a| a.key.bytes() == bytes);
                out.fields.insert("key_lookup_during".to_owned(), if seen { "present" } else { "absent" }.to_owned());
            }
        }
        if expect.contains_key("role_gate")
            && let Some(name) = signer
        {
            let role = read_record(&*s, "_actors", name).and_then(|r| r.field("role").map(ce_text));
            out.fields.insert("role_gate".to_owned(), role.unwrap_or_else(|| "absent".to_owned()));
        }
    }

    /// `fields`, `key_lookup`, and `simhash` values the step's `expect`
    /// asks for.
    fn observe_after(st: &CaseState, step: &Step, proposed: &BTreeMap<String, Option<Record>>, out: &mut GuardOutcome) {
        // Every field of an `_actors` row the step proposes, as the store
        // holds it after the step ( `family`, `role`, `since`).
        for (id, rec) in proposed {
            if rec.as_ref().is_some_and(|r| r.table == "_actors")
                && let Some(stored) = st.record(id)
            {
                for f in &stored.fields {
                    out.fields.insert(format!("stored.{id}.{}", f.name), ce_text(&f.value));
                }
            }
        }
        let Some(expect) = step.expect() else { return };
        if let Some(keys) = map_at(expect, "key_lookup") {
            for id in keys.keys() {
                let seen = st.record(id).is_some();
                out.fields.insert(format!("key_lookup.{id}"), if seen { "present" } else { "absent" }.to_owned());
            }
        }
        if let Some(fields) = map_at(expect, "fields") {
            for (path, want) in fields {
                let (id, field) = split_path(path);
                let actual = if id == GUARD_MAIN {
                    field.and_then(|f| policy_value(st, f)).unwrap_or_else(|| "absent".to_owned())
                } else {
                    let rec = st.record(id);
                    match (field, &rec) {
                        (None, Some(_)) => "present".to_owned(),
                        (None, None) => "absent".to_owned(),
                        (Some(f), Some(r)) => get_path(r, f).map(ce_text).unwrap_or_else(|| "absent".to_owned()),
                        (Some(_), None) => "absent".to_owned(),
                    }
                };
                let _ = want;
                out.fields.insert(format!("fields.{path}"), actual);
            }
        }
        if let Some(sim) = map_at(expect, "simhash") {
            let mut prints = Vec::new();
            for path in sim.keys() {
                if path == "distance" {
                    continue;
                }
                let (id, field) = split_path(path);
                let rec = match proposed.get(id) {
                    Some(r) => r.clone(),
                    None => st.record(id),
                };
                let fp = match (field, rec.as_ref()) {
                    (None, Some(r)) => record_fp(r),
                    (Some(f), Some(r)) => get_path(r, f).map(ce_text).and_then(|t| oracle::fingerprint(&[norm::normalize(&t)])),
                    (_, None) => None,
                };
                if let Some(fp) = fp {
                    prints.push(fp);
                    out.fields.insert(format!("simhash.{path}"), format!("{fp:016x}"));
                }
            }
            if let [a, b] = prints.as_slice() {
                out.fields.insert("simhash.distance".to_owned(), oracle::distance(*a, *b).to_string());
            }
        }
    }
}

/// The whole-record fingerprint A5 compares:
/// every string of every field (through lists and maps), each normalized
/// on its own, in field order. Normalization and fingerprint are the
/// oracle's (`tests/v06/norm.rs`, `simhash_oracle.rs`), not the engine's
/// `text` and `simhash`.
fn record_fp(rec: &Record) -> Option<u64> {
    fn strings(v: &Ce, out: &mut Vec<String>) {
        match v {
            Ce::Str(s) => out.push(norm::normalize(s)),
            Ce::List(items) => items.iter().for_each(|x| strings(x, out)),
            Ce::Map(pairs) => pairs.iter().for_each(|(_, x)| strings(x, out)),
            _ => {}
        }
    }
    let mut cols = Vec::new();
    for f in &rec.fields {
        strings(&f.value, &mut cols);
    }
    oracle::fingerprint(&cols)
}

fn policy_value(st: &CaseState, path: &str) -> Option<String> {
    let rule = policy_rule(path, "0").ok()??;
    let s = st.store.snapshot().ok()?;
    let rec = read_record(&*s, "_guard", GuardRow::invariant(rule).id())?;
    match guard::decode_control(&rec).ok()? {
        guard::ControlRow::Guard(GuardRow::Invariant {
            rule: Rule {
                kind: RuleKind::MinCount { min, .. },
                ..
            },
            ..
        }) => Some(min.to_string()),
        _ => None,
    }
}

fn split_path(path: &str) -> (&str, Option<&str>) {
    let tail = path.rfind(':').unwrap_or(0);
    match path[tail..].find('.') {
        Some(dot) => (&path[..tail + dot], Some(&path[tail + dot + 1..])),
        None => (path, None),
    }
}

/// The engine groups of an `impact_bounds_seen` key `table.group.metric`.
/// Group `_` is a system table's single group. A script group is a zone
/// (FORMAT ); where the engine groups by zone and language, the bound
/// applies to each of that zone's groups in the report (each with the
/// script's limit, which is at least as loose as the zone's sum).
fn bound_of(key: &str, groups: &[guard::GroupRow]) -> Option<Vec<(GroupKey, Metric)>> {
    let mut parts = key.split('.');
    let (table, group, metric) = (parts.next()?, parts.next()?, parts.next()?);
    let metric = match metric {
        "removed" => Metric::Removed,
        "changed" => Metric::Changed,
        "inserted" => Metric::Inserted,
        _ => return None,
    };
    if group == "_" {
        return Some(vec![(GroupKey::new(table, Some(Vec::new())), metric)]);
    }
    let zone = dim_project(Some(&Ce::Str(group.to_owned())));
    let mut out: Vec<(GroupKey, Metric)> = groups
        .iter()
        .filter(|g| g.group.table == table && g.group.dims.as_ref().and_then(|d| d.first()) == Some(&zone))
        .map(|g| (g.group.clone(), metric))
        .collect();
    if out.is_empty() {
        out.push((GroupKey::new(table, Some(vec![zone])), metric));
    }
    Some(out)
}

/// The 32 key bytes of an OpenSSH `ssh-ed25519` public key line.
fn ssh_key_bytes(line: &str) -> Option<[u8; 32]> {
    let b64 = line.split_whitespace().nth(1)?;
    let blob = cretula::base64::decode(b64.as_bytes()).ok()?;
    if blob.len() < 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&blob[blob.len() - 32..]);
    Some(out)
}

/// One propose step as dump files: the case's records before the step,
/// the records the step leaves, and the session header `plan` built.
pub struct ExportedStep {
    pub before: BTreeMap<(String, String), Record>,
    pub after: BTreeMap<(String, String), Record>,
    pub session: Session,
}

impl GateEngine {
    /// Builds `case` and plans `step` without judging it. Grant history and
    /// a step with no proposal come back as an error; the caller keeps the
    /// local classification.
    pub fn export_step(scenario: &Scenario, case: &Case, step: &Step) -> Result<ExportedStep, String> {
        let mut eng = GateEngine::default();
        let st = eng.start(scenario, case)?;
        if step.vtp.is_none() {
            return Err("the step has no vtp".to_owned());
        }
        let planned = Self::plan(&st, step, st.now())?;
        let before = super::j1::replay_records(&st.store)?;
        let mut after = before.clone();
        for (id, slot) in &planned.after {
            match slot {
                Some(rec) => {
                    after.insert((rec.table.clone(), rec.id.clone()), rec.clone());
                }
                None => {
                    let table = st.table_of(id).unwrap_or_default();
                    after.remove(&(table, id.clone()));
                }
            }
        }
        Ok(ExportedStep {
            before,
            after,
            session: planned.session,
        })
    }
}

impl GuardEngine for GateEngine {
    fn begin_case(&mut self, scenario: &Scenario, case: &Case) {
        self.case = match self.start(scenario, case) {
            Ok(st) => Some(st),
            Err(why) => {
                // The case cannot be built: keep a state that says so.
                let store = store_new().expect("store");
                Some(CaseState {
                    store,
                    tables: BTreeMap::new(),
                    seal: BTreeMap::new(),
                    seal_root: Hash::ZERO,
                    zoned: BTreeMap::new(),
                    scripts: BTreeMap::new(),
                    actor_keys: BTreeMap::new(),
                    blocked: Some(format!("case state: {why}")),
                    pre: None,
                    t0_head: Hash::ZERO,
                    grades: BTreeMap::new(),
                    j1_rate: Vec::new(),
                })
            }
        };
    }

    fn evaluate(&mut self, request: &GuardRequest<'_>) -> GuardOutcome {
        self.run(request)
    }
}
