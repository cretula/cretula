// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Regression against `tests/ref_py/rules_cases.json`.
//!
//! Compares each case's achieved level and the root truth of every checked
//! level and flag. Reason-code wording is not compared.

use std::collections::{BTreeMap, BTreeSet};

use cretula::ce::Value;
use cretula::rules::{
    grade, ActorFamily, Bound, ClaimCond, ClaimFact, ClaimsView, Cmp, Cond, Level, OpenCond, PerRefCond, Pin,
    Policy, PolicyFault, PolicyLimit, RecordView, Slot, Subject, Target, Truth, UpstreamView, View, Writers,
};
use cretula::Hash;

const CASES: &str = include_str!("ref_py/rules_cases.json");

#[test]
fn rules_cases_match_reference() {
    let root = parse_json(CASES);
    let count = usize_of(i64_key(&root, "count"));
    let cases = arr_key(&root, "cases");
    assert_eq!(count, 389, "corpus count");
    assert_eq!(cases.len(), 389, "corpus length");
    let mut bad = Vec::new();
    for case in cases {
        if let Err(msg) = check_case(case) {
            bad.push(msg);
        }
    }
    let matched = cases.len() - bad.len();
    eprintln!("ref_cases={} matched={matched}", cases.len());
    if !bad.is_empty() {
        let shown = bad.len().min(25);
        panic!("{matched} matched, {} differed:\n{}", bad.len(), bad[..shown].join("\n"));
    }
}

fn check_case(case: &J) -> Result<(), String> {
    let id = str_key(case, "id").to_owned();
    let expect = obj_key(case, "expect");
    let outcome = str_key(expect, "outcome");
    let policy_v = obj_key(case, "policy");
    if policy_v.is_null() {
        let got = grade(&Rec::empty(), &Bag::empty(), &Up::empty(), None);
        return same(&id, outcome == "off" && matches!(got, cretula::rules::Outcome::Off), "off");
    }
    let built = build_policy(policy_v);
    if outcome == "policy_fault" {
        let want = str_key(expect, "fault");
        return match built {
            Err(got) => same(&id, got == want, &format!("fault {got} want {want}")),
            Ok(_) => fail(&id, "built a policy the reference rejects"),
        };
    }
    let policy = match built {
        Ok(policy) => policy,
        Err(fault) => return fail(&id, &format!("policy fault {fault}")),
    };
    let rec = record_of(obj_key(case, "record"));
    let bag = bag_of(case);
    let up = up_of(arr_key(case, "upstream"));
    let got = grade(&rec, &bag, &up, Some(&policy));
    match (outcome, got) {
        ("unreadable", cretula::rules::Outcome::Unreadable) => Ok(()),
        ("graded", cretula::rules::Outcome::Graded(why)) => cmp_graded(&id, expect, &why),
        (_, other) => fail(&id, &format!("outcome {outcome} got {other:?}")),
    }
}

fn cmp_graded(id: &str, expect: &J, why: &cretula::rules::Why) -> Result<(), String> {
    let want_level = u8_of(i64_key(expect, "level"));
    if why.level != want_level {
        return fail(id, &format!("level {} want {want_level}", why.level));
    }
    let want_levels = arr_key(expect, "levels");
    if want_levels.len() != why.levels.len() {
        return fail(id, &format!("checked levels {} want {}", why.levels.len(), want_levels.len()));
    }
    for (want, got) in want_levels.iter().zip(&why.levels) {
        let node = obj_key(want, "node");
        let truth = str_key(node, "truth");
        if truth != truth_name(got.node.truth) {
            return fail(id, &format!("level {} {truth} got {}", got.id, truth_name(got.node.truth)));
        }
    }
    let want_flags = obj_get(expect, "flags").map(as_arr).unwrap_or(&[]);
    if want_flags.len() != why.flags.len() {
        return fail(id, &format!("flags {} want {}", why.flags.len(), want_flags.len()));
    }
    for want in want_flags {
        let name = str_key(want, "name");
        let node = obj_key(want, "node");
        let truth = str_key(node, "truth");
        let Some(got) = why.flags.iter().find(|flag| flag.name == name) else {
            return fail(id, &format!("missing flag {name}"));
        };
        if truth != truth_name(got.node.truth) {
            return fail(id, &format!("flag {name} {truth} got {}", truth_name(got.node.truth)));
        }
    }
    Ok(())
}

fn truth_name(truth: Truth) -> &'static str {
    match truth {
        Truth::Pass => "pass",
        Truth::Fail => "fail",
        Truth::Unknown => "unknown",
        Truth::Limit => "limit",
    }
}

fn same(id: &str, ok: bool, detail: &str) -> Result<(), String> {
    if ok { Ok(()) } else { fail(id, detail) }
}

fn fail(id: &str, detail: &str) -> Result<(), String> {
    Err(format!("{id}: {detail}"))
}

fn build_policy(v: &J) -> Result<Policy, &'static str> {
    if i64_key(v, "version") != 1 {
        return Err("version");
    }
    let levels_j = arr_key(v, "levels");
    if levels_j.is_empty() || levels_j.len() > 16 {
        return Err("levels");
    }
    let mut levels = Vec::new();
    for (index, level) in levels_j.iter().enumerate() {
        let id = i64_key(level, "id");
        if id != index as i64 {
            return Err("levels");
        }
        let name = str_key(level, "name").to_owned();
        let require = match obj_get(level, "require") {
            None | Some(J::Null) => None,
            Some(cond) => Some(cond_of(cond)?),
        };
        if (index == 0) != require.is_none() {
            return Err("levels");
        }
        levels.push(Level { id: u8_of(id), name, require });
    }
    let mut flags = Vec::new();
    if let Some(raw) = obj_get(v, "flags") {
        for pair in as_arr(raw) {
            let pair = as_arr(pair);
            if pair.len() != 2 {
                return Err("param");
            }
            flags.push((as_str(&pair[0]).to_owned(), cond_of(&pair[1])?));
        }
    }
    let mut consts = BTreeMap::new();
    if let Some(J::Obj(pairs)) = obj_get(v, "consts") {
        for (name, raw) in pairs {
            let bytes = hex_bytes(as_str(raw)).ok_or("param")?;
            consts.insert(name.clone(), bytes);
        }
    }
    Policy::build(levels, flags, consts).map_err(fault_name)
}

fn fault_name(err: PolicyFault) -> &'static str {
    match err {
        PolicyFault::Version => "version",
        PolicyFault::Levels => "levels",
        PolicyFault::UnknownKind => "unknown_kind",
        PolicyFault::BadPath => "bad_path",
        PolicyFault::Param => "param",
        PolicyFault::Encoding => "encoding",
        PolicyFault::Limit(PolicyLimit::Nodes) => "nodes",
        PolicyFault::Limit(PolicyLimit::Depth) => "depth",
    }
}

fn cond_of(v: &J) -> Result<Cond, &'static str> {
    let op = str_key(v, "op");
    match op {
        "all" | "and" => Ok(Cond::All(cond_list(v)?)),
        "any" | "or" => Ok(Cond::Any(cond_list(v)?)),
        "not" => Ok(Cond::Not(Box::new(cond_of(obj_key(v, "arg"))?))),
        "implies" => Ok(Cond::Implies(
            Box::new(cond_of(obj_key(v, "if"))?),
            Box::new(cond_of(obj_key(v, "then"))?),
        )),
        "field" => Ok(Cond::Field {
            path: cretula::rules::parse_path(str_key(v, "path")).map_err(fault_name)?,
            cmp: match str_key(v, "cmp") {
                "eq" => Cmp::Eq(value_of(obj_key(v, "value"))?),
                "ne" => Cmp::Ne(value_of(obj_key(v, "value"))?),
                _ => return Err("param"),
            },
        }),
        "nofield" => Ok(Cond::NoField {
            path: cretula::rules::parse_path(str_key(v, "path")).map_err(fault_name)?,
            eq: value_of(obj_key(v, "eq"))?,
        }),
        "count" => Ok(Cond::Count {
            path: cretula::rules::parse_path(str_key(v, "path")).map_err(fault_name)?,
            ge: u32_of(i64_key(v, "ge"))?,
            le: u32_of(i64_key(v, "le"))?,
        }),
        "claim" => Ok(Cond::Claim(claim_cond(v)?)),
        "perref" => Ok(Cond::PerRef(per_ref(v)?)),
        "notclaim" => Ok(Cond::NotClaim { kind: str_key(v, "kind").to_owned() }),
        "noopen" => Ok(Cond::NoOpen(open_cond(v)?)),
        "upstream" => Ok(Cond::UpstreamStale),
        _ => Err("unknown_kind"),
    }
}

fn cond_list(v: &J) -> Result<Vec<Cond>, &'static str> {
    let mut out = Vec::new();
    for child in arr_key(v, "args") {
        out.push(cond_of(child)?);
    }
    Ok(out)
}

fn claim_cond(v: &J) -> Result<ClaimCond, &'static str> {
    Ok(ClaimCond {
        kind: str_key(v, "kind").to_owned(),
        bound: match str_key(v, "bound") {
            "content" => Bound::Content,
            "any" => Bound::Any,
            _ => return Err("param"),
        },
        eq: pairs_of(obj_key(v, "eq"))?,
        spec_eq: opt_str(v, "spec_eq").map(str::to_owned),
        family_not_writer: bool_key(v, "family_not_writer"),
        not_in_batch_with: opt_str(v, "not_in_batch_with").map(str::to_owned),
        count_ge: u32_of(i64_key(v, "count_ge"))?,
        distinct_families: match obj_get(v, "distinct_families") {
            None | Some(J::Null) => None,
            Some(J::Int(n)) => Some(u32_of(*n)?),
            Some(_) => return Err("param"),
        },
    })
}

fn per_ref(v: &J) -> Result<PerRefCond, &'static str> {
    Ok(PerRefCond {
        ns: str_key(v, "ns").to_owned(),
        kind: str_key(v, "kind").to_owned(),
        result: value_of(obj_key(v, "result"))?,
        eq: pairs_of(obj_key(v, "eq"))?,
        spec_eq: opt_str(v, "spec_eq").map(str::to_owned),
        family_not_writer: bool_key(v, "family_not_writer"),
        not_in_batch_with: opt_str(v, "not_in_batch_with").map(str::to_owned),
    })
}

fn open_cond(v: &J) -> Result<OpenCond, &'static str> {
    let mut close_roles = Vec::new();
    for role in arr_key(v, "close_roles") {
        close_roles.push(as_str(role).to_owned());
    }
    let mut severity_in = Vec::new();
    for item in arr_key(v, "severity_in") {
        severity_in.push(value_of(item)?);
    }
    Ok(OpenCond { open: str_key(v, "open").to_owned(), close: str_key(v, "close").to_owned(), close_roles, severity_in })
}

fn pairs_of(v: &J) -> Result<Vec<(String, Value)>, &'static str> {
    let mut out = Vec::new();
    for pair in as_arr(v) {
        let pair = as_arr(pair);
        if pair.len() != 2 {
            return Err("param");
        }
        out.push((as_str(&pair[0]).to_owned(), value_of(&pair[1])?));
    }
    Ok(out)
}

fn value_of(v: &J) -> Result<Value, &'static str> {
    match str_key(v, "t") {
        "null" => Ok(Value::Null),
        "bool" => Ok(Value::Bool(bool_key(v, "v"))),
        "int" => Ok(Value::Int(i64_key(v, "v"))),
        "num" => Ok(Value::Num(str_key(v, "v").to_owned())),
        "str" => Ok(Value::Str(str_key(v, "v").to_owned())),
        "list" => {
            let mut items = Vec::new();
            for item in arr_key(v, "v") {
                items.push(value_of(item)?);
            }
            Ok(Value::List(items))
        }
        "map" => {
            let mut items = Vec::new();
            for pair in arr_key(v, "v") {
                let pair = as_arr(pair);
                if pair.len() != 2 {
                    return Err("param");
                }
                items.push((as_str(&pair[0]).to_owned(), value_of(&pair[1])?));
            }
            Ok(Value::Map(items))
        }
        _ => Err("param"),
    }
}

fn u32_of(n: i64) -> Result<u32, &'static str> {
    u32::try_from(n).map_err(|_| "param")
}

struct Rec {
    table: String,
    id: String,
    hash: Hash,
    readable: bool,
    fields: BTreeMap<String, Slot>,
    refs: BTreeMap<String, Vec<String>>,
    refs_unreadable: BTreeSet<String>,
    pins: View<Vec<Pin>>,
}

impl Rec {
    fn empty() -> Self {
        Self {
            table: "t".into(),
            id: "i".into(),
            hash: Hash([0; 32]),
            readable: true,
            fields: BTreeMap::new(),
            refs: BTreeMap::new(),
            refs_unreadable: BTreeSet::new(),
            pins: View::Ready(Vec::new()),
        }
    }
}

fn record_of(v: &J) -> Rec {
    let mut fields = BTreeMap::new();
    if let Some(J::Obj(pairs)) = obj_get(v, "fields") {
        for (name, slot) in pairs {
            let kind = str_key(slot, "slot");
            let parsed = match kind {
                "missing" => Slot::Missing,
                "unreadable" => Slot::Unreadable,
                "value" => Slot::Value(value_of(obj_key(slot, "value")).unwrap_or_else(|err| panic!("{err}"))),
                other => panic!("slot {other}"),
            };
            fields.insert(name.clone(), parsed);
        }
    }
    let mut refs = BTreeMap::new();
    if let Some(J::Obj(pairs)) = obj_get(v, "refs") {
        for (ns, keys) in pairs {
            let mut list = Vec::new();
            for key in as_arr(keys) {
                list.push(as_str(key).to_owned());
            }
            refs.insert(ns.clone(), list);
        }
    }
    let mut refs_unreadable = BTreeSet::new();
    if let Some(raw) = obj_get(v, "refs_unreadable") {
        for ns in as_arr(raw) {
            refs_unreadable.insert(as_str(ns).to_owned());
        }
    }
    let pins = if bool_key(v, "pins_unreadable") {
        View::Unreadable
    } else {
        let mut list = Vec::new();
        if let Some(raw) = obj_get(v, "pins") {
            for pin in as_arr(raw) {
                list.push(Pin {
                    table: str_key(pin, "table").to_owned(),
                    id: str_key(pin, "id").to_owned(),
                    content_hash: hash_of(str_key(pin, "hash")),
                });
            }
        }
        View::Ready(list)
    };
    Rec {
        table: str_key(v, "table").to_owned(),
        id: str_key(v, "id").to_owned(),
        hash: hash_of(str_key(v, "hash")),
        readable: bool_key(v, "readable"),
        fields,
        refs,
        refs_unreadable,
        pins,
    }
}

impl RecordView for Rec {
    fn table(&self) -> &str {
        &self.table
    }
    fn id(&self) -> &str {
        &self.id
    }
    fn content_hash(&self) -> Hash {
        self.hash
    }
    fn readable(&self) -> bool {
        self.readable
    }
    fn field(&self, name: &str) -> Slot {
        self.fields.get(name).cloned().unwrap_or(Slot::Missing)
    }
    fn refs(&self, ns: &str) -> View<Vec<String>> {
        if self.refs_unreadable.contains(ns) {
            View::Unreadable
        } else {
            View::Ready(self.refs.get(ns).cloned().unwrap_or_default())
        }
    }
    fn pins(&self) -> View<Vec<Pin>> {
        self.pins.clone()
    }
}

struct Bag {
    claims: View<Vec<ClaimFact>>,
    writers: View<Writers>,
    actors: BTreeMap<String, (ActorFamily, Option<String>)>,
}

impl Bag {
    fn empty() -> Self {
        Self {
            claims: View::Ready(Vec::new()),
            writers: View::Ready(Writers::Families(BTreeSet::new())),
            actors: BTreeMap::new(),
        }
    }
}

fn bag_of(case: &J) -> Bag {
    let writers = match str_key(obj_key(case, "writers"), "status") {
        "families" => {
            let mut names = BTreeSet::new();
            for name in arr_key(obj_key(case, "writers"), "names") {
                names.insert(as_str(name).to_owned());
            }
            View::Ready(Writers::Families(names))
        }
        "unknown" => View::Ready(Writers::Unknown),
        "unreadable" => View::Unreadable,
        other => panic!("writers {other}"),
    };
    let mut actors = BTreeMap::new();
    if let Some(J::Obj(pairs)) = obj_get(case, "actors") {
        for (name, info) in pairs {
            let family = match opt_str(info, "family") {
                None => ActorFamily::Missing,
                Some("unattributed") => ActorFamily::Unattributed,
                Some(family) => ActorFamily::Named(family.to_owned()),
            };
            actors.insert(name.clone(), (family, opt_str(info, "role").map(str::to_owned)));
        }
    }
    let claims = if bool_key(case, "claims_unreadable") {
        View::Unreadable
    } else {
        View::Ready(arr_key(case, "claims").iter().map(claim_of).collect())
    };
    Bag { claims, writers, actors }
}

fn claim_of(v: &J) -> ClaimFact {
    ClaimFact {
        id: hash_of(str_key(v, "id")),
        kind: opt_str(v, "kind").map(str::to_owned),
        actor: str_key(v, "actor").to_owned(),
        valid_ms: i64_key(v, "valid_ms"),
        subject: subject_of(obj_key(v, "subject")),
        body: pairs_of(obj_key(v, "body")).unwrap_or_else(|err| panic!("{err}")),
        spec: match obj_get(v, "spec") {
            None | Some(J::Null) => None,
            Some(raw) => Some(hex_bytes(as_str(raw)).unwrap_or_else(|| panic!("spec"))),
        },
        counts: bool_key(v, "counts"),
        readable: bool_key(v, "readable"),
        batches: arr_key(v, "batches").iter().map(|item| hash_of(as_str(item))).collect(),
    }
}

fn subject_of(v: &J) -> Subject {
    match str_key(v, "type") {
        "version" => Subject::Version {
            table: str_key(v, "table").to_owned(),
            id: str_key(v, "id").to_owned(),
            content_hash: hash_of(str_key(v, "hash")),
        },
        "key" => Subject::Key { ns: str_key(v, "ns").to_owned(), key: str_key(v, "key").to_owned() },
        "claim" => Subject::Claim(hash_of(str_key(v, "id"))),
        "batch" => Subject::Batch(hash_of(str_key(v, "id"))),
        "change" => Subject::Change(hash_of(str_key(v, "id"))),
        other => panic!("subject {other}"),
    }
}

impl ClaimsView for Bag {
    fn load(&self) -> View<Vec<ClaimFact>> {
        self.claims.clone()
    }
    fn writers(&self, _: &str, _: &str) -> View<Writers> {
        self.writers.clone()
    }
    fn family(&self, actor: &str) -> ActorFamily {
        self.actors.get(actor).map(|(family, _)| family.clone()).unwrap_or(ActorFamily::Missing)
    }
    fn role(&self, actor: &str) -> Option<String> {
        self.actors.get(actor).and_then(|(_, role)| role.clone())
    }
}

struct Up {
    targets: BTreeMap<(String, String), Target>,
}

impl Up {
    fn empty() -> Self {
        Self { targets: BTreeMap::new() }
    }
}

fn up_of(rows: &[J]) -> Up {
    let mut targets = BTreeMap::new();
    for row in rows {
        let key = (str_key(row, "table").to_owned(), str_key(row, "id").to_owned());
        let state = str_key(row, "state");
        let target = match state {
            "absent" => Target::Absent,
            "unreadable" => Target::Unreadable,
            hash => Target::Hash(hash_of(hash)),
        };
        targets.insert(key, target);
    }
    Up { targets }
}

impl UpstreamView for Up {
    fn content_hash(&self, table: &str, id: &str) -> Target {
        self.targets.get(&(table.to_owned(), id.to_owned())).copied().unwrap_or(Target::Absent)
    }
}

fn hash_of(text: &str) -> Hash {
    let bytes = hex_bytes(text).unwrap_or_else(|| panic!("hash {text}"));
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&bytes);
    Hash(raw)
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_digit(bytes[i])?;
        let lo = hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn u8_of(n: i64) -> u8 {
    u8::try_from(n).unwrap_or_else(|_| panic!("u8 {n}"))
}

fn usize_of(n: i64) -> usize {
    usize::try_from(n).unwrap_or_else(|_| panic!("usize {n}"))
}

enum J {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn is_null(&self) -> bool {
        matches!(self, J::Null)
    }
}

struct Parse<'a> {
    s: &'a str,
    i: usize,
}

fn parse_json(text: &str) -> J {
    let mut p = Parse { s: text, i: 0 };
    let value = p.val();
    p.skip();
    assert_eq!(p.i, p.s.len(), "trailing json");
    value
}

impl Parse<'_> {
    fn skip(&mut self) {
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.s[self.i..].chars().next()
    }

    fn bump(&mut self) -> char {
        let ch = self.peek().unwrap_or_else(|| panic!("eof at {}", self.i));
        self.i += ch.len_utf8();
        ch
    }

    fn val(&mut self) -> J {
        self.skip();
        match self.peek().unwrap_or_else(|| panic!("eof")) {
            'n' => self.lit("null", J::Null),
            't' => self.lit("true", J::Bool(true)),
            'f' => self.lit("false", J::Bool(false)),
            '"' => J::Str(self.string()),
            '[' => self.arr(),
            '{' => self.obj(),
            '-' | '0'..='9' => J::Int(self.number()),
            other => panic!("json {other} at {}", self.i),
        }
    }

    fn lit(&mut self, word: &str, value: J) -> J {
        assert!(self.s[self.i..].starts_with(word), "want {word} at {}", self.i);
        self.i += word.len();
        value
    }

    fn arr(&mut self) -> J {
        self.bump();
        let mut out = Vec::new();
        self.skip();
        if self.peek() == Some(']') {
            self.bump();
            return J::Arr(out);
        }
        loop {
            out.push(self.val());
            self.skip();
            match self.bump() {
                ',' => continue,
                ']' => break,
                other => panic!("array {other}"),
            }
        }
        J::Arr(out)
    }

    fn obj(&mut self) -> J {
        self.bump();
        let mut out = Vec::new();
        self.skip();
        if self.peek() == Some('}') {
            self.bump();
            return J::Obj(out);
        }
        loop {
            self.skip();
            let key = self.string();
            self.skip();
            assert_eq!(self.bump(), ':');
            out.push((key, self.val()));
            self.skip();
            match self.bump() {
                ',' => continue,
                '}' => break,
                other => panic!("object {other}"),
            }
        }
        J::Obj(out)
    }

    fn string(&mut self) -> String {
        assert_eq!(self.bump(), '"');
        let mut out = String::new();
        loop {
            match self.bump() {
                '"' => break,
                '\\' => {
                    let esc = self.bump();
                    match esc {
                        '"' | '\\' | '/' => out.push(esc),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let mut hex = 0u32;
                            for _ in 0..4 {
                                let digit = hex_digit(self.bump() as u8).unwrap_or_else(|| panic!("unicode"));
                                hex = (hex << 4) | u32::from(digit);
                            }
                            out.push(char::from_u32(hex).unwrap_or_else(|| panic!("unicode {hex}")));
                        }
                        other => panic!("escape {other}"),
                    }
                }
                ch => out.push(ch),
            }
        }
        out
    }

    fn number(&mut self) -> i64 {
        let start = self.i;
        if self.peek() == Some('-') {
            self.bump();
        }
        while matches!(self.peek(), Some('0'..='9')) {
            self.bump();
        }
        self.s[start..self.i].parse().unwrap_or_else(|_| panic!("number at {start}"))
    }
}

fn obj_get<'a>(v: &'a J, key: &str) -> Option<&'a J> {
    match v {
        J::Obj(pairs) => pairs.iter().rev().find(|(name, _)| name == key).map(|(_, value)| value),
        other => panic!("object key {key} on {other:?}"),
    }
}

fn obj_key<'a>(v: &'a J, key: &str) -> &'a J {
    obj_get(v, key).unwrap_or_else(|| panic!("missing {key}"))
}

fn as_arr(v: &J) -> &[J] {
    match v {
        J::Arr(items) => items,
        other => panic!("array {other:?}"),
    }
}

fn arr_key<'a>(v: &'a J, key: &str) -> &'a [J] {
    as_arr(obj_key(v, key))
}

fn as_str(v: &J) -> &str {
    match v {
        J::Str(text) => text,
        other => panic!("string {other:?}"),
    }
}

fn str_key<'a>(v: &'a J, key: &str) -> &'a str {
    as_str(obj_key(v, key))
}

fn opt_str<'a>(v: &'a J, key: &str) -> Option<&'a str> {
    match obj_get(v, key) {
        None | Some(J::Null) => None,
        Some(J::Str(text)) => Some(text),
        Some(other) => panic!("string {key} {other:?}"),
    }
}

fn i64_key(v: &J, key: &str) -> i64 {
    match obj_key(v, key) {
        J::Int(n) => *n,
        other => panic!("int {key} {other:?}"),
    }
}

fn bool_key(v: &J, key: &str) -> bool {
    match obj_key(v, key) {
        J::Bool(bit) => *bit,
        other => panic!("bool {key} {other:?}"),
    }
}

impl std::fmt::Debug for J {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            J::Null => f.write_str("null"),
            J::Bool(bit) => write!(f, "{bit}"),
            J::Int(n) => write!(f, "{n}"),
            J::Str(text) => write!(f, "{text:?}"),
            J::Arr(_) => f.write_str("[..]"),
            J::Obj(_) => f.write_str("{..}"),
        }
    }
}
