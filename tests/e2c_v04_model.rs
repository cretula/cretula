// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! the independent revert model against the interleaving cases
//! in `testdata/incidents/v04_*.scn`, and against itself on random
//! histories (field rule = skip-S replay; revert of a revert restores).
//!
//! Only the operations and the field-level expectations of the scripts are
//! read: `history` writes, deletes, and inserts; applied `propose` patches;
//! applied `revert_session` steps with their `fields`, `conflict`,
//! `attribution`, `commit_seq`, `old_rule_value`, and `replay_control`.
//! Steps that do not land (`applied: false`), `semantic: mismatch`, and
//! `restore_at` are skipped.

mod v04_model;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use v04_model::{Change, Model, Op, P, PRESENT, State};

fn incidents() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/incidents")
}

// ---------------------------------------------------------------- script reading

#[derive(Debug, Default, Clone)]
struct Step {
    kv: BTreeMap<String, String>,
    vtp: Vec<String>,
    /// `(top-level key, nested key or "", value)`.
    expect: Vec<(String, String, String)>,
}

#[derive(Debug, Default, Clone)]
struct Case {
    name: String,
    history: Vec<Op>,
    steps: Vec<Step>,
}

#[derive(Debug, Default)]
struct Script {
    start: State,
    prelude: Case,
    cases: Vec<Case>,
}

/// Reads an `@ path` / `= value` block up to `end`.
fn read_block(lines: &[&str], i: &mut usize) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut path = String::new();
    while *i < lines.len() {
        let l = lines[*i];
        *i += 1;
        if l == "end" {
            break;
        }
        if let Some(p) = l.strip_prefix("@ ") {
            path = p.to_owned();
        } else if let Some(v) = l.strip_prefix("= ") {
            out.insert(path.clone(), v.to_owned());
        }
    }
    out
}

fn kv_line(l: &str) -> Option<(&str, &str)> {
    let (k, v) = l.split_once(": ").or_else(|| l.strip_suffix(':').map(|k| (k, "")))?;
    Some((k.trim(), v.trim()))
}

fn parse(text: &str) -> Script {
    let lines: Vec<&str> = text.lines().collect();
    let mut s = Script::default();
    let mut cur = Case::default();
    let mut in_case = false;
    let mut step: Option<Step> = None;
    let mut sub = ""; // "", "expect", "confirmation"
    let mut top = String::new();
    let mut i = 0;
    let finish_step = |cur: &mut Case, step: &mut Option<Step>| {
        if let Some(st) = step.take() {
            cur.steps.push(st);
        }
    };
    while i < lines.len() {
        let l = lines[i];
        i += 1;
        if l.starts_with('#') || l.trim().is_empty() {
            continue;
        }
        if l.starts_with("cretula-text") {
            while i < lines.len() && lines[i] != "---" {
                if let Some(id) = lines[i].strip_prefix("record ") {
                    i += 1;
                    let fields = read_block(&lines, &mut i);
                    s.start.insert(id.to_owned(), fields);
                } else {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if let Some(name) = l.strip_prefix("case ") {
            finish_step(&mut cur, &mut step);
            if in_case {
                s.cases.push(std::mem::take(&mut cur));
            } else {
                s.prelude = std::mem::take(&mut cur);
            }
            in_case = true;
            cur.name = name.to_owned();
            continue;
        }
        if let Some(rest) = l.strip_prefix("write session=") {
            let mut parts = rest.splitn(4, ' ');
            let (session, id, path, value) = (parts.next(), parts.next(), parts.next(), parts.next());
            cur.history.push(Op {
                session: session.expect("session").to_owned(),
                record: id.expect("id").to_owned(),
                change: Change::Set(path.expect("path").to_owned(), value.expect("value").to_owned()),
            });
            continue;
        }
        if let Some(rest) = l.strip_prefix("delete session=") {
            let (session, id) = rest.split_once(' ').expect("delete line");
            cur.history.push(Op {
                session: session.to_owned(),
                record: id.to_owned(),
                change: Change::Delete,
            });
            continue;
        }
        if let Some(rest) = l.strip_prefix("insert session=") {
            let (session, id) = rest.split_once(' ').expect("insert line");
            let fields = read_block(&lines, &mut i);
            cur.history.push(Op {
                session: session.to_owned(),
                record: id.to_owned(),
                change: Change::Insert(fields),
            });
            continue;
        }
        if l.starts_with("step ") {
            finish_step(&mut cur, &mut step);
            step = Some(Step::default());
            sub = "";
            continue;
        }
        let Some(st) = step.as_mut() else { continue };
        if l == "vtp:" {
            while i < lines.len() && lines[i] != "---" {
                st.vtp.push(lines[i].to_owned());
                i += 1;
            }
            i += 1;
            continue;
        }
        if let Some(inner) = l.strip_prefix("    ") {
            if sub == "expect"
                && let Some((k, v)) = kv_line(inner)
            {
                st.expect.push((top.clone(), k.trim_matches('"').to_owned(), v.to_owned()));
            }
            continue;
        }
        if let Some(inner) = l.strip_prefix("  ") {
            if sub == "expect"
                && let Some((k, v)) = kv_line(inner)
            {
                top = k.to_owned();
                st.expect.push((top.clone(), String::new(), v.to_owned()));
            }
            continue;
        }
        if let Some((k, v)) = kv_line(l) {
            sub = match k {
                "expect" => "expect",
                "confirmation" => "confirmation",
                _ => "",
            };
            st.kv.insert(k.to_owned(), v.to_owned());
        }
    }
    finish_step(&mut cur, &mut step);
    if in_case {
        s.cases.push(cur);
    } else {
        s.prelude = cur;
    }
    s
}

// ---------------------------------------------------------------- running scripts

fn split_path(key: &str) -> (String, P) {
    match key.split_once('.') {
        Some((id, "exists")) => (id.to_owned(), P::Exists),
        Some((id, p)) => (id.to_owned(), P::Field(p.to_owned())),
        None => (key.to_owned(), P::Exists),
    }
}

fn unquote(v: &str) -> &str {
    v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v)
}

fn patches(lines: &[String], session: &str) -> Vec<Op> {
    let mut out = Vec::new();
    let mut i = 0;
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    while i < refs.len() {
        let l = refs[i];
        i += 1;
        if let Some(id) = l.strip_prefix("patch ") {
            for (p, v) in read_block(&refs, &mut i) {
                out.push(Op {
                    session: session.to_owned(),
                    record: id.to_owned(),
                    change: Change::Set(p, v),
                });
            }
        }
    }
    out
}

struct Checked {
    reverts: usize,
    fields: usize,
}

fn run_case(file: &str, start: &State, case: &Case, history: &[Op], log: &mut Vec<String>) -> Checked {
    let mut m = Model::new(start.clone());
    let mut seq_session: BTreeMap<usize, String> = BTreeMap::new();
    for op in history {
        let seq = m.commit(std::slice::from_ref(op));
        seq_session.insert(seq, op.session.clone());
    }
    // revert session -> the session it reverted
    let mut reverted: BTreeMap<String, String> = BTreeMap::new();
    let mut checked = Checked { reverts: 0, fields: 0 };
    let ctx = |step: usize| format!("{file} case {:?} step {step}", case.name);
    for (n, st) in case.steps.iter().enumerate() {
        let applied = st.expect.iter().any(|(k, s, v)| k == "applied" && s.is_empty() && v == "true");
        let action = st.kv.get("action").map(String::as_str).unwrap_or("");
        let session = st.kv.get("session").cloned().unwrap_or_default();
        if !applied {
            continue;
        }
        match action {
            "propose" => {
                let seq = m.commit(&patches(&st.vtp, &session));
                seq_session.insert(seq, session.clone());
            }
            "revert_session" if st.kv.get("semantic").map(String::as_str) != Some("mismatch") => {
                let target = st.kv.get("target").expect("target").clone();
                let unrevert = reverted.get(&target).cloned();
                let before = m.clone();
                let out = m.revert(&target);
                for (k, sub, v) in &st.expect {
                    match (k.as_str(), sub.as_str()) {
                        ("commit_seq", s) if !s.is_empty() => {
                            let seq: usize = s.parse().expect("seq");
                            assert_eq!(seq_session.get(&seq), Some(v), "{}: commit {seq}", ctx(n + 1));
                        }
                        ("attribution", key) if !key.is_empty() => {
                            let (rec, path) = split_path(key);
                            let w = before.last_non_s(&rec, &path, &target).unwrap_or_else(|| panic!("{}: no other write of {key}", ctx(n + 1)));
                            let mut want = BTreeMap::new();
                            for t in v.split(' ') {
                                let (a, b) = t.split_once('=').expect("attribution token");
                                want.insert(a, b);
                            }
                            assert_eq!(Some(&w.session.as_str()), want.get("last_non_s"), "{}: {key}", ctx(n + 1));
                            assert_eq!(Some(&w.seq.to_string().as_str()), want.get("seq"), "{}: {key}", ctx(n + 1));
                            let after = match (&path, &w.after) {
                                (P::Exists, Some(_)) => PRESENT.to_owned(),
                                (P::Exists, None) => "absent".to_owned(),
                                (_, Some(x)) => unquote(x).to_owned(),
                                (_, None) => "absent".to_owned(),
                            };
                            assert_eq!(Some(&after.as_str()), want.get("value_after"), "{}: {key}", ctx(n + 1));
                        }
                        ("old_rule_value", key) if !key.is_empty() => {
                            let (rec, path) = split_path(key);
                            let P::Field(p) = &path else { panic!("old rule on existence") };
                            let current = before.state().get(&rec).and_then(|r| r.get(p));
                            assert_eq!(current, Some(v), "{}: old rule value is the current value", ctx(n + 1));
                            let new = out.state.get(&rec).and_then(|r| r.get(p));
                            assert_ne!(new, Some(v), "{}: revert must not keep the current value", ctx(n + 1));
                        }
                        ("replay_control", "") if v == "skip-S" && unrevert.is_none() => {
                            assert_eq!(before.replay_without(&target), out.state, "{}: skip-S replay", ctx(n + 1));
                        }
                        _ => {}
                    }
                }
                let conflicts: Vec<&String> =
                    st.expect.iter().filter(|(k, s, _)| k == "conflict" && s.is_empty()).map(|(_, _, v)| v).collect();
                if !conflicts.is_empty() {
                    let want: BTreeSet<(String, P)> =
                        conflicts.iter().filter(|v| v.as_str() != "none").map(|v| split_path(v)).collect();
                    assert_eq!(out.conflicts, want, "{}: conflicts", ctx(n + 1));
                }
                // Lands as a new commit by `session`; a revert of a revert
                // gives the restored writes back to their earlier owner
                // through the attribution.
                let owners = match &unrevert {
                    Some(_) => m.unrevert_owner(&target, &session, &out.state),
                    None => BTreeMap::new(),
                };
                let owner = |r: &str, p: &P| owners.get(&(r.to_owned(), p.clone())).cloned().unwrap_or_else(|| session.clone());
                let seq = m.commit_state(&out.state, &owner);
                seq_session.insert(seq, session.clone());
                for (k, sub, v) in &st.expect {
                    if k == "write_session" && !sub.is_empty() {
                        let (rec, path) = split_path(sub);
                        let w = m.writes().iter().find(|w| w.seq == seq && w.record == rec && w.path == path);
                        assert_eq!(w.map(|w| w.session.as_str()), Some(v.as_str()), "{}: write session of {sub}", ctx(n + 1));
                    }
                }
                reverted.insert(session.clone(), target.clone());
                checked.reverts += 1;
                log.push(format!("{}: revert {target} by {session} -> seq {seq}", ctx(n + 1)));
            }
            _ => continue,
        }
        for (k, sub, v) in &st.expect {
            if k != "fields" || sub.is_empty() || sub.starts_with('_') {
                continue;
            }
            let (rec, path) = split_path(sub);
            let got = match &path {
                P::Exists => Some(if m.state().contains_key(&rec) { PRESENT } else { "absent" }.to_owned()),
                P::Field(p) => m.state().get(&rec).and_then(|r| r.get(p)).cloned(),
            };
            assert_eq!(got.as_deref(), Some(v.as_str()), "{}: field {sub}", ctx(n + 1));
            checked.fields += 1;
        }
    }
    checked
}

#[test]
fn v04_scripts() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(incidents())
        .expect("incidents")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("v04_") && n.ends_with(".scn")))
        .collect();
    files.sort();
    assert!(files.len() >= 10, "reference scripts present");
    let mut log = Vec::new();
    let (mut reverts, mut fields) = (0, 0);
    for f in &files {
        let name = f.file_name().and_then(|n| n.to_str()).expect("name").to_owned();
        let text = std::fs::read_to_string(f).expect("read");
        let s = parse(&text);
        let mut runs: Vec<(&Case, &[Op])> = Vec::new();
        if !s.prelude.steps.is_empty() {
            runs.push((&s.prelude, &s.prelude.history));
        }
        for c in &s.cases {
            let h: &[Op] = if c.history.is_empty() { &s.prelude.history } else { &c.history };
            runs.push((c, h));
        }
        for (c, h) in runs {
            let got = run_case(&name, &s.start, c, h, &mut log);
            reverts += got.reverts;
            fields += got.fields;
        }
    }
    eprintln!("{}", log.join("\n"));
    eprintln!("reference scripts: {} files, {reverts} reverts, {fields} field expectations", files.len());
    assert!(reverts >= 14, "expected at least 14 landed reverts, got {reverts}");
}

/// S: 0→1, T: 1→2, S: 2→3 gives 2, not the current 3, and not 0.
#[test]
fn s_t_s_keeps_the_other_sessions_value() {
    let mut start = State::new();
    start.insert("r".into(), [("f".to_owned(), "0".to_owned())].into());
    let mut m = Model::new(start);
    for (s, v) in [("S", "1"), ("T", "2"), ("S", "3")] {
        m.commit(&[set(s, "r", "f", v)]);
    }
    let out = m.revert("S");
    assert_eq!(out.state["r"]["f"], "2");
    assert_eq!(out.conflicts, [("r".to_owned(), P::Field("f".into()))].into());
    assert_eq!(m.replay_without("S"), out.state);
}

// ---------------------------------------------------------------- random histories

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn set(s: &str, r: &str, p: &str, v: &str) -> Op {
    Op {
        session: s.into(),
        record: r.into(),
        change: Change::Set(p.into(), v.into()),
    }
}

const SESSIONS: [&str; 3] = ["S", "T", "U"];

fn random_history(rng: &mut Rng, existence: bool) -> Model {
    let mut start = State::new();
    for r in 0..3 {
        let fields = (0..3).map(|p| (format!("p{p}"), format!("{}", rng.below(3)))).collect();
        start.insert(format!("r{r}"), fields);
    }
    let mut m = Model::new(start);
    for _ in 0..rng.below(10) + 1 {
        let n_ops = rng.below(3) + 1;
        let main = SESSIONS[rng.below(3) as usize];
        let mut ops = Vec::new();
        for _ in 0..n_ops {
            // Mostly the commit's own session; sometimes another one, as an
            // attribution object does.
            let s = if rng.below(4) == 0 { SESSIONS[rng.below(3) as usize] } else { main };
            let r = format!("r{}", rng.below(4));
            let present = m.state().contains_key(&r);
            let change = match (existence, present, rng.below(6)) {
                (true, true, 0) => Change::Delete,
                (true, false, _) => Change::Insert((0..2).map(|p| (format!("p{p}"), format!("{}", rng.below(3)))).collect()),
                (false, false, _) => continue,
                (_, true, 1) => Change::Unset(format!("p{}", rng.below(3))),
                _ => Change::Set(format!("p{}", rng.below(3)), format!("{}", rng.below(3))),
            };
            ops.push(Op {
                session: s.into(),
                record: r,
                change,
            });
        }
        m.commit(&ops);
    }
    m
}

/// The record rule equals skip-S replay on 10,000 histories without
/// existence changes and 10,000 with them (inserts, deletes, re-creation,
/// mixed sessions in one commit). Path conflicts always have a later
/// write by another session.
#[test]
fn field_rule_equals_skip_replay() {
    let mut rng = Rng(11);
    for existence in [false, true] {
        for i in 0..10_000 {
            let m = random_history(&mut rng, existence);
            for s in SESSIONS {
                let out = m.revert(s);
                assert_eq!(out.state, m.replay_without(s), "existence {existence}, history {i}, revert {s}: {:#?}", m.writes());
                for (r, p) in &out.conflicts {
                    if *p == P::Exists {
                        continue;
                    }
                    let first = m.writes().iter().filter(|w| &w.record == r && &w.path == p && w.session == s).map(|w| w.seq).min();
                    let other = m.last_non_s(r, p, s).map(|w| w.seq);
                    assert!(other > first, "history {i}: conflict without a later other write");
                }
            }
            let pair = [SESSIONS[0], SESSIONS[1]];
            assert_eq!(m.revert_set(&pair).state, m.replay_without_set(&pair), "history {i}: two sessions at once");
        }
    }
}

/// reverting the revert, with restored writes given back to
/// their owners, restores the data and every path's owner; reverting S
/// again then gives the same data as the first time. Records S never
/// wrote are untouched by the revert.
#[test]
fn revert_of_revert_restores() {
    let mut rng = Rng(12);
    for i in 0..10_000 {
        let existence = i % 2 == 0;
        let mut m = random_history(&mut rng, existence);
        let s = SESSIONS[rng.below(3) as usize];
        let before = m.state().clone();
        let owners_before = owners(&m);
        let out = m.revert(s);
        let touched: BTreeSet<String> = m.writes().iter().filter(|w| w.session == s).map(|w| w.record.clone()).collect();
        for (r, v) in &before {
            if !touched.contains(r) {
                assert_eq!(out.state.get(r), Some(v), "history {i}: untouched record changed");
            }
        }
        m.commit_state(&out.state, &|_, _| "R".to_owned());
        let back = m.revert("R");
        let given = m.unrevert_owner("R", "Rb", &back.state);
        m.commit_state(&back.state, &|r, p| given.get(&(r.to_owned(), p.clone())).cloned().unwrap_or_else(|| "Rb".to_owned()));
        assert_eq!(m.state(), &before, "history {i}: revert of the revert");
        assert_eq!(owners(&m), owners_before, "history {i}: owners after the revert of the revert");
        assert_eq!(m.revert(s).state, out.state, "history {i}: reverting S again");
    }
}

/// Session owning the current value of every path that has a value.
fn owners(m: &Model) -> BTreeMap<(String, P), String> {
    let mut out = BTreeMap::new();
    for w in m.writes() {
        if w.after.is_some() {
            out.insert((w.record.clone(), w.path.clone()), w.session.clone());
        } else {
            out.remove(&(w.record.clone(), w.path.clone()));
        }
    }
    out
}

/// A plain revert's writes belong to the session running it, so reverting
/// S and then T alone stops at the value before T's revert; reverting both
/// at once (`revert_sessions([S, T])`) goes back to the start.
#[test]
fn sequential_reverts_stop_at_the_value_before_the_second() {
    let mut start = State::new();
    start.insert("r".into(), [("f".to_owned(), "0".to_owned())].into());
    let mut m = Model::new(start);
    for (s, v) in [("S", "1"), ("T", "2"), ("S", "3")] {
        m.commit(&[set(s, "r", "f", v)]);
    }
    let both = m.revert_set(&["S", "T"]);
    assert_eq!(both.state["r"]["f"], "0");
    assert_eq!(m.replay_without_set(&["S", "T"]), both.state);
    let out = m.revert("S");
    assert_eq!(out.state["r"]["f"], "2");
    m.commit_state(&out.state, &|_, _| "R1".to_owned());
    let then_t = m.revert("T");
    assert_eq!(then_t.state["r"]["f"], "2", "R1's write of 2 counts as a write not by T");
    assert_eq!(then_t.conflicts, [("r".to_owned(), P::Field("f".into()))].into());
}
