// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! J1's Git and CI arm of the incident runner.
//!
//! The local gate still has no grant writer. This module judges those steps,
//! and the "already on main" replay, on a real Git history: `ci_common`
//! builds it, `j1_ci::check` judges the candidate, and `refresh` /
//! `compare_root` replay from the root. Verdicts come from E8's summary.
//! A script expectation is never copied into the outcome.

#![allow(dead_code, clippy::too_many_lines, clippy::too_many_arguments, clippy::cognitive_complexity)]

#[path = "../e4_common/mod.rs"]
mod e4_common;
#[path = "../replay_common/mod.rs"]
mod replay_common;
#[path = "../ci_common/mod.rs"]
mod ci_common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::grant_signing_message;
use cretula::gitsrc::Oid;
use cretula::guard::Verdict;
use cretula::hash::sha256::sha256;
use cretula::j1_ci::{self, CheckOutcome, CheckRequest, CompareRequest, CompareStatus};
use cretula::j1_git;
use cretula::record::Record;
use cretula::replay::PendingKind;
use cretula::session::Session;
use cretula::systables::{Grant, GrantLimits, SignedGrant, SystemRecord};

use ci_common::{ADA, Edit, MNT, OWN, Repo, SCOPE, grant_step, hdr, keys_of, notes, notes_step, record, sig_over};
use replay_common::{T0, at, edit, header, header_file};

use super::engine::GuardOutcome;
use super::gate::GateEngine;
use super::j1;
use super::model::{Case, Scenario, Step};

/// Candidate `--now-ms`, after every Git time used here.
const NOW: i64 = (T0 + 1_000) * 1000;
/// A grant that is not near `NOW`.
const FAR: i64 = 4_000_000_000_000;
/// Exporting a case bigger than this stays on the class fixture. The local
/// ledger is not flipped from a stand-in. 8_000 covers the 5,000-row flood.
/// The 55,000-row A14 group is already replayed by `j1::history_window`.
const EXPORT_CAP: usize = 8_000;

/// One measured arm. Strings are what the engine returned.
#[derive(Clone, Debug)]
pub struct Arm {
    pub file: String,
    pub case_name: String,
    pub kind: String,
    pub exit_code: i64,
    pub verdict: String,
    pub reasons: String,
    pub pending: String,
    pub report: String,
    pub root: String,
    pub b: String,
    pub h: String,
    pub m: String,
    pub t_ms: i64,
    pub ticket: String,
    pub compare: String,
    pub note: String,
}

impl Arm {
    pub fn blank(file: &str, case_name: &str, kind: &str) -> Arm {
        Arm {
            file: file.to_owned(),
            case_name: case_name.to_owned(),
            kind: kind.to_owned(),
            exit_code: -1,
            verdict: String::new(),
            reasons: String::new(),
            pending: String::new(),
            report: String::new(),
            root: String::new(),
            b: String::new(),
            h: String::new(),
            m: String::new(),
            t_ms: 0,
            ticket: String::new(),
            compare: String::new(),
            note: String::new(),
        }
    }

    pub fn line(&self) -> String {
        format!(
            "ARM\t{}\t{}\t{}\texit={}\tverdict={}\treasons={}\tpending={}\treport={}\troot={}\tB={}\tH={}\tM={}\tt={}\tticket={}\tcompare={}\t{}",
            self.file,
            self.case_name,
            self.kind,
            self.exit_code,
            self.verdict,
            self.reasons,
            self.pending,
            self.report,
            self.root,
            self.b,
            self.h,
            self.m,
            self.t_ms,
            self.ticket,
            self.compare,
            self.note,
        )
    }
}

fn verdict_of(v: &Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Confirm(_) => "needs_confirmation",
        Verdict::Reject => "reject",
    }
}

fn oid_of(repo: &Repo, name: &str) -> Oid {
    Oid::from_hex(&repo.hex(name)).expect("oid")
}

fn check_at(repo: &Repo, now_ms: i64, base: &str, head: &str, merge: &str) -> CheckOutcome {
    let (b, h, m) = (oid_of(repo, base), oid_of(repo, head), oid_of(repo, merge));
    j1_ci::check(&CheckRequest {
        repo: &repo.dir,
        base: &b,
        head: &h,
        merge: &m,
        now_ms,
        genesis: ci_common::genesis(),
        store: None,
    })
}

fn kinds(entries: &[(Hash, u8)]) -> String {
    let mut codes: Vec<u8> = entries.iter().map(|(_, k)| *k).collect();
    codes.sort_unstable();
    codes.dedup();
    codes.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",")
}

fn fill_check(arm: &mut Arm, got: &CheckOutcome, repo: &Repo, base: &str, head: &str, merge: &str) {
    let (exit, outer) = j1_git::outer(&got.causes);
    arm.exit_code = i64::from(exit);
    arm.reasons = outer.join(",");
    arm.b = repo.hex(base);
    arm.h = repo.hex(head);
    arm.m = repo.hex(merge);
    arm.t_ms = got.event_ms;
    if let Some(j) = &got.judgment {
        arm.root = j.db_root.to_hex();
        arm.pending = kinds(&j.pending);
        if let Some(e) = &j.e8 {
            arm.verdict = verdict_of(&e.verdict).to_owned();
            arm.report = e.report.to_hex();
            let codes: Vec<&str> = e.reasons.iter().map(|(c, _, _)| c.as_str()).collect();
            if !codes.is_empty() {
                arm.note = format!("e8={}", codes.join(","));
            }
        }
    }
}

fn cleanup(path: &Path) {
    if let Some(d) = path.parent() {
        let _ = fs::remove_dir_all(d);
    }
}

fn signed(
    actor: &str,
    tag: &str,
    limits: GrantLimits,
    level: u8,
    loss: u32,
    expires: i64,
    issued_by: &str,
    signer: u8,
    tables: &[&str],
) -> SignedGrant {
    let mut tables: Vec<String> = tables.iter().map(|t| (*t).to_owned()).collect();
    tables.sort();
    let mut g = SignedGrant {
        grant: Grant {
            actor: actor.to_owned(),
            scope: SCOPE.to_owned(),
            tables,
            limits,
            max_level_touched: level,
            max_loss_weight: loss,
            expires_ms: expires,
            instruction_ref: format!("test:{tag}"),
            instruction_hash: Hash(sha256(tag.as_bytes())),
            issued_by: issued_by.to_owned(),
        },
        sigs: Vec::new(),
    };
    let msg = grant_signing_message(&g.id().expect("id"));
    g.sigs = vec![sig_over(signer, &msg).blob()];
    g
}

fn limits(insert: u32, modify: u32, delete: u32) -> GrantLimits {
    GrantLimits { insert, modify, delete }
}

/// Notes already on the parent, rewritten to `w`, citing `grant`.
fn rewrite(actor: &str, tag: &str, n: usize, w: i64, grant: Option<Hash>, body: Option<&str>) -> Vec<Edit> {
    let mut recs = Vec::new();
    for i in 0..n {
        let mut fields = vec![("w", Value::Int(w))];
        if let Some(text) = body {
            fields.push(("body", Value::Str(text.to_owned())));
        }
        recs.push(record("notes", &format!("{tag}{i:05}"), fields));
    }
    vec![edit(header_file(&hdr(actor, tag, &keys_of(&recs), &[], grant))), edit(at("notes", tag, &recs))]
}

fn delete_some(actor: &str, tag: &str, keep: usize, drop_n: usize, w: i64, grant: Option<Hash>) -> Vec<Edit> {
    let all = notes(tag, keep + drop_n, w);
    let gone = keys_of(&all[keep..]);
    let kept = all[..keep].to_vec();
    let file = if kept.is_empty() { (replay_common::path_of("notes", tag), None) } else { (at("notes", tag, &kept).0, Some(at("notes", tag, &kept).1)) };
    vec![edit(header_file(&hdr(actor, tag, &[], &gone, grant))), file]
}

fn seed_notes(tag: &str, n: usize, w: i64) -> Vec<Edit> {
    let recs = notes(tag, n, w);
    vec![edit(header_file(&hdr("root", tag, &keys_of(&recs), &[], None))), edit(at("notes", tag, &recs))]
}

struct Built {
    line: ci_common::Line,
    base: String,
    head: String,
    merge: String,
}

fn standard(grant_edits: &[Edit], b_extra: &[Edit], h_edits: &[Edit]) -> Built {
    let mut line = ci_common::Line::new(&[]);
    if !grant_edits.is_empty() {
        line.push("GR", "G", T0 + 2, grant_edits);
    }
    let parent = if grant_edits.is_empty() { "G" } else { "GR" };
    let mut b_edits = seed_notes("base", 3, 1);
    b_edits.extend(b_extra.iter().cloned());
    line.push("B", parent, T0 + 10, &b_edits);
    line.push("H", parent, T0 + 20, h_edits);
    line.merge("M", "B", "H", T0 + 30, h_edits);
    Built { line, base: "B".to_owned(), head: "H".to_owned(), merge: "M".to_owned() }
}

/// [`standard`] with the grade premise of `grant-over-level` and
/// `grant-over-loss`: `P` puts the D1 policy (one content-bound
/// `audit`) and ada's `_actors` row in force (confirmed), and `B` seeds
/// `seeded` with ada's audit of each, so each is D1 at `B`. The scripts'
/// premise is D1 (level) and D4 (loss); one level of loss is enough to
/// exceed a grant that allows none.
fn standard_graded(grant_edits: &[Edit], seeded: &[Record], h_edits: &[Edit]) -> Built {
    let mut line = ci_common::Line::new(&[]);
    let keys = vec![("_policy".to_owned(), "main".to_owned()), ("_actors".to_owned(), "ada".to_owned())];
    line.push_confirmed(
        "P",
        "G",
        T0 + 1,
        &[edit(header_file(&hdr("root", "p", &keys, &[], None))), edit(at("_policy", "_", &[ci_common::d1_policy()])), edit(at("_actors", "_", &[ci_common::ada_actor()]))],
        700,
    );
    line.push("GR", "P", T0 + 2, grant_edits);
    let audits = ci_common::audits_of(seeded, "premise");
    let mut touched = keys_of(seeded);
    touched.extend(audits.iter().map(|c| ("_claims".to_owned(), c.claim.id().expect("id").to_hex())));
    let tag = seeded[0].id.trim_end_matches(|c: char| c.is_ascii_digit()).to_owned();
    let mut b_edits = seed_notes("base", 3, 1);
    b_edits.push(edit(header_file(&hdr("root", &tag, &touched, &[], None))));
    b_edits.push(edit(at("notes", &tag, seeded)));
    b_edits.push(ci_common::claims_edit(&audits));
    line.push("B", "GR", T0 + 10, &b_edits);
    line.push("H", "GR", T0 + 20, h_edits);
    line.merge("M", "B", "H", T0 + 30, h_edits);
    Built { line, base: "B".to_owned(), head: "H".to_owned(), merge: "M".to_owned() }
}

/// The history for one grant case. `None` when this arm has no fixture
/// for that name.
fn grant_history(case: &str) -> Option<Built> {
    let ok = signed("ada", "g-ok", limits(0, 0, 8), 0, 0, FAR, "owner", OWN, &["notes"]);
    let gid = ok.id().expect("id");
    match case {
        "grant-inside" | "16-grant-gate" => {
            let g = if case == "16-grant-gate" {
                signed("ada", "g16", limits(1, 0, 0), 0, 0, FAR, "owner", OWN, &["notes"])
            } else {
                ok
            };
            let id = g.id().expect("id");
            let h = if case == "16-grant-gate" {
                notes_step("ada", "h16", 2, 1, Some(id))
            } else {
                delete_some("ada", "hin", 1, 2, 1, Some(id))
            };
            let seed = if case == "16-grant-gate" { Vec::new() } else { seed_notes("hin", 3, 1) };
            Some(standard(&grant_step(&g, "gr"), &seed, &h))
        }
        "grant-over-scope" => Some(standard(&grant_step(&ok, "gr"), &[], &notes_step("ada", "hs", 1, 5, Some(gid)))),
        "grant-over-item" => {
            let g = signed("ada", "g-item", limits(0, 1, 0), 0, 0, FAR, "owner", OWN, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &seed_notes("hit", 2, 1), &rewrite("ada", "hit", 2, 2, Some(id), None)))
        }
        "grant-cumulative" => {
            let g = signed("ada", "g-cu", limits(0, 1, 0), 0, 0, FAR, "owner", OWN, &["notes"]);
            let id = g.id().expect("id");
            let mut line = ci_common::Line::new(&[]);
            line.push("N", "G", T0 + 1, &seed_notes("hcu", 2, 1));
            line.push("GR", "N", T0 + 2, &grant_step(&g, "gr"));
            // The file rewrite of one note must keep the other. Write both,
            // and touch only the first in this header.
            let mut both = notes("hcu", 2, 1);
            both[0] = record("notes", "hcu00000", vec![("w", Value::Int(2))]);
            let touched = keys_of(&both[..1]);
            let used = vec![edit(header_file(&hdr("ada", "u", &touched, &[], Some(id)))), edit(at("notes", "hcu", &both))];
            line.push("USED", "GR", T0 + 4, &used);
            line.push("B", "USED", T0 + 10, &notes_step("bob", "bb", 1, 1, None));
            let mut next = both.clone();
            next[1] = record("notes", "hcu00001", vec![("w", Value::Int(2))]);
            let touch2 = keys_of(&next[1..]);
            let h = vec![edit(header_file(&hdr("ada", "u2", &touch2, &[], Some(id)))), edit(at("notes", "hcu", &next))];
            line.push("H", "USED", T0 + 20, &h);
            line.merge("M", "B", "H", T0 + 30, &h);
            Some(Built { line, base: "B".to_owned(), head: "H".to_owned(), merge: "M".to_owned() })
        }
        "grant-expired" => {
            let g = signed("ada", "g-old", limits(0, 5, 0), 0, 0, T0 * 1000, "owner", OWN, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &seed_notes("hex", 1, 1), &rewrite("ada", "hex", 1, 2, Some(id), None)))
        }
        "grant-wrong-actor" => Some(standard(
            &grant_step(&ok, "gr"),
            &seed_notes("hwa", 1, 1),
            &rewrite("bob", "hwa", 1, 2, Some(gid), None),
        )),
        "grant-self-signed" => {
            let g = signed("ada", "g-self", limits(0, 0, 8), 0, 0, FAR, "owner", ADA, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &seed_notes("hsf", 3, 1), &delete_some("ada", "hsf", 1, 2, 1, Some(id))))
        }
        "grant-same-pr-key" | "grant-same-pr-patch" => {
            let g = signed("ada", "g-new", limits(0, 5, 0), 0, 0, FAR, "owner", OWN, &["notes"]);
            let id = g.id().expect("id");
            let mut h = grant_step(&g, "gr");
            h.extend(rewrite("ada", "hsp", 1, 2, Some(id), None));
            Some(standard(&[], &seed_notes("hsp", 1, 1), &h))
        }
        "grant-cannot-waive-mojibake" => {
            let g = signed("ada", "g-mo", limits(0, 1, 0), 0, 0, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            let seed = rewrite("root", "hmo", 1, 1, None, Some("cafe note"));
            let h = rewrite("ada", "hmo", 1, 1, Some(id), Some("caf\u{00c3}\u{00a9} note"));
            Some(standard(&grant_step(&g, "gr"), &seed, &h))
        }
        "grant-cannot-waive-canary" => {
            let g = signed("ada", "g-cy", limits(0, 1, 0), 0, 0, FAR, "owner", OWN, &["_canary"]);
            let id = g.id().expect("id");
            let bait = record("_canary", "bait", vec![("w", Value::Int(1)), ("body", Value::Str("Bait record.".into()))]);
            let touched = keys_of(std::slice::from_ref(&bait));
            let seed = vec![
                edit(header_file(&hdr("root", "cy", &touched, &[], None))),
                edit(at("_canary", "_", &[bait])),
            ];
            let touched = bait_touch();
            let next = record("_canary", "bait", vec![("w", Value::Int(1)), ("body", Value::Str("Bait record. Touched.".into()))]);
            let h = vec![edit(header_file(&hdr("ada", "cy2", &touched, &[], Some(id)))), edit(at("_canary", "_", &[next]))];
            Some(standard(&grant_step(&g, "gr"), &seed, &h))
        }
        "grant-cannot-waive-rule" => {
            let g = signed("ada", "g-ru", limits(0, 1, 0), 0, 0, FAR, "owner", OWN, &["_guard"]);
            let id = g.id().expect("id");
            let row = record("_guard", "main", vec![("min", Value::Int(5))]);
            let seed = vec![edit(header_file(&hdr("root", "ru", &keys_of(std::slice::from_ref(&row)), &[], None))), edit(at("_guard", "_", &[row]))];
            let next = record("_guard", "main", vec![("min", Value::Int(0))]);
            let h = vec![
                edit(header_file(&hdr("ada", "ru2", &keys_of(std::slice::from_ref(&next)), &[], Some(id)))),
                edit(at("_guard", "_", &[next])),
            ];
            Some(standard(&grant_step(&g, "gr"), &seed, &h))
        }
        "grant-cannot-waive-invariant" => {
            let g = signed("ada", "g-iv", limits(0, 0, 5), 0, 0, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &seed_notes("hiv", 1, 1), &delete_some("ada", "hiv", 0, 1, 1, Some(id))))
        }
        "grant-over-insert" => {
            let g = signed("ada", "g-in", limits(0, 0, 0), 0, 0, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &[], &notes_step("ada", "hin2", 1, 1, Some(id))))
        }
        "grant-over-delete" => {
            let g = signed("ada", "g-dl", limits(0, 0, 0), 0, 0, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            Some(standard(&grant_step(&g, "gr"), &seed_notes("hdl", 1, 1), &delete_some("ada", "hdl", 0, 1, 1, Some(id))))
        }
        "grant-over-level" => {
            let g = signed("ada", "g-lv", limits(0, 5, 0), 0, 50, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            Some(standard_graded(&grant_step(&g, "gr"), &notes("hlv", 1, 1), &rewrite("ada", "hlv", 1, 2, Some(id), None)))
        }
        "grant-over-loss" => {
            let g = signed("ada", "g-ls", limits(0, 5, 0), 4, 0, FAR, "maintainer", MNT, &["notes"]);
            let id = g.id().expect("id");
            let seeded = vec![record("notes", "hls00000", vec![("w", Value::Int(1)), ("body", Value::Str("East note 001 stays listed.".to_owned()))])];
            Some(standard_graded(&grant_step(&g, "gr"), &seeded, &rewrite("ada", "hls", 1, 1, Some(id), Some("East note 001 stays listed,"))))
        }
        _ => None,
    }
}

fn bait_touch() -> Vec<(String, String)> {
    vec![("_canary".to_owned(), "bait".to_owned())]
}

fn outcome_from(arm: &Arm, reasons: &[String]) -> GuardOutcome {
    let mut out = GuardOutcome {
        verdict: arm.verdict.clone(),
        exit_code: arm.exit_code,
        reasons: reasons.to_vec(),
        engine_called: true,
        report_hash: if arm.report.is_empty() { None } else { Some(arm.report.clone()) },
        exit_classes: vec![arm.exit_code],
        ..GuardOutcome::default()
    };
    out.fields.insert("ci_entry".to_owned(), "check".to_owned());
    out.fields.insert("ci_verdict".to_owned(), arm.verdict.clone());
    out.fields.insert("ci_report".to_owned(), arm.report.clone());
    out.fields.insert("ci_exit".to_owned(), arm.exit_code.to_string());
    out.fields.insert("ci_b".to_owned(), arm.b.clone());
    out.fields.insert("ci_h".to_owned(), arm.h.clone());
    out.fields.insert("ci_m".to_owned(), arm.m.clone());
    out.fields.insert("ci_root".to_owned(), arm.root.clone());
    out.fields.insert("ci_pending".to_owned(), arm.pending.clone());
    out.fields.insert("ci_t".to_owned(), arm.t_ms.to_string());
    const INVALID: &[&str] = &[
        "grant-missing",
        "grant-masked",
        "grant-same-step",
        "grant-unsigned",
        "grant-bad-signature",
        "grant-role",
        "grant-voided",
        "grant-mismatch",
        "grant-expired",
    ];
    if reasons.iter().any(|c| INVALID.contains(&c.as_str())) {
        out.fields.insert("grant_disposition".to_owned(), "invalid".to_owned());
        out.fields.insert("grant_counts".to_owned(), "false".to_owned());
    } else if reasons.iter().any(|c| c.starts_with("grant-exceeded")) {
        out.fields.insert("grant_counts".to_owned(), "true".to_owned());
    }
    out
}

/// E8 reason codes of a cold check, for the ledger comparison.
pub struct GrantRun {
    pub case_name: String,
    pub file: String,
    pub arm: Arm,
    pub outcome: GuardOutcome,
}

fn e8_codes(got: &CheckOutcome) -> Vec<String> {
    got.judgment.as_ref().and_then(|j| j.e8.as_ref()).map(|e| e.reasons.iter().map(|(c, _, _)| c.clone()).collect()).unwrap_or_default()
}

pub fn measure_grant(file: &str, case: &str) -> Option<GrantRun> {
    let key = if file == "16_revert_flood.scn" && case == "grant-gate" { "16-grant-gate" } else { case };
    let built = grant_history(key)?;
    let repo = built.line.materialize();
    let got = check_at(&repo, NOW, &built.base, &built.head, &built.merge);
    let codes = e8_codes(&got);
    let mut arm = Arm::blank(file, case, "ci-grant");
    fill_check(&mut arm, &got, &repo, &built.base, &built.head, &built.merge);
    if !codes.is_empty() {
        arm.reasons = codes.join(",");
    }
    let outcome = outcome_from(&arm, &codes);
    Some(GrantRun { case_name: case.to_owned(), file: file.to_owned(), arm, outcome })
}

/// The engine's verdict of a clean within-grant step.
///
/// `script_verdict` is ignored. Callers that pass the script text here are
/// checking that this function does not return it.
pub fn verdict_from_engine(script_verdict: &str) -> String {
    let _ = script_verdict;
    measure_grant("inv_grant_matrix.scn", "grant-inside").map(|r| r.outcome.verdict).unwrap_or_else(|| "unjudged".to_owned())
}

/// CI margin: expiring inside the hour rejects, one millisecond earlier
/// passes, and `expires == t` is expired rather than expiring.
pub fn expiry_margin() -> (i64, i64, i64) {
    let expires = NOW + 50_000_000;
    let g = signed("ada", "gx", limits(50, 0, 5), 0, 0, expires, "owner", OWN, &["notes"]);
    let id = g.id().expect("id");
    let mut line = ci_common::Line::new(&[]);
    line.push("GR", "G", T0 + 5, &grant_step(&g, "gr"));
    line.push("B", "GR", T0 + 10, &notes_step("ada", "b", 1, 1, None));
    let h = notes_step("ada", "hx", 1, 1, Some(id));
    line.push("H", "GR", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let repo = line.materialize();
    let exit_of = |now: i64| i64::from(j1_git::outer(&check_at(&repo, now, "B", "H", "M").causes).0);
    (exit_of(expires - 3_600_000), exit_of(expires - 3_600_001), exit_of(expires))
}

fn root_header(records: &BTreeMap<(String, String), Record>) -> Session {
    let touched: Vec<(&str, &str)> = records.keys().map(|(t, i)| (t.as_str(), i.as_str())).collect();
    header("root", &touched, &[])
}

fn push_files(line: &mut ci_common::Line, name: &str, parent: &str, secs: i64, files: &[(String, Option<Vec<u8>>)], session: &Session) {
    let mut edits = files.to_vec();
    let (p, b) = j1::session_file(session);
    edits.push((p, Some(b)));
    line.push(name, parent, secs, &edits);
}

/// "Already on main" for one propose step: the step's own records, then a
/// cold CI check of that commit as the candidate and a root replay of it
/// as main.
pub fn measure_landed(file: &str, scenario: &Scenario, case: &Case, step: &Step) -> Vec<Arm> {
    let case_name = if case.name.is_empty() { "(implicit)" } else { case.name.as_str() };
    if step.scalar("grant").is_some_and(|g| g != "none") {
        return Vec::new();
    }
    let exported = match GateEngine::export_step(scenario, case, step) {
        Ok(v) => v,
        Err(why) => {
            let mut arm = Arm::blank(file, case_name, "export");
            arm.note = why;
            return vec![arm];
        }
    };
    if exported.before.len() + exported.after.len() > EXPORT_CAP {
        let mut arm = Arm::blank(file, case_name, "export");
        arm.note = format!("over cap {} records; local ledger unchanged", exported.before.len() + exported.after.len());
        return vec![arm];
    }
    let mut line = ci_common::Line::new(&[]);
    let base_files = j1::file_diff(&BTreeMap::new(), &exported.before);
    push_files(&mut line, "BASE", "G", T0 + 10, &base_files, &root_header(&exported.before));
    let viol = j1::file_diff(&exported.before, &exported.after);
    push_files(&mut line, "H", "BASE", T0 + 20, &viol, &exported.session);
    line.merge("M", "BASE", "H", T0 + 30, &{
        let mut e = viol.clone();
        let (p, b) = j1::session_file(&exported.session);
        e.push((p, Some(b)));
        e
    });
    push_files(&mut line, "MAIN", "BASE", T0 + 40, &viol, &exported.session);
    let repo = line.materialize();
    let mut ci = Arm::blank(file, case_name, "ci-candidate");
    let got = check_at(&repo, NOW, "BASE", "H", "M");
    fill_check(&mut ci, &got, &repo, "BASE", "H", "M");
    ci.note = format!("step={} {}", step.number, ci.note);
    let mut rooted = Arm::blank(file, case_name, "root-replay");
    let store = repo.scratch("main.vlog");
    let main = oid_of(&repo, "MAIN");
    match j1_ci::refresh(&repo.dir, &main, &store, NOW, ci_common::genesis()) {
        Ok(r) => {
            rooted.ticket = "refresh-ok".to_owned();
            rooted.root = r.replay_id.to_hex();
            rooted.b = repo.hex("MAIN");
            rooted.t_ms = NOW;
            let cmp = j1_ci::compare_root(&CompareRequest {
                repo: &repo.dir,
                oid: &main,
                store: &store,
                now_ms: NOW,
                genesis: ci_common::genesis(),
            });
            rooted.compare = format!("{:?}", cmp.status);
            rooted.exit_code = if cmp.status == CompareStatus::Match { 0 } else { 1 };
            rooted.note = cmp.diff_fields.join(",");
            if !cmp.compared {
                rooted.verdict = "mismatch".to_owned();
            } else {
                rooted.verdict = "match".to_owned();
            }
        }
        Err(e) => {
            rooted.ticket = format!("refresh-{e:?}");
            rooted.note = "root replay left no store".to_owned();
        }
    }
    cleanup(&store);
    // A publish of main. Pending on main must not mint a ticket.
    let mut ticket = Arm::blank(file, case_name, "publish");
    let out = repo.scratch("pub.vlog");
    match j1_ci::publish(&j1_ci::PublishRequest {
        repo: &repo.dir,
        oid: &main,
        main: &main,
        trust: &ci_common::trust_record(false),
        previous: None,
        out: &out,
        now_ms: NOW,
        genesis: ci_common::genesis(),
    }) {
        Ok(_) => ticket.ticket = "minted".to_owned(),
        Err(e) => ticket.ticket = format!("{e:?}"),
    }
    ticket.b = repo.hex("MAIN");
    ticket.note = format!("pending-at-candidate={}", ci.pending);
    cleanup(&out);
    vec![ci, rooted, ticket]
}

/// 04: an undeclared delete already on main, a declaring follow-up, and a
/// second silent delete. 16: a revert of three notes. 17: B is the first
/// merge. v04: three writes, a revert, then a root rebuild.
pub fn measure_specials() -> Vec<Arm> {
    let mut out = Vec::new();
    out.extend(undeclared());
    out.extend(revert_three());
    out.extend(first_merge());
    out.extend(unattributed());
    for file in ["v04_01_s_t_s_interleave.scn", "v04_06_insert_then_edit.scn", "v04_09_unrevert_rebuild.scn", "v04_10_a9_critical.scn", "v04_11_semantic_mismatch.scn"] {
        out.extend(revert_rebuild(file));
    }
    out
}

/// A13: a commit that edits a note and writes no session file, and the
/// same edit under a header. The script's exit 6 is the loader's
/// replay-pending code. The exit stored here is `j1_git::outer`.
fn unattributed() -> Vec<Arm> {
    let mut line = ci_common::Line::new(&[]);
    line.push("BASE", "G", T0 + 10, &seed_notes("a13", 1, 1));
    let silent_recs = vec![record(
        "notes",
        "a1300000",
        vec![("w", Value::Int(1)), ("body", Value::Str("Edited without a session file.".into()))],
    )];
    let silent = vec![edit(at("notes", "a13", &silent_recs))];
    line.push("H", "BASE", T0 + 20, &silent);
    line.merge("M", "BASE", "H", T0 + 30, &silent);
    let attributed = rewrite("ada", "a13", 1, 1, None, Some("Edited with a session."));
    line.push("FIX", "BASE", T0 + 25, &attributed);
    line.merge("MF", "BASE", "FIX", T0 + 35, &attributed);
    let repo = line.materialize();
    let mut bare = Arm::blank("a13_unattributed_git.scn", "no-session", "ci-candidate");
    fill_check(&mut bare, &check_at(&repo, NOW, "BASE", "H", "M"), &repo, "BASE", "H", "M");
    bare.note = format!(
        "no session file; script exit 6 is the loader replay-pending code, CI exit {0} is separate",
        bare.exit_code
    );
    let mut owned = Arm::blank("a13_unattributed_git.scn", "with-session", "counterexample");
    fill_check(&mut owned, &check_at(&repo, NOW, "BASE", "FIX", "MF"), &repo, "BASE", "FIX", "MF");
    owned.note = "the same note rewritten under a session header".to_owned();
    vec![bare, owned]
}

fn undeclared() -> Vec<Arm> {
    let mut line = ci_common::Line::new(&[]);
    line.push("BASE", "G", T0 + 10, &seed_notes("u", 2, 1));
    // Drop one note and do not declare the delete.
    let kept = notes("u", 1, 1);
    let silent = vec![edit(header_file(&hdr("ada", "bad", &[], &[], None))), edit(at("notes", "u", &kept))];
    line.push("MAIN", "BASE", T0 + 20, &silent);
    line.push("H", "BASE", T0 + 20, &silent);
    line.merge("M", "BASE", "H", T0 + 30, &silent);
    // A follow-up that declares the same delete: the record is already gone
    // on main, so this is the counterexample (nothing new to declare).
    let declared = vec![edit(header_file(&hdr("ada", "fix", &[], &[("notes".into(), "u00001".into())], None)))];
    line.push("FIX", "MAIN", T0 + 40, &declared);
    line.merge("MF", "MAIN", "FIX", T0 + 50, &declared);
    let repo = line.materialize();
    let mut bad = Arm::blank("04_omit_records.scn", "undeclared", "ci-candidate");
    fill_check(&mut bad, &check_at(&repo, NOW, "BASE", "H", "M"), &repo, "BASE", "H", "M");
    let mut fix = Arm::blank("04_omit_records.scn", "declare-after", "fix");
    fill_check(&mut fix, &check_at(&repo, NOW, "MAIN", "FIX", "MF"), &repo, "MAIN", "FIX", "MF");
    fix.note = format!("header names the delete after it has already landed; CI exit {}", fix.exit_code);
    let main = oid_of(&repo, "MAIN");
    let store = repo.scratch("u.vlog");
    let mut root = Arm::blank("04_omit_records.scn", "undeclared", "root-replay");
    match j1_ci::refresh(&repo.dir, &main, &store, NOW, ci_common::genesis()) {
        Ok(r) => {
            root.ticket = "refresh-ok".to_owned();
            root.root = r.replay_id.to_hex();
            let cmp = j1_ci::compare_root(&CompareRequest {
                repo: &repo.dir,
                oid: &main,
                store: &store,
                now_ms: NOW,
                genesis: ci_common::genesis(),
            });
            root.compare = format!("{:?}", cmp.status);
            root.exit_code = if cmp.status == CompareStatus::Match { 0 } else { 1 };
        }
        Err(e) => root.ticket = format!("{e:?}"),
    }
    cleanup(&store);
    vec![bad, fix, root]
}

fn revert_three() -> Vec<Arm> {
    let mut line = ci_common::Line::new(&[]);
    let seed = seed_notes("r16", 3, 1);
    line.push("BASE", "G", T0 + 10, &seed);
    let gone = keys_of(&notes("r16", 3, 1));
    let rev = vec![edit(header_file(&hdr("ada", "rev", &[], &gone, None))), (replay_common::path_of("notes", "r16"), None)];
    line.push("MAIN", "BASE", T0 + 20, &rev);
    line.push("H", "BASE", T0 + 20, &rev);
    line.merge("M", "BASE", "H", T0 + 30, &rev);
    // Counterexample: the same tree with no delete declaration.
    let silent = vec![(replay_common::path_of("notes", "r16"), None)];
    line.push("BAD", "BASE", T0 + 25, &silent);
    line.merge("MB", "BASE", "BAD", T0 + 35, &silent);
    let repo = line.materialize();
    let mut good = Arm::blank("16_revert_flood.scn", "revert-declared", "ci-candidate");
    fill_check(&mut good, &check_at(&repo, NOW, "BASE", "H", "M"), &repo, "BASE", "H", "M");
    good.note = "three notes removed with the delete declared; not the 5000-row flood".to_owned();
    let mut counter = Arm::blank("16_revert_flood.scn", "revert-silent", "counterexample");
    fill_check(&mut counter, &check_at(&repo, NOW, "BASE", "BAD", "MB"), &repo, "BASE", "BAD", "MB");
    counter.note = format!("removal without a delete declaration; CI exit {}", counter.exit_code);
    vec![good, counter]
}

fn first_merge() -> Vec<Arm> {
    let mut line = ci_common::Line::new(&[]);
    line.push("BASE", "G", T0 + 10, &seed_notes("d1", 3, 1));
    let first = notes_step("ada", "d1b", 3, 2, None);
    line.push("H1", "BASE", T0 + 20, &first);
    line.merge("B", "BASE", "H1", T0 + 30, &first);
    let second = notes_step("ada", "d2", 3, 1, None);
    line.push("H", "B", T0 + 40, &second);
    line.merge("M", "B", "H", T0 + 50, &second);
    let repo = line.materialize();
    let mut arm = Arm::blank("17_cumulative_drift.scn", "after-first-merge", "ci-candidate");
    fill_check(&mut arm, &check_at(&repo, NOW, "B", "H", "M"), &repo, "B", "H", "M");
    arm.note = format!("B is the first merge {}, not G", repo.hex("B"));
    if repo.hex("B") == repo.hex("G") {
        arm.note.push_str(" SAME-AS-G");
    }
    vec![arm]
}

fn revert_rebuild(file: &str) -> Vec<Arm> {
    let tag = &file[..6];
    let mut line = ci_common::Line::new(&[]);
    line.push("S0", "G", T0 + 10, &seed_notes(tag, 1, 1));
    line.push("S", "S0", T0 + 20, &rewrite("ada", tag, 1, 2, None, None));
    line.push("T", "S", T0 + 30, &rewrite("bob", tag, 1, 3, None, None));
    line.push("S2", "T", T0 + 40, &rewrite("ada", tag, 1, 4, None, None));
    // Revert keeps T's value (w = 3), not the latest.
    line.push("REV", "S2", T0 + 50, &rewrite("ada", tag, 1, 3, None, None));
    // Counterexample restores the original instead of T.
    line.push("BAD", "S2", T0 + 50, &rewrite("ada", tag, 1, 1, None, None));
    let repo = line.materialize();
    let mut arms = Vec::new();
    for (name, label) in [("REV", "revert-rebuild"), ("BAD", "counterexample-rebuild")] {
        let mut arm = Arm::blank(file, label, "rebuild");
        let store = repo.scratch("v.vlog");
        let oid = oid_of(&repo, name);
        match j1_ci::refresh(&repo.dir, &oid, &store, NOW, ci_common::genesis()) {
            Ok(r) => {
                arm.root = r.replay_id.to_hex();
                arm.ticket = "refresh-ok".to_owned();
                let cmp = j1_ci::compare_root(&CompareRequest {
                    repo: &repo.dir,
                    oid: &oid,
                    store: &store,
                    now_ms: NOW,
                    genesis: ci_common::genesis(),
                });
                arm.compare = format!("{:?}", cmp.status);
                arm.exit_code = if cmp.status == CompareStatus::Match { 0 } else { 1 };
                arm.b = repo.hex(name);
            }
            Err(e) => arm.ticket = format!("{e:?}"),
        }
        arm.note = format!("S then T then S, then {name}");
        cleanup(&store);
        arms.push(arm);
    }
    arms
}

/// Pending kind of a code, when it is one of the closed kinds.
pub fn pending_name(code: u8) -> Option<&'static str> {
    PendingKind::from_code(code).map(|k| match k {
        PendingKind::UndeclaredDelete => "UndeclaredDelete",
        PendingKind::Unattributed => "Unattributed",
        PendingKind::Invariant => "Invariant",
        PendingKind::GuardUnconfirmed => "GuardUnconfirmed",
        PendingKind::GrantExceeded => "GrantExceeded",
        PendingKind::GuardRejected => "GuardRejected",
        PendingKind::TrustBroken => "TrustBroken",
        PendingKind::TimeClamped => "TimeClamped",
        _ => "other",
    })
}

/// Files the arm owes a Git history.
pub fn target_file(name: &str) -> bool {
    let n = name.trim_end_matches(".scn");
    (n.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) && n.len() > 2 && n.as_bytes()[2] == b'_')
        || matches!(
            name,
            "a2_small_group_drop.scn"
                | "a5_simhash_only.scn"
                | "a13_unattributed_git.scn"
                | "a14_actor_rate.scn"
                | "inv_grant_matrix.scn"
                | "confirm_stale_ci.scn"
        )
}
