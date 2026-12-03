// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared pieces of the formal purge tests: a store replayed from
//! a signed line (two notes; the `name` of `notes/secret` is the value a
//! purge erases), its path, the formal preview at a fixed time, the
//! owner's `purge` claim, and the confirmations a P1 report asks for.
//! Include it with `ci_common`, `replay_common`, `e4_common`, and
//! `t4b_common`. Every key is a fixed test seed and is test only.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::guard::{self, ConfirmBody, GroupKey, Report, Severity, Verdict};
use cretula::record::Record;
use cretula::replay;
use cretula::session::{Deletion, SessionKind};
use cretula::storage::log::LogBackend;
use cretula::storage::vfs::Vfs;
use cretula::storage::{ReadStore, StorePath};
use cretula::systables;
use cretula::trash::{self, PurgeLocalPreview, PurgeOption, PurgeRequest, PurgeTarget};

use super::{ci_common, replay_common, t4b_common};

pub const UUID: [u8; 16] = [0x6d; 16];
pub const NAME: &str = "s";
pub const SECRET: &str = "zq-formal-purge-58";
pub const REASON: &str = "privacy";
/// The fixed time of these tests: ten minutes after the line's step.
pub const NOW: i64 = replay_common::T0 * 1000 + 600_000;
pub const HOUR: i64 = 3_600_000;

pub fn secret() -> Record {
    ci_common::record("notes", "secret", vec![("w", Value::Int(1)), ("name", Value::Str(SECRET.to_owned()))])
}

pub fn other() -> Record {
    ci_common::record("notes", "other", vec![("w", Value::Int(2)), ("name", Value::Str("ann".to_owned()))])
}

/// The signed line `G` then `S` (both notes).
pub fn line() -> ci_common::Line {
    let keys = [("notes".to_owned(), "other".to_owned()), ("notes".to_owned(), "secret".to_owned())];
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed(
        "S",
        "G",
        replay_common::T0 + 1,
        &[
            replay_common::edit(replay_common::header_file(&ci_common::hdr("writer", "S", &keys, &[], None))),
            replay_common::edit(replay_common::at("notes", "s", &[other(), secret()])),
        ],
        30,
    );
    line
}

/// A directory removed on drop.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("purge-formal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        Dir(d)
    }

    /// Every file but the open lock, by name.
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&self.0)
            .expect("list")
            .filter_map(|e| {
                let p = e.expect("entry").path();
                let name = p.file_name()?.to_str()?.to_owned();
                (name != format!("{NAME}.open")).then(|| (name, std::fs::read(&p).expect("file")))
            })
            .collect()
    }

    /// The files that hold `needle`.
    pub fn holding(&self, needle: &[u8]) -> Vec<String> {
        self.files().into_iter().filter(|(_, b)| b.windows(needle.len()).any(|w| w == needle)).map(|(n, _)| n).collect()
    }

    pub fn pending(&self) -> PathBuf {
        self.0.join(format!("{NAME}.rewrite-pending"))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn path(dir: &Path) -> StorePath<'_> {
    StorePath { dir, name: NAME, store_uuid: UUID, genesis: ci_common::genesis() }
}

pub fn config() -> cretula::storage::BackendConfig {
    replay::engine_config(UUID, ci_common::genesis())
}

/// Creates the replayed store in `dir` through `vfs`.
pub fn create<V: Vfs>(vfs: V, dir: &Path) {
    let mut line = line();
    let mut b = LogBackend::create(vfs, dir, NAME, config()).expect("store");
    let oid = line.fake_hex("S");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
}

/// The purge of `target`'s `name`, with a new maintenance header of `actor`.
pub fn request(b: &dyn ReadStore, target: &Record, actor: &str, tag: &str) -> PurgeRequest {
    let targets = vec![PurgeTarget { table: target.table.clone(), id: target.id.clone(), version: target.hash().expect("hash") }];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("snapshot"), &targets).expect("deletes");
    let mut header = ci_common::hdr(actor, tag, &[], &[], None);
    header.kind = SessionKind::Maintenance;
    header.deletes =
        deletes.iter().map(|(table, id)| Deletion { table: table.clone(), id: id.clone(), reason: REASON.to_owned() }).collect();
    PurgeRequest {
        targets,
        fields: vec!["name".to_owned()],
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: Default::default(),
        header: t4b_common::header_record(&header),
    }
}

/// The formal preview at [`NOW`]; it must have a report and no hit.
pub fn preview(b: &dyn ReadStore, req: &PurgeRequest) -> PurgeLocalPreview {
    let pv = trash::preview_purge_local_fixture(b, req, NOW).expect("formal preview");
    assert!(pv.preview.refusal.is_none() && pv.preview.hits.is_empty(), "{:?} {:?}", pv.preview.refusal, pv.preview.hits);
    assert!(pv.intent().is_some(), "a report");
    pv
}

/// A claim of `kind` over `plan` by `actor`, signed with `key`.
pub fn claim_by(req: &PurgeRequest, plan: Hash, valid_ms: i64, actor: &str, kind: &str, key: u8) -> SignedClaim {
    let targets = Value::List(
        req.targets
            .iter()
            .map(|t| Value::List(vec![Value::Str(t.table.clone()), Value::Str(t.id.clone()), Value::Bytes(t.version.0.to_vec())]))
            .collect(),
    );
    ci_common::signed_claim(
        Claim {
            kind: kind.to_owned(),
            subject: Subject::Change(plan),
            actor: actor.to_owned(),
            valid_ms,
            body: vec![("reason".to_owned(), Value::Str(REASON.to_owned())), ("targets".to_owned(), targets)],
            session: systables::parse_hex(&req.header.id).expect("header id"),
            supersedes: None,
        },
        key,
    )
}

/// The owner's `purge` claim over `plan`, dated `valid_ms`.
pub fn owner_claim(req: &PurgeRequest, plan: Hash, valid_ms: i64) -> SignedClaim {
    claim_by(req, plan, valid_ms, "owner", "purge", ci_common::OWN)
}

/// Confirmations of `report` by `signers` (actor, key), dated `valid_ms`,
/// expiring at `expires_ms`; `acked` false acknowledges no reason.
pub fn confirmations(
    report: &Report,
    hash: Hash,
    signers: &[(&str, u8)],
    expires_ms: Option<i64>,
    valid_ms: i64,
    acked: bool,
) -> Vec<SignedClaim> {
    let Verdict::Confirm(severity) = report.verdict else { return Vec::new() };
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(report, Some(&own))
        .expect("impacts")
        .iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
        .collect();
    let reasons_acked = if acked {
        report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect()
    } else {
        Vec::new()
    };
    let body = ConfirmBody { max_severity: severity, bounds, expires_ms, report_hash_seen: hash, reasons_acked };
    signers
        .iter()
        .map(|(actor, key)| {
            let c = guard::confirm_claim(Subject::Change(report.change_digest), actor, valid_ms, Hash([4; 32]), &body).expect("confirmation");
            ci_common::signed_claim(c, *key)
        })
        .collect()
}

/// Who must confirm `report`: owner and maintainer for `critical`, the
/// owner otherwise.
pub fn signers(report: &Report) -> &'static [(&'static str, u8)] {
    if report.verdict == Verdict::Confirm(Severity::Critical) {
        &[("owner", ci_common::OWN), ("maintainer", ci_common::MNT)]
    } else {
        &[("owner", ci_common::OWN)]
    }
}

/// The confirmations the preview's verdict asks for, dated before [`NOW`].
pub fn approve(pv: &PurgeLocalPreview) -> Vec<SignedClaim> {
    let report = pv.preview.report.as_ref().expect("report");
    confirmations(report, pv.preview.report_hash.expect("hash"), signers(report), None, NOW - 5_000, true)
}
