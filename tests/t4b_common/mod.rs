// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
#![allow(dead_code)]

use cretula::guard::gate::{self, Extras, HeadView, Intent, Landed, Options, Refusal};
use cretula::record::Record;
use cretula::session::{Session, SessionKind};
use cretula::storage::{Backend, ReadStore};
use cretula::systables::SystemRecord;
use cretula::trash::{UndeletePreview, UndeleteRequest};
use cretula::{Error, Hash, Result};

pub fn request(table: &str, id: &str, version: Option<Hash>, started_ms: i64) -> UndeleteRequest {
    request_with(table, id, version, started_ms, |_| {})
}

pub fn request_with(
    table: &str,
    id: &str,
    version: Option<Hash>,
    started_ms: i64,
    tweak: impl FnOnce(&mut Session),
) -> UndeleteRequest {
    let mut header = Session {
        actor: "restorer".to_owned(),
        parent: None,
        kind: SessionKind::Revert,
        grant: None,
        instruction_ref: "test:restore".to_owned(),
        instruction_hash: Hash([1; 32]),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: Some("not (never = sentinel)".to_owned()),
        touched: vec![(table.to_owned(), id.to_owned())],
        deletes: Vec::new(),
        started_ms,
    };
    tweak(&mut header);
    UndeleteRequest { table: table.to_owned(), id: id.to_owned(), version, header: header_record(&header) }
}

pub fn header_record(header: &Session) -> Record {
    let mut n = 0u8;
    header.to_record(&mut || {
        n += 1;
        Ok([n; 16])
    }).expect("header")
}

pub fn extras() -> Extras {
    Extras {
        rate: Some(Vec::new()),
        levels: Some(Default::default()),
        ..Extras::default()
    }
}

pub fn preview(b: &dyn ReadStore, req: &UndeleteRequest) -> Result<UndeletePreview> {
    let now = b.snapshot()?.head().time_ms + 1;
    gate::preview_undelete_fixture(b, req, &HeadView::default(), &extras(), now)
}

pub fn intent(p: &UndeletePreview) -> Intent<'_> {
    Intent {
        expected_base: p.gate.base,
        report_hash: p.gate.report_hash,
        report_body: &p.gate.body,
    }
}

pub fn apply(b: &mut dyn Backend, req: &UndeleteRequest, intent: &Intent<'_>, now: i64) -> Result<Landed> {
    cretula::trash::undelete_apply(b, req, intent, &[], &HeadView::default(), &extras(), &Options::new(now))
        .map_err(|e| match e {
            Refusal::Error(e) => e,
            Refusal::Stale { .. } => Error::Stale,
            other => Error::invalid(&format!("{other:?}")),
        })
}
