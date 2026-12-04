// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared pieces of the stage-0 acceptance tests (`stage0_sigcache`,
//! `stage0_gate_stamp`, `stage0_perms`): a store on disk replayed from a
//! signed history whose one note has one audit, honest or forged; the grade
//! rows someone who can write the store file could plant; the local gate's
//! write of a change of that note; and a new process of the same test
//! binary, which trusts nothing this one checked or wrote. Include it with
//! `ci_common`, `e4_common`, and `replay_common`.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use cretula::evidence::{Sig, SignedClaim, Subject, sig_cache_key};
use cretula::grade::{self, RowGrade};
use cretula::guard::authorization::Approval;
use cretula::guard::gate::{self, LocalHooks, LocalSource};
use cretula::guard::{self, ConfirmBody, GroupKey, Severity, Verdict};
use cretula::record::Record;
use cretula::replay;
use cretula::session::Session;
use cretula::storage::log::LogBackend;
use cretula::storage::vfs::OsVfs;
use cretula::storage::{Backend, BackendConfig, Durability, Kv, ReadStore, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::{Hash, hashing, prolly};

use super::ci_common::{self, Edit, Line};
use super::replay_common::{T0, at, edit, header_file};

/// Id of every store here.
pub const UUID: [u8; 16] = [0x50; 16];
/// File stem of every store here.
pub const NAME: &str = "s";
/// The one note of the history.
pub const NOTE: &str = "m00000";
/// Time of the gate's write, after the history.
pub const T: i64 = T0 * 1000 + 120_000;
/// Names the store directory for the new process.
const CHILD: &str = "CRETULA_STAGE0_DIR";

/// A fresh directory for one test.
pub fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("stage0-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

pub fn config() -> BackendConfig {
    replay::engine_config(UUID, ci_common::genesis())
}

/// Opens the store at `dir` for writing.
pub fn open(dir: &Path) -> LogBackend<OsVfs> {
    LogBackend::open(OsVfs, dir, NAME, config()).expect("open")
}

/// ada's audit of `NOTE`; with `forged` its signature has one bit flipped
/// and does not verify.
pub fn audits(forged: bool) -> Vec<SignedClaim> {
    let mut a = ci_common::audits_of(&ci_common::notes("m", 1, 1), "audits");
    if forged {
        for c in &mut a {
            let sig = c.sig.clone().expect("sig");
            let mut bad = sig.sig().to_vec();
            bad[0] ^= 1;
            c.sig = Some(Sig::new(sig.key().clone(), &bad).expect("forged"));
        }
    }
    a
}

/// `ci_common::graded_edits(1)` with [`audits`]: under a policy whose D1
/// is one audit, `NOTE` is D1 when its audit is honest, D0 when forged.
fn graded(forged: bool) -> Vec<Edit> {
    let m = ci_common::notes("m", 1, 1);
    let audits = audits(forged);
    let mut touched = ci_common::keys_of(&m);
    touched.push(("_actors".to_owned(), "ada".to_owned()));
    touched.push(("_policy".to_owned(), "main".to_owned()));
    touched.extend(audits.iter().map(|c| ("_claims".to_owned(), c.claim.id().expect("id").to_hex())));
    vec![
        edit(header_file(&ci_common::hdr("root", "graded", &touched, &[], None))),
        edit(at("notes", "m", &m)),
        edit(at("_actors", "_", &[ci_common::ada_actor()])),
        edit(at("_policy", "_", &[ci_common::d1_policy()])),
        ci_common::claims_edit(&audits),
    ]
}

/// A store at `dir` replayed from that history.
pub fn build(dir: &Path, forged: bool) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("dir");
    let mut line = Line::new(&[]);
    line.push_confirmed("A", "G", T0 + 1, &graded(forged), 8);
    let mut b = LogBackend::create(OsVfs, dir, NAME, config()).expect("create");
    let a = line.fake_hex("A");
    replay::load_git(&mut b, &mut line.g, &a, &replay::formal_options(1)).expect("replay");
}

fn grade_kv() -> Kv {
    Kv::Upper(grade::GRADE_UPPER_ID)
}

fn note_key() -> (String, String) {
    ("notes".to_owned(), NOTE.to_owned())
}

/// The level the store file holds for `NOTE`.
pub fn stored_level(b: &dyn ReadStore) -> Option<u8> {
    let s = b.snapshot().expect("snapshot");
    match grade::store::stored_rows(&*s).expect("rows").get(&note_key()) {
        Some(RowGrade::Graded { level, .. }) => Some(*level),
        _ => None,
    }
}

/// The level a full regrade of the head gives `NOTE`: every signature
/// checked, no cache.
pub fn regraded_level(b: &dyn ReadStore) -> Option<u8> {
    let g = grade::grade_head(&*b.snapshot().expect("snapshot")).expect("grade");
    match g.rows.get(&note_key()) {
        Some(RowGrade::Graded { level, .. }) => Some(*level),
        _ => None,
    }
}

/// The verification cache key of the forged audit.
pub fn forged_cache_key() -> Hash {
    let a = &audits(true)[0];
    sig_cache_key(a.sig.as_ref().expect("sig"), &a.claim.signing_message().expect("msg"))
}

/// Whether the store file holds a verification cache row for `key`.
pub fn holds_cache_row(b: &dyn ReadStore, key: &Hash) -> bool {
    let mut k = vec![grade::KEY_CACHE];
    k.extend_from_slice(&key.0);
    grade::stored_entries(&*b.snapshot().expect("snapshot")).expect("entries").iter().any(|(e, _)| *e == k)
}

/// Writes into the store at `dir` what someone who can write the file
/// could (the backend writes the frame and its checksum, as an edit that
/// recomputes the checksum would): with `level`, the grade row of `NOTE`
/// at that level and the stamp's level-1 root as the tree holding `NOTE`
/// (level 1) or none (level 0); with `cache`, a verification cache row for
/// the forged audit.
pub fn plant(dir: &Path, level: Option<u8>, cache: bool) {
    let mut b = open(dir);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    if let Some(level) = level {
        let mut key = vec![0x02];
        key.extend_from_slice(b"notes\0");
        key.extend_from_slice(NOTE.as_bytes());
        let mut row = txn.kv_get(grade_kv(), &key).expect("read row").expect("row");
        row[33] = level;
        txn.kv_put(grade_kv(), &key, &row).expect("row");
        let mut stamp = grade::read_stamp(&*txn).expect("read stamp").expect("stamp");
        let note = ci_common::note(NOTE, 1);
        let d1 = if level >= 1 {
            let tree = prolly::build(&[(NOTE.as_bytes().to_vec(), note.hash().expect("hash"))]).expect("tree");
            hashing::db_root(&[("notes", tree.root)]).expect("root")
        } else {
            hashing::db_root(&[]).expect("root")
        };
        for (l, root) in &mut stamp.levels {
            if *l == 1 {
                *root = d1;
            }
        }
        txn.kv_put(grade_kv(), &[grade::KEY_STAMP], &stamp.encode()).expect("stamp");
    }
    if cache {
        let mut k = vec![grade::KEY_CACHE];
        k.extend_from_slice(&forged_cache_key().0);
        txn.kv_put(grade_kv(), &k, &[0x01]).expect("cache row");
    }
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

/// Writes, as [`plant`] does, only the grade row of `NOTE` at `level`: the
/// stamp stays the one maintenance wrote, word for word.
pub fn plant_row(dir: &Path, level: u8) {
    let mut b = open(dir);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let mut key = vec![0x02];
    key.extend_from_slice(b"notes\0");
    key.extend_from_slice(NOTE.as_bytes());
    let mut row = txn.kv_get(grade_kv(), &key).expect("read row").expect("row");
    row[33] = level;
    txn.kv_put(grade_kv(), &key, &row).expect("row");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

fn header_record(header: &Session) -> Record {
    let mut n = 0u8;
    header
        .to_record(&mut || {
            n += 1;
            Ok([n; 16])
        })
        .expect("header")
}

fn confirm(p: &gate::LocalPreview, actor: &str, signer: u8, valid_ms: i64) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own))
        .expect("impacts")
        .iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
        .collect();
    let body = ConfirmBody {
        max_severity: Severity::Critical,
        bounds,
        expires_ms: None,
        report_hash_seen: p.report_hash,
        reasons_acked: p
            .report
            .reasons
            .iter()
            .filter(|r| r.effective.confirmable())
            .map(|r| r.instance.key().expect("reason"))
            .collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, Hash([4; 32]), &body)
        .expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

/// The local gate's write of `NOTE` from `w` 1 to 2 at [`T`], with the
/// confirmations it asks for. Returns the records its report says drop a
/// level (`(from, to, count)`); the write lands.
pub fn change_note(b: &mut LogBackend<OsVfs>) -> Vec<(i64, i64, i64)> {
    let touched = vec![note_key()];
    let header = ci_common::hdr("writer", "change", &touched, &[], None);
    let input = gate::LocalInput {
        header: header_record(&header),
        session_id: header.id().expect("header id"),
        operations: vec![gate::LocalOperation {
            key: note_key(),
            before: Some(ci_common::note(NOTE, 1)),
            after: Some(ci_common::note(NOTE, 2)),
        }],
        source_base: b.snapshot().expect("snapshot").head().commit,
        proposal_hash: None,
        grant: None,
    };
    let (p, claims) = {
        let preview = |c: &[SignedClaim]| gate::preview_local_fixture(&*b, &input, None, c, T).expect("preview");
        let asked = preview(&[]);
        let mut claims = Vec::new();
        if matches!(asked.report.verdict, Verdict::Confirm(_)) {
            claims.push(confirm(&asked, "owner", ci_common::OWN, T - 5));
            if preview(&claims).approval != Approval::Approved {
                claims.push(confirm(&asked, "maintainer", ci_common::MNT, T - 6));
            }
        }
        (preview(&claims), claims)
    };
    let dropped = p.report.trust.records_dropped.clone();
    let hooks = LocalHooks { now_ms: Some(T), ..LocalHooks::default() };
    gate::apply_local_fixture(b, LocalSource::Direct, &input, &p.intent(), &claims, false, &hooks).expect("the write lands");
    dropped
}

/// The store directory this process was started for by [`in_new_process`],
/// or `None` in the test's own process.
pub fn child_dir() -> Option<PathBuf> {
    std::env::var_os(CHILD).map(PathBuf::from)
}

/// Runs the test `name` of this binary again in a new process for the
/// store at `dir` (its [`child_dir`]); that process checked and wrote
/// nothing yet. Fails with the new process's output when it fails.
pub fn in_new_process(name: &str, dir: &Path) {
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads", "1"])
        .env(CHILD, dir)
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "the new process failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("1 passed"), "the new process ran the test:\n{text}");
}
