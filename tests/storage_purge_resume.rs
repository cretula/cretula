// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `purge --resume` on disk after a locked recovery already finished the
//! purge: the open or the resume's maintenance session
//! renames a purge's complete rewrite into place and the handle keeps
//! which purge it was (`Recovered`); the resume reports that as `Done`
//! with the new generation, also when the open failed after the directory
//! sync, and never when that sync failed (the error names the purge). A
//! valid rewrite can only be adopted here: doing it again is refused. An
//! incomplete pending file is removed and the purge is finished from its
//! stored state; with no pending file the purge is finished the same way;
//! with no purge at all the resume is still refused. A rename whose
//! directory sync failed is `RenamedUnconfirmed` with its evidence, and a
//! later resume confirms it only with that evidence and only for exactly
//! that file; the formal apply reports each stop of step 5 with its phase
//! and typed cause (a failed rename, a full disk, a rename the file read
//! back contradicts, a `Rewriting` commit of unknown outcome) and a P1 of
//! unknown outcome is finished by the same material without a second P1.
//! Every key is made here from a fixed test seed and is test only.

#![forbid(unsafe_code)]
#![cfg(all(unix, feature = "raw", feature = "admin"))]

mod ci_common;
mod e4_common;
mod headers;
mod purge_formal_common;
mod replay_common;
mod t4b_common;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::Error;
use cretula::evidence::{
    ActorKey, AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, verify_anchor_chain,
};
use cretula::guard::gate::{Extras, GateJudge, HeadView, Intent};
use cretula::guard::{self, ConfirmBody, GroupKey, Levels, Verdict, authorization};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::{Deletion, SessionKind};
use cretula::storage::log::{LogBackend, Recovered, recovered_in};
use cretula::storage::vfs::{OpenMode, OsVfs, Vfs, VfsFile};
use cretula::storage::{
    Backend, BackendConfig, BackendRead, Durability, ObjKind, ReadStore, RenamedRewrite, RewritePlan, RewritePurpose, RewriteState,
    SpaceBudget, StoreIdentity, StorePath, WriteClass, open_os, reachable,
};
use cretula::systables::{self, SystemRecord};
use cretula::trash::{
    self, PendingCause, PendingPhase, PendingReason, PurgeLocalPreview, PurgeOption, PurgeOptions, PurgeOutcome, PurgePoint, PurgePreview,
    PurgeProgress, PurgeRefusal, PurgeRequest, PurgeStop, PurgeTarget,
};

const OWN: u8 = 1;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;
const REASON: &str = "privacy";
const SECRET: &str = "zq-resume-purge-41";
const UUID: [u8; 16] = [0x5f; 16];
const NAME: &str = "s";

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn pk(n: u8) -> PublicKey {
    PublicKey::Ed25519(e4_common::public_key(&e4_common::seed(n)))
}

fn sig_over(n: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(
        e4_common::public_key(&e4_common::seed(n)),
        e4_common::sshsig_sign(&e4_common::seed(n), NAMESPACE, msg),
    )
}

fn nonce(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

fn cfg() -> BackendConfig {
    replay::engine_config(UUID, Hash::ZERO)
}

/// Owner `OWN`.
fn view() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![pk(OWN)],
        maintainer_keys: vec![pk(4)],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = s0.signing_message().expect("msg");
    s0.sigs = vec![sig_over(OWN, &msg)];
    let id0 = s0.id().expect("id");
    let anchor = verify_anchor_chain(&[s0], &id0, None).expect("chain").latest();
    TrustView::new(anchor, &[] as &[ActorKey], h(0x77))
}

fn with_judge<R>(f: impl FnOnce(&GateJudge<'_>) -> R) -> R {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = Extras {
        levels: Some(Levels::new()),
        rate: Some(Vec::new()),
        ..Extras::default()
    };
    f(&GateJudge { views: &hv, extras: &x, t_ms: NOW })
}

fn rec(table: &str, id: &str, pairs: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("resume/{table}/{id}/{name}/{value:?}")),
                name: name.to_owned(),
                value,
            })
            .collect(),
    }
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("c").db_root).expect("db")
}

/// One raw commit of `edits` under the session `by` (header included).
fn raw(b: &mut dyn Backend, by: &str, edits: &[(&str, &str, Option<&Record>)]) {
    let header = headers::header_record(by);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    let db = head_db(&*txn);
    let mut all: Vec<(String, String, Option<Record>)> =
        edits.iter().map(|(t, i, r)| ((*t).to_owned(), (*i).to_owned(), r.cloned())).collect();
    all.push(("_sessions".to_owned(), header.id.clone(), Some(header.clone())));
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, r) in &all {
        let v = r.as_ref().map(|r| txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put"));
        per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> =
        tables.iter().filter(|(_, x)| **x != prolly::empty_root()).map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: head.time_ms.max(T0) + 1000,
        session: systables::parse_hex(&header.id).expect("session id"),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let hd = commit::write_commit(&mut *txn, &c).expect("commit");
    history::step(&mut *txn, hd).expect("step");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

/// `t` holds `a` and `z` (its `name` is [`SECRET`]). Returns `z`.
fn seeded(b: &mut dyn Backend) -> Record {
    let a = rec("t", "a", vec![("name", s("ann")), ("tag", s("alpha"))]);
    let z = rec("t", "z", vec![("name", s(SECRET)), ("tag", s("gamma"))]);
    raw(b, "init", &[("t", "a", Some(&a)), ("t", "z", Some(&z))]);
    raw(b, "lead", &[]);
    z
}

fn request(b: &dyn Backend, target: &Record) -> PurgeRequest {
    let targets = vec![PurgeTarget {
        table: target.table.clone(),
        id: target.id.clone(),
        version: target.hash().expect("h"),
    }];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("s"), &targets).expect("deletes");
    let mut hd = headers::header("purger");
    hd.kind = SessionKind::Maintenance;
    hd.started_ms = T0;
    hd.deletes = deletes
        .iter()
        .map(|(table, id)| Deletion {
            table: table.clone(),
            id: id.clone(),
            reason: REASON.to_owned(),
        })
        .collect();
    let mut i = 0u32;
    let header = hd
        .to_record(&mut || {
            i += 1;
            Ok(nonce(&format!("resume-header/{i}")))
        })
        .expect("header");
    PurgeRequest {
        targets,
        fields: vec!["name".to_owned()],
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header,
    }
}

fn purge_claim(req: &PurgeRequest, plan: Hash) -> SignedClaim {
    let targets = Value::List(
        req.targets
            .iter()
            .map(|x| Value::List(vec![s(&x.table), s(&x.id), Value::Bytes(x.version.0.to_vec())]))
            .collect(),
    );
    let claim = Claim {
        kind: "purge".to_owned(),
        subject: Subject::Change(plan),
        actor: "owner".to_owned(),
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), s(REASON)), ("targets".to_owned(), targets)],
        session: systables::parse_hex(&req.header.id).expect("hex"),
        supersedes: None,
    };
    let msg = claim.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(OWN, &msg)),
        claim,
    }
}

fn intent(pv: &PurgePreview) -> Intent<'_> {
    Intent {
        expected_base: pv.base.commit,
        report_hash: pv.report_hash.expect("report hash"),
        report_body: pv.body.as_deref().expect("report body"),
    }
}

/// The owner's confirmation the preview's verdict asks for.
fn approve(pv: &PurgePreview) -> Vec<SignedClaim> {
    let report = pv.report.as_ref().expect("report");
    let Verdict::Confirm(sev) = report.verdict else { return Vec::new() };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let impacts = authorization::report_impacts(report, Some(&own)).expect("impacts");
    let body = ConfirmBody {
        expires_ms: None,
        bounds: impacts.iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect(),
        max_severity: sev,
        reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("k")).collect(),
        report_hash_seen: pv.report_hash.expect("hash"),
    };
    let c = guard::confirm_claim(Subject::Change(report.change_digest), "owner", 1_000, h(0xa3), &body).expect("claim");
    let msg = c.signing_message().expect("msg");
    vec![SignedClaim {
        sig: Some(sig_over(OWN, &msg)),
        claim: c,
    }]
}

/// What [`Faults`] does to the OS file layer.
#[derive(Default)]
struct Plan {
    /// Renames of a `.rewrite-pending` file still to refuse (the process
    /// died before its rename).
    refuse_renames: u32,
    /// Creating a new `.rewrite-pending` fails: a rewrite cannot be done
    /// again, so only adopting the one on disk can finish the purge.
    refuse_new_pending: bool,
    /// Once a pending file was renamed into place, the next directory
    /// sync fails.
    fail_dir_sync: bool,
    /// Once a pending file was renamed into place, the next sync of the
    /// store file fails.
    fail_store_sync: bool,
    /// A pending file was renamed into place.
    renamed: bool,
    /// The next write to a `.rewrite-pending` file finds the disk full.
    disk_full: bool,
    /// After the next rename of a pending file, the store file is written
    /// back with what it held before (the file read back is not the one
    /// renamed).
    restore_after_rename: bool,
    /// The store-file sync this many syncs from now fails (0: none).
    store_syncs_until_fail: u32,
    /// After the next rename of a pending file, the store file is written
    /// with these bytes (another valid image read back).
    replace_after_rename: Option<Vec<u8>>,
    /// The directory sync this many syncs from now fails (0: none).
    dir_syncs_until_fail: u32,
    /// After a pending file is renamed, fail this 1-based `ReadWrite` open
    /// of the store file (0: none). The rewrite's own reopen is the first;
    /// a later open is only a second sample of a file already checked.
    fail_vlog_open_after: u32,
    vlog_opens_after: u32,
    /// On this 1-based successful lock of the writer lock, write
    /// `late_pending` into place (0: none). The open does not take that
    /// lock when no candidate is there yet; the resume's first maintenance
    /// is 1 and the one it keeps is 2.
    place_on_lock: u32,
    writer_locks: u32,
    late_pending: Option<(PathBuf, Vec<u8>)>,
    /// After this 1-based release of the writer lock, replace the store
    /// file with `swap_store` (0: none). The first maintenance is 1 when
    /// the open did not lock.
    swap_after_unlock: u32,
    writer_unlocks: u32,
    swap_store: Option<(PathBuf, Vec<u8>)>,
}

/// The OS file layer with the faults of a [`Plan`].
#[derive(Clone, Default)]
struct Faults(Arc<Mutex<Plan>>);

impl Faults {
    fn set(&self, f: impl FnOnce(&mut Plan)) {
        f(&mut self.0.lock().expect("plan"));
    }
}

fn is_pending(p: &Path) -> bool {
    p.to_string_lossy().ends_with(".rewrite-pending")
}

fn injected(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("injected: {what}"))
}

struct FaultFile {
    f: <OsVfs as Vfs>::File,
    store: bool,
    pending: bool,
    writer_lock: bool,
    plan: Arc<Mutex<Plan>>,
}

impl VfsFile for FaultFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        self.f.read_at(buf, off)
    }
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        if self.pending {
            let mut p = self.plan.lock().expect("plan");
            if p.disk_full {
                p.disk_full = false;
                return Err(io::Error::new(io::ErrorKind::StorageFull, "injected: no space left on device"));
            }
        }
        self.f.write_at(buf, off)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.f.set_len(len)
    }
    fn sync(&self) -> io::Result<()> {
        if self.store {
            let mut p = self.plan.lock().expect("plan");
            if p.renamed && p.fail_store_sync {
                p.fail_store_sync = false;
                return Err(injected("store file sync"));
            }
            if p.store_syncs_until_fail > 0 {
                p.store_syncs_until_fail -= 1;
                if p.store_syncs_until_fail == 0 {
                    return Err(injected("store file sync of a commit"));
                }
            }
        }
        self.f.sync()
    }
    fn len(&self) -> io::Result<u64> {
        self.f.len()
    }
    fn try_lock(&self) -> io::Result<bool> {
        let got = self.f.try_lock()?;
        if got && self.writer_lock {
            let mut p = self.plan.lock().expect("plan");
            p.writer_locks += 1;
            if p.place_on_lock > 0
                && p.writer_locks == p.place_on_lock
                && let Some((path, bytes)) = p.late_pending.take()
            {
                std::fs::write(path, bytes).expect("place the candidate as the lock is taken");
            }
        }
        Ok(got)
    }
    fn try_lock_shared(&self) -> io::Result<bool> {
        self.f.try_lock_shared()
    }
    fn unlock(&self) -> io::Result<()> {
        self.f.unlock()?;
        if self.writer_lock {
            let swap = {
                let mut p = self.plan.lock().expect("plan");
                p.writer_unlocks += 1;
                if p.swap_after_unlock > 0 && p.writer_unlocks == p.swap_after_unlock {
                    p.swap_store.take()
                } else {
                    None
                }
            };
            if let Some((vlog, bytes)) = swap {
                std::fs::write(&vlog, bytes).expect("another purge finished between the locks");
                let _ = std::fs::remove_file(vlog.with_file_name(format!("{NAME}.rewrite-pending")));
            }
        }
        Ok(())
    }
}

impl Vfs for Faults {
    type File = FaultFile;
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<FaultFile> {
        if is_pending(path) && matches!(mode, OpenMode::CreateNew) && self.0.lock().expect("plan").refuse_new_pending {
            return Err(injected("a new rewrite"));
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let store = name == format!("{NAME}.vlog");
        if store && matches!(mode, OpenMode::ReadWrite) {
            let mut p = self.0.lock().expect("plan");
            if p.renamed {
                p.vlog_opens_after += 1;
                if p.fail_vlog_open_after > 0 && p.vlog_opens_after == p.fail_vlog_open_after {
                    return Err(injected("reading the store after the rewrite"));
                }
            }
        }
        Ok(FaultFile {
            f: OsVfs.open(path, mode)?,
            store,
            pending: is_pending(path),
            writer_lock: name == format!("{NAME}.lock"),
            plan: self.0.clone(),
        })
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if !is_pending(from) {
            return OsVfs.rename(from, to);
        }
        {
            let mut p = self.0.lock().expect("plan");
            if p.refuse_renames > 0 {
                p.refuse_renames -= 1;
                return Err(injected("rename of the rewrite"));
            }
        }
        let old = std::fs::read(to);
        OsVfs.rename(from, to)?;
        let (restore, replace) = {
            let mut p = self.0.lock().expect("plan");
            p.renamed = true;
            (std::mem::take(&mut p.restore_after_rename), p.replace_after_rename.take())
        };
        if restore {
            std::fs::write(to, old?)?;
        } else if let Some(bytes) = replace {
            std::fs::write(to, bytes)?;
        }
        Ok(())
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        OsVfs.remove(path)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        {
            let mut p = self.0.lock().expect("plan");
            if p.renamed && p.fail_dir_sync {
                p.fail_dir_sync = false;
                return Err(injected("directory sync"));
            }
            if p.dir_syncs_until_fail > 0 {
                p.dir_syncs_until_fail -= 1;
                if p.dir_syncs_until_fail == 0 {
                    return Err(injected("directory sync under the locks"));
                }
            }
        }
        OsVfs.sync_dir(dir)
    }
}

/// How the purge was left before the resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    /// The rewrite complete as `.rewrite-pending`, not renamed.
    Valid,
    /// `Rewriting`, and a `.rewrite-pending` that is not a store file.
    Incomplete,
    /// `Rewriting`, no pending file.
    Absent,
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fresh_dir(tag: &str) -> Dir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("storage-purge-resume-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    Dir(d)
}

fn path_of(d: &Dir) -> StorePath<'_> {
    StorePath { dir: &d.0, name: NAME, store_uuid: UUID, genesis: Hash::ZERO }
}

fn pending_of(d: &Dir) -> PathBuf {
    d.0.join(format!("{NAME}.rewrite-pending"))
}

/// A store at `dir` whose purge of `z.name` stopped as `left` says. The
/// purge id, and with [`Left::Valid`] the bytes of the rewrite left.
fn interrupted(dir: &Path, left: Left) -> (Hash, Vec<u8>) {
    interrupted_of(dir, left, false)
}

/// [`interrupted`]; with `other`, the purge erases `a.name` instead: a
/// different P1 reaching the same generation and transaction counters.
fn interrupted_of(dir: &Path, left: Left, other: bool) -> (Hash, Vec<u8>) {
    let vfs = Faults::default();
    vfs.set(|p| p.refuse_renames = u32::MAX);
    let mut b = LogBackend::create(vfs.clone(), dir, NAME, cfg()).expect("store");
    let z = seeded(&mut b);
    let target = if other { rec("t", "a", vec![("name", s("ann")), ("tag", s("alpha"))]) } else { z };
    with_judge(|j| {
        let req = request(&b, &target);
        let pv = trash::preview_purge(&b, &req, j).expect("preview");
        assert_eq!(pv.refusal, None, "{pv:?}");
        let stop = |p: PurgePoint| if p == PurgePoint::AfterRewriting { Err(Error::invalid("power cut")) } else { Ok(()) };
        let opts = match left {
            Left::Valid => PurgeOptions::new(NOW),
            Left::Incomplete | Left::Absent => PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(NOW) },
        };
        let claim = purge_claim(&req, pv.plan_hash);
        let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &opts);
        assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{left:?}: {out:?}");
    });
    let purge_id = match &b.snapshot().expect("s").local().rewrite {
        RewriteState::Rewriting { purge_id, .. } => *purge_id,
        other => panic!("{left:?}: {other:?}"),
    };
    drop(b);
    let pending = dir.join(format!("{NAME}.rewrite-pending"));
    let left_bytes = match left {
        Left::Valid => std::fs::read(&pending).expect("the purge's rewrite is left complete"),
        Left::Incomplete => {
            let f = OsVfs.open(&pending, OpenMode::CreateNew).expect("pending");
            f.write_at(b"half a new file", 0).expect("write");
            f.sync().expect("sync");
            Vec::new()
        }
        Left::Absent => {
            assert!(!pending.exists());
            Vec::new()
        }
    };
    (purge_id, left_bytes)
}

fn files_hold(dir: &Path, needle: &[u8]) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("list")
        .filter_map(|e| {
            let p = e.expect("entry").path();
            let name = p.file_name()?.to_str()?.to_owned();
            let data = std::fs::read(&p).ok()?;
            data.windows(needle.len()).any(|w| w == needle).then_some(name)
        })
        .collect()
}

/// The purge is finished: generation 1, no rewrite state, no pending
/// file, no file holding the purged text, and nothing left to resume.
fn finished(d: &Dir, ctx: &str) {
    let path = path_of(d);
    let snap = open_os(&path).expect("snapshot after the resume");
    assert_eq!(snap.local().rewrite, RewriteState::None, "{ctx}");
    assert_eq!(snap.identity().generation, 1, "{ctx}");
    drop(snap);
    assert!(!pending_of(d).exists(), "{ctx}");
    assert_eq!(files_hold(&d.0, SECRET.as_bytes()), Vec::<String>::new(), "{ctx}: no file holds the purged text");
    let again = trash::purge_resume_os(&path, None);
    assert!(matches!(again, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "{ctx}: {again:?}");
}

fn done_at(out: &Result<PurgeProgress, PurgeStop>, generation: u64) -> bool {
    matches!(out, Ok(PurgeProgress::Done { generation: g, .. }) if *g == generation)
}

/// A valid rewrite is only adopted: a rewrite done again is refused, so
/// `Done` here means the open renamed the file that was on disk, byte for
/// byte. An incomplete one is removed and the purge done again; with none
/// the purge is done again.
#[test]
fn a_resume_after_the_open_finished_the_purge_is_done() {
    for left in [Left::Valid, Left::Incomplete, Left::Absent] {
        let d = fresh_dir(&format!("{left:?}").to_lowercase());
        let (_, rewrite) = interrupted(&d.0, left);
        let path = path_of(&d);
        let before = open_os(&path);
        match left {
            // A snapshot never finishes or removes a pending file.
            Left::Valid | Left::Incomplete => assert!(before.is_err(), "{left:?}: a pending file needs a writer first"),
            Left::Absent => {
                let snap = before.expect("snapshot");
                assert!(matches!(snap.local().rewrite, RewriteState::Rewriting { .. }), "{left:?}");
                assert_eq!(snap.identity().generation, 0);
            }
        }
        assert!(!files_hold(&d.0, SECRET.as_bytes()).is_empty(), "{left:?}: the old file still holds the text");
        let out = match left {
            Left::Valid => {
                let vfs = Faults::default();
                vfs.set(|p| p.refuse_new_pending = true);
                trash::purge_resume_on(vfs, &path, None, NOW)
            }
            Left::Incomplete => trash::purge_resume_on(Faults::default(), &path, None, NOW),
            Left::Absent => trash::purge_resume_os(&path, None),
        };
        assert!(done_at(&out, 1), "{left:?}: {out:?}");
        assert!(matches!(out, Ok(PurgeProgress::Done { wrote: true, after: None, .. })), "{left:?}: {out:?}");
        if left == Left::Valid {
            let now = std::fs::read(d.0.join(format!("{NAME}.vlog"))).expect("store file");
            assert!(now == rewrite, "the store file is the rewrite that was left");
        }
        finished(&d, &format!("{left:?}"));
    }
}

/// The open could not rename the rewrite (its rename failed once); the
/// maintenance session of the same resume renames it, and the resume
/// reports that as done rather than finding no purge in progress.
#[test]
fn a_rename_done_by_the_resume_s_maintenance_is_done() {
    let d = fresh_dir("maintain");
    interrupted(&d.0, Left::Valid);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_renames = 1;
        p.refuse_new_pending = true;
    });
    let out = trash::purge_resume_on(vfs.clone(), &path_of(&d), None, NOW);
    assert!(done_at(&out, 1), "{out:?}");
    vfs.set(|p| assert!(p.renamed && p.refuse_renames == 0, "the open's rename failed, the maintenance's held"));
    finished(&d, "maintain");
}

/// The rename succeeded and the directory sync after it failed: not done
/// (the rename may not survive power loss); the result names the purge,
/// the generation now in place, and what was renamed. A
/// later resume finds no purge; without the evidence it is still refused,
/// with evidence that is not this file's it stays unknown, and with the
/// evidence it is done for that purge, under the locks, writing nothing.
#[test]
fn a_rename_whose_directory_sync_failed_is_not_done_and_names_the_purge() {
    let d = fresh_dir("dirsync");
    let (purge_id, rewrite) = interrupted(&d.0, Left::Valid);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.fail_dir_sync = true;
    });
    let out = trash::purge_resume_on(vfs, &path_of(&d), None, NOW);
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, cause, renamed_now: true }) = &out else { panic!("{out:?}") };
    let evidence = *evidence;
    assert_eq!((evidence.purge_id, evidence.generation, evidence.source), (purge_id, 1, (0, evidence.head.txn - 1)), "{evidence:?}");
    assert_eq!(
        recovered_in(cause),
        Some((Recovered { purge_id: Some(purge_id), generation: 1, head: Some(evidence.head) }, false)),
        "{cause}"
    );
    assert!(cause.to_string().contains(&purge_id.to_hex()), "{cause}");
    let path = path_of(&d);
    let files = std::fs::read(d.0.join(format!("{NAME}.vlog"))).expect("store file");
    assert!(files == rewrite, "the rewrite is the store file");
    let plain = trash::purge_resume_os(&path, None);
    assert!(matches!(plain, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "no evidence: {plain:?}");
    let txn = open_os(&path).expect("snapshot").head().txn;
    let forged = [
        ("store_uuid", RenamedRewrite { store_uuid: [0x11; 16], ..evidence }),
        ("genesis", RenamedRewrite { genesis: h(0x33), ..evidence }),
        ("generation", RenamedRewrite { generation: 2, ..evidence }),
        ("source", RenamedRewrite { source: (0, evidence.source.1 + 1), ..evidence }),
        ("head", RenamedRewrite { head: cretula::storage::Head { commit: h(0x44), ..evidence.head }, ..evidence }),
        ("local_hash", RenamedRewrite { local_hash: h(0x55), ..evidence }),
        // Every identity field genuine, only the purge another one's: the
        // file names its own purge, so this is no proof.
        ("purge_id", RenamedRewrite { purge_id: h(0x66), ..evidence }),
    ];
    for (at, ev) in &forged {
        let r = trash::purge_resume_os(&path, Some(ev));
        assert!(
            matches!(&r, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: got })) if got == at),
            "{at}: {r:?}"
        );
    }
    let r = trash::purge_resume_os(&path, Some(&evidence));
    assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, generation: 1, wrote: false, after: None }) if p == purge_id), "{r:?}");
    assert_eq!(open_os(&path).expect("snapshot").head().txn, txn, "nothing written");
    finished(&d, "dirsync");
}

/// A resume carrying evidence of another purge does not adopt the
/// pending rewrite of the purge in progress, neither in its open nor in
/// its maintenance session: it is `RecoveryUnproven` at `purge_id`, the
/// pending file and the store file stay byte for byte. The resume of the
/// purge in progress then adopts that file.
#[test]
fn wrong_purge_evidence_cannot_adopt_another_purges_pending_file() {
    // The open could adopt the file; or its rename fails once and the
    // maintenance session could.
    for open_rename_fails in [false, true] {
        let d = fresh_dir(&format!("wrong-evidence-{open_rename_fails}"));
        let (purge_id, rewrite) = interrupted(&d.0, Left::Valid);
        let vlog = d.0.join(format!("{NAME}.vlog"));
        let old = std::fs::read(&vlog).expect("store file");
        let wrong = RenamedRewrite {
            purge_id: h(0x66),
            store_uuid: UUID,
            genesis: Hash::ZERO,
            source: (0, 1),
            generation: 1,
            head: cretula::storage::Head::default(),
            local_hash: h(0x67),
        };
        assert_ne!(wrong.purge_id, purge_id);
        let vfs = Faults::default();
        vfs.set(|p| {
            p.refuse_new_pending = true;
            p.refuse_renames = u32::from(open_rename_fails);
        });
        let r = trash::purge_resume_on(vfs.clone(), &path_of(&d), Some(&wrong), NOW);
        assert!(matches!(&r, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: "purge_id" }))), "{open_rename_fails}: {r:?}");
        vfs.set(|p| assert!(!p.renamed, "{open_rename_fails}: no rename"));
        assert!(std::fs::read(pending_of(&d)).expect("the pending file is kept") == rewrite, "kept byte for byte");
        assert!(std::fs::read(&vlog).expect("store file") == old, "the store file is the old one");
        let r = trash::purge_resume_on(Faults::default(), &path_of(&d), None, NOW);
        assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, generation: 1, .. }) if p == purge_id), "{r:?}");
        assert!(std::fs::read(&vlog).expect("store file") == rewrite, "the purge's own rewrite was adopted");
        finished(&d, "wrong-evidence");
    }
}

/// Two copies of one store reach the same generation
/// and transaction counters with different P1s. The other copy's complete
/// rewrite left beside this main file is not this file's rewrite (another
/// head and local state): it is never adopted; the resume removes it and
/// finishes this purge from this file's own state.
#[test]
fn a_rewrite_of_another_copy_with_the_same_counters_is_not_adopted() {
    let a = fresh_dir("cross-a");
    let b = fresh_dir("cross-b");
    let (purge_id, _) = interrupted_of(&a.0, Left::Absent, false);
    let (other_id, other_rewrite) = interrupted_of(&b.0, Left::Valid, true);
    assert_ne!(purge_id, other_id);
    let head = open_os(&path_of(&a)).expect("snapshot").head();
    std::fs::write(pending_of(&a), &other_rewrite).expect("the other copy's rewrite");
    let r = trash::purge_resume_on(Faults::default(), &path_of(&a), None, NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, generation: 1, .. }) if p == purge_id), "{r:?}");
    let vlog = std::fs::read(a.0.join(format!("{NAME}.vlog"))).expect("store file");
    assert!(vlog != other_rewrite, "the other copy's image is not in place");
    let snap = open_os(&path_of(&a)).expect("snapshot");
    assert_eq!((snap.head().commit, snap.head().db_root), (head.commit, head.db_root), "this copy's own P1 head");
    drop(snap);
    finished(&a, "cross");
}

/// Right after the rename, the file read back is a
/// valid rewrite image with the same generation and source, but another
/// copy's (another head and local state): an invariant fault, on the purge's
/// own rewrite and on the adoption of a pending file alike.
#[test]
fn another_valid_image_read_back_after_the_rename_is_an_invariant_fault() {
    let b = fresh_dir("image-b");
    let (_, other_rewrite) = interrupted_of(&b.0, Left::Valid, true);
    for left in [Left::Absent, Left::Valid] {
        let a = fresh_dir(&format!("image-a-{left:?}"));
        interrupted(&a.0, left);
        let vfs = Faults::default();
        vfs.set(|p| p.replace_after_rename = Some(other_rewrite.clone()));
        let r = trash::purge_resume_on(vfs, &path_of(&a), None, NOW);
        let Err(PurgeStop::Invariant { failure, .. }) = &r else { panic!("{left:?}: {r:?}") };
        assert!(failure.dir_synced && failure.contradiction && failure.renamed.generation == 1, "{left:?}: {failure:?}");
    }
}

/// With no pending file, the evidence is confirmed
/// only after a directory sync under the same locks as the read; when that
/// sync fails the rename stays unconfirmed (never `Done`).
#[test]
fn the_evidence_is_confirmed_only_after_a_directory_sync_under_the_locks() {
    let d = fresh_dir("in-lock-sync");
    let (purge_id, _) = interrupted(&d.0, Left::Valid);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.fail_dir_sync = true;
    });
    let out = trash::purge_resume_on(vfs, &path_of(&d), None, NOW);
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, .. }) = out else { panic!("{out:?}") };
    // The open's own directory sync succeeds; the one under the
    // maintenance locks (the second) fails.
    let vfs = Faults::default();
    vfs.set(|p| p.dir_syncs_until_fail = 2);
    let r = trash::purge_resume_on(vfs, &path_of(&d), Some(&evidence), NOW);
    assert!(matches!(&r, Ok(PurgeProgress::RenamedUnconfirmed { evidence: e, .. }) if e.purge_id == purge_id), "{r:?}");
    let r = trash::purge_resume_on(Faults::default(), &path_of(&d), Some(&evidence), NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, wrote: false, .. }) if p == purge_id), "{r:?}");
}

/// The rename and its directory sync succeeded, then the open failed: the
/// purge is done all the same.
#[test]
fn a_failure_after_a_durable_rename_is_still_done() {
    let d = fresh_dir("after");
    interrupted(&d.0, Left::Valid);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.fail_store_sync = true;
    });
    let out = trash::purge_resume_on(vfs.clone(), &path_of(&d), None, NOW);
    assert!(done_at(&out, 1), "{out:?}");
    assert!(matches!(&out, Ok(PurgeProgress::Done { after: Some(_), .. })), "the failure after the sync is kept: {out:?}");
    vfs.set(|p| assert!(!p.fail_store_sync, "the store file sync after the rename failed"));
    finished(&d, "after");
}

/// With no purge in progress the resume is refused, also when the open
/// removed a pending file: a compact's complete rewrite is removed, never
/// renamed, and is no purge the open finished.
#[test]
fn a_resume_without_a_purge_is_still_refused() {
    let d = fresh_dir("none");
    let txn = {
        let vfs = Faults::default();
        vfs.set(|p| p.refuse_renames = u32::MAX);
        let mut b = LogBackend::create(vfs, &d.0, NAME, cfg()).expect("store");
        seeded(&mut b);
        let plan = {
            let s = b.snapshot().expect("s");
            let m = b.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local"),
                keep: reachable(&*s, &replay::WALKER).expect("reachable"),
            }
        };
        let mut m = b.maintain().expect("maintain");
        assert!(m.rewrite(&plan, &replay::WALKER).is_err(), "the rename is refused");
        drop(m);
        b.snapshot().expect("s").head().txn
    };
    let pending = pending_of(&d);
    assert!(pending.exists(), "the compact's complete rewrite is left");
    let path = path_of(&d);
    let out = trash::purge_resume_os(&path, None);
    assert!(matches!(out, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "no purge is in progress: {out:?}");
    assert!(!pending.exists(), "the open removed it");
    let snap = open_os(&path).expect("snapshot");
    assert_eq!((snap.head().txn, snap.identity().generation), (txn, 0), "nothing committed, the compact not adopted");
}


// ---------------------------------------------------------------- the formal apply's progress

use purge_formal_common as pf;

/// A trusted store with the formal preview of the purge of the secret.
struct Formal {
    d: pf::Dir,
    req: PurgeRequest,
    pv: PurgeLocalPreview,
}

fn formal(tag: &str) -> Formal {
    let d = pf::Dir::new(&format!("spr-{tag}"));
    pf::create(OsVfs, &d.0);
    let snap = open_os(&pf::path(&d.0)).expect("snapshot");
    let req = pf::request(&snap, &pf::secret(), "purger", tag);
    let pv = pf::preview(&snap, &req);
    drop(snap);
    Formal { d, req, pv }
}

fn formal_apply(f: &Formal, vfs: Faults, opts: &PurgeOptions<'_>) -> Result<PurgeProgress, PurgeStop> {
    let claim = pf::owner_claim(&f.req, f.pv.preview.plan_hash, pf::NOW - 5_000);
    trash::purge_apply_on(vfs, &pf::path(&f.d.0), &f.req, &f.pv.intent().expect("intent"), &claim, &pf::approve(&f.pv), opts)
}

fn state_of(f: &Formal) -> RewriteState {
    open_os(&pf::path(&f.d.0)).expect("snapshot").local().rewrite.clone()
}

fn p1_head(f: &Formal) -> cretula::storage::Head {
    open_os(&pf::path(&f.d.0)).expect("snapshot").head()
}

/// The purge is done: no rewrite state, generation 1, no pending file, no
/// file holding the text, and a resume finds nothing.
fn formal_finished(f: &Formal, ctx: &str) {
    let path = pf::path(&f.d.0);
    let snap = open_os(&path).expect("snapshot");
    assert_eq!(snap.local().rewrite, RewriteState::None, "{ctx}");
    assert_eq!(snap.identity().generation, 1, "{ctx}");
    drop(snap);
    assert!(!f.d.pending().exists(), "{ctx}");
    assert_eq!(f.d.holding(pf::SECRET.as_bytes()), Vec::<String>::new(), "{ctx}: no file holds the purged text");
    let again = trash::purge_resume_on(Faults::default(), &path, None, pf::NOW);
    assert!(matches!(again, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "{ctx}: {again:?}");
}

/// A rename of the rewrite that fails leaves P1 durable: `Masked` progress
/// in phase `Rewriting` with an I/O cause, the complete rewrite left as the
/// pending file. The resume adopts exactly that file.
#[test]
fn a_formal_rename_that_fails_is_masked_rewriting_with_an_io_cause() {
    let f = formal("rename");
    let vfs = Faults::default();
    vfs.set(|p| p.refuse_renames = 1);
    let out = formal_apply(&f, vfs, &PurgeOptions::new(pf::NOW));
    let Ok(PurgeProgress::Masked { purge_id, phase: PendingPhase::Rewriting, generation: 0, cause: PendingCause::Io(_), wrote: true }) = &out
    else {
        panic!("{out:?}")
    };
    assert!(open_os(&pf::path(&f.d.0)).is_err(), "a snapshot does not read past the pending file");
    let left = std::fs::read(f.d.pending()).expect("the rewrite is left complete");
    let vfs = Faults::default();
    vfs.set(|p| p.refuse_new_pending = true);
    let r = trash::purge_resume_on(vfs, &pf::path(&f.d.0), None, pf::NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, generation: 1, wrote: true, after: None }) if p == *purge_id), "{r:?}");
    assert!(std::fs::read(f.d.0.join(format!("{NAME}.vlog"))).expect("store file") == left, "the left rewrite, byte for byte");
    formal_finished(&f, "rename");
}

/// The rename succeeded and its directory sync failed: renamed but not
/// confirmed, with the evidence; the resume with it confirms it.
#[test]
fn a_formal_rename_whose_directory_sync_failed_is_renamed_unconfirmed() {
    let f = formal("dirsync");
    let vfs = Faults::default();
    vfs.set(|p| p.fail_dir_sync = true);
    let out = formal_apply(&f, vfs, &PurgeOptions::new(pf::NOW));
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, .. }) = &out else { panic!("{out:?}") };
    assert_eq!((evidence.store_uuid, evidence.genesis, evidence.generation), (pf::UUID, ci_common::genesis(), 1));
    let r = trash::purge_resume_on(Faults::default(), &pf::path(&f.d.0), Some(evidence), pf::NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { generation: 1, wrote: false, .. })), "{r:?}");
    formal_finished(&f, "dirsync");
}

/// The disk is full while the rewrite is written: `Masked` with a disk-full
/// cause (not the store's own cap), no pending file; the resume finishes.
#[test]
fn a_formal_rewrite_on_a_full_disk_is_masked_disk_full() {
    let f = formal("enospc");
    let vfs = Faults::default();
    vfs.set(|p| p.disk_full = true);
    let out = formal_apply(&f, vfs, &PurgeOptions::new(pf::NOW));
    assert!(
        matches!(&out, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, cause: PendingCause::DiskFull(_), wrote: true, .. })),
        "{out:?}"
    );
    assert!(!f.d.pending().exists(), "the unfinished rewrite is removed");
    assert!(!f.d.holding(pf::SECRET.as_bytes()).is_empty(), "the old file still holds the text");
    let r = trash::purge_resume_on(Faults::default(), &pf::path(&f.d.0), None, pf::NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { generation: 1, .. })), "{r:?}");
    formal_finished(&f, "enospc");
}

/// The file read back after the rename is not the renamed one: an
/// invariant fault, never a success.
#[test]
fn a_formal_rename_the_file_read_back_contradicts_is_an_invariant_fault() {
    let f = formal("contradiction");
    let vfs = Faults::default();
    vfs.set(|p| p.restore_after_rename = true);
    let out = formal_apply(&f, vfs, &PurgeOptions::new(pf::NOW));
    let Err(PurgeStop::Invariant { failure, .. }) = &out else { panic!("{out:?}") };
    assert!(failure.dir_synced && failure.contradiction, "{failure:?}");
    assert_eq!(failure.renamed.generation, 1);
}

/// The commit of P1 fails after its slot is written (unknown outcome): the
/// same material again finds the purge's own durable state and finishes it
/// without a second P1, claim, or confirmation.
#[test]
fn a_p1_of_unknown_outcome_is_finished_by_the_same_material() {
    let f = formal("p1-uncertain");
    let vfs = Faults::default();
    let arm = vfs.clone();
    // Under the lock: the maintenance session's sync, the commit's data
    // sync, then its slot sync (the third) fails.
    let hook = move |p: PurgePoint| {
        if p == PurgePoint::BeforeLock {
            arm.set(|x| x.store_syncs_until_fail = 3);
        }
        Ok(())
    };
    let opts = PurgeOptions { fail_at: Some(&hook), ..PurgeOptions::new(pf::NOW) };
    let out = formal_apply(&f, vfs, &opts);
    assert!(matches!(&out, Err(PurgeStop::P1Uncertain { cause: Error::CommitUncertain { .. }, .. })), "{out:?}");
    let RewriteState::Masked { plan_hash, .. } = state_of(&f) else { panic!("the slot was written") };
    assert_eq!(plan_hash, f.pv.preview.plan_hash);
    let head = p1_head(&f);
    let r = formal_apply(&f, Faults::default(), &PurgeOptions::new(pf::NOW));
    assert!(matches!(r, Ok(PurgeProgress::Done { generation: 1, .. })), "{r:?}");
    let snap = open_os(&pf::path(&f.d.0)).expect("snapshot");
    assert_eq!(snap.head().commit, head.commit, "no second P1");
    drop(snap);
    formal_finished(&f, "p1-uncertain");
}

/// The commit of `Rewriting` is of unknown outcome: P1 is still known
/// durable; the resume finishes.
#[test]
fn a_rewriting_commit_of_unknown_outcome_still_knows_p1() {
    let f = formal("rewriting-uncertain");
    let vfs = Faults::default();
    let arm = vfs.clone();
    let hook = move |p: PurgePoint| {
        if p == PurgePoint::BeforeRewritingState {
            arm.set(|x| x.store_syncs_until_fail = 2);
        }
        Ok(())
    };
    let opts = PurgeOptions { fail_at: Some(&hook), ..PurgeOptions::new(pf::NOW) };
    let out = formal_apply(&f, vfs, &opts);
    assert!(
        matches!(&out, Ok(PurgeProgress::Masked { phase: PendingPhase::RewritingUncertain, wrote: true, .. })),
        "{out:?}"
    );
    let r = trash::purge_resume_on(Faults::default(), &pf::path(&f.d.0), None, pf::NOW);
    assert!(matches!(r, Ok(PurgeProgress::Done { generation: 1, .. })), "{r:?}");
    formal_finished(&f, "rewriting-uncertain");
}

/// After a P1 whose step 5 stopped, the same material finishes it from the
/// stored credential (no second P1); after `Done` it is Stale.
#[test]
fn the_same_material_after_p1_finishes_without_a_second_p1() {
    let f = formal("again");
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("power cut")) } else { Ok(()) };
    let opts = PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(pf::NOW) };
    let out = formal_apply(&f, Faults::default(), &opts);
    assert!(
        matches!(&out, Ok(PurgeProgress::Masked { phase: PendingPhase::Masked, cause: PendingCause::Other(_), wrote: true, .. })),
        "{out:?}"
    );
    let head = p1_head(&f);
    let r = formal_apply(&f, Faults::default(), &PurgeOptions::new(pf::NOW));
    assert!(matches!(r, Ok(PurgeProgress::Done { generation: 1, wrote: true, .. })), "{r:?}");
    assert_eq!(p1_head(&f).commit, head.commit, "no second P1");
    let r = formal_apply(&f, Faults::default(), &PurgeOptions::new(pf::NOW));
    assert!(matches!(&r, Err(PurgeStop::Refused(PurgeRefusal::Stale { at: Some(at) })) if at == "base.head"), "{r:?}");
    formal_finished(&f, "again");
}

/// A store another process holds is busy for the resume, never "no purge":
/// a failure to open is not read as nothing to finish.
#[test]
fn a_busy_store_is_never_read_as_no_purge() {
    let f = formal("busy");
    let mut other = LogBackend::open(OsVfs, &f.d.0, NAME, pf::config()).expect("another handle");
    let held = other.maintain().expect("maintenance");
    let r = trash::purge_resume_on(Faults::default(), &pf::path(&f.d.0), None, pf::NOW);
    assert!(matches!(r, Err(PurgeStop::Refused(PurgeRefusal::Error(Error::Busy { .. } | Error::Locked)))), "{r:?}");
    drop(held);
}

// ---------------------------------------------------------------- evidence, read back, completion mark

/// Copies every file of `from` into a fresh directory.
fn copy_of(from: &Dir, tag: &str) -> Dir {
    let to = fresh_dir(tag);
    for e in std::fs::read_dir(&from.0).expect("list") {
        let p = e.expect("entry").path();
        std::fs::copy(&p, to.0.join(p.file_name().expect("name"))).expect("copy");
    }
    to
}

/// The evidence of the complete rewrite `d` holds as its pending file: the
/// same files elsewhere, adopted there with the directory sync failing.
fn evidence_of_pending(d: &Dir, tag: &str) -> RenamedRewrite {
    let twin = copy_of(d, tag);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.fail_dir_sync = true;
    });
    let out = trash::purge_resume_on(vfs, &path_of(&twin), None, NOW);
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, .. }) = out else { panic!("{out:?}") };
    evidence
}

/// Evidence of this very pending rewrite but of another
/// store id or genesis anchor adopts nothing, in the open or in the
/// maintenance session: `RecoveryUnproven` at that field, both files kept
/// byte for byte. The true evidence then adopts exactly that file.
#[test]
fn evidence_of_another_store_or_genesis_adopts_no_pending_file() {
    for (at, open_rename_fails) in [("store_uuid", false), ("store_uuid", true), ("genesis", false), ("genesis", true)] {
        let d = fresh_dir(&format!("ev-id-{at}-{open_rename_fails}"));
        let (purge_id, rewrite) = interrupted(&d.0, Left::Valid);
        let evidence = evidence_of_pending(&d, &format!("ev-id-twin-{at}-{open_rename_fails}"));
        assert_eq!(evidence.purge_id, purge_id);
        let forged = match at {
            "store_uuid" => RenamedRewrite { store_uuid: [0x11; 16], ..evidence },
            _ => RenamedRewrite { genesis: h(0x33), ..evidence },
        };
        let vlog = d.0.join(format!("{NAME}.vlog"));
        let old = std::fs::read(&vlog).expect("store file");
        let vfs = Faults::default();
        vfs.set(|p| {
            p.refuse_new_pending = true;
            p.refuse_renames = u32::from(open_rename_fails);
        });
        let r = trash::purge_resume_on(vfs.clone(), &path_of(&d), Some(&forged), NOW);
        assert!(matches!(&r, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: got })) if *got == at), "{at}: {r:?}");
        vfs.set(|p| assert!(!p.renamed, "{at}: no rename"));
        assert!(std::fs::read(pending_of(&d)).expect("kept") == rewrite, "{at}: the pending file is kept byte for byte");
        assert!(std::fs::read(&vlog).expect("store file") == old, "{at}: the store file is the old one");
        let vfs = Faults::default();
        vfs.set(|p| p.refuse_new_pending = true);
        let r = trash::purge_resume_on(vfs, &path_of(&d), Some(&evidence), NOW);
        assert!(matches!(r, Ok(PurgeProgress::Done { purge_id: p, generation: 1, .. }) if p == purge_id), "{at}: {r:?}");
        assert!(std::fs::read(&vlog).expect("store file") == rewrite, "{at}: the evidence's file was adopted");
        finished(&d, at);
    }
}

/// Evidence of another purge never removes this purge's
/// pending file, an incomplete one included, before it refuses.
#[test]
fn wrong_purge_evidence_keeps_an_incomplete_pending_file() {
    let d = fresh_dir("ev-incomplete");
    interrupted(&d.0, Left::Incomplete);
    let before = std::fs::read(pending_of(&d)).expect("the incomplete file");
    let wrong = RenamedRewrite {
        purge_id: h(0x66),
        store_uuid: UUID,
        genesis: Hash::ZERO,
        source: (0, 1),
        generation: 1,
        head: cretula::storage::Head::default(),
        local_hash: h(0x67),
    };
    let r = trash::purge_resume_on(Faults::default(), &path_of(&d), Some(&wrong), NOW);
    assert!(matches!(&r, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: "purge_id" }))), "{r:?}");
    assert!(std::fs::read(pending_of(&d)).expect("kept") == before, "the incomplete file is kept as it was");
    let r = trash::purge_resume_on(Faults::default(), &path_of(&d), None, NOW);
    assert!(done_at(&r, 1), "{r:?}");
    finished(&d, "ev-incomplete");
}

/// `bytes` with every superblock slot declaring a newer minor format, its
/// checksum good: a valid file of a format this build does not read.
fn unsupported(mut b: Vec<u8>) -> Vec<u8> {
    for at in [0usize, 4096] {
        if b.get(at..at + 8) == Some(b"CRETLOG1".as_slice()) {
            b[at + 10..at + 12].copy_from_slice(&1u16.to_le_bytes());
            let crc = cretula::crc32c::crc32c(&b[at..at + 252]);
            b[at + 252..at + 256].copy_from_slice(&crc.to_le_bytes());
            let slot = b[at..at + 256].to_vec();
            b[at + 2048..at + 2304].copy_from_slice(&slot);
        }
    }
    b
}

/// Right after the rename, the file read back is valid but
/// declares a format this build does not read: that contradicts the file
/// renamed (an invariant fault), never `Done`, on the purge's own rewrite
/// and on the adoption of a pending file alike.
#[test]
fn a_valid_file_of_an_unsupported_format_read_back_after_the_rename_is_an_invariant_fault() {
    for left in [Left::Absent, Left::Valid] {
        let a = fresh_dir(&format!("unsupported-{left:?}"));
        interrupted(&a.0, left);
        let bytes = unsupported(std::fs::read(a.0.join(format!("{NAME}.vlog"))).expect("store file"));
        let vfs = Faults::default();
        vfs.set(|p| p.replace_after_rename = Some(bytes));
        let r = trash::purge_resume_on(vfs, &path_of(&a), None, NOW);
        let Err(PurgeStop::Invariant { failure, .. }) = &r else { panic!("{left:?}: {r:?}") };
        assert!(failure.dir_synced && failure.contradiction && failure.renamed.generation == 1, "{left:?}: {failure:?}");
    }
}

/// A store that declares the completion mark's upper
/// table for its own data still opens and keeps its value: a purge there
/// is masked but its rewrite is refused before anything is written, never
/// overwriting that value (log and memory backends). A custom
/// authoritative table of another id keeps its value through a purge.
#[test]
fn the_completion_mark_never_overwrites_custom_authoritative_data() {
    use cretula::storage::{LocalChange, UpperKind, UpperTable};
    let mark = cretula::storage::log::PURGE_DONE_UPPER_ID;
    let mut declared = cfg();
    declared.upper.push(UpperTable { id: mark, name: "app", kind: UpperKind::Authoritative });
    let put = |b: &mut dyn Backend| {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.set_local(LocalChange::PutUpper { table: mark, key: b"purge-done".to_vec(), value: b"app-value".to_vec() }).expect("put");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    };
    let held = |b: &dyn Backend| b.snapshot().expect("s").local().upper.get(&(mark, b"purge-done".to_vec())).cloned();
    let d = fresh_dir("mark-declared");
    {
        let mut b = LogBackend::create(OsVfs, &d.0, NAME, declared.clone()).expect("a store may declare the table");
        let z = seeded(&mut b);
        put(&mut b);
        with_judge(|j| {
            let req = request(&b, &z);
            let pv = trash::preview_purge(&b, &req, j).expect("preview");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(matches!(&out, Ok(PurgeOutcome::MaskedPendingRewrite { reason: PendingReason::Rewrite(r) }) if r.contains("purge-mark-table-in-use")), "{out:?}");
        });
        assert_eq!(held(&b), Some(b"app-value".to_vec()), "the store's own value is kept");
    }
    let b = LogBackend::open(OsVfs, &d.0, NAME, declared.clone()).expect("the store opens again");
    assert_eq!(held(&b), Some(b"app-value".to_vec()));
    drop(b);
    let store = cretula::storage::mem::MemStore::new(declared).expect("memory store");
    let mut m = store.open().expect("handle");
    let z = seeded(&mut m);
    put(&mut m);
    with_judge(|j| {
        let req = request(&m, &z);
        let pv = trash::preview_purge(&m, &req, j).expect("preview");
        let claim = purge_claim(&req, pv.plan_hash);
        let out = trash::purge_apply(&mut m, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
        assert!(matches!(&out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{out:?}");
    });
    assert_eq!(held(&m), Some(b"app-value".to_vec()), "the memory backend keeps it too");

    const APP: u16 = 0x0F01;
    let mut custom = cfg();
    custom.upper.push(UpperTable { id: APP, name: "app", kind: UpperKind::Authoritative });
    let d = fresh_dir("mark-custom");
    let mut b = LogBackend::create(OsVfs, &d.0, NAME, custom).expect("store");
    let z = seeded(&mut b);
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.set_local(LocalChange::PutUpper { table: APP, key: b"purge-done".to_vec(), value: b"app-value".to_vec() }).expect("put");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    with_judge(|j| {
        let req = request(&b, &z);
        let pv = trash::preview_purge(&b, &req, j).expect("preview");
        let claim = purge_claim(&req, pv.plan_hash);
        let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
        assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    });
    let s = b.snapshot().expect("snapshot");
    assert_eq!(s.local().upper.get(&(APP, b"purge-done".to_vec())), Some(&b"app-value".to_vec()), "the custom value is kept");
    assert!(cretula::storage::log::finished_purge(s.local()).is_some(), "the mark is in its own table");
}

#[test]
fn kl_ta_repair_keeps_a_git_candidate_with_an_unrecognized_p1() {
    use cretula::storage::LocalChange;
    for (tag, kind) in [
        ("kl-ta-p1-absent", None),
        ("kl-ta-p1-wrong-kind", Some(ObjKind::PENDING)),
        ("kl-ta-p1-wrong-layout", Some(ObjKind::BLOB)),
    ] {
        let d = fresh_dir(tag);
        let mut b = LogBackend::create(OsVfs, &d.0, NAME, cfg()).expect("store");
        let mut m = b.maintain().expect("maintain");
        let mut t = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)).expect("begin");
        let purge_id = match kind {
            Some(kind) => t.put_object(kind, b"unrecognized P1 record").expect("record"),
            None => h(77),
        };
        t.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id, plan_hash: h(78) })).expect("masked");
        let hd = t.head();
        t.commit(hd, Durability::Full).expect("commit");
        drop(m);
        drop(b);
        let candidate = d.0.join(format!("{NAME}.rewrite-pending-git"));
        let main = d.0.join(format!("{NAME}.vlog"));
        let old = std::fs::read(&main).expect("main");
        std::fs::write(&candidate, b"candidate").expect("candidate");
        let out = LogBackend::open(OsVfs, &d.0, NAME, cfg());
        assert!(out.is_err(), "{tag}: the open accepted an unrecognized P1");
        assert_eq!(std::fs::read(candidate).expect("candidate kept"), b"candidate");
        assert_eq!(std::fs::read(main).expect("main"), old);
    }
}

#[test]
fn kl_ta_omitting_a_reserved_table_does_not_allow_a_purge_to_replace_its_data() {
    use cretula::storage::{LocalChange, UpperKind, UpperTable};
    let mark = cretula::storage::log::PURGE_DONE_UPPER_ID;
    for (tag, key, value) in [
        ("app-mark-key", b"purge-done".as_slice(), b"app-value".to_vec()),
        ("app-other-key", b"another-key".as_slice(), b"another-value".to_vec()),
        ("app-marker-shaped", b"purge-done".as_slice(), vec![0; 48]),
    ] {
        let d = fresh_dir(tag);
        let mut declared = cfg();
        declared.upper.push(UpperTable { id: mark, name: "app", kind: UpperKind::Authoritative });
        let z = {
            let mut b = LogBackend::create(OsVfs, &d.0, NAME, declared).expect("store");
            let z = seeded(&mut b);
            let mut t = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
            t.set_local(LocalChange::PutUpper { table: mark, key: key.to_vec(), value: value.clone() }).expect("put");
            let hd = t.head();
            t.commit(hd, Durability::Full).expect("commit");
            z
        };
        let mut b = LogBackend::open(OsVfs, &d.0, NAME, cfg()).expect("open without declaration");
        with_judge(|j| {
            let req = request(&b, &z);
            let pv = trash::preview_purge(&b, &req, j).expect("preview");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(matches!(&out, Ok(PurgeOutcome::MaskedPendingRewrite { reason: PendingReason::Rewrite(r) }) if r.contains("purge-mark-table-in-use")), "{tag}: {out:?}");
        });
        assert_eq!(b.snapshot().expect("snapshot").local().upper.get(&(mark, key.to_vec())), Some(&value));
    }
}

#[test]
fn kl_ta_candidate_adoption_checks_the_completion_table() {
    use cretula::storage::{UpperKind, UpperTable};
    let d = fresh_dir("candidate-completion-table");
    let (_, candidate) = interrupted(&d.0, Left::Valid);
    let main = d.0.join(format!("{NAME}.vlog"));
    let old = std::fs::read(&main).expect("main");
    let mut declared = cfg();
    declared.upper.push(UpperTable { id: cretula::storage::log::PURGE_DONE_UPPER_ID, name: "app", kind: UpperKind::Authoritative });
    let out = LogBackend::open(OsVfs, &d.0, NAME, declared);
    let err = out.err().expect("open must refuse the marker table collision");
    assert!(err.to_string().contains("purge-mark-table-in-use"), "{err}");
    assert_eq!(std::fs::read(pending_of(&d)).expect("candidate kept"), candidate);
    assert_eq!(std::fs::read(main).expect("main"), old);
}

#[test]
fn kl_ta_local_recovery_refuses_a_candidate_with_a_tail() {
    let d = fresh_dir("local-candidate-tail");
    let (_, mut candidate) = interrupted(&d.0, Left::Valid);
    candidate.extend_from_slice(b"trailing bytes");
    std::fs::write(pending_of(&d), &candidate).expect("append tail");
    let main = d.0.join(format!("{NAME}.vlog"));
    let old = std::fs::read(&main).expect("main");
    let out = LogBackend::open(OsVfs, &d.0, NAME, cfg());
    assert!(out.is_err(), "local recovery must refuse candidate with trailing bytes");
    assert_eq!(std::fs::read(pending_of(&d)).expect("candidate kept"), candidate);
    assert_eq!(std::fs::read(main).expect("main"), old);
}

#[test]
fn kl_ta_locked_store_pending_checks_trailing_bytes() {
    use cretula::storage::log::LockedStore;
    let d = fresh_dir("locked-store-pending-tail");
    let (_, mut candidate) = interrupted(&d.0, Left::Valid);
    candidate.extend_from_slice(b"tail");
    std::fs::write(pending_of(&d), &candidate).expect("append tail");
    let mut locked = LockedStore::lock(OsVfs, &d.0, NAME, cfg()).expect("lock");
    let err = locked.pending().expect_err("LockedStore::pending must refuse a purge candidate with trailing bytes");
    assert!(err.to_string().contains("bytes outside its committed log"), "{err}");
    let err = locked.discard_pending().expect_err("discard_pending must keep a tampered purge candidate");
    assert!(err.to_string().contains("bytes outside its committed log"), "{err}");
    assert_eq!(std::fs::read(pending_of(&d)).expect("candidate kept"), candidate);
}

#[test]
fn kl_ta_compact_does_not_launder_0e5e_application_data() {
    use cretula::storage::{LocalChange, UpperKind, UpperTable};
    let mark = cretula::storage::log::PURGE_DONE_UPPER_ID;
    let compact = |b: &mut LogBackend<OsVfs>| {
        let generation = b.meta().generation;
        let mut m = b.maintain().expect("maintain");
        let plan = {
            let s = m.snapshot().expect("snapshot");
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: UUID, generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local hash"),
                keep: reachable(&*s, &replay::WALKER).expect("reachable"),
            }
        };
        m.rewrite(&plan, &replay::WALKER).expect("compact");
    };

    // Attack path: Purge 1 -> app overwrites (0x0E5E, "purge-done") with a
    // 48-byte value sharing Purge 1's source suffix -> Compact -> reopen
    // without declaring 0x0E5E -> Purge 2 must refuse and keep app data.
    {
        let d = fresh_dir("compact-0e5e-launder");
        let z2 = rec("t", "z2", vec![("name", s("second-secret-launder")), ("tag", s("delta"))]);
        let source_1 = {
            let mut b = LogBackend::create(OsVfs, &d.0, NAME, cfg()).expect("store");
            let z = seeded(&mut b);
            raw(&mut b, "second", &[("t", "z2", Some(&z2))]);
            with_judge(|j| {
                let req = request(&b, &z);
                let pv = trash::preview_purge(&b, &req, j).expect("preview 1");
                let claim = purge_claim(&req, pv.plan_hash);
                let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
                assert!(matches!(out, Ok(PurgeOutcome::Done { generation: 1 })), "{out:?}");
            });
            let (_, src) = cretula::storage::log::finished_purge(b.snapshot().expect("s").local()).expect("purge 1 mark");
            src
        };
        let mut forged = vec![0xAAu8; 32];
        forged.extend_from_slice(&source_1.0.to_be_bytes());
        forged.extend_from_slice(&source_1.1.to_be_bytes());
        assert_eq!(forged.len(), 48);
        {
            let mut declared = cfg();
            declared.upper.push(UpperTable { id: mark, name: "app", kind: UpperKind::Authoritative });
            let mut b = LogBackend::open(OsVfs, &d.0, NAME, declared).expect("open declared");
            let mut t = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
            t.set_local(LocalChange::PutUpper { table: mark, key: b"purge-done".to_vec(), value: forged.clone() }).expect("put");
            let hd = t.head();
            t.commit(hd, Durability::Full).expect("commit");
            compact(&mut b);
            assert_eq!(b.meta().generation, 2);
        }
        let mut b = LogBackend::open(OsVfs, &d.0, NAME, cfg()).expect("open omitting 0x0E5E");
        with_judge(|j| {
            let req = request(&b, &z2);
            let pv = trash::preview_purge(&b, &req, j).expect("preview 2");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(
                matches!(&out, Ok(PurgeOutcome::MaskedPendingRewrite { reason: PendingReason::Rewrite(r) }) if r.contains("purge-mark-table-in-use")),
                "Compact must not launder app 0x0E5E data: {out:?}"
            );
        });
        assert_eq!(b.snapshot().expect("snapshot").local().upper.get(&(mark, b"purge-done".to_vec())), Some(&forged));
    }

    // Legitimate path: Purge 1 -> normal commit -> Compact -> Purge 2 succeeds.
    {
        let d = fresh_dir("compact-0e5e-legit");
        let z2 = rec("t", "z2", vec![("name", s("second-secret-legit")), ("tag", s("delta"))]);
        let mut b = LogBackend::create(OsVfs, &d.0, NAME, cfg()).expect("store");
        let z = seeded(&mut b);
        raw(&mut b, "second", &[("t", "z2", Some(&z2))]);
        with_judge(|j| {
            let req = request(&b, &z);
            let pv = trash::preview_purge(&b, &req, j).expect("preview 1");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(matches!(out, Ok(PurgeOutcome::Done { generation: 1 })), "{out:?}");
        });
        raw(&mut b, "after-p1", &[]);
        compact(&mut b);
        assert_eq!(b.meta().generation, 2);
        with_judge(|j| {
            let req = request(&b, &z2);
            let pv = trash::preview_purge(&b, &req, j).expect("preview 2");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(matches!(out, Ok(PurgeOutcome::Done { generation: 3 })), "legitimate Purge->Compact->Purge must succeed: {out:?}");
        });
    }
}

/// A resume whose directory sync under its locks fails again
/// on a rename an earlier call made renamed nothing this time; confirmed,
/// it gives the renamed file's head.
#[test]
fn a_resume_that_only_rechecks_a_rename_wrote_nothing() {
    let d = fresh_dir("receipt");
    interrupted(&d.0, Left::Valid);
    let vfs = Faults::default();
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.fail_dir_sync = true;
    });
    let first = trash::purge_resume_receipt_on(vfs, &path_of(&d), None, NOW);
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, renamed_now: true, .. }) = &first.result else { panic!("{first:?}") };
    let evidence = *evidence;
    assert!(first.call.renamed && !first.call.rewritten && first.call.head == Some(evidence.head), "adopted, not written by this call: {:?}", first.call);
    let vfs = Faults::default();
    vfs.set(|p| p.dir_syncs_until_fail = 2);
    let again = trash::purge_resume_receipt_on(vfs, &path_of(&d), Some(&evidence), NOW);
    assert!(matches!(&again.result, Ok(PurgeProgress::RenamedUnconfirmed { renamed_now: false, .. })), "{again:?}");
    assert_eq!(
        again.call,
        trash::PurgeCall { head: Some(evidence.head), ..trash::PurgeCall::default() },
        "this call wrote, rewrote, and renamed nothing; the file in place is the evidence's"
    );
    let done = trash::purge_resume_receipt_on(Faults::default(), &path_of(&d), Some(&evidence), NOW);
    assert!(matches!(done.result, Ok(PurgeProgress::Done { wrote: false, .. })), "{done:?}");
    assert_eq!((done.call.store, done.call.renamed, done.call.head), (false, false, Some(evidence.head)));
}

/// Hides the pending rewrite and arms `vfs` to put `bytes` back when the
/// writer lock is taken for the `lock`-th time.
fn appear_on_lock(d: &Dir, vfs: &Faults, bytes: &[u8], lock: u32) {
    let pending = pending_of(d);
    assert!(std::fs::read(&pending).expect("candidate") == bytes, "the bytes are this purge's rewrite");
    std::fs::remove_file(&pending).expect("hide the candidate until the lock");
    vfs.set(|p| {
        p.refuse_new_pending = true;
        p.place_on_lock = lock;
        p.late_pending = Some((pending, bytes.to_vec()));
    });
}

/// The resume's kept maintenance is the one that adopts a candidate which
/// was not on disk for the open or the maintenance before it. That adoption
/// is this call's: `Done` with `wrote`, `renamed`, and the new file's head,
/// with evidence and without it. A confirmation of evidence alone would
/// report that this call wrote nothing.
#[test]
fn a_candidate_that_appears_as_maintenance_locks_is_reported_adopted() {
    for with_evidence in [false, true] {
        let d = fresh_dir(&format!("late-adopt-{with_evidence}"));
        let (purge_id, rewrite) = interrupted(&d.0, Left::Valid);
        let evidence = evidence_of_pending(&d, &format!("late-adopt-twin-{with_evidence}"));
        assert_eq!(evidence.purge_id, purge_id);
        let vfs = Faults::default();
        // Lock 1 is the maintenance the resume drops; lock 2 is the one it keeps.
        appear_on_lock(&d, &vfs, &rewrite, 2);
        let old = std::fs::read(d.0.join(format!("{NAME}.vlog"))).expect("store file");
        let recovery = with_evidence.then_some(evidence);
        let r = trash::purge_resume_receipt_on(vfs.clone(), &path_of(&d), recovery.as_ref(), NOW);
        let locks = vfs.0.lock().expect("plan").writer_locks;
        assert!(
            matches!(r.result, Ok(PurgeProgress::Done { purge_id: p, generation: 1, wrote: true, after: None }) if p == purge_id),
            "with_evidence {with_evidence}, locks {locks}: {:?}",
            r.result
        );
        assert!(r.call.renamed && !r.call.rewritten && r.call.head == Some(evidence.head), "with_evidence {with_evidence}: {:?}", r.call);
        assert!(std::fs::read(d.0.join(format!("{NAME}.vlog"))).expect("store file") == rewrite, "the candidate that appeared was adopted");
        assert!(std::fs::read(d.0.join(format!("{NAME}.vlog"))).expect("store file") != old);
        finished(&d, "late-adopt");
    }
}

/// Evidence of this purge (same store, genesis, and purge id) that differs
/// in only `head`, `local_hash`, or `source` does not adopt the candidate,
/// including when the candidate appears as the kept maintenance takes its
/// lock. The pending file and the store file stay byte for byte.
#[test]
fn same_purge_evidence_differing_in_one_field_is_not_adopted() {
    for (at, late) in [("head", false), ("local_hash", false), ("source", true)] {
        let d = fresh_dir(&format!("ev-field-{at}-{late}"));
        let (purge_id, rewrite) = interrupted(&d.0, Left::Valid);
        let evidence = evidence_of_pending(&d, &format!("ev-field-twin-{at}-{late}"));
        assert_eq!(evidence.purge_id, purge_id);
        let forged = match at {
            "head" => RenamedRewrite { head: cretula::storage::Head { commit: h(0x44), ..evidence.head }, ..evidence },
            "local_hash" => RenamedRewrite { local_hash: h(0x55), ..evidence },
            "source" => RenamedRewrite { source: (evidence.source.0, evidence.source.1.saturating_add(1)), ..evidence },
            _ => unreachable!(),
        };
        assert_eq!((forged.store_uuid, forged.genesis, forged.purge_id), (evidence.store_uuid, evidence.genesis, evidence.purge_id));
        let vlog = d.0.join(format!("{NAME}.vlog"));
        let old = std::fs::read(&vlog).expect("store file");
        let vfs = Faults::default();
        if late {
            appear_on_lock(&d, &vfs, &rewrite, 2);
        } else {
            vfs.set(|p| p.refuse_new_pending = true);
        }
        let r = trash::purge_resume_receipt_on(vfs.clone(), &path_of(&d), Some(&forged), NOW);
        let locks = vfs.0.lock().expect("plan").writer_locks;
        assert!(
            matches!(&r.result, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: got })) if *got == "candidate"),
            "{at} late {late}, locks {locks}: {:?}",
            r.result
        );
        assert!(!r.call.renamed && !r.call.rewritten, "{at}: this call adopted nothing: {:?}", r.call);
        assert!(std::fs::read(pending_of(&d)).expect("kept") == rewrite, "{at}: the pending file is kept byte for byte");
        assert!(std::fs::read(&vlog).expect("store file") == old, "{at}: the store file is the old one");
        let vfs = Faults::default();
        vfs.set(|p| p.refuse_new_pending = true);
        let adopted = trash::purge_resume_on(vfs, &path_of(&d), Some(&evidence), NOW);
        assert!(matches!(adopted, Ok(PurgeProgress::Done { purge_id: p, generation: 1, .. }) if p == purge_id), "{at}: {adopted:?}");
        assert!(std::fs::read(&vlog).expect("store file") == rewrite, "{at}: the matching evidence adopts that file");
        finished(&d, at);
    }
}

/// The rewrite checked the new file before it returned. A read of that
/// file failing afterwards still reports the head the check already
/// verified: `Done` does not arrive without it.
#[test]
fn a_finished_rewrite_reports_its_verified_head_when_a_later_read_fails() {
    let d = fresh_dir("head-after");
    interrupted(&d.0, Left::Absent);
    let vfs = Faults::default();
    vfs.set(|p| p.fail_vlog_open_after = 2);
    let r = trash::purge_resume_receipt_on(vfs, &path_of(&d), None, NOW);
    assert!(matches!(r.result, Ok(PurgeProgress::Done { generation: 1, wrote: true, after: None, .. })), "{:?}", r.result);
    let fresh = open_os(&path_of(&d)).expect("the renamed file opens").head();
    assert_eq!(r.call.head, Some(fresh), "verified head, not a later sample: {:?}", r.call);
    assert!(r.call.rewritten && r.call.renamed, "{:?}", r.call);
    finished(&d, "head-after");
}

/// Another purge finishes in the gap after the first maintenance releases
/// its locks and before the next one. This call must not report the earlier
/// purge, or that purge's head, as its own `Done`.
#[test]
fn a_purge_finished_between_maintenance_locks_is_not_reported_as_this_one() {
    for with_evidence in [false, true] {
        let d = fresh_dir(&format!("between-locks-{with_evidence}"));
        let (p1, pending) = interrupted(&d.0, Left::Valid);
        let evidence = evidence_of_pending(&d, &format!("between-locks-twin-{with_evidence}"));
        assert_eq!(evidence.purge_id, p1);
        let vlog = d.0.join(format!("{NAME}.vlog"));
        let vlog_before = std::fs::read(&vlog).expect("store before the other purge");
        let pending_bytes = std::fs::read(pending_of(&d)).expect("candidate");
        assert_eq!(pending_bytes, pending);
        let done = trash::purge_resume_os(&path_of(&d), None);
        assert!(matches!(done, Ok(PurgeProgress::Done { purge_id, generation: 1, .. }) if purge_id == p1), "{done:?}");
        let a = rec("t", "a", vec![("name", s("ann")), ("tag", s("alpha"))]);
        let mut b = LogBackend::open(OsVfs, &d.0, NAME, cfg()).expect("open after the first purge");
        let p2 = with_judge(|j| {
            let req = request(&b, &a);
            let pv = trash::preview_purge(&b, &req, j).expect("preview");
            let claim = purge_claim(&req, pv.plan_hash);
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent(&pv), &approve(&pv), j, &PurgeOptions::new(NOW));
            assert!(matches!(out, Ok(PurgeOutcome::Done { generation: 2, .. })), "{out:?}");
            cretula::storage::log::finished_purge(b.snapshot().expect("s").local()).expect("mark").0
        });
        assert_ne!(p2, p1);
        let other = std::fs::read(&vlog).expect("the other purge's file");
        drop(b);
        std::fs::write(&vlog, &vlog_before).expect("restore the interrupted store");
        std::fs::write(pending_of(&d), &pending_bytes).expect("restore the candidate");
        let _ = std::fs::remove_file(d.0.join(format!("{NAME}.vidx")));
        let _ = std::fs::remove_file(d.0.join(format!("{NAME}.vidx.tmp")));
        std::fs::remove_file(pending_of(&d)).expect("hide the candidate until the lock");
        let vfs = Faults::default();
        vfs.set(|p| {
            p.refuse_new_pending = true;
            p.place_on_lock = 1;
            p.late_pending = Some((pending_of(&d), pending_bytes.clone()));
            p.swap_after_unlock = 1;
            p.swap_store = Some((vlog.clone(), other.clone()));
        });
        let recovery = with_evidence.then_some(evidence);
        let r = trash::purge_resume_receipt_on(vfs.clone(), &path_of(&d), recovery.as_ref(), NOW);
        let (locks, unlocks) = {
            let plan = vfs.0.lock().expect("plan");
            (plan.writer_locks, plan.writer_unlocks)
        };
        assert_eq!(std::fs::read(&vlog).expect("store file"), other, "with_evidence {with_evidence}: locks {locks} unlocks {unlocks}");
        assert!(
            !matches!(r.result, Ok(PurgeProgress::Done { purge_id, .. }) if purge_id == p1),
            "with_evidence {with_evidence}: stale purge reported: {:?}",
            r.result
        );
        assert_ne!(r.call.head, Some(evidence.head), "with_evidence {with_evidence}: stale head: {:?}", r.call);
        if with_evidence {
            assert!(matches!(r.result, Err(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { .. }))), "{:?}", r.result);
        } else {
            assert!(matches!(r.result, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "{:?}", r.result);
        }
    }
}

/// The new file is written and synced, then its rename fails. The receipt
/// says this call wrote that file and did not rename it.
#[test]
fn a_synced_candidate_whose_rename_fails_was_written() {
    let d = fresh_dir("rename-kept");
    interrupted(&d.0, Left::Absent);
    let vfs = Faults::default();
    vfs.set(|p| p.refuse_renames = 1);
    let r = trash::purge_resume_receipt_on(vfs, &path_of(&d), None, NOW);
    assert!(r.call.rewritten && !r.call.renamed, "the synced candidate was not renamed: {:?}", r.call);
    assert!(pending_of(&d).exists(), "the candidate is kept");
    assert!(matches!(r.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, .. })), "{:?}", r.result);
}

/// Mythos C-4: `rebuild` leaves the old store file beside the store
/// (`<name>-backup-<txn>.vlog`, or `.vlog.tmp` when the rebuild was cut
/// short), which a purge does not rewrite. The formal preview names both
/// (names only), and names no other store's file or extension.
#[test]
fn mythos_c4_the_formal_preview_names_the_engine_copies_beside_the_store() {
    let dir = pf::Dir::new("engine-copies");
    pf::create(OsVfs, &dir.0);
    let at = pf::path(&dir.0);
    let snap = open_os(&at).expect("snapshot");
    let req = pf::request(&snap, &pf::secret(), "purger", "copies");
    assert!(trash::preview_purge_local(&snap, &req).expect("preview").engine_copies.is_empty(), "none yet");
    drop(snap);
    let copy = format!("{}-backup-7.vlog", pf::NAME);
    let left = format!("{}-backup-8.vlog.tmp", pf::NAME);
    let vlog = std::fs::read(dir.0.join(format!("{}.vlog", pf::NAME))).expect("store file");
    std::fs::write(dir.0.join(&copy), &vlog).expect("the copy rebuild publishes");
    std::fs::write(dir.0.join(&left), &vlog).expect("the copy an interrupted rebuild leaves");
    std::fs::write(dir.0.join(format!("{}-backup-9.vidx", pf::NAME)), b"not a store copy").expect("another extension");
    std::fs::write(dir.0.join("other-backup-7.vlog"), b"another store").expect("another store's copy");
    let snap = open_os(&at).expect("snapshot");
    let pv = trash::preview_purge_local(&snap, &req).expect("preview");
    assert_eq!(pv.engine_copies, vec![copy.clone(), left.clone()]);
    assert_eq!(trash::engine_copies(&dir.0, pf::NAME).expect("list"), pv.engine_copies);
    let holding = dir.holding(pf::SECRET.as_bytes());
    assert!(holding.contains(&copy) && holding.contains(&left), "both copies hold the value the purge erases: {holding:?}");
}