// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal rebuild loss measurements over a real Git history and a rebuilt store.

#![cfg(all(unix, feature = "admin", feature = "raw"))]

mod e4_common;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::commit;
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Sig};
use cretula::gitsrc::Git;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::j1_anchor::write_anchor_file;
use cretula::prolly;
use cretula::rebuild::{self, OsRebuild, RebuildOutcome};
use cretula::rebuild_authorization::{AuthRole, Counts};
use cretula::record;
use cretula::replay;
use cretula::storage::log::LogBackend;
use cretula::storage::vfs::OsVfs;
use cretula::storage::{self, Backend, BackendRead, Durability, LocalChange, ObjKind, ReadStore, SpaceBudget, StorePath, WriteClass};

use replay_common::{T0, at, header, header_file, rec};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str], time: i64) -> String {
    let date = format!("{time} +0000");
    let out = Command::new("git")
        .arg("-C").arg(dir)
        .args(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .stdin(Stdio::null())
        .output().expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("git output").trim().to_owned()
}

fn write(repo: &Path, rel: &str, bytes: &[u8]) {
    let p = repo.join(rel);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, bytes).expect("write");
}

fn anchor() -> AnchorStatement {
    let seed = e4_common::seed(61);
    let pk = e4_common::public_key(&seed);
    let mut statement = AnchorStatement {
        seq: 0, prev: None, owner_keys: vec![PublicKey::Ed25519(pk)], maintainer_keys: vec![],
        release_keys: vec![], automation_keys: vec![], revoked: vec![], release_floor: 0,
        withdrawn: vec![], sigs: vec![],
    };
    let message = statement.signing_message().expect("anchor message");
    statement.sigs = vec![Sig::ed25519(pk, e4_common::sshsig_sign(&seed, NAMESPACE, &message))];
    statement
}

fn add_note(repo: &Path, value: &str, time: i64) -> (String, Hash) {
    let note = rec("note", "x", &[("text", value)]);
    let version = record::hash_full(&note.encode().expect("record bytes")).expect("version hash");
    let (p, bytes) = at("note", "a", &[note]);
    write(repo, &p, &bytes);
    let (p, bytes) = header_file(&header(value, &[("note", "x")], &[]));
    write(repo, &p, &bytes);
    git(repo, &["add", "-A"], time);
    git(repo, &["commit", "-qm", value], time);
    (git(repo, &["rev-parse", "HEAD"], time), version)
}

fn object_sets(s: &dyn BackendRead) -> (BTreeSet<Hash>, BTreeSet<Hash>) {
    let mut commits = BTreeSet::new();
    let mut versions = BTreeSet::new();
    for h in storage::reachable(s, &replay::WALKER).expect("retained closure") {
        let object = s.object(&h).expect("read object").expect("reachable object");
        match object.kind {
            ObjKind::COMMIT => commits.insert(h),
            ObjKind::RECORD => versions.insert(h),
            _ => continue,
        };
    }
    (commits, versions)
}

#[derive(Clone, Copy, Debug)]
enum OffChain {
    Tag,
    Checkpoint,
    TwoTags,
    TwoTagsAndProposal,
    None,
}

fn attach_off_chain(store: &mut LogBackend<OsVfs>, side: &dyn BackendRead, cp: &rebuild::Checkpoint, case: OffChain) -> Hash {
    let mut txn = store.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("attach");
    let head = txn.head();
    commit::set_ref(&mut *txn, "tag/keep", head.commit).expect("matching tag");
    match case {
        OffChain::Tag | OffChain::TwoTags | OffChain::TwoTagsAndProposal => {
            rebuild::copy_closure(side, &mut *txn, &[cp.commit]).expect("side commit closure");
            commit::set_ref(&mut *txn, "tag/side", cp.commit).expect("off-chain tag");
            if matches!(case, OffChain::TwoTags | OffChain::TwoTagsAndProposal) {
                commit::set_ref(&mut *txn, "tag/also-side", cp.commit).expect("second off-chain tag");
            }
            if matches!(case, OffChain::TwoTagsAndProposal) {
                commit::set_ref(&mut *txn, "proposal/side", cp.commit).expect("retained proposal");
            }
        }
        OffChain::Checkpoint => {
            // Copy the original checkpoint tree and replay state from the
            // other branch, preserving the active store's replay state.
            let (_, side_roots) = rebuild::local_roots(side).expect("side roots");
            let (state, mut roots) = rebuild::local_roots(&*txn).expect("local roots");
            let key = cp.commit.0.to_vec();
            let entry = prolly::get(&StoreNodes(side), &side_roots.checkpoints, &key).expect("get").expect("entry");
            rebuild::copy_closure(side, &mut *txn, &[entry]).expect("checkpoint closure");
            let edits = BTreeMap::from([(key, Some(entry))]);
            let update = prolly::apply(&StoreNodes(&*txn), &roots.checkpoints, &edits).expect("checkpoint tree");
            write_nodes(&mut *txn, &update.nodes).expect("nodes");
            roots.checkpoints = update.root;
            let pointer = replay::pending_object(&mut *txn, state, &roots).expect("local pointer");
            txn.set_local(LocalChange::SetPending(pointer)).expect("set checkpoint root");
        }
        OffChain::None => {}
    }
    let tail = rec("note", "unused", &[("text", "unreferenced")]);
    let tail = txn.put_object(ObjKind::RECORD, &tail.encode().expect("tail record")).expect("tail object");
    txn.commit(head, Durability::Full).expect("publish local roots");
    tail
}

#[test]
#[allow(clippy::too_many_lines)]
fn rebuild_counts_retained_objects() {
    let cases = [OffChain::Tag, OffChain::Checkpoint, OffChain::TwoTags, OffChain::TwoTagsAndProposal, OffChain::None];
    for (index, case) in cases.into_iter().enumerate() {
        let root = Scratch(std::env::temp_dir().join(format!("dd-rebuild-auth-{}-{index}", std::process::id())));
        fs::create_dir(&root.0).expect("scratch");
        let repo = root.0.join("repo");
        let stores = root.0.join("stores");
        fs::create_dir(&repo).expect("repo");
        fs::create_dir(&stores).expect("stores");
        git(&repo, &["init", "-qb", "main"], T0);
        let anchor = anchor();
        let genesis = anchor.id().expect("genesis pin");
        write(&repo, "trust/anchor.vtx", &write_anchor_file(&[anchor]).expect("anchor file"));
        let (base, _) = add_note(&repo, "base", T0);
        let (old_tip, _) = add_note(&repo, "main", T0 + 10);
        git(&repo, &["switch", "-qc", "side", &base], T0);
        let (side_tip, side_version) = add_note(&repo, "side", T0 + 10);

        // Recreate main's same trees and times under different Git IDs.
        let base_tree = git(&repo, &["rev-parse", &format!("{base}^{{tree}}")], T0);
        let main_tree = git(&repo, &["rev-parse", &format!("{old_tip}^{{tree}}")], T0);
        let new_base = git(&repo, &["commit-tree", &base_tree, "-m", "new base message"], T0);
        let target = git(&repo, &["commit-tree", &main_tree, "-p", &new_base, "-m", "new main message"], T0 + 10);
        git(&repo, &["update-ref", "refs/heads/rebuilt", &target], T0);
        assert_ne!(target, old_tip);

        let mut git = Git::open(&repo).expect("source");
        let at = StorePath { dir: &stores, name: "active", store_uuid: [7; 16], genesis };
        let cfg = replay::engine_config(at.store_uuid, at.genesis);
        let opts = OsRebuild { now_ms: 1, source_ref: Some("rebuilt"), ..OsRebuild::default() };
        let replay_opts = replay::formal_options(opts.now_ms);
        let mut side = LogBackend::create(OsVfs, &stores, "side", cfg.clone()).expect("side store");
        replay::load_git(&mut side, &mut git, &side_tip, &replay_opts).expect("replay side");
        let cp = rebuild::record_checkpoint(&mut side).expect("record side checkpoint");
        let mut old = LogBackend::create(OsVfs, &stores, at.name, cfg).expect("old store");
        replay::load_git(&mut old, &mut git, &old_tip, &replay_opts).expect("replay old main");
        let tail = attach_off_chain(&mut old, &*side.snapshot().expect("side snapshot"), &cp, case);
        let snapshot = old.snapshot().expect("old snapshot");
        assert!(snapshot.object(&tail).expect("read tail").is_some());
        let (old_commits, old_versions) = object_sets(&*snapshot);
        let (_, side_versions) = object_sets(&*side.snapshot().expect("side snapshot"));
        assert!(!old_versions.contains(&tail));
        if matches!(case, OffChain::Checkpoint) {
            assert!(rebuild::checkpoints(&*snapshot).expect("old checkpoints").contains_key(&cp.commit));
        }
        drop(snapshot);
        drop(old);
        drop(side);

        let files = || -> BTreeMap<PathBuf, Vec<u8>> {
            fs::read_dir(&stores).expect("store files").map(|file| {
                let path = file.expect("file").path();
                let bytes = fs::read(&path).expect("read file");
                (path, bytes)
            }).collect()
        };
        let before = files();
        let p = rebuild::preview_losses_os(&at, &mut git, &target, &opts).expect("count preview");
        if matches!(case, OffChain::None) {
            let history_only = OsRebuild { allow_history_only: true, ..opts.clone() };
            let owner = rebuild::preview_losses_os(&at, &mut git, &target, &history_only).expect("history-only preview");
            assert_eq!(owner.loss, Some((Counts::ZERO, AuthRole::Owner)));
        }
        assert_eq!(files(), before, "preview leaves all store files alone");
        let RebuildOutcome::Published(r) = p.preview.outcome else { panic!("expected a matching main") };
        assert!(r.moved.iter().any(|(name, _)| name == "tag/keep"));
        let (refs, lost_side) = match case {
            OffChain::Tag => {
                assert_eq!(r.not_moved, ["tag/side"]);
                (1, true)
            }
            OffChain::Checkpoint => {
                assert_eq!(r.not_moved, [format!("checkpoint {} (off the old main chain)", cp.commit.to_hex())]);
                (1, true)
            }
            OffChain::TwoTags | OffChain::TwoTagsAndProposal => {
                assert_eq!(r.not_moved, ["tag/also-side", "tag/side"]);
                (2, matches!(case, OffChain::TwoTags))
            }
            OffChain::None => (0, false),
        };
        let mut ref_source = Git::open(&repo).expect("ref resolver");
        let opts = OsRebuild { accept_not_moved: r.requires_accept, ..opts };
        let applied = rebuild::apply_os(&at, &mut git, &mut ref_source, &target, &opts, r.base, r.plan);
        assert!(applied.progress.published(), "{:?}", applied.result);
        let new = storage::open_os(&at).expect("new snapshot");
        let new_steps = rebuild::chain_steps(&new).expect("new chain");
        let (new_commits, new_versions) = object_sets(&new);
        let published_main: BTreeSet<_> = new_steps.iter().map(|s| s.commit).collect();
        assert_eq!(published_main.len(), 2);
        assert!(p.preview.old_steps.iter().zip(&new_steps).all(|(a, b)| a.commit != b.commit && a.state_hash == b.state_hash));
        assert_eq!(old_commits.contains(&cp.commit), !matches!(case, OffChain::None));
        assert_eq!(new_commits.contains(&cp.commit), matches!(case, OffChain::TwoTagsAndProposal));
        let lost_versions: BTreeSet<_> = old_versions.difference(&new_versions).copied().collect();
        if lost_side {
            // The side branch adds one data version and its session header.
            assert_eq!(lost_versions.len(), 2);
            assert!(lost_versions.contains(&side_version));
            assert_eq!(lost_versions, side_versions.difference(&new_versions).copied().collect());
        } else {
            assert!(lost_versions.is_empty());
        }
        let counts = Counts { refs, commits: u64::from(lost_side), versions: 2 * u64::from(lost_side) };
        let role = if counts.is_zero() { AuthRole::Maintainer } else { AuthRole::Owner };
        assert_eq!(p.loss, Some((counts, role)), "{case:?}");
        println!("{case:?}: old/new commits {}/{}, old/new versions {}/{}, {counts:?}", old_commits.len(), new_commits.len(), old_versions.len(), new_versions.len());
    }
}
