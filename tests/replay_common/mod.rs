// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared pieces of the replay tests: an in-memory Git source, dump
//! file builders, and readouts of the store.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::dump;
use cretula::error::{Error, Result};
use cretula::evidence::AnchorStatement;
use cretula::hash::sha256::sha256;
use cretula::j1_anchor::{Candidate, CandidateFault, write_anchor_file};
use cretula::record::{Field, Record};
use cretula::replay::{self, GitCommit, PathChange, PathRead, Source};
use cretula::session::{Session, SessionKind};
use cretula::storage::{Backend, BackendRead};
use cretula::systables::{self, SystemRecord};
use cretula::vtx;

pub const T0: i64 = 1_700_000_000;

/// One commit of the in-memory repository: its whole tree.
#[derive(Clone, Debug)]
pub struct FakeCommit {
    pub oid: Vec<u8>,
    pub parents: Vec<Vec<u8>>,
    pub secs: i64,
    pub tree: BTreeMap<String, Vec<u8>>,
}

/// An in-memory Git repository. Changes are computed from whole trees;
/// every changed path is classified with the strict loader.
#[derive(Clone, Debug, Default)]
pub struct Fake {
    pub id_len: usize,
    pub commits: BTreeMap<Vec<u8>, FakeCommit>,
    pub order: Vec<Vec<u8>>,
    /// `commit_changes` of this commit fails (a source failure).
    pub fail_at: Option<Vec<u8>>,
    /// Paths read by `commit_changes`, per call.
    pub reads: Vec<Vec<Vec<u8>>>,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Fake {
    pub fn new(id_len: usize) -> Fake {
        Fake {
            id_len,
            ..Fake::default()
        }
    }

    /// Adds a commit; returns its id.
    pub fn commit(&mut self, parents: &[&[u8]], secs: i64, tree: BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let n = self.order.len();
        let mut oid = sha256(format!("fake-commit/{n}/{secs}").as_bytes())[..self.id_len].to_vec();
        oid[0] |= 1;
        let c = FakeCommit {
            oid: oid.clone(),
            parents: parents.iter().map(|p| p.to_vec()).collect(),
            secs,
            tree,
        };
        self.commits.insert(oid.clone(), c);
        self.order.push(oid.clone());
        oid
    }

    /// The tree of `parent` with `edits` applied (`None` deletes).
    pub fn tree_after(&self, parent: Option<&[u8]>, edits: &[(&str, Option<Vec<u8>>)]) -> BTreeMap<String, Vec<u8>> {
        let mut t = parent.map(|p| self.commits[p].tree.clone()).unwrap_or_default();
        for (p, v) in edits {
            match v {
                Some(b) => {
                    t.insert((*p).to_owned(), b.clone());
                }
                None => {
                    t.remove(*p);
                }
            }
        }
        t
    }

    /// A commit on `parent` with `edits`.
    pub fn child(&mut self, parent: Option<&[u8]>, secs: i64, edits: &[(&str, Option<Vec<u8>>)]) -> Vec<u8> {
        let tree = self.tree_after(parent, edits);
        let parents: Vec<&[u8]> = parent.into_iter().collect();
        self.commit(&parents, secs, tree)
    }

    fn blob_id(&self, bytes: &[u8]) -> Vec<u8> {
        sha256(bytes)[..self.id_len].to_vec()
    }
}

impl Source for Fake {
    fn id_len(&self) -> usize {
        self.id_len
    }

    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>> {
        self.commits
            .keys()
            .find(|k| hex(k) == rev)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
        let mut out = Vec::new();
        let mut cur = target.to_vec();
        loop {
            if stop == Some(cur.as_slice()) {
                break;
            }
            let c = self.commits.get(&cur).ok_or(Error::NotFound)?;
            out.push(GitCommit {
                oid: c.oid.clone(),
                tree: c.oid.clone(),
                parents: c.parents.clone(),
                committer_secs: c.secs,
            });
            match c.parents.first() {
                Some(p) => cur = p.clone(),
                None if stop.is_some() => return Ok(None),
                None => break,
            }
        }
        out.reverse();
        Ok(Some(out))
    }

    fn commit_changes(&mut self, gc: &GitCommit) -> Result<Vec<PathChange>> {
        if self.fail_at.as_deref() == Some(gc.oid.as_slice()) {
            return Err(Error::Io(std::io::Error::other("git object is missing")));
        }
        let c = &self.commits[&gc.oid];
        let empty = BTreeMap::new();
        let base = c.parents.first().map_or(&empty, |p| &self.commits[p].tree);
        let paths: BTreeSet<&String> = base.keys().chain(c.tree.keys()).collect();
        let mut out = Vec::new();
        for p in paths {
            if base.get(p) == c.tree.get(p) || p.starts_with("trust/") {
                continue;
            }
            let read = match c.tree.get(p) {
                None => PathRead::Absent,
                Some(bytes) => match dump::classify(p, bytes) {
                    Ok(file) => PathRead::Usable {
                        blob: self.blob_id(bytes),
                        file,
                    },
                    Err(reason) => PathRead::Bad {
                        blob: self.blob_id(bytes),
                        reason: reason.code().to_owned(),
                    },
                },
            };
            out.push(PathChange {
                path: p.as_bytes().to_vec(),
                read,
            });
        }
        self.reads.push(out.iter().map(|c| c.path.clone()).collect());
        Ok(out)
    }

    /// `trust/anchor.vtx` of the commit's tree when a change of the commit
    /// is at that path or under it: the file, a directory there (a bad
    /// file), or nothing.
    fn anchor_candidate(&mut self, gc: &GitCommit) -> Result<Option<Candidate>> {
        let c = &self.commits[&gc.oid];
        let empty = BTreeMap::new();
        let base = c.parents.first().map_or(&empty, |p| &self.commits[p].tree);
        let at = |p: &String| p.as_str() == ANCHOR_PATH || p.starts_with(&format!("{ANCHOR_PATH}/"));
        let touched = base.keys().chain(c.tree.keys()).any(|p| at(p) && base.get(p) != c.tree.get(p));
        if !touched {
            return Ok(None);
        }
        Ok(Some(match c.tree.get(ANCHOR_PATH) {
            Some(bytes) => Candidate::from_bytes(bytes),
            None if c.tree.keys().any(at) => Candidate::Bad(CandidateFault::Blob(dump::BadReason::NotBlob)),
            None => Candidate::Absent,
        }))
    }
}

/// Path of the anchor file.
pub const ANCHOR_PATH: &str = "trust/anchor.vtx";

/// `(path, bytes)` of the anchor file holding `statements` (each one's CE).
pub fn anchor_file(statements: &[Vec<u8>]) -> (String, Vec<u8>) {
    let s: Vec<AnchorStatement> = statements.iter().map(|b| AnchorStatement::decode(b).expect("statement")).collect();
    (ANCHOR_PATH.to_owned(), write_anchor_file(&s).expect("anchor file"))
}

/// A memory store under `cfg` whose effective anchor chain is `statements`,
/// made the way every store gets one: a replayed Git commit (time `secs`)
/// that holds only `trust/anchor.vtx`. Local commits on top of it are
/// graded with that chain.
pub fn anchored(cfg: cretula::storage::BackendConfig, statements: &[Vec<u8>], secs: i64) -> cretula::storage::mem::MemBackend {
    let mut b = cretula::storage::mem::MemBackend::new(cfg).expect("backend");
    load_anchor(&mut b, statements, secs);
    b
}

/// Replays into the empty store `b` the one Git commit (time `secs`) that
/// holds only `trust/anchor.vtx` with `statements`.
pub fn load_anchor(b: &mut dyn Backend, statements: &[Vec<u8>], secs: i64) {
    let mut g = Fake::new(20);
    let c = g.child(None, secs, &[(ANCHOR_PATH, Some(anchor_file(statements).1))]);
    replay::load_git(b, &mut g, &hex(&c), &replay::Options::new(secs * 1000)).expect("load the anchor");
}

// ---------------------------------------------------------------- files

pub fn nonce_of(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

/// A record whose nonces follow from the values (same value, same nonce).
pub fn rec(table: &str, id: &str, fields: &[(&str, &str)]) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .iter()
            .map(|(n, v)| Field {
                name: (*n).to_owned(),
                nonce: nonce_of(&format!("v/{n}/{v}")),
                value: Value::Str((*v).to_owned()),
            })
            .collect(),
    }
}

/// A record with explicit `(name, int value, nonce byte)` fields.
pub fn rec_n(table: &str, id: &str, fields: &[(&str, i64, u8)]) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .iter()
            .map(|(n, v, b)| Field {
                name: (*n).to_owned(),
                nonce: [*b; 16],
                value: Value::Int(*v),
            })
            .collect(),
    }
}

pub fn path_of(table: &str, scope: &str) -> String {
    if scope == dump::SINGLE_SCOPE {
        format!("db/{table}.vtx")
    } else {
        format!("db/{table}/{scope}.vtx")
    }
}

/// File bytes of `records` under header `table`/`scope`.
pub fn file(table: &str, scope: &str, records: &[Record]) -> Vec<u8> {
    let d = vtx::Dump {
        table: table.to_owned(),
        scope: scope.to_owned(),
        records: records
            .iter()
            .map(|r| vtx::Record::Live {
                id: r.id.clone(),
                fields: r.fields.clone(),
            })
            .collect(),
    };
    vtx::write(&d).expect("write").into_bytes()
}

/// `(path, bytes)` of a one-record file in table `table`, scope `scope`.
pub fn at(table: &str, scope: &str, records: &[Record]) -> (String, Vec<u8>) {
    (path_of(table, scope), file(table, scope, records))
}

/// A real session header declaring `touched` and `deletes`.
pub fn header(name: &str, touched: &[(&str, &str)], deletes: &[(&str, &str)]) -> Session {
    let mut t: Vec<(String, String)> = touched.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect();
    t.sort();
    let mut d: Vec<(String, String)> = deletes.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect();
    d.sort();
    Session {
        actor: name.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: format!("test:{name}"),
        instruction_hash: Hash(sha256(name.as_bytes())),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: t,
        deletes: d
            .into_iter()
            .map(|(table, id)| cretula::session::Deletion {
                table,
                id,
                reason: "cleanup".to_owned(),
            })
            .collect(),
        started_ms: T0 * 1000,
    }
}

fn sys_record<T: SystemRecord>(v: &T, tag: &str) -> Record {
    let mut i = 0u32;
    v.to_record(&mut || {
        i += 1;
        Ok(nonce_of(&format!("sys/{tag}/{i}")))
    })
    .expect("system record")
}

/// `(path, bytes)` of the header file of `s`.
pub fn header_file(s: &Session) -> (String, Vec<u8>) {
    let r = sys_record(s, &s.actor);
    let scope = systables::month_scope(s.started_ms);
    let p = format!("db/_sessions/{scope}/{}.vtx", &r.id[..12]);
    (p, file("_sessions", &scope, &[r]))
}

/// `(path, bytes)` of the file of an id-scoped system record.
pub fn system_file<T: SystemRecord>(v: &T, tag: &str) -> (String, Vec<u8>) {
    let r = sys_record(v, tag);
    let scope = systables::id_scope(T::TABLE, &r.id).expect("scope");
    let p = format!("db/{}/{scope}/{}.vtx", T::TABLE, &r.id[..12]);
    (p, file(T::TABLE, &scope, &[r]))
}

pub fn edit(p: (String, Vec<u8>)) -> (String, Option<Vec<u8>>) {
    (p.0, Some(p.1))
}

pub fn edits(list: &[(String, Option<Vec<u8>>)]) -> Vec<(&str, Option<Vec<u8>>)> {
    list.iter().map(|(p, v)| (p.as_str(), v.clone())).collect()
}

// ---------------------------------------------------------------- readouts

/// Every record of the head's root, by `(table, id)`.
pub fn db_of(r: &dyn BackendRead) -> BTreeMap<(String, String), Hash> {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return BTreeMap::new();
    }
    dump::snapshot_items(r, &head.db_root)
        .expect("items")
        .into_iter()
        .map(|i| ((i.table().to_owned(), i.id().to_owned()), i.hash))
        .collect()
}

/// [`db_of`] without `_sessions`.
pub fn data_of(r: &dyn BackendRead) -> BTreeMap<(String, String), Hash> {
    db_of(r).into_iter().filter(|((t, _), _)| t != "_sessions").collect()
}

/// Open entries as `(kind, object parts as text, first_ms)`.
pub fn open_of(r: &dyn BackendRead) -> BTreeSet<(String, Vec<String>, i64)> {
    replay::open_pending(r)
        .expect("open")
        .into_iter()
        .map(|p| {
            let parts = (0..p.object.len()).map(|i| p.part(i)).collect();
            (p.kind.name().to_owned(), parts, p.first_ms)
        })
        .collect()
}

/// Open entries of one kind, objects as text.
pub fn open_kind(r: &dyn BackendRead, kind: &str) -> Vec<Vec<String>> {
    open_of(r).into_iter().filter(|(k, _, _)| k == kind).map(|(_, o, _)| o).collect()
}

pub fn head_commit(b: &dyn Backend) -> Commit {
    let s = b.snapshot().expect("snapshot");
    commit::read_commit(&*s, &s.head().commit).expect("commit")
}
