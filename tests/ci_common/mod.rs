// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared pieces of the CI tests (`j1_wiring_ci`, the CLI's `gate_cmd`):
//! an anchored, signed history built in memory ([`Line`]) and written to
//! a real Git repository in one `git fast-import` ([`Line::materialize`]).
//! Include it with `replay_common` and `e4_common`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Sig, grant_signing_message};
use cretula::hash::sha256::sha256;
use cretula::record::{Field, Record};
use cretula::session::{Session, SessionKind};
use cretula::systables::{Grant, GrantLimits, SignedGrant, SystemRecord};

use super::e4_common::{public_key, seed, sshsig_sign};
use super::replay_common::{Fake, T0, anchor_file, at, edit, edits, header_file, hex, system_file};

pub type Edit = (String, Option<Vec<u8>>);

pub const OWN: u8 = 0x22;
pub const MNT: u8 = 0x44;
pub const ADA: u8 = 0x51;
pub const STRANGER: u8 = 0x66;

/// Every note has `w` 1, 2, or 3: the scope every header declares.
pub const SCOPE: &str = "w in (1, 2, 3)";

pub fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

pub fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

/// Statement 0 owned by `owner` (one maintainer `MNT`), signed by `owner`.
pub fn genesis_statement(owner: u8) -> AnchorStatement {
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(owner)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![sig_over(owner, &msg)];
    a
}

/// The trusted genesis of these fixtures: [`genesis_statement`] of `OWN`.
pub fn genesis() -> Hash {
    genesis_statement(OWN).id().expect("genesis")
}

/// The release key of [`trust_record`].
pub const REL: u8 = 0x73;

/// The trusted publish record of these fixtures: the verified trust bundle of the chain from [`genesis`], with no
/// release seal (a first publish), or with one Release seal by `REL`, whose
/// key a second anchor statement of `OWN` adds.
pub fn trust_record(released: bool) -> cretula::evidence::trust_bundle::VerifiedBundle {
    use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, open_trust_bundle};
    use cretula::evidence::{Scope, Seal};
    let s0 = genesis_statement(OWN);
    let mut anchors = vec![s0.clone()];
    let mut seals = Vec::new();
    if released {
        let mut s1 = s0.clone();
        s1.seq = 1;
        s1.prev = Some(s0.id().expect("id"));
        s1.release_keys = vec![epk(REL)];
        s1.sigs.clear();
        let msg = s1.signing_message().expect("msg");
        s1.sigs = vec![sig_over(OWN, &msg)];
        anchors.push(s1);
        let mut seal = Seal {
            scope: Scope::Release,
            root: Hash([0x5a; 32]),
            state: None,
            chain: "release".into(),
            prev: None,
            seq: 1,
            actor: "release".into(),
            time_ms: T0 * 1000,
            sig: sig_over(REL, b"placeholder"),
        };
        seal.sig = sig_over(REL, &seal.signing_message().expect("seal msg"));
        seals.push(seal);
    }
    let bytes = build_trust_bundle(&anchors, &seals, &genesis(), &TrustFloor::default()).expect("bundle");
    open_trust_bundle(&bytes, &genesis(), &TrustFloor::default()).expect("verified bundle")
}

pub fn anchor_edit(s: &[AnchorStatement]) -> Edit {
    let ce: Vec<Vec<u8>> = s.iter().map(|x| x.encode().expect("encode")).collect();
    edit(anchor_file(&ce))
}

/// `anchor.vtx` with a second statement signed by a key that is not an
/// owner: not a verified extension of the chain (21).
pub fn broken_anchor_edit() -> Edit {
    let s0 = genesis_statement(OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = vec![epk(STRANGER)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![sig_over(STRANGER, &msg)];
    anchor_edit(&[s0, s1])
}

pub fn record(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, v)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}/{v:?}").as_bytes())[..16]);
                Field { name: n.to_owned(), nonce, value: v }
            })
            .collect(),
    }
}

pub fn note(id: &str, w: i64) -> Record {
    record("notes", id, vec![("w", Value::Int(w))])
}

pub fn keys_of(recs: &[Record]) -> Vec<(String, String)> {
    recs.iter().map(|r| (r.table.clone(), r.id.clone())).collect()
}

/// `n` notes `<scope>NNNNN` of value `w`.
pub fn notes(scope: &str, n: usize, w: i64) -> Vec<Record> {
    (0..n).map(|i| note(&format!("{scope}{i:05}"), w)).collect()
}

/// A real header of `actor` (`tag` makes it a new session).
pub fn hdr(actor: &str, tag: &str, touched: &[(String, String)], deletes: &[(String, String)], grant: Option<Hash>) -> Session {
    let mut t = touched.to_vec();
    t.sort();
    let mut d = deletes.to_vec();
    d.sort();
    Session {
        actor: actor.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant,
        instruction_ref: format!("test:{tag}"),
        instruction_hash: Hash(sha256(tag.as_bytes())),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: Some(SCOPE.to_owned()),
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

/// One step of `actor`: `n` new notes of value `w` in file `tag`, and its
/// header, citing `grant`.
pub fn notes_step(actor: &str, tag: &str, n: usize, w: i64, grant: Option<Hash>) -> Vec<Edit> {
    let recs = notes(tag, n, w);
    vec![edit(header_file(&hdr(actor, tag, &keys_of(&recs), &[], grant))), edit(at("notes", tag, &recs))]
}

/// `notes_step` without a grant, `w` 1.
pub fn insert_step(actor: &str, tag: &str, n: usize) -> Vec<Edit> {
    notes_step(actor, tag, n, 1, None)
}

/// A grant for `actor` over `notes`, signed by `signer`.
pub fn grant(actor: &str, tag: &str, insert: u32, expires_ms: i64, issued_by: &str, signer: u8) -> SignedGrant {
    let mut g = SignedGrant {
        grant: Grant {
            actor: actor.to_owned(),
            scope: SCOPE.to_owned(),
            tables: vec!["notes".to_owned()],
            limits: GrantLimits { insert, modify: 0, delete: 5 },
            max_level_touched: 0,
            max_loss_weight: 0,
            expires_ms,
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

/// The step of `root` that adds grant `g`.
pub fn grant_step(g: &SignedGrant, tag: &str) -> Vec<Edit> {
    let gid = g.id().expect("id");
    vec![edit(header_file(&hdr("root", tag, &[("_grants".to_owned(), gid.to_hex())], &[], None))), edit(system_file(g, tag))]
}

/// A claim signed by `by`.
pub fn signed_claim(c: cretula::evidence::Claim, by: u8) -> cretula::evidence::SignedClaim {
    let msg = c.signing_message().expect("msg");
    cretula::evidence::SignedClaim { sig: Some(sig_over(by, &msg)), claim: c }
}

/// One `_claims` file holding `claims`, all of one session.
pub fn claims_edit(claims: &[cretula::evidence::SignedClaim]) -> Edit {
    let mut recs: Vec<Record> = claims
        .iter()
        .map(|c| {
            let tag = c.claim.id().expect("id").to_hex();
            let mut i = 0u32;
            c.to_record(&mut || {
                i += 1;
                let mut n = [0u8; 16];
                n.copy_from_slice(&sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
                Ok(n)
            })
            .expect("claim record")
        })
        .collect();
    recs.sort_by(|a, b| a.id.cmp(&b.id));
    let (scope, name) = cretula::systables::session_bucket(&claims[0].claim.session);
    edit((format!("db/_claims/{scope}/{name}.vtx"), super::replay_common::file("_claims", &scope, &recs)))
}

/// `n` notes `m*` (value 1) audited by ada under a policy whose
/// D1 is one content-bound `audit`, so each is D1; ada in `_actors`. The
/// edits of a root step that brings them.
pub fn graded_edits(n: usize) -> Vec<Edit> {
    let m = notes("m", n, 1);
    let audits = audits_of(&m, "audits");
    let policy = d1_policy();
    let actor = ada_actor();
    let mut touched = keys_of(&m);
    touched.push(("_actors".to_owned(), "ada".to_owned()));
    touched.push(("_policy".to_owned(), "main".to_owned()));
    touched.extend(audits.iter().map(|c| ("_claims".to_owned(), c.claim.id().expect("id").to_hex())));
    vec![
        edit(header_file(&hdr("root", "graded", &touched, &[], None))),
        edit(at("notes", "m", &m)),
        edit(at("_actors", "_", &[actor])),
        edit(at("_policy", "_", &[policy])),
        claims_edit(&audits),
    ]
}

/// The policy of [`graded_edits`]: D0, and D1 for one content-bound
/// `audit` claim.
pub fn d1_policy() -> Record {
    use cretula::rules::{Bound, ClaimCond, Cond, Level, Policy};
    let level = |id: u8, require: Option<Cond>| Level { id, name: format!("D{id}"), require };
    let audit = Cond::Claim(ClaimCond {
        kind: "audit".to_owned(),
        bound: Bound::Content,
        eq: vec![],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    });
    let p = Policy::build(vec![level(0, None), level(1, Some(audit))], vec![], BTreeMap::new()).expect("policy");
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

/// ada's `_actors` row (family `ed`, the key of `ADA`).
pub fn ada_actor() -> Record {
    record("_actors", "ada", vec![("family", Value::Str("ed".into())), ("keys", Value::List(vec![Value::Bytes(epk(ADA).bytes())]))])
}

/// ada's passing `audit` of each record of `recs` (bound to its content),
/// all in the claim session `session`.
pub fn audits_of(recs: &[Record], session: &str) -> Vec<cretula::evidence::SignedClaim> {
    use cretula::evidence::{Claim, Subject};
    recs.iter()
        .enumerate()
        .map(|(i, r)| {
            signed_claim(
                Claim {
                    kind: "audit".to_owned(),
                    subject: Subject::Version {
                        table: r.table.clone(),
                        id: r.id.clone(),
                        content_hash: r.content_hash(&|_| true).expect("content"),
                    },
                    actor: "ada".to_owned(),
                    valid_ms: 1_000 + i as i64,
                    body: vec![("n".to_owned(), Value::Int(i as i64)), ("result".to_owned(), Value::Str("pass".into()))],
                    session: Hash(sha256(session.as_bytes())),
                    supersedes: None,
                },
                ADA,
            )
        })
        .collect()
}

/// A history: named commits of an in-memory repository.
pub struct Line {
    pub g: Fake,
    pub names: BTreeMap<String, Vec<u8>>,
}

/// A policy of one level, D0, with no requirement: every record is graded
/// (`Ready`) at D0, so a formal ticket can be issued (a head
/// that grades `Off` gets none).
pub fn d0_policy() -> Record {
    use cretula::rules::{Level, Policy};
    let p = Policy::build(vec![Level { id: 0, name: "D0".to_owned(), require: None }], vec![], BTreeMap::new()).expect("policy");
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

/// The owner's confirmation of a judged event, and the maintainer's half
/// when it is critical: every confirmable reason, its bounds, its report.
pub fn confirmations_of(e: &cretula::replay::E8Summary, n: i64) -> Vec<cretula::evidence::SignedClaim> {
    use cretula::evidence::{Claim, Subject};
    use cretula::guard::{ConfirmBody, Severity};
    let Some(max) = e.reasons.iter().map(|(_, _, s)| *s).filter(|s| s.confirmable()).max() else { return Vec::new() };
    let mut acked: Vec<Hash> = e.reasons.iter().filter(|(_, _, s)| s.confirmable()).map(|(_, k, _)| *k).collect();
    acked.sort();
    acked.dedup();
    let mut bounds = e.bounds.clone();
    bounds.sort();
    let body = ConfirmBody { expires_ms: None, bounds, max_severity: max, reasons_acked: acked, report_hash_seen: e.report };
    let claim = |actor: &str, k: i64| Claim {
        kind: "confirm".to_owned(),
        subject: Subject::Change(e.change_digest),
        actor: actor.to_owned(),
        valid_ms: 1_000 + k,
        body: body.to_entries().expect("body"),
        session: Hash(sha256(format!("confirm/{k}").as_bytes())),
        supersedes: None,
    };
    let mut out = vec![signed_claim(claim("owner", n), OWN)];
    if max == Severity::Critical {
        out.push(signed_claim(claim("maintainer", n + 1), MNT));
    }
    out
}

impl Line {
    /// `G` at `T0`: the anchor (statement 0 of `OWN`), a `root` header,
    /// the D0 policy ([`d0_policy`]) with the confirmations E8 asks of the
    /// step (so it is in force and leaves nothing open), and `first`.
    pub fn new(first: &[Edit]) -> Line {
        let mut e = vec![
            anchor_edit(&[genesis_statement(OWN)]),
            edit(header_file(&hdr("root", "g", &[("_policy".to_owned(), "main".to_owned())], &[], None))),
            edit(at("_policy", "_", &[d0_policy()])),
        ];
        e.extend(first.iter().cloned());
        // What E8 asks of G, from a replay of G without the confirmations
        // (they are outside the event they confirm).
        let asked = {
            let mut dry = Fake::new(20);
            let c = dry.child(None, T0, &edits(&e));
            let mut be = cretula::storage::mem::MemBackend::new(cretula::j1_ci::backend_config(genesis())).expect("mem");
            let r = cretula::replay::load_git(&mut be, &mut dry, &hex(&c), &cretula::replay::formal_options(1)).expect("dry G");
            r.steps[0].e8.clone()
        };
        if let Some(asked) = asked.filter(|a| matches!(a.verdict, cretula::guard::Verdict::Confirm(_))) {
            for c in confirmations_of(&asked, 900) {
                e.push(claims_edit(std::slice::from_ref(&c)));
            }
        }
        let mut g = Fake::new(20);
        let c = g.child(None, T0, &edits(&e));
        let mut names = BTreeMap::new();
        names.insert("G".to_owned(), c);
        Line { g, names }
    }

    pub fn oid(&self, name: &str) -> Vec<u8> {
        self.names.get(name).unwrap_or_else(|| panic!("no commit {name}")).clone()
    }

    /// `name` on `parent` at `secs` with `e`.
    pub fn push(&mut self, name: &str, parent: &str, secs: i64, e: &[Edit]) {
        let p = self.oid(parent);
        let c = self.g.child(Some(&p), secs, &edits(e));
        self.names.insert(name.to_owned(), c);
    }

    /// [`Line::push`] with the confirmations E8 asks of the step (from a
    /// replay of the line up to the step without them; they are outside
    /// the event they confirm), `n` numbering their sessions. A step E8
    /// allows gets none.
    pub fn push_confirmed(&mut self, name: &str, parent: &str, secs: i64, e: &[Edit], n: i64) {
        let asked = {
            let mut dry = self.g.clone();
            let c = dry.child(Some(&self.oid(parent)), secs, &edits(e));
            let mut be = cretula::storage::mem::MemBackend::new(cretula::j1_ci::backend_config(genesis())).expect("mem");
            let r = cretula::replay::load_git(&mut be, &mut dry, &hex(&c), &cretula::replay::formal_options(1)).expect("dry step");
            r.steps.last().and_then(|s| s.e8.clone())
        };
        let mut all = e.to_vec();
        if let Some(asked) = asked.filter(|a| matches!(a.verdict, cretula::guard::Verdict::Confirm(_))) {
            for c in confirmations_of(&asked, n) {
                all.push(claims_edit(std::slice::from_ref(&c)));
            }
        }
        self.push(name, parent, secs, &all);
    }

    /// The engine merge `name` of `base` and `head`: `base`'s tree with
    /// `head`'s edits since `fork`.
    pub fn merge(&mut self, name: &str, base: &str, head: &str, secs: i64, head_edits: &[Edit]) {
        let (b, h) = (self.oid(base), self.oid(head));
        let tree = self.g.tree_after(Some(&b), &edits(head_edits));
        let c = self.g.commit(&[&b, &h], secs, tree);
        self.names.insert(name.to_owned(), c);
    }

    /// Writes every commit to a new Git repository (one `git fast-import`,
    /// committer time = the commit's seconds) and returns it with the hex
    /// id of each name.
    pub fn materialize(&self) -> Repo {
        let mut repo = Repo::new();
        let mut stream = Vec::new();
        let mut mark: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        for (i, oid) in self.g.order.iter().enumerate() {
            let c = &self.g.commits[oid];
            let n = i + 1;
            mark.insert(oid.clone(), n);
            writeln!(stream, "commit refs/heads/c{n}").expect("w");
            writeln!(stream, "mark :{n}").expect("w");
            writeln!(stream, "committer t <t@example.invalid> {} +0000", c.secs).expect("w");
            writeln!(stream, "data 1\nc").expect("w");
            for (k, p) in c.parents.iter().enumerate() {
                let pm = mark[p];
                writeln!(stream, "{} :{pm}", if k == 0 { "from" } else { "merge" }).expect("w");
            }
            writeln!(stream, "deleteall").expect("w");
            for (path, bytes) in &c.tree {
                writeln!(stream, "M 100644 inline {path}").expect("w");
                writeln!(stream, "data {}", bytes.len()).expect("w");
                stream.extend_from_slice(bytes);
                stream.push(b'\n');
            }
        }
        let marks = repo.dir.join(".git/fi-marks");
        let mut child = Command::new("git")
            .arg("-C")
            .arg(&repo.dir)
            .args(["fast-import", "--quiet", "--done"])
            .arg(format!("--export-marks={}", marks.display()))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("fast-import");
        stream.extend_from_slice(b"done\n");
        child.stdin.take().expect("stdin").write_all(&stream).expect("stream");
        let out = child.wait_with_output().expect("fast-import");
        assert!(out.status.success(), "fast-import: {}", String::from_utf8_lossy(&out.stderr));
        let text = fs::read_to_string(&marks).expect("marks");
        let by_mark: BTreeMap<usize, String> = text
            .lines()
            .filter_map(|l| {
                let (m, h) = l.split_once(' ')?;
                Some((m.trim_start_matches(':').parse().ok()?, h.to_owned()))
            })
            .collect();
        for (name, fake) in &self.names {
            repo.names.insert(name.clone(), by_mark[&mark[fake]].clone());
        }
        repo
    }

    /// Hex of a fake id (the in-memory source's name for it).
    pub fn fake_hex(&self, name: &str) -> String {
        hex(&self.oid(name))
    }
}

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A throw-away Git repository; removed on drop.
pub struct Repo {
    pub dir: PathBuf,
    pub names: BTreeMap<String, String>,
}

impl Drop for Repo {
    fn drop(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl Repo {
    fn new() -> Repo {
        let dir = std::env::temp_dir().join(format!("ci-common-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["init", "-q", "--object-format=sha1", "-b", "main"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null())
            .output()
            .expect("git init");
        assert!(out.status.success(), "git init: {}", String::from_utf8_lossy(&out.stderr));
        Repo { dir, names: BTreeMap::new() }
    }

    /// Hex id of `name`.
    pub fn hex(&self, name: &str) -> String {
        self.names.get(name).unwrap_or_else(|| panic!("no commit {name}")).clone()
    }

    /// A path in a fresh scratch directory of this repository's parent.
    pub fn scratch(&self, file: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ci-common-out-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch");
        d.join(file)
    }
}
