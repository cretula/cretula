// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The observed cold replay ([`observe_cold_git`]) against a
//! plain cold replay and an independent cold replay of every prefix.

use super::*;
use crate::hash::sha256::sha256;
use crate::record::Field;
use crate::storage::mem::MemBackend;

const T0: i64 = 1_700_000_000;

#[derive(Clone)]
struct MiniCommit {
    parents: Vec<Vec<u8>>,
    secs: i64,
    tree: BTreeMap<String, Vec<u8>>,
    anchor: Option<Candidate>,
}

/// An in-memory repository: changes come from whole trees, each changed
/// path read with the strict loader.
#[derive(Clone, Default)]
struct Mini {
    commits: BTreeMap<Vec<u8>, MiniCommit>,
    order: Vec<Vec<u8>>,
    /// What `first_parents` answers instead of the walk.
    twist: Option<fn(Vec<GitCommit>) -> Vec<GitCommit>>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Mini {
    fn child(&mut self, parent: Option<&[u8]>, secs: i64, edits: &[(&str, Option<Vec<u8>>)]) -> Vec<u8> {
        self.child_with_anchor(parent, secs, edits, None)
    }

    fn child_with_anchor(
        &mut self,
        parent: Option<&[u8]>,
        secs: i64,
        edits: &[(&str, Option<Vec<u8>>)],
        anchor: Option<Candidate>,
    ) -> Vec<u8> {
        let mut tree = parent.map(|p| self.commits[p].tree.clone()).unwrap_or_default();
        for (p, v) in edits {
            match v {
                Some(b) => {
                    tree.insert((*p).to_owned(), b.clone());
                }
                None => {
                    tree.remove(*p);
                }
            }
        }
        let mut oid = sha256(format!("mini/{}/{secs}", self.order.len()).as_bytes())[..20].to_vec();
        oid[0] |= 1;
        self.commits.insert(
            oid.clone(),
            MiniCommit {
                parents: parent.map(<[u8]>::to_vec).into_iter().collect(),
                secs,
                tree,
                anchor,
            },
        );
        self.order.push(oid.clone());
        oid
    }
}

impl Source for Mini {
    fn id_len(&self) -> usize {
        20
    }

    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>> {
        self.commits.keys().find(|k| hex(k) == rev).cloned().ok_or(Error::NotFound)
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
                oid: cur.clone(),
                tree: cur.clone(),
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
        Ok(Some(match self.twist {
            Some(t) => t(out),
            None => out,
        }))
    }

    fn commit_changes(&mut self, gc: &GitCommit) -> Result<Vec<PathChange>> {
        let c = &self.commits[&gc.oid];
        let empty = BTreeMap::new();
        let base = c.parents.first().map_or(&empty, |p| &self.commits[p].tree);
        let paths: BTreeSet<&String> = base.keys().chain(c.tree.keys()).collect();
        let mut out = Vec::new();
        for p in paths {
            if base.get(p) == c.tree.get(p) {
                continue;
            }
            let read = match c.tree.get(p) {
                None => PathRead::Absent,
                Some(bytes) => {
                    let blob = sha256(bytes)[..20].to_vec();
                    match dump::classify(p, bytes) {
                        Ok(file) => PathRead::Usable { blob, file },
                        Err(reason) => PathRead::Bad {
                            blob,
                            reason: reason.code().to_owned(),
                        },
                    }
                }
            };
            out.push(PathChange {
                path: p.as_bytes().to_vec(),
                read,
            });
        }
        Ok(out)
    }

    fn anchor_candidate(&mut self, gc: &GitCommit) -> Result<Option<Candidate>> {
        Ok(self.commits[&gc.oid].anchor.clone())
    }
}

fn note_file(scope: &str, id: &str, text: &str) -> (String, Option<Vec<u8>>) {
    let rec = vtx::Record::Live {
        id: id.to_owned(),
        fields: vec![Field {
            name: "text".to_owned(),
            nonce: [7; 16],
            value: Value::Str(text.to_owned()),
        }],
    };
    let d = vtx::Dump {
        table: "note".to_owned(),
        scope: scope.to_owned(),
        records: vec![rec],
    };
    (format!("db/note/{scope}.vtx"), Some(vtx::write(&d).expect("write").into_bytes()))
}

/// Root note, an empty commit, a bad file, the bad file made good, and a
/// deletion: entries open, close, and stay open across the empty step.
fn history() -> (Mini, Vec<Vec<u8>>) {
    let mut g = Mini::default();
    let f0 = note_file("a", "x", "1");
    let c0 = g.child(None, T0, &[(&f0.0, f0.1)]);
    let c1 = g.child(Some(&c0), T0 + 10, &[]);
    let c2 = g.child(Some(&c1), T0 + 20, &[("db/note/b.vtx", Some(b"not a dump".to_vec()))]);
    let f3 = note_file("b", "y", "2");
    let c3 = g.child(Some(&c2), T0 + 30, &[(&f3.0, f3.1)]);
    let c4 = g.child(Some(&c3), T0 + 40, &[("db/note/a.vtx", None)]);
    let chain = vec![c0, c1, c2, c3, c4];
    (g, chain)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    cursor: Vec<u8>,
    state_commit: Hash,
    head: Hash,
    db_root: Hash,
    files: Hash,
    replay_id: Hash,
    open: Vec<Hash>,
    closed: Vec<(Hash, i64)>,
    bad: Vec<Vec<u8>>,
    grade: ObservedGrade,
}

fn view_of(r: &dyn BackendRead) -> View {
    let st = state(r).expect("state").expect("replayed");
    View {
        cursor: st.cursor.clone(),
        state_commit: st.commit,
        head: r.head().commit,
        db_root: r.head().db_root,
        files: st.files,
        replay_id: st.id().expect("id"),
        open: open_pending(r).expect("open").iter().map(Pending::id).collect(),
        closed: closed_pending(r).expect("closed").iter().map(|(p, t)| (p.id(), *t)).collect(),
        bad: bad_file_keys(r, &st.files).expect("bad"),
        grade: observed_grade(r).expect("grade"),
    }
}

struct Seen {
    index: usize,
    git: GitCommit,
    report: StepReport,
    view: View,
}

fn observe_all(src: &mut Mini, pin: &[u8], opts: &Options<'_>) -> Result<Vec<Seen>> {
    let mut seen = Vec::new();
    let pin = Oid::from_bytes(pin).expect("oid");
    observe_cold_git(src, &pin, Hash::ZERO, opts, &mut |index: usize, git: &GitCommit, report: &StepReport, r: &dyn BackendRead| -> Result<()> {
        seen.push(Seen {
            index,
            git: git.clone(),
            report: report.clone(),
            view: view_of(r),
        });
        Ok(())
    })?;
    Ok(seen)
}

fn cold(src: &mut Mini, oid: &[u8], opts: &Options<'_>) -> (MemBackend, LoadReport) {
    let mut b = MemBackend::new(engine_config(OBSERVE_UUID, Hash::ZERO)).expect("backend");
    let report = load_git(&mut b, src, &hex(oid), opts).expect("cold replay");
    (b, report)
}

fn check_against_cold(opts: &Options<'_>) {
    let (mut g, chain) = history();
    let tip = chain.last().expect("tip").clone();
    let seen = observe_all(&mut g, &tip, opts).expect("observe");
    assert_eq!(seen.iter().map(|s| s.index).collect::<Vec<_>>(), (0..chain.len()).collect::<Vec<_>>(), "each step once, in order");
    assert_eq!(seen.iter().map(|s| s.git.oid.clone()).collect::<Vec<_>>(), chain);
    let (_, whole) = cold(&mut g, &tip, opts);
    for (s, plain) in seen.iter().zip(&whole.steps) {
        assert!(plain.grade.is_none(), "a plain load grades no step");
        let mut bare = s.report.clone();
        bare.grade = None;
        assert_eq!(&bare, plain, "step {}: observing changes nothing the replay does", s.index);
        assert_eq!(s.report.grade.as_ref(), Some(&s.view.grade), "step {}: the report's grade is the step's", s.index);
        assert_eq!(s.view.cursor, s.git.oid, "step {}: cursor", s.index);
        assert_eq!(s.view.state_commit, s.report.commit, "step {}: state commit", s.index);
        assert_eq!(s.view.head, s.report.commit, "step {}: head", s.index);
        assert_eq!(s.view.files, s.report.files_root, "step {}: files root", s.index);
        assert_eq!(s.view.replay_id, s.report.replay_id, "step {}: replay id", s.index);
        // An independent cold replay that stops at this step.
        let (b, _) = cold(&mut g, &s.git.oid, opts);
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(s.view, view_of(&*snap), "step {}: the prefix replay", s.index);
    }
    let empty = &seen[1];
    assert!(empty.report.opened.is_empty() && empty.report.closed.is_empty(), "the empty step");
    assert_eq!(empty.view.open, seen[0].view.open, "an empty step keeps the open set");
    assert!(seen[2].view.bad == vec![b"db/note/b.vtx".to_vec()], "{:?}", seen[2].view.bad);
    assert!(seen[3].view.bad.is_empty(), "the bad file made good");
    assert!(seen[2].view.open.len() > seen[1].view.open.len(), "the bad file opens an entry");
    assert!(seen[3].view.closed.len() > seen[2].view.closed.len(), "and the good file closes it");
    for s in &seen {
        let g = &s.view.grade;
        assert_eq!(g.status, crate::grade::Status::Off);
        assert_eq!(g.levels, Some(Vec::new()), "Off has no levels");
        let want = State { db_root: s.view.db_root, level_roots: Vec::new() }.hash().expect("state");
        assert_eq!(g.state_hash, Some(want), "step {}: Off state", s.index);
    }
}

#[test]
fn observes_every_step_once_after_its_last_publish() {
    check_against_cold(&Options::new(1));
}

#[test]
fn observes_every_step_under_e8() {
    check_against_cold(&Options::e8(1));
}

#[test]
fn an_observer_error_stops_the_replay() {
    let (mut g, chain) = history();
    let pin = Oid::from_bytes(chain.last().expect("tip")).expect("oid");
    let mut calls = Vec::new();
    let got = observe_cold_git(&mut g, &pin, Hash::ZERO, &Options::new(1), &mut |i: usize, _: &GitCommit, _: &StepReport, _: &dyn BackendRead| -> Result<()> {
        calls.push(i);
        if i == 1 { Err(Error::invalid("observer stops here")) } else { Ok(()) }
    });
    match got {
        Err(Error::Invalid { what }) => assert_eq!(what, "observer stops here"),
        other => panic!("the observer's error is the replay's: {other:?}"),
    }
    assert_eq!(calls, vec![0, 1], "nothing after the failing step");
}

#[test]
fn the_whole_chain_is_checked() {
    fn swap(mut v: Vec<GitCommit>) -> Vec<GitCommit> {
        v.swap(1, 2);
        v
    }
    fn twice(mut v: Vec<GitCommit>) -> Vec<GitCommit> {
        let c = v[1].clone();
        v.insert(2, c);
        v
    }
    fn no_root(v: Vec<GitCommit>) -> Vec<GitCommit> {
        v.into_iter().skip(1).collect()
    }
    fn short(mut v: Vec<GitCommit>) -> Vec<GitCommit> {
        v.pop();
        v
    }
    fn none(_: Vec<GitCommit>) -> Vec<GitCommit> {
        Vec::new()
    }
    let (g, chain) = history();
    let pin = Oid::from_bytes(chain.last().expect("tip")).expect("oid");
    for (name, t) in [
        ("out of order", swap as fn(Vec<GitCommit>) -> Vec<GitCommit>),
        ("twice", twice),
        ("no root", no_root),
        ("not at the pin", short),
        ("empty", none),
    ] {
        let mut src = g.clone();
        src.twist = Some(t);
        let mut calls = 0usize;
        let got = observe_cold_git(&mut src, &pin, Hash::ZERO, &Options::new(1), &mut |_: usize, _: &GitCommit, _: &StepReport, _: &dyn BackendRead| -> Result<()> {
            calls += 1;
            Ok(())
        });
        assert!(matches!(got, Err(Error::Invalid { .. })), "{name}: {got:?}");
        assert_eq!(calls, 0, "{name}: nothing is observed");
    }
    let wide = Oid::from_bytes(&[1; 32]).expect("oid");
    let mut src = g.clone();
    let got = observe_cold_git(&mut src, &wide, Hash::ZERO, &Options::new(1), &mut |_: usize, _: &GitCommit, _: &StepReport, _: &dyn BackendRead| -> Result<()> { Ok(()) });
    assert!(matches!(got, Err(Error::Invalid { .. })), "{got:?}");
}

#[test]
fn a_plain_load_reports_the_files_root_and_no_grade() {
    let (mut g, chain) = history();
    let (b, report) = cold(&mut g, chain.last().expect("tip"), &Options::new(1));
    let snap = b.snapshot().expect("snapshot");
    let st = state(&*snap).expect("state").expect("replayed");
    let last = report.steps.last().expect("last");
    assert_eq!(last.files_root, st.files);
    assert!(report.steps.iter().all(|s| s.grade.is_none()));
}

// ------------------------------------------------------------ test Ed25519 signer (RFC 8032, fixed seeds only)

mod test_ed25519 {
    use crate::hash::sha512::sha512;

    type Fe = [u64; 5];
    const MASK: u64 = (1 << 51) - 1;

    fn fe(n: u64) -> Fe {
        [n, 0, 0, 0, 0]
    }

    fn fe_from_bytes(b: &[u8; 32]) -> Fe {
        let mut x = *b;
        x[31] &= 127;
        let load = |i: usize| u64::from_le_bytes(x[i..i + 8].try_into().expect("8"));
        [
            load(0) & MASK,
            (load(6) >> 3) & MASK,
            (load(12) >> 6) & MASK,
            (load(19) >> 1) & MASK,
            (load(24) >> 12) & MASK,
        ]
    }

    fn carry(mut a: Fe) -> Fe {
        for i in 0..4 {
            let c = a[i] >> 51;
            a[i] &= MASK;
            a[i + 1] += c;
        }
        let c = a[4] >> 51;
        a[4] &= MASK;
        a[0] += c * 19;
        let c = a[0] >> 51;
        a[0] &= MASK;
        a[1] += c;
        a
    }

    fn add(a: &Fe, b: &Fe) -> Fe {
        carry([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
    }

    fn sub(a: &Fe, b: &Fe) -> Fe {
        const P2: [u64; 5] = [0xF_FFFF_FFFF_FFDA, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE, 0xF_FFFF_FFFF_FFFE];
        let b = carry(*b);
        carry([
            a[0] + P2[0] - b[0],
            a[1] + P2[1] - b[1],
            a[2] + P2[2] - b[2],
            a[3] + P2[3] - b[3],
            a[4] + P2[4] - b[4],
        ])
    }

    fn mul(a: &Fe, b: &Fe) -> Fe {
        let a = a.map(u128::from);
        let b = b.map(u128::from);
        let (b1, b2, b3, b4) = (b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19);
        let mut r = [
            a[0] * b[0] + a[1] * b4 + a[2] * b3 + a[3] * b2 + a[4] * b1,
            a[0] * b[1] + a[1] * b[0] + a[2] * b4 + a[3] * b3 + a[4] * b2,
            a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4 + a[4] * b3,
            a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4,
            a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
        ];
        let m = u128::from(MASK);
        for i in 0..4 {
            let c = r[i] >> 51;
            r[i] &= m;
            r[i + 1] += c;
        }
        let c = r[4] >> 51;
        r[4] &= m;
        r[0] += c * 19;
        let c = r[0] >> 51;
        r[0] &= m;
        r[1] += c;
        r.map(|x| u64::try_from(x).expect("limb"))
    }

    fn invert(a: &Fe) -> Fe {
        let mut e = [0xffu8; 32];
        e[0] = 0xeb;
        e[31] = 0x7f;
        let mut r = fe(1);
        for i in (0..255).rev() {
            r = mul(&r, &r);
            if (e[i / 8] >> (i % 8)) & 1 == 1 {
                r = mul(&r, a);
            }
        }
        r
    }

    fn fe_to_bytes(a: &Fe) -> [u8; 32] {
        let mut h = carry(carry(*a));
        let mut q = (h[0] + 19) >> 51;
        for limb in &h[1..] {
            q = (limb + q) >> 51;
        }
        h[0] += 19 * q;
        for i in 0..4 {
            let c = h[i] >> 51;
            h[i] &= MASK;
            h[i + 1] += c;
        }
        h[4] &= MASK;
        let mut acc: u128 = 0;
        let mut bits = 0;
        let mut out = [0u8; 32];
        let mut k = 0;
        for limb in h {
            acc |= u128::from(limb) << bits;
            bits += 51;
            while bits >= 8 && k < 32 {
                out[k] = (acc & 0xff) as u8;
                acc >>= 8;
                bits -= 8;
                k += 1;
            }
        }
        if k < 32 {
            out[k] = (acc & 0xff) as u8;
        }
        out
    }

    #[derive(Clone, Copy)]
    struct Point {
        x: Fe,
        y: Fe,
        z: Fe,
        t: Fe,
    }

    fn d2() -> Fe {
        let d = mul(&sub(&fe(0), &fe(121_665)), &invert(&fe(121_666)));
        add(&d, &d)
    }

    fn padd(p: &Point, q: &Point, d2: &Fe) -> Point {
        let a = mul(&sub(&p.y, &p.x), &sub(&q.y, &q.x));
        let b = mul(&add(&p.y, &p.x), &add(&q.y, &q.x));
        let c = mul(&mul(&p.t, d2), &q.t);
        let d = mul(&add(&p.z, &p.z), &q.z);
        let (e, f, g, h) = (sub(&b, &a), sub(&d, &c), add(&d, &c), add(&b, &a));
        Point {
            x: mul(&e, &f),
            y: mul(&g, &h),
            z: mul(&f, &g),
            t: mul(&e, &h),
        }
    }

    fn base() -> Point {
        let hex = |s: &str| -> [u8; 32] {
            let mut o = [0u8; 32];
            for (i, b) in o.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
            }
            o
        };
        let x = fe_from_bytes(&hex("1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921"));
        let y = fe_from_bytes(&hex("5866666666666666666666666666666666666666666666666666666666666666"));
        Point { x, y, z: fe(1), t: mul(&x, &y) }
    }

    fn scalar_mult(s: &[u8; 32]) -> [u8; 32] {
        let d2 = d2();
        let b = base();
        let mut r = Point { x: fe(0), y: fe(1), z: fe(1), t: fe(0) };
        for i in (0..256).rev() {
            r = padd(&r, &r, &d2);
            if (s[i / 8] >> (i % 8)) & 1 == 1 {
                r = padd(&r, &b, &d2);
            }
        }
        let zi = invert(&r.z);
        let mut out = fe_to_bytes(&mul(&r.y, &zi));
        out[31] |= (fe_to_bytes(&mul(&r.x, &zi))[0] & 1) << 7;
        out
    }

    type Sc = [u64; 4];
    const L: Sc = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];

    fn sc_ge(a: &Sc, b: &Sc) -> bool {
        for i in (0..4).rev() {
            if a[i] != b[i] {
                return a[i] > b[i];
            }
        }
        true
    }

    fn sc_sub(a: &Sc, b: &Sc) -> Sc {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, o1) = a[i].overflowing_sub(b[i]);
            let (d2, o2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(o1 || o2);
        }
        out
    }

    fn sc_add_mod(a: &Sc, b: &Sc) -> Sc {
        let mut out = [0u64; 4];
        let mut c = 0u64;
        for i in 0..4 {
            let (s1, o1) = a[i].overflowing_add(b[i]);
            let (s2, o2) = s1.overflowing_add(c);
            out[i] = s2;
            c = u64::from(o1 || o2);
        }
        if sc_ge(&out, &L) { sc_sub(&out, &L) } else { out }
    }

    fn sc_reduce(bytes: &[u8]) -> Sc {
        let mut r: Sc = [0; 4];
        for byte in bytes.iter().rev() {
            for bit in (0..8).rev() {
                r = sc_add_mod(&r, &r);
                if (byte >> bit) & 1 == 1 {
                    r = sc_add_mod(&r, &[1, 0, 0, 0]);
                }
            }
        }
        r
    }

    fn sc_mul(a: &Sc, b: &Sc) -> Sc {
        let mut r: Sc = [0; 4];
        for i in (0..256).rev() {
            r = sc_add_mod(&r, &r);
            if (b[i / 64] >> (i % 64)) & 1 == 1 {
                r = sc_add_mod(&r, a);
            }
        }
        r
    }

    fn sc_bytes(a: &Sc) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in a.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
        let h = sha512(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        scalar_mult(&a)
    }

    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let h = sha512(seed);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let pk = scalar_mult(&a);
        let mut buf = h[32..].to_vec();
        buf.extend_from_slice(msg);
        let r = sc_reduce(&sha512(&buf));
        let big_r = scalar_mult(&sc_bytes(&r));
        let mut buf = big_r.to_vec();
        buf.extend_from_slice(&pk);
        buf.extend_from_slice(msg);
        let k = sc_reduce(&sha512(&buf));
        let s = sc_add_mod(&r, &sc_mul(&k, &sc_reduce(&a)));
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&big_r);
        out[32..].copy_from_slice(&sc_bytes(&s));
        out
    }

    pub fn sshsig_sign(seed: &[u8; 32], namespace: &[u8], message: &[u8]) -> [u8; 64] {
        let mut out = b"SSHSIG".to_vec();
        for part in [namespace, b"".as_slice(), b"sha512".as_slice(), sha512(message).as_slice()] {
            out.extend_from_slice(&u32::try_from(part.len()).expect("len").to_be_bytes());
            out.extend_from_slice(part);
        }
        sign(seed, &out)
    }
}

const OWN: u8 = 0x22;
const MNT: u8 = 0x44;

fn epk(s: u8) -> crate::evidence::PublicKey {
    crate::evidence::PublicKey::Ed25519(test_ed25519::public_key(&[s; 32]))
}

fn sig_over(s: u8, msg: &[u8]) -> crate::evidence::Sig {
    crate::evidence::Sig::ed25519(
        test_ed25519::public_key(&[s; 32]),
        test_ed25519::sshsig_sign(&[s; 32], crate::evidence::NAMESPACE, msg),
    )
}

fn genesis_anchor() -> crate::evidence::AnchorStatement {
    let mut a = crate::evidence::AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![sig_over(OWN, &msg)];
    a
}

fn anchor_revoke_mnt(s0: &crate::evidence::AnchorStatement) -> crate::evidence::AnchorStatement {
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys.clear();
    s1.revoked.push(crate::evidence::Revoked {
        key: epk(MNT),
        role: crate::evidence::Role::Maintainer,
        kind: crate::evidence::Revocation::Compromised,
        cut: None,
    });
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![sig_over(OWN, &msg)];
    s1
}

fn candidate_of(stmts: &[crate::evidence::AnchorStatement]) -> Candidate {
    Candidate::Statements(stmts.iter().map(|s| s.encode().expect("enc")).collect())
}

fn vtx_file(table: &str, scope: &str, records: &[Record]) -> Vec<u8> {
    let recs: Vec<vtx::Record> = records
        .iter()
        .map(|r| vtx::Record::Live {
            id: r.id.clone(),
            fields: r.fields.clone(),
        })
        .collect();
    vtx::write(&vtx::Dump {
        table: table.to_owned(),
        scope: scope.to_owned(),
        records: recs,
    })
    .expect("write")
    .into_bytes()
}

fn make_record(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, v)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}/{v:?}").as_bytes())[..16]);
                Field {
                    name: n.to_owned(),
                    nonce,
                    value: v,
                }
            })
            .collect(),
    }
}

fn two_level_policy() -> crate::rules::Policy {
    use crate::rules::{Bound, ClaimCond, Cond, Level, Policy};
    Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level {
                id: 1,
                name: "D1".into(),
                require: Some(Cond::Claim(ClaimCond {
                    kind: "audit".into(),
                    bound: Bound::Content,
                    eq: vec![],
                    spec_eq: None,
                    family_not_writer: false,
                    not_in_batch_with: None,
                    count_ge: 1,
                    distinct_families: None,
                })),
            },
        ],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy")
}

fn policy_file(p: &crate::rules::Policy) -> (String, Option<Vec<u8>>) {
    let rec = make_record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))]);
    ("db/_policy.vtx".to_owned(), Some(vtx_file("_policy", "_", &[rec])))
}

fn fixed_nonce(tag: u8) -> impl FnMut() -> Result<[u8; 16]> {
    let mut seq = 0u8;
    move || {
        seq = seq.wrapping_add(1);
        let mut n = [tag; 16];
        n[15] = seq;
        Ok(n)
    }
}

fn audit_claim_file(target: &Record, actor: &str, signer: u8, session: Hash) -> (String, Option<Vec<u8>>, Hash) {
    use crate::evidence::{Claim, SignedClaim, Subject};
    use crate::systables::SystemRecord;
    let claim = Claim {
        kind: "audit".into(),
        subject: Subject::Version {
            table: target.table.clone(),
            id: target.id.clone(),
            content_hash: target.content_hash(&|_| true).expect("content"),
        },
        actor: actor.into(),
        valid_ms: T0 * 1000,
        body: vec![("n".into(), Value::Int(1))],
        session,
        supersedes: None,
    };
    let msg = claim.signing_message().expect("msg");
    let sc = SignedClaim {
        claim,
        sig: Some(sig_over(signer, &msg)),
    };
    let rec = sc.to_record(&mut fixed_nonce(0x71)).expect("rec");
    let rec_hash = rec.hash().expect("rec hash");
    let (scope, name) = systables::session_bucket(&session);
    (format!("db/_claims/{scope}/{name}.vtx"), Some(vtx_file(systables::CLAIMS_TABLE, &scope, &[rec])), rec_hash)
}

fn observe_with_genesis(src: &mut Mini, pin: &[u8], genesis: Hash, opts: &Options<'_>) -> Result<Vec<Seen>> {
    let mut seen = Vec::new();
    let pin = Oid::from_bytes(pin).expect("oid");
    observe_cold_git(src, &pin, genesis, opts, &mut |index: usize, git: &GitCommit, report: &StepReport, r: &dyn BackendRead| -> Result<()> {
        seen.push(Seen {
            index,
            git: git.clone(),
            report: report.clone(),
            view: view_of(r),
        });
        Ok(())
    })?;
    Ok(seen)
}

fn cold_with_genesis(src: &mut Mini, oid: &[u8], genesis: Hash, opts: &Options<'_>) -> (MemBackend, LoadReport) {
    let mut b = MemBackend::new(engine_config(OBSERVE_UUID, genesis)).expect("backend");
    let report = load_git(&mut b, src, &hex(oid), opts).expect("cold replay");
    (b, report)
}

#[test]
fn observes_real_ready_non_empty_grade_roots_and_levels() {
    let s0 = genesis_anchor();
    let genesis = s0.id().expect("genesis");
    let note = make_record("note", "x", vec![("text", Value::Str("hello".into()))]);
    let note_edit = ("db/note/a.vtx".to_owned(), Some(vtx_file("note", "a", std::slice::from_ref(&note))));
    let pol = policy_file(&two_level_policy());
    let (claim_path, claim_bytes, _) = audit_claim_file(&note, "maintainer", MNT, Hash([9; 32]));

    let mut g = Mini::default();
    let c0 = g.child_with_anchor(None, T0, &[(&pol.0, pol.1.clone()), (&note_edit.0, note_edit.1.clone())], Some(candidate_of(&[s0])));
    let c1 = g.child(Some(&c0), T0 + 10, &[(&claim_path, claim_bytes)]);

    let opts = Options::e8(1);
    let seen = observe_with_genesis(&mut g, &c1, genesis, &opts).expect("observe");
    assert_eq!(seen.len(), 2);

    for s in &seen {
        let grade = s.report.grade.as_ref().expect("observed grade");
        assert_eq!(grade.status, crate::grade::Status::Ready);
        let levels = grade.levels.as_ref().expect("levels");
        assert_eq!(levels.len(), 2, "step {}: D0 and D1", s.index);
        assert_eq!(levels[0].0, 0);
        assert_eq!(levels[1].0, 1);
        assert_ne!(levels[0].1, crate::purge_plan::empty_grade_root(), "D0 holds note/x");
        // Verify commit's own level_roots is empty while ObservedGrade has true non-empty levels.
        let (b, _) = cold_with_genesis(&mut g, &s.git.oid, genesis, &opts);
        let snap = b.snapshot().expect("snapshot");
        let cm = commit::read_commit(&*snap, &s.report.commit).expect("commit");
        assert!(cm.level_roots.is_empty(), "Git commit stores empty level_roots");
        assert_eq!(s.view, view_of(&*snap), "step {}: matches independent prefix replay", s.index);
        let expected_state = State {
            db_root: s.view.db_root,
            level_roots: levels.clone(),
        }
        .hash()
        .expect("state");
        assert_eq!(grade.state_hash, Some(expected_state));
        assert_ne!(
            grade.state_hash,
            Some(State { db_root: s.view.db_root, level_roots: Vec::new() }.hash().expect("empty state")),
            "real State::hash differs from commit's empty level_roots"
        );
    }
    // Step 0 has D1 empty (no audit claim yet); Step 1 has D1 non-empty (audit claim landed).
    let l0 = seen[0].report.grade.as_ref().unwrap().levels.as_ref().unwrap();
    let l1 = seen[1].report.grade.as_ref().unwrap().levels.as_ref().unwrap();
    assert_eq!(l0[1].1, crate::purge_plan::empty_grade_root(), "step 0 D1 is empty");
    assert_ne!(l1[1].1, crate::purge_plan::empty_grade_root(), "step 1 D1 holds audited note/x");
    assert_ne!(l0, l1);
}

#[test]
fn observes_ready_empty_levels_off_policy_invalid_and_trust_unavailable() {
    let s0 = genesis_anchor();
    let genesis = s0.id().expect("genesis");
    let pol = policy_file(&two_level_policy());

    // 1. Ready with multiple empty levels (policy installed, anchor installed, no business records)
    let mut g = Mini::default();
    let c0 = g.child_with_anchor(None, T0, &[(&pol.0, pol.1.clone())], Some(candidate_of(std::slice::from_ref(&s0))));
    let seen = observe_with_genesis(&mut g, &c0, genesis, &Options::e8(1)).expect("ready empty");
    let gr = seen[0].report.grade.as_ref().expect("grade");
    assert_eq!(gr.status, crate::grade::Status::Ready);
    let empty_lvl = crate::purge_plan::empty_grade_root();
    assert_eq!(gr.levels.as_ref(), Some(&vec![(0, empty_lvl), (1, empty_lvl)]));
    assert_ne!(
        crate::purge_plan::grade_root(gr.levels.as_ref().unwrap()).expect("root"),
        empty_lvl,
        "multiple empty levels differ from Off"
    );

    // 2. TrustUnavailable (valid policy, no anchor installed)
    let mut g_no_trust = Mini::default();
    let c_nt = g_no_trust.child(None, T0, &[(&pol.0, pol.1.clone())]);
    let seen_nt = observe_with_genesis(&mut g_no_trust, &c_nt, genesis, &Options::e8(1)).expect("no trust");
    let gr_nt = seen_nt[0].report.grade.as_ref().expect("grade");
    assert_eq!(gr_nt.status, crate::grade::Status::TrustUnavailable);
    assert_eq!(gr_nt.levels, None, "TrustUnavailable is never Off");
    assert_eq!(gr_nt.state_hash, None);

    // 3. PolicyInvalid (valid policy at step 0, then held by PurgeHeld at step 1 -> PolicyInvalid, never Off)
    let pol_rec = make_record("_policy", "main", vec![("policy", Value::Bytes(two_level_policy().encode()))]);
    let pol_hash = pol_rec.hash().expect("pol hash");
    let hold_trigger = make_record("note", "hold_pol", vec![("target", Value::Bytes(pol_hash.0.to_vec()))]);
    let hold_edit = ("db/note/h.vtx".to_owned(), Some(vtx_file("note", "h", &[hold_trigger])));
    let mut g_bad_pol = Mini::default();
    let c_bp0 = g_bad_pol.child_with_anchor(None, T0, &[(&pol.0, pol.1.clone())], Some(candidate_of(&[s0])));
    let c_bp1 = g_bad_pol.child(Some(&c_bp0), T0 + 10, &[(&hold_edit.0, hold_edit.1.clone())]);
    fn recognize_hold_pol(r: &Record) -> Option<Vec<Hash>> {
        if r.table == "note"
            && r.id == "hold_pol"
            && let Some(Value::Bytes(b)) = r.field("target")
            && let Ok(arr) = <[u8; 32]>::try_from(b.as_slice())
        {
            return Some(vec![Hash(arr)]);
        }
        None
    }
    let hold_opts = Options {
        purge: Some(&recognize_hold_pol),
        decide: &HoldAll,
        ..Options::new(1)
    };
    let seen_bp = observe_with_genesis(&mut g_bad_pol, &c_bp1, genesis, &hold_opts).expect("held policy");
    assert_eq!(seen_bp[0].report.grade.as_ref().unwrap().status, crate::grade::Status::Ready);
    let gr_bp = seen_bp[1].report.grade.as_ref().expect("grade");
    assert_eq!(gr_bp.status, crate::grade::Status::PolicyInvalid);
    assert_eq!(gr_bp.levels, None, "PolicyInvalid is never Off");
    assert_eq!(gr_bp.state_hash, None);
}

#[test]
fn earlier_step_grade_does_not_read_future_anchor_or_masking() {
    let s0 = genesis_anchor();
    let s1 = anchor_revoke_mnt(&s0);
    let genesis = s0.id().expect("genesis");
    let note = make_record("note", "x", vec![("text", Value::Str("hello".into()))]);
    let note_edit = ("db/note/a.vtx".to_owned(), Some(vtx_file("note", "a", std::slice::from_ref(&note))));
    let pol = policy_file(&two_level_policy());
    let (claim_path, claim_bytes, claim_hash) = audit_claim_file(&note, "maintainer", MNT, Hash([9; 32]));

    // Part A: Future anchor revocation (no db/ change on step 1!)
    let mut g_anchor = Mini::default();
    let a0 = g_anchor.child_with_anchor(
        None,
        T0,
        &[(&pol.0, pol.1.clone()), (&note_edit.0, note_edit.1.clone()), (&claim_path, claim_bytes.clone())],
        Some(candidate_of(std::slice::from_ref(&s0))),
    );
    let a1 = g_anchor.child_with_anchor(Some(&a0), T0 + 10, &[], Some(candidate_of(&[s0.clone(), s1])));

    let opts = Options::e8(1);
    let seen_a = observe_with_genesis(&mut g_anchor, &a1, genesis, &opts).expect("observe anchor");
    let g_a0 = seen_a[0].report.grade.as_ref().unwrap();
    let g_a1 = seen_a[1].report.grade.as_ref().unwrap();
    assert_eq!(g_a0.status, crate::grade::Status::Ready);
    assert_eq!(g_a1.status, crate::grade::Status::Ready);
    assert_ne!(g_a0.levels.as_ref().unwrap()[1].1, crate::purge_plan::empty_grade_root(), "step 0 sees pre-revocation D1");
    assert_eq!(g_a1.levels.as_ref().unwrap()[1].1, crate::purge_plan::empty_grade_root(), "step 1 sees post-revocation empty D1");
    for s in &seen_a {
        let (b, _) = cold_with_genesis(&mut g_anchor, &s.git.oid, genesis, &opts);
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(s.view, view_of(&*snap), "anchor step {}: matches independent prefix replay", s.index);
    }

    // Part B: Future masking in step 6 of replay_commit (also distinguishes 1st vs 2nd publish!)
    let purge_trigger = make_record("note", "purge_trigger", vec![("target", Value::Bytes(claim_hash.0.to_vec()))]);
    let trigger_edit = ("db/note/b.vtx".to_owned(), Some(vtx_file("note", "b", &[purge_trigger])));
    let mut g_mask = Mini::default();
    let m0 = g_mask.child_with_anchor(
        None,
        T0,
        &[(&pol.0, pol.1.clone()), (&note_edit.0, note_edit.1.clone()), (&claim_path, claim_bytes)],
        Some(candidate_of(&[s0])),
    );
    let m1 = g_mask.child(Some(&m0), T0 + 10, &[(&trigger_edit.0, trigger_edit.1.clone())]);

    struct MaskAll;
    impl MaskDecision for MaskAll {
        fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
            MaskVerdict::Mask
        }
    }
    fn recognize_trigger(r: &Record) -> Option<Vec<Hash>> {
        if r.table == "note"
            && r.id == "purge_trigger"
            && let Some(Value::Bytes(b)) = r.field("target")
            && let Ok(arr) = <[u8; 32]>::try_from(b.as_slice())
        {
            return Some(vec![Hash(arr)]);
        }
        None
    }
    let mask_opts = Options {
        purge: Some(&recognize_trigger),
        decide: &MaskAll,
        ..Options::new(1)
    };
    let seen_m = observe_with_genesis(&mut g_mask, &m1, genesis, &mask_opts).expect("observe mask");
    assert!(seen_m[0].report.masked.is_empty());
    assert_eq!(seen_m[1].report.masked, vec![claim_hash], "step 1 masked the audit claim");
    let g_m0 = seen_m[0].report.grade.as_ref().unwrap();
    let g_m1 = seen_m[1].report.grade.as_ref().unwrap();
    assert_ne!(g_m0.levels.as_ref().unwrap()[1].1, crate::purge_plan::empty_grade_root(), "step 0 does not see step 1's mask");
    assert_eq!(g_m1.levels.as_ref().unwrap()[1].1, crate::purge_plan::empty_grade_root(), "step 1 sees its own step-6 mask after 2nd publish");
    for s in &seen_m {
        let (b, _) = cold_with_genesis(&mut g_mask, &s.git.oid, genesis, &mask_opts);
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(s.view, view_of(&*snap), "mask step {}: matches independent prefix replay", s.index);
    }
}

#[test]
fn observes_marker_diverged_both_directions_across_empty_and_closing() {
    use crate::session::{Session, SessionKind};
    use crate::systables::{REVERTS_TABLE, Revert, SystemRecord};

    let s0 = genesis_anchor();
    let genesis = s0.id().expect("genesis");
    let pol = policy_file(&two_level_policy());
    let note = make_record("note", "x", vec![("text", Value::Str("v1".into()))]);
    let note_edit = ("db/note/a.vtx".to_owned(), Some(vtx_file("note", "a", &[note])));

    let work = Session {
        actor: "ann".into(),
        started_ms: T0 * 1000,
        parent: None,
        kind: SessionKind::Work,
        scope: None,
        touched: vec![("note".into(), "x".into())],
        deletes: vec![],
        proposal_hash: None,
        grant: None,
        instruction_ref: "work".into(),
        instruction_hash: Hash([1; 32]),
        tool: "test".into(),
    };
    let work_id = work.id().expect("work id");
    let work_rec = work.to_record(&mut fixed_nonce(0x11)).expect("work rec");
    let work_scope = systables::month_scope(work.started_ms);
    let work_edit = (
        format!("db/_sessions/{work_scope}/{}.vtx", &work_id.to_hex()[..12]),
        Some(vtx_file("_sessions", &work_scope, &[work_rec])),
    );

    let fixer = Session {
        actor: "fixer".into(),
        started_ms: (T0 + 10) * 1000,
        parent: Some(work_id),
        kind: SessionKind::Revert,
        scope: None,
        touched: vec![],
        deletes: vec![],
        proposal_hash: None,
        grant: None,
        instruction_ref: "fixer".into(),
        instruction_hash: Hash([2; 32]),
        tool: "test".into(),
    };
    let fixer_id = fixer.id().expect("fixer id");
    let fixer_rec = fixer.to_record(&mut fixed_nonce(0x12)).expect("fixer rec");
    let fixer_scope = systables::month_scope(fixer.started_ms);
    let fixer_edit = (
        format!("db/_sessions/{fixer_scope}/{}.vtx", &fixer_id.to_hex()[..12]),
        Some(vtx_file("_sessions", &fixer_scope, &[fixer_rec])),
    );

    let marker = Revert {
        session: work_id,
        by_session: fixer_id,
        reason: "mistake".into(),
    };
    let marker_id = marker.id().expect("marker id").to_hex();
    let marker_rec = marker.to_record(&mut fixed_nonce(0x13)).expect("marker rec");
    let marker_scope = systables::id_scope(REVERTS_TABLE, &marker_id).expect("scope");
    let marker_path = format!("db/_reverts/{marker_scope}/{}.vtx", &marker_id[..12]);
    let marker_bytes = vtx_file(REVERTS_TABLE, &marker_scope, &[marker_rec]);
    let marker_obj = j1_pending::Object::MarkerDiverged {
        table: REVERTS_TABLE.to_owned(),
        id: marker_id.clone(),
    }
    .parts();

    let opts = Options::e8(1);

    type MarkerStep = (Seen, Vec<(Hash, Vec<u8>)>);
    let observe_marker = |src: &mut Mini, pin: &[u8]| -> Vec<MarkerStep> {
        let mut out = Vec::new();
        let p = Oid::from_bytes(pin).expect("oid");
        observe_cold_git(src, &p, genesis, &opts, &mut |index: usize, git: &GitCommit, report: &StepReport, r: &dyn BackendRead| -> Result<()> {
            let md: Vec<(Hash, Vec<u8>)> = open_pending(r)?
                .into_iter()
                .filter(|x| x.kind == PendingKind::MarkerDiverged && x.object == marker_obj)
                .map(|x| (x.id(), x.detail.first().cloned().unwrap_or_default()))
                .collect();
            out.push((
                Seen {
                    index,
                    git: git.clone(),
                    report: report.clone(),
                    view: view_of(r),
                },
                md,
            ));
            Ok(())
        })
        .expect("observe");
        out
    };

    // Direction 1: raw-extra (unreleased _reverts row added -> stays open across empty step -> deleted closes it).
    let mut g1 = Mini::default();
    let c0 = g1.child_with_anchor(
        None,
        T0,
        &[(&pol.0, pol.1.clone()), (&note_edit.0, note_edit.1.clone()), (&work_edit.0, work_edit.1.clone())],
        Some(candidate_of(std::slice::from_ref(&s0))),
    );
    let c1 = g1.child(Some(&c0), T0 + 10, &[(&fixer_edit.0, fixer_edit.1.clone()), (&marker_path, Some(marker_bytes.clone()))]);
    let c2 = g1.child(Some(&c1), T0 + 20, &[]);
    let c3 = g1.child(Some(&c2), T0 + 30, &[(&marker_path, None)]);

    let seen1 = observe_marker(&mut g1, &c3);
    assert!(seen1[0].1.is_empty());
    assert_eq!(seen1[1].1.len(), 1, "raw-extra opens MarkerDiverged");
    assert!(seen1[1].1[0].1.starts_with(b"raw-extra"), "{:?}", String::from_utf8_lossy(&seen1[1].1[0].1));
    let extra_id = seen1[1].1[0].0;
    assert_eq!(seen1[2].1.len(), 1, "empty step does not self-close MarkerDiverged");
    assert_eq!(seen1[2].1[0].0, extra_id);
    assert!(seen1[3].1.is_empty(), "removing raw row closes MarkerDiverged");
    assert!(seen1[3].0.view.closed.iter().any(|(id, _)| *id == extra_id));
    for (s, _) in &seen1 {
        assert_eq!(s.report.grade.as_ref().unwrap().status, crate::grade::Status::Ready, "step {}: still grades during divergence", s.index);
        let (b, _) = cold_with_genesis(&mut g1, &s.git.oid, genesis, &opts);
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(s.view, view_of(&*snap), "raw-extra step {}: matches independent prefix", s.index);
    }

    // Direction 2: raw-missing (a proven local revert lands its marker in force -> deleting the raw
    // `_reverts` row unconfirmed opens MarkerDiverged with `raw-missing` -> stays open across an empty
    // step -> restoring the raw row closes it). The revert lands through
    // an `admin` write entry.
    #[cfg(all(unix, feature = "admin"))]
    {
        use crate::guard::authorization::Approval;
        use crate::guard::gate::{self, LocalHooks};
        use crate::guard::revert::{RevertRequest, RevertTarget, Scope};
        use crate::guard::{ConfirmBody, GroupKey, Severity};

        let mut g2 = Mini::default();
        let note_v0 = make_record("note", "x", vec![("text", Value::Str("v0".into()))]);
        let note_v0_edit = ("db/note/a.vtx".to_owned(), Some(vtx_file("note", "a", &[note_v0])));
        let d_root = g2.child_with_anchor(
            None,
            T0,
            &[(&pol.0, pol.1.clone()), (&note_v0_edit.0, note_v0_edit.1.clone())],
            Some(candidate_of(&[s0])),
        );
        let d0 = g2.child(Some(&d_root), T0 + 5, &[(&note_edit.0, note_edit.1.clone()), (&work_edit.0, work_edit.1.clone())]);
        let (mut local, _) = cold_with_genesis(&mut g2, &d0, genesis, &opts);
        let t_rev = (T0 + 10) * 1000;
        let rev_hdr = Session {
            actor: "fixer".into(),
            started_ms: t_rev,
            parent: Some(work_id),
            kind: SessionKind::Revert,
            scope: None,
            touched: vec![],
            deletes: vec![],
            proposal_hash: None,
            grant: None,
            instruction_ref: "fixer-proven".into(),
            instruction_hash: Hash([0x22; 32]),
            tool: "test".into(),
        };
        let req = RevertRequest {
            target: RevertTarget::Sessions(vec![work_id]),
            scope: Scope::Whole,
            reason: "mistake".into(),
            header: rev_hdr,
        };
        let first = gate::preview_revert_fixture(&local, &req, &[], t_rev)
            .expect("preview revert")
            .expect("something to revert");
        let make_conf = |p: &gate::LocalPreview, actor: &str, signer: u8, sess: u8| -> crate::evidence::SignedClaim {
            let own = GroupKey::new("_sessions", Some(Vec::new()));
            let bounds = crate::guard::authorization::report_impacts(&p.report, Some(&own))
                .expect("impacts")
                .iter()
                .map(|i| (crate::guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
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
                    .map(|r| r.instance.key().expect("key"))
                    .collect(),
            };
            let cl = crate::guard::confirm_claim(
                crate::evidence::Subject::Change(p.report.change_digest),
                actor,
                p.time_ms - 5,
                Hash([sess; 32]),
                &body,
            )
            .expect("confirm");
            let msg = cl.signing_message().expect("msg");
            crate::evidence::SignedClaim {
                claim: cl,
                sig: Some(sig_over(signer, &msg)),
            }
        };
        let own_claim = vec![make_conf(&first.gate, "owner", OWN, 0x31)];
        let again = |c: &[crate::evidence::SignedClaim]| gate::preview_revert_material_fixture(&local, &first.material, c, t_rev).expect("again");
        let claims = if again(&own_claim).gate.approval == Approval::Approved {
            own_claim
        } else {
            vec![
                make_conf(&first.gate, "owner", OWN, 0x31),
                make_conf(&first.gate, "maintainer", MNT, 0x32),
            ]
        };
        let p = again(&claims);
        let hooks = LocalHooks {
            now_ms: Some(t_rev),
            ..LocalHooks::default()
        };
        let landed = gate::revert_apply_fixture(&mut local, &p.material, &p.gate.intent(), &claims, &hooks).expect("revert lands");
        let snap_after = local.snapshot().expect("snap");
        let db_after = commit::read_db(&*snap_after, &snap_after.head().db_root).expect("db");
        let read_rec = |table: &str, id: &str| -> Record {
            let tr = db_after.get(table).expect("table");
            let h = prolly::get(&StoreNodes(&*snap_after), &tr, id.as_bytes()).expect("get").expect("row");
            Record::decode(&snap_after.object(&h).expect("obj").expect("present").bytes).expect("record")
        };
        let dump_sys = |rec: &Record| -> (String, Option<Vec<u8>>) {
            let scope = if rec.table == "_sessions" {
                systables::month_scope(Session::from_record(rec).expect("sess").started_ms)
            } else {
                systables::id_scope(&rec.table, &rec.id).expect("scope")
            };
            (
                format!("db/{}/{scope}/{}.vtx", rec.table, &rec.id[..12]),
                Some(vtx_file(&rec.table, &scope, std::slice::from_ref(rec))),
            )
        };
        let mut step1_edits: Vec<(String, Option<Vec<u8>>)> = vec![dump_sys(&p.material.header)];
        let mut by_sess: BTreeMap<Hash, Vec<Record>> = BTreeMap::new();
        let mut proven_marker_id = String::new();
        let mut proven_marker_path = String::new();
        let mut proven_marker_bytes = Vec::new();
        for o in &p.material.operations {
            match &o.after {
                Some(r) if !r.table.starts_with('_') => {
                    step1_edits.push(("db/note/a.vtx".to_owned(), Some(vtx_file("note", "a", std::slice::from_ref(r)))));
                }
                Some(r) => {
                    let (ep, eb) = dump_sys(r);
                    if r.table == REVERTS_TABLE {
                        proven_marker_id = r.id.clone();
                        proven_marker_path = ep.clone();
                        proven_marker_bytes = eb.clone().expect("bytes");
                    }
                    step1_edits.push((ep, eb));
                }
                None => step1_edits.push(("db/note/a.vtx".to_owned(), None)),
            }
        }
        for key in &landed.landed.added {
            let rec = read_rec(&key.0, &key.1);
            if key.0 == systables::CLAIMS_TABLE {
                let sess = crate::evidence::SignedClaim::from_record(&rec).expect("sc").claim.session;
                by_sess.entry(sess).or_default().push(rec);
            } else {
                let (ep, eb) = dump_sys(&rec);
                if key.0 == REVERTS_TABLE {
                    proven_marker_id = key.1.clone();
                    proven_marker_path = ep.clone();
                    proven_marker_bytes = eb.clone().expect("bytes");
                }
                step1_edits.push((ep, eb));
            }
        }
        for (sess, mut recs) in by_sess {
            recs.sort_by(|a, b| a.id.cmp(&b.id));
            let (sc, nm) = systables::session_bucket(&sess);
            step1_edits.push((format!("db/_claims/{sc}/{nm}.vtx"), Some(vtx_file(systables::CLAIMS_TABLE, &sc, &recs))));
        }
        assert!(!proven_marker_id.is_empty(), "proven revert wrote a _reverts marker");
        let step1_refs: Vec<(&str, Option<Vec<u8>>)> = step1_edits.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let d1 = g2.child(Some(&d0), T0 + 10, &step1_refs);
        let d2 = g2.child(Some(&d1), T0 + 20, &[(&proven_marker_path, None)]);
        let d3 = g2.child(Some(&d2), T0 + 30, &[]);
        let d4 = g2.child(Some(&d3), T0 + 40, &[(&proven_marker_path, Some(proven_marker_bytes))]);

        let proven_obj = j1_pending::Object::MarkerDiverged {
            table: REVERTS_TABLE.to_owned(),
            id: proven_marker_id,
        }
        .parts();
        let mut seen2 = Vec::new();
        let p_d4 = Oid::from_bytes(&d4).expect("oid");
        observe_cold_git(&mut g2, &p_d4, genesis, &opts, &mut |index: usize, git: &GitCommit, report: &StepReport, r: &dyn BackendRead| -> Result<()> {
            let md: Vec<(Hash, Vec<u8>)> = open_pending(r)?
                .into_iter()
                .filter(|x| x.kind == PendingKind::MarkerDiverged && x.object == proven_obj)
                .map(|x| (x.id(), x.detail.first().cloned().unwrap_or_default()))
                .collect();
            seen2.push((
                Seen {
                    index,
                    git: git.clone(),
                    report: report.clone(),
                    view: view_of(r),
                },
                md,
            ));
            Ok(())
        })
        .expect("observe raw-missing");

        assert!(seen2[2].0.report.e8.as_ref().expect("e8").releases, "step 2 releases the proven marker into force");
        assert!(seen2[2].1.is_empty(), "no divergence when raw and effective agree");
        assert_eq!(seen2[3].1.len(), 1, "raw-missing opens MarkerDiverged");
        assert!(seen2[3].1[0].1.starts_with(b"raw-missing"), "{:?}", String::from_utf8_lossy(&seen2[3].1[0].1));
        let miss_id = seen2[3].1[0].0;
        assert_eq!(seen2[4].1.len(), 1, "empty step does not self-close raw-missing");
        assert_eq!(seen2[4].1[0].0, miss_id);
        assert!(seen2[5].1.is_empty(), "restoring raw row closes raw-missing");
        assert!(seen2[5].0.view.closed.iter().any(|(id, _)| *id == miss_id));
        for (s, _) in &seen2 {
            assert_eq!(s.report.grade.as_ref().unwrap().status, crate::grade::Status::Ready, "step {}: still grades during raw-missing", s.index);
            let (b, _) = cold_with_genesis(&mut g2, &s.git.oid, genesis, &opts);
            let snap = b.snapshot().expect("snapshot");
            assert_eq!(s.view, view_of(&*snap), "raw-missing step {}: matches independent prefix", s.index);
        }
    }
}
