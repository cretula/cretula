// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! VPS1 framing and the activation state machine.
//! Keys are test seeds only. Pack files are formal VPK 1.1.

#![cfg(feature = "build")]

mod e4_common;

use std::sync::Arc;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, seal_bytes};
use cretula::evidence::{
    AnchorStatement, MAINTAINER, NAMESPACE, Position, PublicKey, Revocation, Revoked, Role, Scope, Seal, Sig,
    position_status,
};
use cretula::frozen::trust;
use cretula::frozen_state::{
    Activation, Cut, Device, DeviceConfig, HoldKind, MemDir, PackId, Service, StateFault, STATE_NAME, STATE_TEMP, decode,
    encode,
};
use cretula::hash::sha256::sha256;
use e4_common::{public_key, seed, sshsig_sign};

const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const MNT2: u8 = 0x46;
const AUTO: u8 = 0x77;

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    a
}

fn aid(a: &AnchorStatement) -> Hash {
    a.id().expect("anchor id")
}

fn a0() -> AnchorStatement {
    sign_anchor(AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: keys(&[OWN]),
        maintainer_keys: keys(&[MNT]),
        release_keys: keys(&[REL]),
        automation_keys: keys(&[AUTO]),
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    })
}

fn after(prev: &AnchorStatement, f: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut a = prev.clone();
    a.seq = prev.seq + 1;
    a.prev = Some(aid(prev));
    f(&mut a);
    sign_anchor(a)
}

fn revoke(key: u8, role: Role, kind: Revocation, cut: Option<(u64, Hash)>) -> Revoked {
    Revoked { key: epk(key), role, kind, cut }
}

fn sign_seal(mut seal: Seal, signer: u8) -> Seal {
    let msg = seal.signing_message().expect("seal message");
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg));
    seal
}

fn release_seal(signer: u8, seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".into(),
            prev,
            seq,
            actor: "release".into(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

fn snapshot_seal(root: [u8; 32]) -> Seal {
    let state = State { db_root: Hash(root), level_roots: vec![] };
    let hashed = state.hash().expect("state");
    sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root: hashed,
            state: Some(state),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: MAINTAINER.into(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(MNT)), [0; 64]),
        },
        MNT,
    )
}

fn sid(s: &Seal) -> Hash {
    s.id().expect("seal id")
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn state_ce(state: &State) -> Value {
    Value::Map(vec![
        ("db_root".into(), Value::Bytes(state.db_root.0.to_vec())),
        (
            "level_roots".into(),
            Value::List(
                state
                    .level_roots
                    .iter()
                    .map(|(level, root)| Value::List(vec![Value::Int(i64::from(*level)), Value::Bytes(root.0.to_vec())]))
                    .collect(),
            ),
        ),
    ])
}

fn srcs(root: [u8; 32]) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("version".into(), Value::Int(1)),
        ("tree".into(), Value::List(vec![Value::Str("db".into())])),
        (
            "state".into(),
            state_ce(&State { db_root: Hash(root), level_roots: vec![] }),
        ),
        ("git".into(), Value::Bytes(vec![0x33; 20])),
        ("policy".into(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn body(root: [u8; 32]) -> Vec<u8> {
    let parts = [
        (1u16, b"N-e6b5".to_vec()),
        (2, b"P".to_vec()),
        (3, b"S".to_vec()),
        (4, b"R".to_vec()),
        (5, b"H".to_vec()),
        (7, b"F".to_vec()),
        (12, b"T".to_vec()),
        (13, srcs(root)),
        (14, vec![0xff]),
        (15, vec![0xff]),
    ];
    let dir_len = parts.len() * 32;
    let mut out = vec![0u8; 96 + dir_len];
    let mut cursor = out.len();
    for (index, (kind, bytes)) in parts.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut out, at, *kind);
        put_u16(&mut out, at + 2, 1);
        put_u64(&mut out, at + 8, cursor as u64);
        put_u64(&mut out, at + 16, bytes.len() as u64);
        put_u32(&mut out, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &parts {
        out.extend_from_slice(bytes);
    }
    out[..4].copy_from_slice(b"VPK1");
    put_u16(&mut out, 4, 1);
    put_u16(&mut out, 6, 1);
    put_u32(&mut out, 8, 3);
    put_u64(&mut out, 12, 7);
    out[20..52].copy_from_slice(&root);
    out[52..84].copy_from_slice(&[0x51; 32]);
    put_u32(&mut out, 84, parts.len() as u32);
    let sum = crc32c(&out[..88]);
    let body_len = u32::try_from(out.len()).expect("body");
    put_u32(&mut out, 88, sum);
    put_u32(&mut out, 92, body_len);
    out
}

fn trailer(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(release.len()).expect("release").to_le_bytes());
    out.extend_from_slice(release);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(snapshot.len()).expect("snapshot").to_le_bytes());
    out.extend_from_slice(snapshot);
    let sum = crc32c(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

fn pack_file(root: [u8; 32], release: &Seal) -> Vec<u8> {
    let mut file = body(root);
    file.extend_from_slice(&sha256(&file));
    let snap = seal_bytes(&snapshot_seal(root)).expect("snap");
    let rel = seal_bytes(release).expect("rel");
    file.extend_from_slice(&trailer(&rel, &snap));
    file
}

/// A network release whose root is `SHA256(body)`, plus the formal file.
fn release_pack(signer: u8, prev: &Seal, tag: u8, seq: u64) -> (Seal, Vec<u8>) {
    let mut root = [0x11; 32];
    root[0] = tag;
    let hash = Hash(sha256(&body(root)));
    let seal = release_seal(signer, seq, Some(sid(prev)), hash);
    let file = pack_file(root, &seal);
    (seal, file)
}

fn builtin_seal() -> Seal {
    release_seal(REL, 1, None, Hash([0xab; 32]))
}

fn trust_for(anchors: &[AnchorStatement], seals: &[Seal], published: &TrustFloor) -> Vec<u8> {
    build_trust_bundle(anchors, seals, &aid(&anchors[0]), published)
        .unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index))
}

fn pin(dev: &Device) -> TrustFloor {
    let head = dev.path().last().expect("path");
    TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) }
}

fn open_act(dev: &Device, trust: &[u8], file: Vec<u8>) -> Result<Activation, StateFault> {
    let builtin = sid(&dev.path()[0]);
    let floor = pin(dev);
    let judged = trust::judge(
        trust,
        &aid(&a0()),
        &trust::Device { builtin_seal_id: &builtin, path: dev.path(), floor: &floor, backup: None },
    )
    .unwrap_or_else(|err| panic!("judge {}", err.code()));
    let after = dev.path().last().expect("path").seq;
    Activation::open(&judged, dev.path(), file, trust.to_vec(), after)
}

fn cfg(builtin: &Seal, floor: Option<(u64, Hash)>) -> DeviceConfig {
    DeviceConfig { genesis: aid(&a0()), builtin: builtin.clone(), anchor_floor: floor, release_floor: None }
}

struct World {
    dev: Device,
    dir: MemDir,
    anchor: AnchorStatement,
    r1: Seal,
    r2: Seal,
}

fn world() -> World {
    let anchor = a0();
    let r1 = builtin_seal();
    let (r2, file) = release_pack(REL, &r1, 0x21, 2);
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let trust = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone()], &pin(&dev));
    dev.install(&mut dir, open_act(&dev, &trust, file).expect("adopt r2")).expect("install r2");
    World { dev, dir, anchor, r1, r2 }
}

fn install_pack(w: &mut World, seal: &Seal, file: Vec<u8>) {
    let seals = {
        let mut all = w.dev.path().to_vec();
        all.push(seal.clone());
        all
    };
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    w.dev.install(&mut w.dir, open_act(&w.dev, &trust, file).expect("adopt")).expect("install");
}

fn holds(dev: &Device, seal: &Seal) -> bool {
    matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(seal))
}

fn holds_builtin(dev: &Device) -> bool {
    matches!(dev.hold().kind, HoldKind::Builtin)
}

fn restart(dir: &MemDir, dev: &Device, builtin: &Seal) -> Device {
    Device::boot(dir, cfg(builtin, dev.anchor_floor()))
}

fn disk_high(dir: &MemDir) -> (u64, Hash) {
    decode(dir.get(STATE_NAME).expect("state")).expect("decode").high_anchor
}

fn file_name(seal: &Seal, len: u64) -> String {
    PackId { pack_hash: seal.root, byte_len: len, seq: seal.seq, seal_id: sid(seal) }.file_name()
}

fn fork_bundle(anchor: &AnchorStatement, r1: &Seal, r2: &Seal) -> Vec<u8> {
    let f1 = after(anchor, |a| a.maintainer_keys = keys(&[MNT, MNT2]));
    let f2 = after(&f1, |_| {});
    trust_for(
        &[anchor.clone(), f1, f2],
        &[r1.clone(), r2.clone()],
        &TrustFloor { anchor: Some((0, aid(anchor))), release: Some((r2.seq, sid(r2))) },
    )
}

#[test]
fn vps1_round_trip_rejects_a_bad_frame() {
    let w = world();
    let raw = w.dir.get(STATE_NAME).expect("state").to_vec();
    let state = decode(&raw).expect("decode");
    assert_eq!(state.high_anchor, w.dev.high_anchor().expect("high"));
    assert_eq!(state.path[0].id().expect("id"), sid(&w.r1));
    assert!(state.backup.is_none(), "absent backup is all zeros");
    assert_eq!(encode(&state).expect("encode"), raw);

    let mut crc = raw.clone();
    let last = crc.len() - 1;
    crc[last] ^= 0x01;
    assert_eq!(decode(&crc).expect_err("crc"), StateFault::Crc);

    let mut magic = raw.clone();
    magic[0] ^= 0x01;
    let n = magic.len() - 4;
    let sum = crc32c(&magic[..n]);
    magic[n..].copy_from_slice(&sum.to_le_bytes());
    assert_eq!(decode(&magic).expect_err("magic"), StateFault::Magic);
}

#[test]
fn activation_rejects_a_non_vpk() {
    let w = world();
    let trust = decode(w.dir.get(STATE_NAME).expect("state")).expect("state").trust;
    let err = open_act(&w.dev, &trust, b"not-a-vpk".to_vec()).expect_err("frame");
    assert_eq!(err, StateFault::Identity, "{err:?}");
}

#[test]
fn high_anchor_fork_and_downgrade_stay_put() {
    let mut w = world();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("higher anchor");
    let high = w.dev.anchor_floor().expect("floor");
    assert_eq!(high.0, 1);
    assert_eq!(high.1, aid(&a1));

    let older = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), w.r2.clone()],
        &TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((w.r2.seq, sid(&w.r2))) },
    );
    assert!(w.dev.apply_notice(&mut w.dir, older).is_err(), "downgrade");
    assert_eq!(w.dev.anchor_floor().expect("floor"), high);

    let err = w.dev.apply_notice(&mut w.dir, fork_bundle(&w.anchor, &w.r1, &w.r2)).expect_err("fork");
    assert_eq!(err, StateFault::Trust("anchor-mismatch"), "{err:?}");
    assert_eq!(w.dev.anchor_floor().expect("floor"), high);
}

#[test]
fn dirsync_keeps_disk_anchor_ahead_of_a_fork() {
    let mut w = world();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dir.arm(Cut::DirSync);
    let err = w.dev.apply_notice(&mut w.dir, trust).expect_err("dirsync");
    assert_eq!(err, StateFault::Injected(Cut::DirSync));
    assert_eq!(w.dev.anchor_floor().expect("floor").1, aid(&a1), "reread must raise the floor");
    assert_eq!(disk_high(&w.dir).1, aid(&a1));

    let err = w.dev.apply_notice(&mut w.dir, fork_bundle(&w.anchor, &w.r1, &w.r2)).expect_err("fork");
    assert_eq!(err, StateFault::Trust("anchor-mismatch"), "{err:?}");
    assert_eq!(w.dev.anchor_floor().expect("floor").1, aid(&a1));
    assert_eq!(disk_high(&w.dir).1, aid(&a1), "a fork must not replace the committed anchor");
}

#[test]
fn stale_device_cannot_fork_under_disk_anchor() {
    let mut a = world();
    let mut b = Device::boot(&a.dir, cfg(&a.r1, None));
    assert_eq!(b.anchor_floor().expect("b").0, 0, "B boots before A publishes a1");
    let a1 = after(&a.anchor, |_| {});
    let trust = trust_for(&[a.anchor.clone(), a1.clone()], &[a.r1.clone(), a.r2.clone()], &pin(&a.dev));
    a.dev.apply_notice(&mut a.dir, trust).expect("a1");
    assert_eq!(b.anchor_floor().expect("b still stale").0, 0);

    let err = b.apply_notice(&mut a.dir, fork_bundle(&a.anchor, &a.r1, &a.r2)).expect_err("fork");
    assert_eq!(err, StateFault::Trust("anchor-mismatch"), "{err:?}");
    assert_eq!(b.anchor_floor().expect("synced").1, aid(&a1));
    assert_eq!(disk_high(&a.dir).1, aid(&a1));
}

#[test]
fn notice_between_stage_and_commit_is_rechecked() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x31, 3);
    let trust = trust_for(&[w.anchor.clone()], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    let plan = w.dev.stage(open_act(&w.dev, &trust, file.clone()).expect("stage adopt")).expect("stage");

    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(3, sid(&r3))]);
    let notice = trust_for(
        &[w.anchor.clone(), a1.clone()],
        &[w.r1.clone(), w.r2.clone(), r3.clone()],
        &TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((w.r2.seq, sid(&w.r2))) },
    );
    let planted = cretula::frozen_state::PackState {
        high_anchor: (a1.seq, aid(&a1)),
        trust: notice,
        path: vec![w.r1.clone(), w.r2.clone()],
        current: Some(pack_of(&w.dev)),
        backup: None,
    };
    w.dir.insert(STATE_NAME, encode(&planted).expect("plant"), 9);
    let err = w.dev.commit(&mut w.dir, plan).expect_err("recheck");
    assert_eq!(err, StateFault::Release("release-withdrawn"), "{err:?}");
    assert!(w.dir.get(&file_name(&r3, file.len() as u64)).is_none(), "candidate was not written");
    assert!(holds(&w.dev, &w.r2), "memory kept the pack the recheck refused to replace");

    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert_eq!(booted.high_anchor().expect("high").0, 1);
    assert!(holds(&booted, &w.r2));
}

fn pack_of(dev: &Device) -> PackId {
    match &dev.hold().kind {
        HoldKind::Pack(id) => id.clone(),
        HoldKind::Builtin => panic!("expected a pack"),
    }
}

#[test]
fn corrupt_restart_keeps_the_caller_floor() {
    let mut w = world();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    let protected = w.dev.anchor_floor().expect("protected");
    assert_eq!(protected.1, aid(&a1));

    let mut raw = w.dir.get(STATE_NAME).expect("state").to_vec();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    w.dir.insert(STATE_NAME, raw, 1);
    w.dir.insert(
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        b"newer".to_vec(),
        u64::MAX,
    );

    let booted = Device::boot(&w.dir, cfg(&w.r1, Some(protected)));
    assert!(booted.resume_blocked());
    assert_eq!(booted.anchor_floor(), Some(protected), "a damaged file must not lower the floor");
    assert!(holds_builtin(&booted));
    assert_eq!(booted.service(), Service::Serving);
}

#[test]
fn well_formed_older_anchor_does_not_lower_the_floor() {
    let mut w = world();
    let older = w.dir.get(STATE_NAME).expect("older").to_vec();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor, a1], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    let protected = w.dev.anchor_floor().expect("protected");
    w.dir.insert(STATE_NAME, older, 3);
    let booted = Device::boot(&w.dir, cfg(&w.r1, Some(protected)));
    assert!(booted.resume_blocked());
    assert_eq!(booted.anchor_floor(), Some(protected));
    assert!(holds_builtin(&booted), "old network pack stays unread");
}

#[test]
fn same_body_new_seal_keeps_both_files() {
    let mut w = world();
    let name1 = pack_of(&w.dev).file_name();
    let bytes1 = w.dir.get(&name1).expect("r2 file").to_vec();
    let old = w.dev.hold();
    let (r3, file) = release_pack(REL, &w.r2, 0x21, 3);
    install_pack(&mut w, &r3, file.clone());
    assert_eq!(w.dir.get(&name1).expect("r2 still"), bytes1.as_slice());
    assert_eq!(w.dir.get(&file_name(&r3, file.len() as u64)).expect("r3 file"), file.as_slice());
    assert_eq!(w.dev.path().len(), 3);
    assert_eq!(w.dev.path().last().expect("head").seq, 3);
    assert!(holds(&w.dev, &r3));
    assert!(holds_seal(&old, &w.r2));
    assert!(!Arc::ptr_eq(&old, &w.dev.hold()));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3));
}

fn holds_seal(hold: &cretula::frozen_state::Hold, seal: &Seal) -> bool {
    matches!(&hold.kind, HoldKind::Pack(id) if id.seal_id == sid(seal))
}

#[test]
fn unreferenced_same_name_is_replaced() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x32, 3);
    let name = file_name(&r3, file.len() as u64);
    w.dir.insert(&name, b"residue".to_vec(), 4);
    install_pack(&mut w, &r3, file.clone());
    assert!(w.dir.get(&name).expect("file") == file.as_slice(), "residue left in place");
    assert!(holds(&w.dev, &r3));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3), "restart did not serve the replaced pack");
}

/// A same-name, same-length residue whose frame and Release
/// are right but whose Snapshot is signed by a key without the role is
/// another file; it is replaced, never reused.
#[test]
fn same_name_residue_with_another_snapshot_is_replaced() {
    let mut w = world();
    let mut root = [0x11; 32];
    root[0] = 0x34;
    let (r3, file) = release_pack(REL, &w.r2, 0x34, 3);
    let state = State { db_root: Hash(root), level_roots: vec![] };
    let rogue = sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root: state.hash().expect("state"),
            state: Some(state),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: MAINTAINER.into(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(0x77)), [0; 64]),
        },
        0x77,
    );
    let mut residue = body(root);
    residue.extend_from_slice(&sha256(&residue));
    residue.extend_from_slice(&trailer(&seal_bytes(&r3).expect("rel"), &seal_bytes(&rogue).expect("snap")));
    assert_eq!(residue.len(), file.len(), "the probe needs a same-length residue");
    assert_ne!(residue, file);
    let name = file_name(&r3, file.len() as u64);
    w.dir.insert(&name, residue, 4);
    install_pack(&mut w, &r3, file.clone());
    assert!(w.dir.get(&name).expect("file") == file.as_slice(), "a residue with an unverified Snapshot was kept");
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3));
}

#[test]
fn retry_after_state_temp_sync_commits() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x33, 3);
    let trust = trust_for(&[w.anchor.clone()], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    let act = open_act(&w.dev, &trust, file).expect("adopt");
    w.dir.arm(Cut::StateTempSync);
    let err = w.dev.install(&mut w.dir, act.clone()).expect_err("cut");
    assert_eq!(err, StateFault::Injected(Cut::StateTempSync));
    assert!(holds(&w.dev, &w.r2), "the failed attempt must not publish");

    w.dev.install(&mut w.dir, act).expect("retry");
    assert!(holds(&w.dev, &r3), "retry reported success without committing");
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3), "restart stayed on the old pack");
}

#[test]
fn current_and_backup_withdrawn_together() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x34, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| item.release_floor = 4);
    let trust = trust_for(&[w.anchor, a1], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    assert_eq!(w.dev.path().last().expect("head").seq, 3, "a pure notice does not append a seal");
    assert_eq!(w.dev.service(), Service::BuiltinWithdrawn);
    assert!(holds_builtin(&w.dev));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds_builtin(&booted));
    assert_eq!(booted.service(), Service::BuiltinWithdrawn);
}

#[test]
fn builtin_withdrawn_still_serves_builtin() {
    let anchor = a0();
    let r1 = builtin_seal();
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let a1 = after(&anchor, |item| item.release_floor = 2);
    let trust = trust_for(&[anchor, a1], std::slice::from_ref(&r1), &pin(&dev));
    dev.apply_notice(&mut dir, trust).expect("notice");
    assert_eq!(dev.service(), Service::BuiltinWithdrawn);
    assert!(holds_builtin(&dev));
    assert_eq!(dev.path().len(), 1);
}

#[test]
fn boot_ignores_mtime_and_the_temp_file() {
    let w = world();
    let mut dir = w.dir;
    dir.insert(STATE_TEMP, b"not-a-commit".to_vec(), u64::MAX);
    dir.insert(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        b"decoy".to_vec(),
        u64::MAX,
    );
    let booted = restart(&dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2));
    assert!(!booted.resume_blocked());
}

#[test]
fn boot_rejects_a_rewritten_trailer() {
    let w = world();
    let mut dir = w.dir;
    let name = pack_of(&w.dev).file_name();
    let mut bytes = dir.get(&name).expect("pack").to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    dir.insert(&name, bytes, 8);
    let booted = restart(&dir, &w.dev, &w.r1);
    assert!(holds_builtin(&booted), "a rewritten trailer must not stay current");
    assert!(!booted.resume_blocked(), "the state file itself is intact");
}

#[test]
fn voided_fork_retreats_only_to_last_good() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x35, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| {
        item.release_keys = keys(&[REL2]);
        item.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some((2, sid(&w.r2)))));
    });
    let (r4, _) = {
        let mut root = [0x46; 32];
        root[0] = 0x46;
        let hash = Hash(sha256(&body(root)));
        let seal = release_seal(REL2, 3, Some(sid(&w.r2)), hash);
        (seal, ())
    };
    let published = TrustFloor { anchor: w.dev.anchor_floor(), release: Some((2, sid(&w.r2))) };
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone(), r4], &published);
    let view = cretula::evidence::trust_bundle::open_trust_bundle(
        &trust,
        &aid(&w.anchor),
        &TrustFloor { anchor: w.dev.anchor_floor(), release: None },
    )
    .expect("open")
    .view();
    assert_eq!(
        position_status(&view, &[w.r1.clone(), w.r2.clone(), r3]).expect("pos"),
        Position::Voided { last_good: Some((2, sid(&w.r2))) }
    );
    w.dev.apply_notice(&mut w.dir, trust).expect("retreat");
    assert_eq!(w.dev.path().len(), 2, "retreat stops at last_good, not the built-in cell");
    assert_eq!(sid(&w.dev.path()[1]), sid(&w.r2));
    assert_eq!(w.dev.path()[1].seq, 2);
    assert_eq!(w.dev.anchor_floor().expect("floor").0, 1);

    let forked = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), release_seal(REL, 2, Some(sid(&w.r1)), Hash([0xcd; 32]))],
        &TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((1, sid(&w.r1))) },
    );
    let floor = w.dev.anchor_floor();
    assert!(w.dev.apply_notice(&mut w.dir, forked).is_err(), "mismatch does not retreat");
    assert_eq!(w.dev.path().len(), 2);
    assert_eq!(w.dev.anchor_floor(), floor);
}

#[test]
fn valid_notice_does_not_retreat_or_advance_seq() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x36, 3);
    install_pack(&mut w, &r3, file);
    let other = release_seal(REL, 3, Some(sid(&w.r2)), Hash([0xcd; 32]));
    let mismatch = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), w.r2.clone(), other.clone()],
        &TrustFloor { anchor: w.dev.anchor_floor(), release: Some((3, sid(&other))) },
    );
    assert!(w.dev.apply_notice(&mut w.dir, mismatch).is_err(), "release mismatch does not retreat");
    assert_eq!(w.dev.path().len(), 3);
    assert_eq!(w.dev.path().last().expect("head").seq, 3);
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor, a1], &[w.r1.clone(), w.r2.clone(), r3], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    assert_eq!(w.dev.path().len(), 3);
    assert_eq!(w.dev.path().last().expect("head").seq, 3);
    assert_eq!(w.dev.anchor_floor().expect("floor").0, 1);
}

#[test]
fn withdraw_survives_a_dirsync_failure() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x37, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(3, sid(&r3))]);
    let trust = trust_for(
        &[w.anchor, a1],
        &[w.r1.clone(), w.r2.clone(), r3.clone()],
        &TrustFloor { anchor: w.dev.anchor_floor(), release: Some((w.r2.seq, sid(&w.r2))) },
    );
    w.dir.arm(Cut::DirSync);
    let err = w.dev.apply_notice(&mut w.dir, trust).expect_err("dirsync");
    assert_eq!(err, StateFault::Injected(Cut::DirSync));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&w.dev, &w.r2), "live hold kept the withdrawn pack");
    assert!(holds(&booted, &w.r2), "restart should have selected the earlier pack");
    assert_eq!(holds(&w.dev, &w.r2), holds(&booted, &w.r2));
}

#[test]
fn reread_failure_serves_the_builtin() {
    let mut w = world();
    let floor = w.dev.anchor_floor();
    let (r3, file) = release_pack(REL, &w.r2, 0x38, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor, a1], &[w.r1.clone(), w.r2.clone(), r3], &pin(&w.dev));
    w.dir.ruin_on_sync();
    let err = w.dev.apply_notice(&mut w.dir, trust).expect_err("ruin");
    assert_eq!(err, StateFault::Injected(Cut::DirSync));
    assert!(holds_builtin(&w.dev), "a failed reread must not keep the network pack");
    assert!(w.dev.resume_blocked());
    assert_eq!(w.dev.anchor_floor(), floor, "a failed reread must not move the floor");
    let booted = Device::boot(&w.dir, cfg(&w.r1, floor));
    assert!(holds_builtin(&booted));
    assert_eq!(booted.anchor_floor(), floor);
}

#[test]
fn injected_cuts_recover_only_a_finished_commit() {
    for cut in [Cut::PackSync, Cut::StateTempSync, Cut::Rename, Cut::DirSync, Cut::PointerSwap] {
        let mut w = world();
        let (r3, file) = release_pack(REL, &w.r2, 0x39, 3);
        let trust = trust_for(&[w.anchor.clone()], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
        w.dir.arm(cut);
        let err = w.dev.install(&mut w.dir, open_act(&w.dev, &trust, file).expect("adopt")).expect_err("cut");
        assert_eq!(err, StateFault::Injected(cut), "{cut:?}");
        let booted = restart(&w.dir, &w.dev, &w.r1);
        let live_new = holds(&w.dev, &r3);
        let boot_new = holds(&booted, &r3);
        assert_eq!(live_new, boot_new, "{cut:?} live {live_new} boot {boot_new}");
        let expect_new = matches!(cut, Cut::DirSync | Cut::PointerSwap);
        assert_eq!(boot_new, expect_new, "{cut:?} boot");
        if !expect_new {
            assert!(holds(&w.dev, &w.r2), "{cut:?} swapped early");
        }
    }
}
