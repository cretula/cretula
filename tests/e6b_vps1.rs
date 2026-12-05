// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! device persistence, file identity, boot, and notices.
//! Keys are test seeds only. Pack files are formal VPK 1.1. Every I/O step
//! goes through an injectable directory: `MemDir` for the whole matrix and
//! `FsDir` for the real files.

#![cfg(feature = "build")]

mod e4_common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, seal_bytes};
use cretula::evidence::{
    AnchorStatement, MAINTAINER, NAMESPACE, PublicKey, Revocation, Revoked, Role, Scope, Seal, Sig,
};
use cretula::frozen::install::FsDir;
use cretula::frozen::trust;
use cretula::frozen::verified::{
    Admission, EvidenceSource, IndexNeed, ObservedIndex, ObservedPack, ObservedRow, ObservedTable,
    Position as VerifiedPosition, PrefixNeed, RequiredManifest, TableNeed, Verified, verify,
};
use cretula::frozen_state::{
    Activation, Cut, Device, DeviceConfig, Durable, HoldKind, MemDir, PackId, PackState, STATE_NAME, STATE_TEMP,
    Service, Slot, StateFault, decode, encode, pack_file_name, retreat_floor,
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

fn release_seal_at(signer: u8, seq: u64, prev: Option<Hash>, root: Hash, time_ms: i64) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".into(),
            prev,
            seq,
            actor: "release".into(),
            time_ms,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

fn release_seal(signer: u8, seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    release_seal_at(signer, seq, prev, root, 1)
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
        ("state".into(), state_ce(&State { db_root: Hash(root), level_roots: vec![] })),
        ("git".into(), Value::Bytes(vec![0x33; 20])),
        ("policy".into(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn body(root: [u8; 32]) -> Vec<u8> {
    let parts = [
        (1u16, b"N-e6b5b".to_vec()),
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

fn root_of(tag: u8) -> [u8; 32] {
    let mut root = [0x11; 32];
    root[0] = tag;
    root
}

/// A network release whose root is `SHA256(body)`, plus the formal file.
fn release_pack(signer: u8, prev: &Seal, tag: u8, seq: u64) -> (Seal, Vec<u8>) {
    let root = root_of(tag);
    let hash = Hash(sha256(&body(root)));
    let seal = release_seal(signer, seq, Some(sid(prev)), hash);
    let file = pack_file(root, &seal);
    (seal, file)
}

/// Same body bytes as [`release_pack`], another Release seal in the trailer.
fn resigned_file(signer: u8, prev: &Seal, tag: u8, seq: u64) -> (Seal, Vec<u8>) {
    let root = root_of(tag);
    let hash = Hash(sha256(&body(root)));
    let seal = release_seal_at(signer, seq, Some(sid(prev)), hash, 2);
    let file = pack_file(root, &seal);
    (seal, file)
}

/// Flips a byte in section 2 and fixes that section's CRC. The body hash
/// copy that follows the body is left as it was, so only a rehash sees it.
fn tamper_body_keep_crcs(file: &[u8]) -> Vec<u8> {
    let mut out = file.to_vec();
    let entry = 96 + 32;
    let off = u64::from_le_bytes(out[entry + 8..entry + 16].try_into().expect("off")) as usize;
    let len = u64::from_le_bytes(out[entry + 16..entry + 24].try_into().expect("len")) as usize;
    out[off] ^= 0x01;
    let crc = crc32c(&out[off..off + len]);
    out[entry + 24..entry + 28].copy_from_slice(&crc.to_le_bytes());
    out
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

fn try_open(dev: &Device, trust: &[u8], file: Vec<u8>) -> Result<Activation, String> {
    let builtin = sid(&dev.path()[0]);
    let floor = pin(dev);
    let judged = trust::judge(
        trust,
        &aid(&a0()),
        &trust::Device { builtin_seal_id: &builtin, path: dev.path(), floor: &floor, backup: None },
    )
    .map_err(|err| err.code().to_owned())?;
    let after = dev.path().last().expect("path").seq;
    Activation::open(&judged, dev.path(), file, trust.to_vec(), after).map_err(|err| err.code().to_owned())
}

fn open_act(dev: &Device, trust: &[u8], file: Vec<u8>) -> Activation {
    try_open(dev, trust, file).unwrap_or_else(|code| panic!("adopt {code}"))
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
    dev.install(&mut dir, open_act(&dev, &trust, file)).expect("install r2");
    World { dev, dir, anchor, r1, r2 }
}

fn install_pack(w: &mut World, seal: &Seal, file: Vec<u8>) {
    let seals = {
        let mut all = w.dev.path().to_vec();
        all.push(seal.clone());
        all
    };
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    w.dev.install(&mut w.dir, open_act(&w.dev, &trust, file)).expect("install");
}

fn pack_of(dev: &Device) -> PackId {
    match &dev.hold().kind {
        HoldKind::Pack(id) => id.clone(),
        HoldKind::Builtin => panic!("expected a pack"),
    }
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

fn disk_state(dir: &MemDir) -> PackState {
    decode(dir.get(STATE_NAME).expect("state")).expect("decode")
}

fn name_of(seal: &Seal, file: &[u8]) -> String {
    PackId { pack_hash: seal.root, byte_len: file.len() as u64, seq: seal.seq, seal_id: sid(seal) }.file_name()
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

fn verified_for(tag: u8, pack_hash: Hash) -> Verified {
    let mut mark = [0u8; 32];
    mark[0] = 9;
    let digest = Hash(mark);
    let profile = Hash([0x51; 32]);
    let root = Hash(root_of(tag));
    let state = Hash([0x03; 32]);
    let prefix = PrefixNeed::try_new("r000:", 1).expect("prefix");
    let table = TableNeed::try_new("card", 1, 2, vec!["r000:s000001".into()], vec![prefix], vec!["title".into()]).expect("table");
    let trusted = RequiredManifest::try_new(vec![table], vec![IndexNeed::try_new("hidx").expect("index")]).expect("manifest");
    verify(Admission {
        source: EvidenceSource::Formal,
        trusted_profile: profile,
        observed_profile: profile,
        state_hash: state,
        snapshot_binds: state,
        pack_hash,
        release_binds: pack_hash,
        header_root: root,
        state_root: root,
        slice_ok: true,
        position: VerifiedPosition::Valid,
        withdrawn: false,
        delivered: true,
        trusted,
        self_reported: None,
        pack: ObservedPack {
            tables: vec![ObservedTable {
                name: "card".into(),
                schema_version: 1,
                declared_columns: vec!["title".into()],
                opened_columns: vec!["title".into()],
                rows: vec![ObservedRow { id: "r000:s000001".into(), has_proof: true }],
            }],
            indexes: vec![ObservedIndex {
                name: "hidx".into(),
                key: "r000:s000001".into(),
                table: "card".into(),
                row_id: "r000:s000001".into(),
            }],
        },
        selftest_claimed: digest,
        selftest_recomputed: digest,
    })
    .expect("verified")
}

/// A same-key fork at a seq the device already holds, with no revocation
/// behind it. Built against the fork's own head so the bundle builds.
fn fork_notice(w: &World, kept: &[Seal], fork: &Seal) -> Vec<u8> {
    let mut seals = kept.to_vec();
    seals.push(fork.clone());
    trust_for(
        std::slice::from_ref(&w.anchor),
        &seals,
        &TrustFloor { anchor: w.dev.anchor_floor(), release: Some((fork.seq, sid(fork))) },
    )
}

/// Signs a fresh anchor that retires `REL` with a cut at `(2, r2)` and a
/// bundle whose chain continues from `r2` with `REL2`. Returns the bundle,
/// the replacement Release seal and its formal file.
fn compromise_after_r2(w: &World, published_anchor: Option<(u64, Hash)>) -> (AnchorStatement, Vec<u8>, Seal, Vec<u8>) {
    let a1 = after(&w.anchor, |item| {
        item.release_keys = keys(&[REL2]);
        item.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some((2, sid(&w.r2)))));
    });
    let (r4, file4) = release_pack(REL2, &w.r2, 0x46, 3);
    let trust = trust_for(
        &[w.anchor.clone(), a1.clone()],
        &[w.r1.clone(), w.r2.clone(), r4.clone()],
        &TrustFloor { anchor: published_anchor, release: Some((2, sid(&w.r2))) },
    );
    (a1, trust, r4, file4)
}

#[test]
fn file_name_is_full_lower_hex_pack_hash_and_seal_id() {
    let w = world();
    let id = pack_of(&w.dev);
    let name = id.file_name();
    assert_eq!(name.len(), 64 + 1 + 64);
    assert_eq!(name.as_bytes()[64], b'-');
    assert!(name.bytes().enumerate().all(|(at, byte)| at == 64 || matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(name, format!("{}-{}", w.r2.root.to_hex(), sid(&w.r2).to_hex()));
    assert_eq!(name, pack_file_name(&w.r2.root, &sid(&w.r2)));
    assert!(w.dir.get(&name).is_some(), "the pack is stored under its identity name");
    assert_eq!(id.seal_id, sid(&w.r2), "the seal id is the trailer Release, the last part of the name");
}

#[test]
fn first_install_commits_in_one_order() {
    let anchor = a0();
    let r1 = builtin_seal();
    let (r2, file) = release_pack(REL, &r1, 0x21, 2);
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let trust = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone()], &pin(&dev));
    dev.install(&mut dir, open_act(&dev, &trust, file.clone())).expect("install");
    let name = name_of(&r2, &file);
    assert_eq!(
        dir.ops(),
        [
            "lock".to_owned(),
            format!("write:{name}"),
            format!("write:{STATE_TEMP}"),
            format!("rename:{STATE_TEMP}->{STATE_NAME}"),
            "sync-dir".to_owned(),
            "unlock".to_owned(),
        ],
        "lock, pack, state temp, rename, directory sync, unlock"
    );
    assert!(holds(&dev, &r2));
    assert_eq!(dir.get(&name).expect("pack"), file.as_slice());
    let booted = Device::boot(&dir, cfg(&r1, dev.anchor_floor()));
    assert!(holds(&booted, &r2));
    assert!(!booted.needs_refetch());
}

#[test]
fn jump_install_skips_a_seq_and_keeps_the_chain() {
    let mut w = world();
    let r3 = release_seal(REL, 3, Some(sid(&w.r2)), Hash([0xc3; 32]));
    let (r4, file) = release_pack(REL, &r3, 0x41, 4);
    let trust = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), w.r2.clone(), r3.clone(), r4.clone()],
        &pin(&w.dev),
    );
    w.dev.install(&mut w.dir, open_act(&w.dev, &trust, file)).expect("jump");
    assert!(holds(&w.dev, &r4));
    let seqs: Vec<u64> = w.dev.path().iter().map(|seal| seal.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4], "the skipped seal stays on the path");
    let state = disk_state(&w.dir);
    assert_eq!(state.current.as_ref().map(|id| id.seq), Some(4));
    assert_eq!(state.backup.as_ref().map(|id| id.seal_id), Some(sid(&w.r2)));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r4));
}

#[test]
fn rollback_and_old_seq_are_refused() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x31, 3);
    install_pack(&mut w, &r3, file);
    let before = w.dir.get(STATE_NAME).expect("state").to_vec();
    let (old, old_file) = release_pack(REL, &w.r1, 0x22, 2);
    let trust = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), old.clone()],
        &TrustFloor { anchor: w.dev.anchor_floor(), release: Some((2, sid(&old))) },
    );
    assert!(try_open(&w.dev, &trust, old_file).is_err(), "a seq below the head is not a new pack");
    assert!(holds(&w.dev, &r3));
    assert_eq!(w.dir.get(STATE_NAME).expect("state"), before.as_slice());
}

#[test]
fn direct_fork_is_refused_at_every_entry() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x35, 3);
    install_pack(&mut w, &r3, file);
    let (fork, fork_file) = release_pack(REL, &w.r2, 0x3a, 3);
    assert_ne!(sid(&fork), sid(&r3));
    let notice = fork_notice(&w, &[w.r1.clone(), w.r2.clone()], &fork);
    assert!(try_open(&w.dev, &notice, fork_file).is_err(), "pack entry");
    let before = w.dir.get(STATE_NAME).expect("state").to_vec();
    assert!(w.dev.apply_notice(&mut w.dir, notice).is_err(), "notice entry");
    assert_eq!(w.dir.get(STATE_NAME).expect("state"), before.as_slice());
    assert_eq!(w.dev.path().len(), 3);
    assert!(holds(&w.dev, &r3));
}

#[test]
fn compromised_key_recovers_in_two_steps() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x35, 3);
    install_pack(&mut w, &r3, file);
    let (a1, trust, r4, file4) = compromise_after_r2(&w, w.dev.anchor_floor());

    // A fork that replaces the voided head is not a notice and not a pack
    // before the floor has retreated: the pack was opened against seq 3.
    let stale = try_open(&w.dev, &trust, file4.clone());
    assert!(stale.is_err(), "same seq as the voided head is not newer: {:?}", stale.map(|_| ()));

    // Step one: the notice retreats the path to exactly last_good.
    w.dev.apply_notice(&mut w.dir, trust.clone()).expect("retreat");
    let seqs: Vec<u64> = w.dev.path().iter().map(|seal| seal.seq).collect();
    assert_eq!(seqs, [1, 2], "retreat stops at last_good, not at the built-in cell");
    assert_eq!(sid(&w.dev.path()[1]), sid(&w.r2));
    assert_eq!(w.dev.anchor_floor(), Some((1, aid(&a1))));
    assert!(holds(&w.dev, &w.r2), "the earlier pack is served meanwhile");
    assert_eq!(disk_state(&w.dir).path.len(), 2);

    // Step two: an ordinary swap, seq + 1 after the retreat, prev on r2.
    assert_eq!(r4.seq, 3);
    assert_eq!(r4.prev, Some(sid(&w.r2)));
    w.dev.install(&mut w.dir, open_act(&w.dev, &trust, file4)).expect("swap");
    assert!(holds(&w.dev, &r4));
    let seqs: Vec<u64> = w.dev.path().iter().map(|seal| seal.seq).collect();
    assert_eq!(seqs, [1, 2, 3]);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r4));
    assert_eq!(booted.anchor_floor(), Some((1, aid(&a1))));
}

#[test]
fn anchor_floor_never_retreats_on_fork_or_downgrade() {
    let mut w = world();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("higher anchor");
    let high = w.dev.anchor_floor().expect("floor");
    assert_eq!(high, (1, aid(&a1)));

    let older = trust_for(
        std::slice::from_ref(&w.anchor),
        &[w.r1.clone(), w.r2.clone()],
        &TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((w.r2.seq, sid(&w.r2))) },
    );
    assert!(w.dev.apply_notice(&mut w.dir, older).is_err(), "downgrade");
    assert_eq!(w.dev.anchor_floor(), Some(high));

    let err = w.dev.apply_notice(&mut w.dir, fork_bundle(&w.anchor, &w.r1, &w.r2)).expect_err("fork");
    assert_eq!(err, StateFault::Trust("anchor-mismatch"), "{err:?}");
    assert_eq!(w.dev.anchor_floor(), Some(high));
    assert_eq!(disk_state(&w.dir).high_anchor, high);
}

#[test]
fn notice_after_stage_withdraws_the_candidate() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x31, 3);
    let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    let plan = w.dev.stage(open_act(&w.dev, &trust, file.clone())).expect("stage");
    let mut other = Device::boot(&w.dir, cfg(&w.r1, w.dev.anchor_floor()));

    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(3, sid(&r3))]);
    let notice = trust_for(
        &[w.anchor.clone(), a1.clone()],
        &seals,
        &TrustFloor { anchor: w.dev.anchor_floor(), release: Some((2, sid(&w.r2))) },
    );
    other.apply_notice(&mut w.dir, notice).expect("another process lands a notice between stage and commit");
    w.dir.clear_ops();
    let err = w.dev.commit(&mut w.dir, plan).expect_err("the lock rereads the latest withdrawal");
    assert_eq!(err, StateFault::Release("release-withdrawn"), "{err:?}");
    assert!(w.dir.get(&name_of(&r3, &file)).is_none(), "a refused candidate is not stored");
    assert_eq!(w.dir.ops(), ["lock".to_owned(), "unlock".to_owned()], "nothing was written under the lock");
    assert!(holds(&w.dev, &w.r2));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2));
    assert_eq!(booted.high_anchor().expect("high").0, 1);
}

#[test]
fn notice_after_stage_that_leaves_the_candidate_alone_commits_on_the_newer_anchor() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x32, 3);
    let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    let plan = w.dev.stage(open_act(&w.dev, &trust, file)).expect("stage");
    let mut other = Device::boot(&w.dir, cfg(&w.r1, w.dev.anchor_floor()));

    let a1 = after(&w.anchor, |_| {});
    let notice = trust_for(&[w.anchor.clone(), a1.clone()], &seals, &pin(&w.dev));
    other.apply_notice(&mut w.dir, notice).expect("another process lands a notice");
    assert_eq!(other.path().len(), 2, "a notice never appends the candidate");
    assert_eq!(w.dev.anchor_floor().expect("stale").0, 0, "this process has not seen it");
    w.dev.commit(&mut w.dir, plan).expect("commit");
    assert!(holds(&w.dev, &r3));
    assert_eq!(w.dev.anchor_floor(), Some((1, aid(&a1))), "the commit kept the newer anchor");
    assert_eq!(disk_state(&w.dir).high_anchor, (1, aid(&a1)));
}

#[test]
fn stale_device_cannot_fork_under_a_disk_anchor() {
    let mut a = world();
    let mut b = Device::boot(&a.dir, cfg(&a.r1, None));
    assert_eq!(b.anchor_floor().expect("b").0, 0);
    let a1 = after(&a.anchor, |_| {});
    let trust = trust_for(&[a.anchor.clone(), a1.clone()], &[a.r1.clone(), a.r2.clone()], &pin(&a.dev));
    a.dev.apply_notice(&mut a.dir, trust).expect("a1");
    let err = b.apply_notice(&mut a.dir, fork_bundle(&a.anchor, &a.r1, &a.r2)).expect_err("fork");
    assert_eq!(err, StateFault::Trust("anchor-mismatch"), "{err:?}");
    assert_eq!(b.anchor_floor().expect("synced").1, aid(&a1));
    assert_eq!(disk_state(&a.dir).high_anchor.1, aid(&a1));
}

#[test]
fn same_body_with_another_trailer_is_another_file() {
    let mut w = world();
    let name2 = pack_of(&w.dev).file_name();
    let bytes2 = w.dir.get(&name2).expect("r2 file").to_vec();
    let old = w.dev.hold();
    let (r3, file) = release_pack(REL, &w.r2, 0x21, 3);
    assert_eq!(r3.root, w.r2.root, "same body, same pack hash");
    install_pack(&mut w, &r3, file.clone());
    let name3 = name_of(&r3, &file);
    assert_ne!(name2, name3);
    assert_eq!(&name2[..64], &name3[..64], "same pack hash part");
    assert_ne!(&name2[65..], &name3[65..], "different seal id part");
    assert_eq!(w.dir.get(&name2).expect("r2 still"), bytes2.as_slice());
    assert_eq!(w.dir.get(&name3).expect("r3 file"), file.as_slice());
    assert_eq!(w.dev.path().last().expect("head").seq, 3);
    assert!(holds(&w.dev, &r3));
    assert!(matches!(&old.kind, HoldKind::Pack(id) if id.seal_id == sid(&w.r2)));
    assert!(!Arc::ptr_eq(&old, &w.dev.hold()));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3));
}

#[test]
fn same_name_whole_file_is_reused_and_the_candidate_dropped() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x33, 3);
    let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    let act = open_act(&w.dev, &trust, file.clone());
    let name = name_of(&r3, &file);
    w.dir.arm(Cut::StateTempSync);
    assert_eq!(w.dev.install(&mut w.dir, act.clone()).expect_err("cut"), StateFault::Injected(Cut::StateTempSync));
    assert_eq!(w.dir.get(&name).expect("pack already durable"), file.as_slice());
    let first_write = w.dir.mtime(&name).expect("mtime");
    w.dir.clear_ops();
    w.dev.install(&mut w.dir, act).expect("retry");
    assert!(!w.dir.ops().contains(&format!("write:{name}")), "a whole same-name file is not written again: {:?}", w.dir.ops());
    assert_eq!(w.dir.mtime(&name), Some(first_write));
    assert!(holds(&w.dev, &r3));
}

#[test]
fn same_name_residue_is_replaced_by_the_verified_bytes() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x34, 3);
    let name = name_of(&r3, &file);
    // Same name, same length, body damaged with its section CRC repaired.
    let residue = tamper_body_keep_crcs(&file);
    assert_eq!(residue.len(), file.len());
    w.dir.insert(&name, residue, 4);
    install_pack(&mut w, &r3, file.clone());
    assert_eq!(w.dir.get(&name).expect("file"), file.as_slice(), "the residue was replaced");
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3));
    assert!(!booted.needs_refetch());

    // Shorter residue, same name.
    let (r4, file4) = release_pack(REL, &r3, 0x35, 4);
    w.dir.insert(&name_of(&r4, &file4), b"short".to_vec(), 5);
    install_pack(&mut w, &r4, file4.clone());
    assert_eq!(w.dir.get(&name_of(&r4, &file4)).expect("file"), file4.as_slice());
    assert!(holds(&w.dev, &r4));
}

#[test]
fn current_withdrawn_serves_the_backup_and_survives_a_restart() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x37, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(3, sid(&r3))]);
    let trust = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone(), r3], &pin(&w.dev));
    w.dir.arm(Cut::DirSync);
    let err = w.dev.apply_notice(&mut w.dir, trust).expect_err("dirsync");
    assert_eq!(err, StateFault::Injected(Cut::DirSync));
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&w.dev, &w.r2), "live hold follows the committed state");
    assert!(holds(&booted, &w.r2), "restart picks the earlier pack");
    assert_eq!(w.dev.path().len(), 3, "a withdrawal does not shorten the path");
}

#[test]
fn backup_withdrawn_alone_keeps_the_current_pack() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x38, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(2, sid(&w.r2))]);
    let trust = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    assert!(holds(&w.dev, &r3));
    assert_eq!(w.dev.service(), Service::Serving);
    assert!(holds(&restart(&w.dir, &w.dev, &w.r1), &r3));
}

#[test]
fn current_and_backup_withdrawn_together_fall_to_the_builtin_pack() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x39, 3);
    install_pack(&mut w, &r3, file);
    let a1 = after(&w.anchor, |item| item.withdrawn = vec![(2, sid(&w.r2)), (3, sid(&r3))]);
    let trust = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    assert!(holds_builtin(&w.dev), "both slots are withdrawn");
    assert_eq!(w.dev.service(), Service::Serving, "the built-in pack itself is fine");
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds_builtin(&booted));
    assert_eq!(booted.service(), Service::Serving);
}

#[test]
fn builtin_withdrawn_still_serves_and_asks_for_an_update() {
    let anchor = a0();
    let r1 = builtin_seal();
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let a1 = after(&anchor, |item| item.release_floor = 2);
    let trust = trust_for(&[anchor, a1], std::slice::from_ref(&r1), &pin(&dev));
    dev.apply_notice(&mut dir, trust).expect("notice");
    assert_eq!(dev.service(), Service::BuiltinWithdrawn);
    assert!(holds_builtin(&dev), "the built-in pack is still used");
    assert_eq!(dev.path().len(), 1);
    let booted = Device::boot(&dir, cfg(&r1, dev.anchor_floor()));
    assert_eq!(booted.service(), Service::BuiltinWithdrawn);
    assert!(holds_builtin(&booted));
}

#[test]
fn voided_from_the_first_seal_serves_the_builtin_with_the_same_warning() {
    let anchor = a0();
    let r1 = builtin_seal();
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let a1 = after(&anchor, |item| {
        item.release_keys = keys(&[REL2]);
        item.revoked.push(revoke(REL, Role::Release, Revocation::Retired, None));
    });
    let trust = trust_for(&[anchor, a1], &[], &TrustFloor { anchor: dev.anchor_floor(), release: None });
    dev.apply_notice(&mut dir, trust).expect("notice");
    assert_eq!(dev.service(), Service::BuiltinWithdrawn, "Voided with no last_good");
    assert!(holds_builtin(&dev));
    assert_eq!(dev.path().len(), 1);
}

#[test]
fn a_call_keeps_the_pack_it_started_with() {
    let mut w = world();
    let first = w.dev.hold();
    let (r3, file) = release_pack(REL, &w.r2, 0x3b, 3);
    install_pack(&mut w, &r3, file);
    let second = w.dev.hold();
    assert!(matches!(&first.kind, HoldKind::Pack(id) if id.seal_id == sid(&w.r2)), "the old call still holds r2");
    assert!(matches!(&second.kind, HoldKind::Pack(id) if id.seal_id == sid(&r3)));
    assert!(second.generation > first.generation);
    assert!(!Arc::ptr_eq(&first, &second));
    let a1 = after(&w.anchor, |item| item.release_floor = 4);
    let trust = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone(), r3.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("withdraw everything");
    assert!(matches!(&first.kind, HoldKind::Pack(id) if id.seal_id == sid(&w.r2)), "a later notice does not move an old Arc");
    assert!(matches!(&second.kind, HoldKind::Pack(id) if id.seal_id == sid(&r3)), "nor does it move the second one");
    assert!(holds_builtin(&w.dev), "only a new call sees the withdrawal");
}

#[test]
fn a_pure_notice_never_pushes_the_position_to_a_new_seq() {
    let mut w = world();
    let r3 = release_seal(REL, 3, Some(sid(&w.r2)), Hash([0xc3; 32]));
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone(), r3], &pin(&w.dev));
    w.dir.clear_ops();
    w.dev.apply_notice(&mut w.dir, trust).expect("notice carrying a newer release seal");
    assert_eq!(w.dev.path().len(), 2);
    assert_eq!(w.dev.path().last().expect("head").seq, 2);
    assert!(holds(&w.dev, &w.r2));
    assert_eq!(w.dev.anchor_floor(), Some((1, aid(&a1))), "trust and anchor did update");
    let state = disk_state(&w.dir);
    assert_eq!(state.path.len(), 2);
    assert_eq!(state.current.as_ref().map(|id| id.seq), Some(2));
    assert!(w.dir.ops().iter().all(|op| !op.starts_with("write:") || op == &format!("write:{STATE_TEMP}")), "no pack file was written");
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert_eq!(booted.path().len(), 2);
}

#[test]
fn a_release_mismatch_does_not_retreat() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x36, 3);
    install_pack(&mut w, &r3, file);
    let other = release_seal(REL, 3, Some(sid(&w.r2)), Hash([0xcd; 32]));
    let notice = fork_notice(&w, &[w.r1.clone(), w.r2.clone()], &other);
    let before = w.dev.anchor_floor();
    assert!(w.dev.apply_notice(&mut w.dir, notice).is_err(), "a mismatch is refused, not walked back");
    assert_eq!(w.dev.path().len(), 3);
    assert_eq!(w.dev.anchor_floor(), before);
    assert!(holds(&w.dev, &r3));
}

#[test]
fn restart_hashes_the_whole_body() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x3c, 3);
    install_pack(&mut w, &r3, file.clone());
    let name = name_of(&r3, &file);
    // Body byte changed, its section CRC repaired, header and trailer intact.
    w.dir.insert(&name, tamper_body_keep_crcs(&file), 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2), "the earlier pack serves while the file is bad");
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
    assert!(booted.needs_refetch(), "the network candidate is verified in full again");
    assert!(!booted.resume_blocked(), "pack-state itself is intact");
}

#[test]
fn restart_checks_the_trailer_release_id() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x3d, 3);
    install_pack(&mut w, &r3, file.clone());
    let (other, swapped) = resigned_file(REL, &w.r2, 0x3d, 3);
    assert_eq!(other.root, r3.root, "same body, so the same pack hash");
    assert_ne!(sid(&other), sid(&r3));
    assert_eq!(swapped.len(), file.len(), "the probe needs the same length");
    w.dir.insert(&name_of(&r3, &file), swapped, 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2), "a trailer that names another Release is not the stored pack");
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
}

#[test]
fn restart_compares_the_stored_length() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x3e, 3);
    install_pack(&mut w, &r3, file);
    let mut state = disk_state(&w.dir);
    state.current.as_mut().expect("current").byte_len += 1;
    w.dir.insert(STATE_NAME, encode(&state).expect("encode"), 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2));
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
}

#[test]
fn restart_does_not_take_a_valid_pack_under_another_name() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x3f, 3);
    install_pack(&mut w, &r3, file.clone());
    let r2_file = w.dir.get(&pack_of_slot(&w, Slot::Backup).file_name()).expect("r2 file").to_vec();
    w.dir.insert(&name_of(&r3, &file), r2_file, 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2), "the VPS1 slot names r3 and the bytes are r2");
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
}

fn pack_of_slot(w: &World, slot: Slot) -> PackId {
    let state = disk_state(&w.dir);
    match slot {
        Slot::Current => state.current.expect("current"),
        Slot::Backup => state.backup.expect("backup"),
    }
}

#[test]
fn a_missing_pack_file_falls_back_and_asks_for_a_refetch() {
    let mut w = world();
    let name = pack_of(&w.dev).file_name();
    w.dir.remove(&name);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds_builtin(&booted), "r2 was current and had no backup");
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
    assert!(booted.needs_refetch());
    assert_eq!(booted.service(), Service::Serving);
    assert_eq!(booted.path().len(), 2, "the state keeps its path; only a verified notice moves it");
}

#[test]
fn a_damaged_current_and_a_damaged_backup_both_fall_to_the_builtin_pack() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x40, 3);
    install_pack(&mut w, &r3, file.clone());
    let n2 = pack_of_slot(&w, Slot::Backup).file_name();
    w.dir.remove(&n2);
    w.dir.insert(&name_of(&r3, &file), b"torn".to_vec(), 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds_builtin(&booted));
    assert_eq!(booted.damaged_slots(), [Slot::Current, Slot::Backup]);
}

#[test]
fn a_healthy_current_does_not_make_the_backup_a_boot_cost() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x41, 3);
    install_pack(&mut w, &r3, file);
    let n2 = pack_of_slot(&w, Slot::Backup).file_name();
    w.dir.insert(&n2, b"torn".to_vec(), 9);
    let booted = restart(&w.dir, &w.dev, &w.r1);
    assert!(holds(&booted, &r3));
    assert!(booted.damaged_slots().is_empty(), "the backup is read only when it is needed");
}

#[test]
fn boot_reads_pack_state_only_never_mtime_or_a_newer_unnamed_file() {
    let w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x42, 3);
    let mut dir = w.dir.clone();
    dir.insert(&name_of(&r3, &file), file, u64::MAX);
    dir.insert(STATE_TEMP, b"not-a-commit".to_vec(), u64::MAX);
    dir.insert(&format!("{}-{}", "a".repeat(64), "b".repeat(64)), b"decoy".to_vec(), u64::MAX);
    let booted = restart(&dir, &w.dev, &w.r1);
    assert!(holds(&booted, &w.r2), "a valid newer file the state does not name is never served");
    assert!(!booted.needs_refetch());
}

#[test]
fn a_bad_state_file_keeps_the_app_anchor_and_the_genesis_floor() {
    let mut w = world();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1.clone()], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    let protected = w.dev.anchor_floor().expect("protected");
    assert_eq!(protected, (1, aid(&a1)));

    let mut raw = w.dir.get(STATE_NAME).expect("state").to_vec();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    w.dir.insert(STATE_NAME, raw, 1);
    let booted = Device::boot(&w.dir, cfg(&w.r1, Some(protected)));
    assert!(booted.resume_blocked());
    assert!(booted.needs_refetch());
    assert_eq!(booted.anchor_floor(), Some(protected), "a damaged file does not lower the App's anchor");
    assert!(holds_builtin(&booted));

    let bare = Device::boot(&w.dir, cfg(&w.r1, None));
    assert_eq!(bare.anchor_floor(), None, "no App anchor given: genesis is the only floor");
    assert!(holds_builtin(&bare));
}

#[test]
fn an_older_but_well_formed_state_does_not_lower_the_app_anchor() {
    let mut w = world();
    let older = w.dir.get(STATE_NAME).expect("older").to_vec();
    let a1 = after(&w.anchor, |_| {});
    let trust = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    w.dev.apply_notice(&mut w.dir, trust).expect("notice");
    let protected = w.dev.anchor_floor().expect("protected");
    w.dir.insert(STATE_NAME, older, 3);
    let booted = Device::boot(&w.dir, cfg(&w.r1, Some(protected)));
    assert!(booted.resume_blocked());
    assert_eq!(booted.anchor_floor(), Some(protected));
    assert!(holds_builtin(&booted));
}

#[test]
fn every_cut_leaves_only_a_whole_before_or_after_state() {
    for cut in [Cut::Lock, Cut::PackSync, Cut::StateTempSync, Cut::Rename, Cut::DirSync, Cut::PointerSwap] {
        let mut w = world();
        let (r3, file) = release_pack(REL, &w.r2, 0x43, 3);
        let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
        let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
        let act = open_act(&w.dev, &trust, file.clone());
        let before = w.dir.get(STATE_NAME).expect("state").to_vec();
        w.dir.clear_ops();
        w.dir.arm(cut);
        let err = w.dev.install(&mut w.dir, act.clone()).expect_err("cut");
        assert_eq!(err, StateFault::Injected(cut), "{cut:?}");
        if cut != Cut::Lock {
            assert_eq!(w.dir.ops().last().map(String::as_str), Some("unlock"), "{cut:?} must release the lock");
        } else {
            assert!(w.dir.ops().is_empty(), "no lock, no I/O");
        }
        let booted = restart(&w.dir, &w.dev, &w.r1);
        let live_new = holds(&w.dev, &r3);
        let boot_new = holds(&booted, &r3);
        assert_eq!(live_new, boot_new, "{cut:?} live {live_new} boot {boot_new}");
        let expect_new = matches!(cut, Cut::DirSync | Cut::PointerSwap);
        assert_eq!(boot_new, expect_new, "{cut:?} boot");
        let on_disk = w.dir.get(STATE_NAME).expect("state").to_vec();
        if expect_new {
            assert_ne!(on_disk, before, "{cut:?}");
            assert_eq!(disk_state(&w.dir).current.as_ref().map(|id| id.seq), Some(3));
        } else {
            assert_eq!(on_disk, before, "{cut:?}: the old state is whole, byte for byte");
            assert!(holds(&w.dev, &w.r2), "{cut:?} swapped early");
        }
        if cut == Cut::PackSync || cut == Cut::Lock {
            assert!(w.dir.get(&name_of(&r3, &file)).is_none(), "{cut:?}: no pack file yet");
        }
        if !expect_new {
            w.dev.install(&mut w.dir, act).unwrap_or_else(|err| panic!("{cut:?} retry {err:?}"));
            assert!(holds(&w.dev, &r3), "{cut:?} retry");
            assert!(holds(&restart(&w.dir, &w.dev, &w.r1), &r3), "{cut:?} retry restart");
        }
    }
}

#[test]
fn a_held_lock_blocks_both_entries_and_changes_nothing() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x44, 3);
    let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    let act = open_act(&w.dev, &trust, file);
    let before = w.dir.get(STATE_NAME).expect("state").to_vec();
    w.dir.lock().expect("another process takes the lock");
    w.dir.clear_ops();
    assert_eq!(w.dev.install(&mut w.dir, act.clone()).expect_err("locked"), StateFault::Locked);
    let a1 = after(&w.anchor, |_| {});
    let notice = trust_for(&[w.anchor.clone(), a1], &[w.r1.clone(), w.r2.clone()], &pin(&w.dev));
    assert_eq!(w.dev.apply_notice(&mut w.dir, notice).expect_err("locked"), StateFault::Locked);
    assert!(w.dir.ops().is_empty(), "no write while another holder has the lock: {:?}", w.dir.ops());
    assert_eq!(w.dir.get(STATE_NAME).expect("state"), before.as_slice());
    assert!(holds(&w.dev, &w.r2));
    w.dir.unlock();
    w.dev.install(&mut w.dir, act).expect("after the holder lets go");
    assert!(holds(&w.dev, &r3));
}

#[test]
fn a_refused_notice_still_lets_go_of_the_lock() {
    let mut w = world();
    let junk = vec![0u8; 16];
    assert!(w.dev.apply_notice(&mut w.dir, junk).is_err());
    w.dir.lock().expect("the lock was released after the refusal");
    w.dir.unlock();
}

#[test]
fn pure_floor_retreat_valid_keeps_the_floor() {
    let w = world();
    let (r3, _) = release_pack(REL, &w.r2, 0x45, 3);
    let path = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &path, &TrustFloor::default());
    let floor = TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((3, sid(&r3))) };
    let got = retreat_floor(&trust, &aid(&w.anchor), &sid(&w.r1), &path, &floor).expect("valid");
    assert_eq!(got.kept, 3);
    assert_eq!(got.verify_floor, floor);
    assert_eq!(got.committed_floor.anchor, Some((0, aid(&w.anchor))));
    assert_eq!(got.committed_floor.release, Some((3, sid(&r3))));
}

#[test]
fn pure_floor_retreat_goes_to_exactly_last_good_and_not_to_the_replacement() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x35, 3);
    install_pack(&mut w, &r3, file);
    let (a1, trust, r4, _) = compromise_after_r2(&w, w.dev.anchor_floor());
    let floor = pin(&w.dev);
    let got = retreat_floor(&trust, &aid(&w.anchor), &sid(&w.r1), w.dev.path(), &floor).expect("voided");
    assert_eq!(got.kept, 2);
    assert_eq!(got.verify_floor.release, Some((2, sid(&w.r2))), "last_good, not the file's own head");
    assert_ne!(got.verify_floor.release, Some((3, sid(&r4))));
    assert_eq!(got.verify_floor.anchor, floor.anchor, "the anchor half is the caller's");
    assert_eq!(got.committed_floor.anchor, Some((1, aid(&a1))));
    assert_eq!(got.committed_floor.release, Some((3, sid(&r4))), "the file's own floor is what is stored");
    let before = w.dev.path().to_vec();
    w.dev.apply_notice(&mut w.dir, trust).expect("same decision on the device");
    assert_eq!(w.dev.path().len(), got.kept);
    assert_eq!(&before[..got.kept], w.dev.path());
}

#[test]
fn pure_floor_retreat_clears_the_release_floor_when_nothing_is_good() {
    let w = world();
    let a1 = after(&w.anchor, |item| {
        item.release_keys = keys(&[REL2]);
        item.revoked.push(revoke(REL, Role::Release, Revocation::Retired, None));
    });
    let trust = trust_for(&[w.anchor.clone(), a1], &[], &TrustFloor::default());
    let path = [w.r1.clone(), w.r2.clone()];
    let floor = TrustFloor { anchor: Some((0, aid(&w.anchor))), release: Some((2, sid(&w.r2))) };
    let got = retreat_floor(&trust, &aid(&w.anchor), &sid(&w.r1), &path, &floor).expect("voided from the start");
    assert_eq!(got.kept, 0);
    assert_eq!(got.verify_floor.release, None);
    assert_eq!(got.verify_floor.anchor, floor.anchor);
}

#[test]
fn pure_floor_retreat_refuses_a_mismatch_a_low_anchor_and_a_foreign_builtin() {
    let mut w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x36, 3);
    install_pack(&mut w, &r3, file);
    let other = release_seal(REL, 3, Some(sid(&w.r2)), Hash([0xcd; 32]));
    let mismatch = fork_notice(&w, &[w.r1.clone(), w.r2.clone()], &other);
    let floor = pin(&w.dev);
    assert!(retreat_floor(&mismatch, &aid(&w.anchor), &sid(&w.r1), w.dev.path(), &floor).is_err(), "a mismatch never retreats");

    let a1 = after(&w.anchor, |_| {});
    let high = TrustFloor { anchor: Some((1, aid(&a1))), release: floor.release };
    let low = trust_for(std::slice::from_ref(&w.anchor), w.dev.path(), &TrustFloor::default());
    assert!(retreat_floor(&low, &aid(&w.anchor), &sid(&w.r1), w.dev.path(), &high).is_err(), "the anchor floor never retreats");

    let ok = trust_for(std::slice::from_ref(&w.anchor), w.dev.path(), &TrustFloor::default());
    let err = retreat_floor(&ok, &aid(&w.anchor), &Hash([0x99; 32]), w.dev.path(), &floor).expect_err("builtin");
    assert_eq!(err, StateFault::BuiltinMismatch);
}

#[test]
fn an_activation_is_tied_to_the_pack_that_passed_the_full_verify() {
    let w = world();
    let (r3, file) = release_pack(REL, &w.r2, 0x47, 3);
    let seals = [w.r1.clone(), w.r2.clone(), r3.clone()];
    let trust = trust_for(std::slice::from_ref(&w.anchor), &seals, &pin(&w.dev));
    let builtin = sid(&w.r1);
    let floor = pin(&w.dev);
    let judged = trust::judge(
        &trust,
        &aid(&w.anchor),
        &trust::Device { builtin_seal_id: &builtin, path: w.dev.path(), floor: &floor, backup: None },
    )
    .expect("judge");
    let after = w.dev.path().last().expect("head").seq;
    let good = verified_for(0x47, r3.root);
    Activation::open_verified(&judged, w.dev.path(), file.clone(), trust.clone(), after, &good).expect("same pack");
    let other = verified_for(0x47, Hash([0x77; 32]));
    let err = Activation::open_verified(&judged, w.dev.path(), file.clone(), trust.clone(), after, &other).expect_err("hash");
    assert_eq!(err, StateFault::Identity);
    let elsewhere = verified_for(0x48, r3.root);
    let err = Activation::open_verified(&judged, w.dev.path(), file, trust, after, &elsewhere).expect_err("root");
    assert_eq!(err, StateFault::Identity);
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("e6b_vps1-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        Tmp(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn listing(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .expect("read_dir")
        .map(|entry| entry.expect("entry").file_name().into_string().expect("utf-8 name"))
        .collect();
    names.sort();
    names
}

#[test]
fn real_files_commit_restart_and_lock() {
    let tmp = Tmp::new("real");
    let anchor = a0();
    let r1 = builtin_seal();
    let (r2, f2) = release_pack(REL, &r1, 0x61, 2);
    let (r3, f3) = release_pack(REL, &r2, 0x62, 3);
    let mut disk = FsDir::open(tmp.path()).expect("open");
    let mut dev = Device::boot(&disk, cfg(&r1, None));
    let t2 = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone()], &pin(&dev));
    dev.install(&mut disk, open_act(&dev, &t2, f2.clone())).expect("r2");
    let t3 = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone(), r3.clone()], &pin(&dev));
    dev.install(&mut disk, open_act(&dev, &t3, f3.clone())).expect("r3");
    assert!(holds(&dev, &r3));

    let (n2, n3) = (name_of(&r2, &f2), name_of(&r3, &f3));
    let mut expect = vec![n2.clone(), n3.clone(), STATE_NAME.to_owned(), "pack-state.lock".to_owned()];
    expect.sort();
    assert_eq!(listing(tmp.path()), expect, "no temporary or part file is left behind");
    assert_eq!(fs::read(tmp.path().join(&n3)).expect("r3 bytes"), f3);

    let reopened = FsDir::open(tmp.path()).expect("reopen");
    let booted = Device::boot(&reopened, cfg(&r1, dev.anchor_floor()));
    assert!(holds(&booted, &r3));
    assert!(!booted.needs_refetch());

    // The lock is per holder and goes with the holder.
    let mut a = FsDir::open(tmp.path()).expect("a");
    let mut b = FsDir::open(tmp.path()).expect("b");
    a.lock().expect("a locks");
    assert_eq!(b.lock().expect_err("held"), StateFault::Locked);
    assert_eq!(a.lock().expect_err("not reentrant"), StateFault::Locked);
    let (r4, f4) = release_pack(REL, &r3, 0x63, 4);
    let t4 = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone(), r3.clone(), r4.clone()], &pin(&dev));
    let act4 = open_act(&dev, &t4, f4.clone());
    assert_eq!(dev.install(&mut b, act4.clone()).expect_err("blocked"), StateFault::Locked);
    assert!(holds(&dev, &r3));
    a.unlock();
    b.lock().expect("b locks after a let go");
    b.unlock();

    // A cut at the rename leaves the old state whole and the pack file in place.
    disk.arm(Cut::Rename);
    assert_eq!(dev.install(&mut disk, act4.clone()).expect_err("cut"), StateFault::Injected(Cut::Rename));
    assert!(holds(&dev, &r3));
    assert_eq!(fs::read(tmp.path().join(name_of(&r4, &f4))).expect("r4 bytes"), f4, "pack is durable before the state");
    assert!(tmp.path().join(STATE_TEMP).exists());
    let after_cut = Device::boot(&FsDir::open(tmp.path()).expect("reopen"), cfg(&r1, dev.anchor_floor()));
    assert!(holds(&after_cut, &r3), "the unrenamed temp file is not a commit");
    dev.install(&mut disk, act4).expect("retry");
    assert!(holds(&dev, &r4));
    assert!(holds(&Device::boot(&FsDir::open(tmp.path()).expect("reopen"), cfg(&r1, dev.anchor_floor())), &r4));
}

#[test]
fn real_files_fall_back_when_a_pack_file_is_damaged() {
    let tmp = Tmp::new("damage");
    let anchor = a0();
    let r1 = builtin_seal();
    let (r2, f2) = release_pack(REL, &r1, 0x64, 2);
    let (r3, f3) = release_pack(REL, &r2, 0x65, 3);
    let mut disk = FsDir::open(tmp.path()).expect("open");
    let mut dev = Device::boot(&disk, cfg(&r1, None));
    let t2 = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone()], &pin(&dev));
    dev.install(&mut disk, open_act(&dev, &t2, f2)).expect("r2");
    let t3 = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone(), r3.clone()], &pin(&dev));
    dev.install(&mut disk, open_act(&dev, &t3, f3.clone())).expect("r3");
    fs::write(tmp.path().join(name_of(&r3, &f3)), tamper_body_keep_crcs(&f3)).expect("tamper");
    let booted = Device::boot(&FsDir::open(tmp.path()).expect("reopen"), cfg(&r1, dev.anchor_floor()));
    assert!(holds(&booted, &r2));
    assert_eq!(booted.damaged_slots(), [Slot::Current]);
    assert!(booted.needs_refetch());
}

#[test]
fn real_directory_serves_only_device_names() {
    let tmp = Tmp::new("names");
    let mut disk = FsDir::open(tmp.path()).expect("open");
    fs::write(tmp.path().join("outside"), b"x").expect("plant");
    assert!(disk.read("outside").is_none());
    assert!(disk.read("../outside").is_none());
    assert!(disk.read("pack-state.lock").is_none());
    assert!(disk.read(&format!("{}-{}", "A".repeat(64), "b".repeat(64))).is_none(), "upper case is not an identity name");
    assert_eq!(disk.write_sync("../escape", b"x", Cut::PackSync), Err(StateFault::Io("io-name")));
    assert_eq!(disk.rename("pack-state.tmp", STATE_NAME), Err(StateFault::Missing));
    disk.write_sync(STATE_TEMP, b"bytes", Cut::StateTempSync).expect("temp");
    disk.rename(STATE_TEMP, STATE_NAME).expect("rename");
    disk.sync_dir().expect("sync");
    assert_eq!(disk.read(STATE_NAME).expect("state"), b"bytes");
    assert!(disk.read(STATE_TEMP).is_none());
}
