// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Synthetic frozen-pack verification timings. No approved representative pack
//! exists, so every figure is synthetic and this program does not claim a
//! device pass. Formal write requires a signed `PublishTicket`.

#[path = "../tests/e4_common/mod.rs"]
mod e4_common;

use std::collections::HashMap;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use cretula::Hash;
use cretula::build::{BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, build_pack_report};
use cretula::ce::{self, Value};
use cretula::commit::{DbRoot, State};
use cretula::crc32c::crc32c;
use cretula::error::Error;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, seal_bytes, seal_from_bytes};
use cretula::evidence::{AnchorStatement, MAINTAINER, NAMESPACE, PublicKey, Scope, Seal, Sig};
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck};
use cretula::frozen::trust;
use cretula::hash::sha256::sha256;
use cretula::prolly::{self, MemNodes};
use cretula::proof::{
    self, AnchorSpec, Delivered, FieldPart, RecordSource, RecordVersion, SliceClaim, SliceSpec, TableClaim, TableSpec, Tree,
};
use cretula::record::{Field, Record};
use cretula::vtx;
use e4_common::{public_key, seed, sshsig_sign};

const LOAD: &str = include_str!("../tests/data/e6b_v10_load.vtx");
const NOTES: &str = include_str!("../tests/data/e6b_v10_notes.txt");
const Z95: f64 = 1.6448536269514722;
const LAYER1_LIMIT_US: u128 = 200_000;
const SOURCE_LIMIT_US: u128 = 1_000_000;
const UPPER_LIMIT_US: u128 = 5_000_000;
const REHASH_NOTE_US: u128 = 40_000;
const REQUIRED_KINDS: [u16; 6] = [1, 2, 3, 4, 5, 12];

const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const AUTO: u8 = 0x77;

struct Opts {
    blocks: usize,
    representative: Option<PathBuf>,
    upper: Option<PathBuf>,
}

struct Recs(HashMap<Hash, RecordVersion>);

impl RecordSource for Recs {
    fn record(&self, hash: &Hash) -> cretula::Result<RecordVersion> {
        self.0.get(hash).cloned().ok_or(Error::NotFound)
    }
}

struct Work {
    pack_a: Vec<u8>,
    pack_b: Vec<u8>,
    formal: Vec<u8>,
    trust: Vec<u8>,
    anchor: AnchorStatement,
    seals: Vec<Seal>,
    genesis: Hash,
    builtin: Hash,
    floor: TrustFloor,
    nodes: MemNodes,
    recs: Recs,
    db: DbRoot,
    db_hash: Hash,
    records: Vec<Record>,
    spec: SliceSpec,
    claim: SliceClaim,
    rep: Vec<u8>,
    upper: Vec<u8>,
    upper_is_pack: bool,
    upper_alias: bool,
    slice_len: usize,
}

struct Group {
    layer1: Vec<u128>,
    source: Vec<u128>,
    rehash: Vec<u128>,
    sync: Vec<u128>,
    download: Vec<u128>,
    upper: Vec<u128>,
}

fn die(msg: &str) -> ! {
    eprintln!("e6b_v10: {msg}");
    std::process::exit(1);
}

fn parse_args() -> Opts {
    let mut blocks = None;
    let mut representative = None;
    let mut upper = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| die(&format!("missing value after {arg}")));
        match arg.as_str() {
            "--blocks" => {
                let text = value();
                let parsed: usize = text.parse().unwrap_or_else(|_| die(&format!("--blocks is not a count: {text}")));
                if parsed == 0 || parsed > 4096 {
                    die("--blocks must be 1..=4096");
                }
                blocks = Some(parsed);
            }
            "--representative" => representative = Some(PathBuf::from(value())),
            "--upper" => upper = Some(PathBuf::from(value())),
            other => die(&format!("unknown argument {other}")),
        }
    }
    let Some(blocks) = blocks else {
        die("usage: e6b_v10 --blocks N [--representative PATH] [--upper PATH]");
    };
    Opts { blocks, representative, upper }
}

fn read_optional(path: &Option<PathBuf>, flag: &str) -> Option<Vec<u8>> {
    let Some(path) = path else {
        return None;
    };
    Some(fs::read(path).unwrap_or_else(|err| die(&format!("{flag} {}: {err}", path.display()))))
}

fn profile() -> FreezeProfile {
    let mut built = FreezeProfile::default();
    built.generation = 10;
    built.bundles = vec![BundleSpec {
        name: "card".to_owned(),
        keys: vec![BundleKey {
            key: "k".to_owned(),
            items: vec![BundlePick {
                table: "card".to_owned(),
                id: "k1".to_owned(),
                field: String::new(),
            }],
        }],
    }];
    built
}

fn pack_from_vtx(text: &str) -> Vec<u8> {
    let mut source = DumpSource::new();
    source.add_vtx("e6b_v10_load.vtx", text).unwrap_or_else(|err| die(&format!("vtx: {err:?}")));
    let (bytes, _) = build_pack_report(&source, &profile()).unwrap_or_else(|err| die(&format!("pack: {err:?}")));
    bytes
}

fn pack_from_dump(text: &str) -> Vec<u8> {
    let dump = vtx::parse_loose(text).unwrap_or_else(|err| die(&format!("parse: {err:?}")));
    let mut source = DumpSource::new();
    source.add_dump(dump).unwrap_or_else(|err| die(&format!("dump: {err:?}")));
    let (bytes, _) = build_pack_report(&source, &profile()).unwrap_or_else(|err| die(&format!("pack: {err:?}")));
    bytes
}

fn epk(byte: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(byte)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = seeds.iter().copied().map(epk).collect();
    out.sort_by_key(PublicKey::bytes);
    out
}

fn sign_anchor(mut anchor: AnchorStatement) -> AnchorStatement {
    anchor.sigs.clear();
    let message = anchor.signing_message().unwrap_or_else(|err| die(&format!("anchor message: {err:?}")));
    anchor.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &message))];
    anchor
}

fn anchor0() -> AnchorStatement {
    sign_anchor(AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: keys(&[OWN]),
        maintainer_keys: keys(&[MNT]),
        release_keys: keys(&[REL]),
        automation_keys: keys(&[AUTO]),
        revoked: Vec::new(),
        release_floor: 0,
        withdrawn: Vec::new(),
        sigs: Vec::new(),
    })
}

fn sign_seal(mut seal: Seal, signer: u8) -> Seal {
    let message = seal.signing_message().unwrap_or_else(|err| die(&format!("seal message: {err:?}")));
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &message));
    seal
}

fn release_seal(seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".to_owned(),
            prev,
            seq,
            actor: "release".to_owned(),
            time_ms: i64::try_from(seq).unwrap_or(1),
            sig: Sig::ed25519(public_key(&seed(REL)), [0; 64]),
        },
        REL,
    )
}

fn seal_id(seal: &Seal) -> Hash {
    seal.id().unwrap_or_else(|err| die(&format!("seal id: {err:?}")))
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
        ("db_root".to_owned(), Value::Bytes(state.db_root.0.to_vec())),
        (
            "level_roots".to_owned(),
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
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), Value::List(vec![Value::Str("db".to_owned())])),
        ("state".to_owned(), state_ce(&State { db_root: Hash(root), level_roots: Vec::new() })),
        ("git".to_owned(), Value::Bytes(vec![0x33; 20])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]))
    .unwrap_or_else(|err| die(&format!("srcs: {err:?}")))
}

fn body(root: [u8; 32]) -> Vec<u8> {
    let parts = [
        (1u16, b"N-e6b10".to_vec()),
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
    let mut out = vec![0u8; 96 + parts.len() * 32];
    let mut cursor = out.len();
    for (index, (kind, bytes)) in parts.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut out, at, *kind);
        put_u16(&mut out, at + 2, 1);
        put_u64(&mut out, at + 8, u64::try_from(cursor).unwrap_or(0));
        put_u64(&mut out, at + 16, u64::try_from(bytes.len()).unwrap_or(0));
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
    put_u32(&mut out, 84, u32::try_from(parts.len()).unwrap_or(0));
    let sum = crc32c(&out[..88]);
    let body_len = u32::try_from(out.len()).unwrap_or(0);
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
    out.extend_from_slice(&u32::try_from(total).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(release.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(release);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(snapshot.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(snapshot);
    let sum = crc32c(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

fn snapshot_seal(root: [u8; 32]) -> Seal {
    let state = State { db_root: Hash(root), level_roots: Vec::new() };
    let hashed = state.hash().unwrap_or_else(|err| die(&format!("state: {err:?}")));
    sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root: hashed,
            state: Some(state),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: MAINTAINER.to_owned(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(MNT)), [0; 64]),
        },
        MNT,
    )
}

fn formal_file(root: [u8; 32], release: &Seal) -> Vec<u8> {
    let mut file = body(root);
    file.extend_from_slice(&sha256(&file));
    let snapshot = seal_bytes(&snapshot_seal(root)).unwrap_or_else(|err| die(&format!("snapshot bytes: {err:?}")));
    let release_bytes = seal_bytes(release).unwrap_or_else(|err| die(&format!("release bytes: {err:?}")));
    file.extend_from_slice(&trailer(&release_bytes, &snapshot));
    file
}

fn chain_and_formal() -> (AnchorStatement, Vec<u8>, Vec<Seal>, Hash, Hash, TrustFloor, Vec<u8>) {
    let anchor = anchor0();
    let genesis = anchor.id().unwrap_or_else(|err| die(&format!("anchor id: {err:?}")));
    let header = [0x71u8; 32];
    let packed = body(header);
    let digest = sha256(&packed);
    let mut seals = Vec::new();
    let mut prev = None;
    for seq in 1u64..=15 {
        let mut root = [0x40u8; 32];
        root[0] = u8::try_from(seq).unwrap_or(1);
        let seal = release_seal(seq, prev, Hash(root));
        prev = Some(seal_id(&seal));
        seals.push(seal);
    }
    let head = release_seal(16, prev, Hash(digest));
    let builtin = seal_id(&seals[0]);
    let head_id = seal_id(&head);
    seals.push(head);
    let floor = TrustFloor { anchor: None, release: Some((16, head_id)) };
    let trust = build_trust_bundle(std::slice::from_ref(&anchor), &seals, &genesis, &floor)
        .unwrap_or_else(|err| die(&format!("trust bundle {}: {}", err.index, err.fault.code())));
    let formal = formal_file(header, seals.last().unwrap_or_else(|| die("missing head seal")));
    (anchor, formal, seals, genesis, builtin, floor, trust)
}

fn card_record(id: &str, nonce: [u8; 16], text: &str) -> Record {
    Record {
        table: "card".to_owned(),
        id: id.to_owned(),
        fields: vec![Field { name: "label".to_owned(), nonce, value: Value::Str(text.to_owned()) }],
    }
}

fn build_slice() -> (MemNodes, Recs, DbRoot, Hash, Vec<Record>, SliceSpec, SliceClaim, usize) {
    let records = vec![
        card_record("k1", [0x11; 16], "alpha"),
        card_record("k2", [0x22; 16], "beta"),
    ];
    let mut recs = Recs(HashMap::new());
    let mut entries = Vec::new();
    for record in &records {
        let hash = record.hash().unwrap_or_else(|err| die(&format!("record hash: {err:?}")));
        recs.0.insert(hash, RecordVersion::Full(record.clone()));
        entries.push((record.id.as_bytes().to_vec(), hash));
    }
    let update = prolly::build(&entries).unwrap_or_else(|err| die(&format!("prolly: {err:?}")));
    let mut nodes = MemNodes::new();
    nodes.insert(&update);
    let db = DbRoot::new(&[("card", update.root)]).unwrap_or_else(|err| die(&format!("db: {err:?}")));
    let db_hash = db.hash().unwrap_or_else(|err| die(&format!("db hash: {err:?}")));
    let spec = SliceSpec {
        tables: vec![TableSpec { name: "card".to_owned(), ..TableSpec::default() }],
    };
    let claim = SliceClaim {
        tree: Tree::Db,
        kept: vec![TableClaim { name: "card".to_owned(), ..TableClaim::default() }],
    };
    let slice = proof::make_slice(&nodes, &recs, &db, &AnchorSpec::Db, &spec).unwrap_or_else(|err| die(&format!("slice: {err:?}")));
    let slice_len = slice.encode().unwrap_or_else(|err| die(&format!("slice encode: {err:?}"))).len();
    (nodes, recs, db, db_hash, records, spec, claim, slice_len)
}

fn build(opts: &Opts) -> Work {
    let pack_a = pack_from_vtx(LOAD);
    let pack_b = pack_from_dump(LOAD);
    if pack_a != pack_b {
        die("two constructions of the synthetic load differ");
    }
    let (anchor, formal, seals, genesis, builtin, floor, trust) = chain_and_formal();
    let (nodes, recs, db, db_hash, records, spec, claim, slice_len) = build_slice();
    let rep = read_optional(&opts.representative, "--representative").unwrap_or_else(|| LOAD.as_bytes().to_vec());
    let (upper, upper_is_pack, upper_alias) = match read_optional(&opts.upper, "--upper") {
        Some(bytes) => {
            let is_pack = bytes.len() >= 4 && &bytes[..4] == b"VPK1";
            (bytes, is_pack, false)
        }
        None => (pack_b.clone(), true, true),
    };
    if !NOTES.contains("合成／待驗") {
        die("synthetic notes lost their label");
    }
    Work {
        pack_a,
        pack_b,
        formal,
        trust,
        anchor,
        seals,
        genesis,
        builtin,
        floor,
        nodes,
        recs,
        db,
        db_hash,
        records,
        spec,
        claim,
        rep,
        upper,
        upper_is_pack,
        upper_alias,
        slice_len,
    }
}

fn section_bytes<'a>(file: &'a [u8], candidate: &Candidate, kind: u16) -> Result<&'a [u8], String> {
    let found = candidate.sections().iter().find(|section| section.kind == kind).ok_or_else(|| format!("missing section {kind}"))?;
    let start = usize::try_from(found.offset).map_err(|_| format!("section {kind} offset"))?;
    let len = usize::try_from(found.length).map_err(|_| format!("section {kind} length"))?;
    let end = start.checked_add(len).ok_or_else(|| format!("section {kind} end"))?;
    file.get(start..end).ok_or_else(|| format!("section {kind} is outside the file"))
}

fn layer1(work: &Work, formal: &[u8], trust: &[u8], pack: &[u8]) -> Result<u8, String> {
    work.anchor.check().map_err(|err| format!("anchor: {err:?}"))?;
    let mut sink = 1u8;
    sink ^= sha256(&formal[..body_len(formal)?])[0];
    sink ^= crc32c(&formal[..body_len(formal)?]).to_le_bytes()[0];
    sink ^= sha256(&work.rep)[0] ^ sha256(&work.upper)[0];
    let candidate = Candidate::open(formal).map_err(|err| format!("candidate: {err:?}"))?;
    if candidate.flags() != 3 || candidate.minor() != 1 {
        return Err("formal flags or minor".to_owned());
    }
    for kind in REQUIRED_KINDS {
        let section = candidate.sections().iter().find(|item| item.kind == kind).ok_or_else(|| format!("required {kind}"))?;
        if !section.required {
            return Err(format!("section {kind} is not required"));
        }
    }
    let name = std::str::from_utf8(section_bytes(formal, &candidate, 1)?).map_err(|_| "name is not utf-8".to_owned())?;
    sink ^= name.as_bytes().first().copied().unwrap_or(0);
    for bytes in [candidate.release_seal(), candidate.snapshot_seal()] {
        let seal = seal_from_bytes(bytes).map_err(|err| format!("trailer seal: {err:?}"))?;
        seal.verify_sig().map_err(|err| format!("trailer signature: {err:?}"))?;
        sink ^= seal_id(&seal).0[0];
    }
    for seal in &work.seals {
        seal.check().map_err(|err| format!("chain seal: {err:?}"))?;
        seal.verify_sig().map_err(|err| format!("chain signature: {err:?}"))?;
    }
    let judged = trust::judge(
        trust,
        &work.genesis,
        &trust::Device {
            builtin_seal_id: &work.builtin,
            path: &work.seals,
            floor: &work.floor,
            backup: None,
        },
    )
    .map_err(|err| format!("judge {}", err.code()))?;
    if judged.seals().len() != 16 || judged.kept() != 16 {
        return Err(format!("kept {} seals {}", judged.kept(), judged.seals().len()));
    }
    sink ^= u8::try_from(judged.kept() % 256).unwrap_or(0);
    let opened = Frozen::from_bytes(pack, OpenCheck::Full).map_err(|err| format!("frozen: {err:?}"))?;
    opened.selftest().map_err(|err| format!("selftest: {err:?}"))?;
    if let Some(row) = opened.get("card", "k1").map_err(|err| format!("get: {err:?}"))? {
        for field in row.fields() {
            let (field_name, value) = field.map_err(|err| format!("field: {err:?}"))?;
            sink ^= field_name.as_bytes().first().copied().unwrap_or(0);
            if let cretula::frozen::pack::ValueRef::Str(text) = value {
                sink ^= text.as_bytes().first().copied().unwrap_or(0);
            }
        }
    }
    Ok(sink)
}

fn body_len(formal: &[u8]) -> Result<usize, String> {
    let raw: [u8; 4] = formal.get(92..96).ok_or("formal header")?.try_into().map_err(|_| "body_len")?;
    let len = usize::try_from(u32::from_le_bytes(raw)).map_err(|_| "body_len")?;
    if len + 32 > formal.len() {
        return Err("body_len past the file".to_owned());
    }
    Ok(len)
}

fn source_once(work: &Work) -> Result<u8, String> {
    let slice = proof::make_slice(&work.nodes, &work.recs, &work.db, &AnchorSpec::Db, &work.spec).map_err(|err| format!("make_slice: {err:?}"))?;
    let contents = proof::verify_slice(&slice, &work.db_hash).map_err(|err| format!("verify_slice: {err:?}"))?;
    proof::check_slice_claim(&contents, &work.claim).map_err(|err| format!("claim: {err:?}"))?;
    let mut owned = Vec::new();
    for record in &work.records {
        let mut fields = Vec::new();
        for field in &record.fields {
            let encoded = ce::encode(&field.value).map_err(|err| format!("ce: {err:?}"))?;
            fields.push(FieldPart::Open { name: field.name.clone(), nonce: field.nonce, ce: encoded });
        }
        owned.push((record.table.clone(), record.id.clone(), fields));
    }
    let rows: Vec<Delivered<'_>> = owned.iter().map(|(table, id, fields)| Delivered { table, id, fields }).collect();
    proof::check_delivered(&contents, &rows).map_err(|err| format!("delivered: {err:?}"))?;
    Ok(u8::try_from(contents.tables.len()).unwrap_or(0))
}

fn rehash(formal: &[u8]) -> Result<u8, String> {
    let len = body_len(formal)?;
    let got = sha256(&formal[..len]);
    let stored = &formal[len..len + 32];
    if got.as_slice() != stored {
        return Err("startup rehash mismatch".to_owned());
    }
    Ok(got[0])
}

fn sync_copy(pack: &[u8], formal: &[u8]) -> u8 {
    let left = pack.to_vec();
    let right = formal.to_vec();
    let both = black_box(left.len() + right.len());
    left.first().copied().unwrap_or(0) ^ right.first().copied().unwrap_or(0) ^ u8::try_from(both % 256).unwrap_or(0)
}

fn download(resident: &[u8], path: Option<&PathBuf>) -> u8 {
    let bytes = match path {
        Some(path) => fs::read(path).unwrap_or_else(|err| die(&format!("download {}: {err}", path.display()))),
        None => resident.to_vec(),
    };
    sha256(&black_box(bytes))[0]
}

fn upper_once(bytes: &[u8], is_pack: bool) -> Result<u8, String> {
    let digest = sha256(bytes);
    if is_pack {
        let opened = Frozen::from_bytes(bytes, OpenCheck::Full).map_err(|err| format!("upper: {err:?}"))?;
        opened.selftest().map_err(|err| format!("upper selftest: {err:?}"))?;
    }
    Ok(digest[0])
}

fn time_us(sink: &mut u8, work: impl FnOnce() -> Result<u8, String>) -> u128 {
    let start = Instant::now();
    let piece = work().unwrap_or_else(|err| die(&err));
    let elapsed = start.elapsed().as_micros();
    *sink ^= black_box(piece);
    elapsed
}

fn run_block(work: &Work, opts: &Opts, cold: bool, sink: &mut u8) -> [u128; 6] {
    let formal_owned;
    let trust_owned;
    let pack_owned;
    let upper_owned;
    let (formal, trust, pack, upper) = if cold {
        formal_owned = work.formal.clone();
        trust_owned = work.trust.clone();
        pack_owned = work.pack_a.clone();
        upper_owned = work.upper.clone();
        (formal_owned.as_slice(), trust_owned.as_slice(), pack_owned.as_slice(), upper_owned.as_slice())
    } else {
        (work.formal.as_slice(), work.trust.as_slice(), work.pack_a.as_slice(), work.upper.as_slice())
    };
    [
        time_us(sink, || layer1(work, formal, trust, pack)),
        time_us(sink, || source_once(work)),
        time_us(sink, || rehash(formal)),
        time_us(sink, || Ok(sync_copy(pack, formal))),
        time_us(sink, || Ok(download(&work.rep, opts.representative.as_ref()))),
        time_us(sink, || upper_once(upper, work.upper_is_pack)),
    ]
}

fn run_group(work: &Work, opts: &Opts, cold: bool, sink: &mut u8, peak: &mut Option<u64>, rss_seen: &mut bool) -> Group {
    let mut group = Group {
        layer1: Vec::with_capacity(opts.blocks),
        source: Vec::with_capacity(opts.blocks),
        rehash: Vec::with_capacity(opts.blocks),
        sync: Vec::with_capacity(opts.blocks),
        download: Vec::with_capacity(opts.blocks),
        upper: Vec::with_capacity(opts.blocks),
    };
    for _ in 0..opts.blocks {
        let sample = run_block(work, opts, cold, sink);
        group.layer1.push(sample[0]);
        group.source.push(sample[1]);
        group.rehash.push(sample[2]);
        group.sync.push(sample[3]);
        group.download.push(sample[4]);
        group.upper.push(sample[5]);
        note_rss(peak, rss_seen);
    }
    group
}

fn note_rss(peak: &mut Option<u64>, rss_seen: &mut bool) {
    let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let Ok(text) = String::from_utf8(out.stdout) else {
        return;
    };
    let Some(kb) = text.split_whitespace().next().and_then(|item| item.parse::<u64>().ok()) else {
        return;
    };
    *rss_seen = true;
    *peak = Some(peak.map_or(kb, |prev| prev.max(kb)));
}

fn touch(bytes: &[u8]) -> u8 {
    let mut sink = 0u8;
    for chunk in bytes.chunks(4096) {
        sink ^= chunk.first().copied().unwrap_or(0);
    }
    sink
}

fn p99(samples: &[u128]) -> u128 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let rank = n.saturating_mul(99).div_ceil(100);
    sorted[rank.saturating_sub(1).min(n.saturating_sub(1))]
}

fn upper95(samples: &[u128]) -> f64 {
    let n = samples.len();
    if n == 0 {
        return 0.0;
    }
    let mean = samples.iter().fold(0.0f64, |acc, value| acc + (*value as f64)) / (n as f64);
    if n < 2 {
        return mean;
    }
    let mut square = 0.0f64;
    for value in samples {
        let delta = (*value as f64) - mean;
        square += delta * delta;
    }
    let deviation = (square / ((n - 1) as f64)).sqrt();
    mean + Z95 * deviation / (n as f64).sqrt()
}

fn round_us(value: f64) -> u128 {
    if value.is_finite() && value > 0.0 { value.round() as u128 } else { 0 }
}

fn status(p99_us: u128, limit: Option<u128>) -> &'static str {
    match limit {
        Some(limit) if p99_us > limit => "over-limit/synthetic",
        _ => "synthetic",
    }
}

fn print_row(name: &str, group: &str, samples: &[u128], limit: Option<u128>) {
    let rank = p99(samples);
    println!(
        "{name} {group} n={} p99_us={} upper95_us={} {label}",
        samples.len(),
        rank,
        round_us(upper95(samples)),
        label = status(rank, limit)
    );
}

fn print_group(name: &str, group: &Group) {
    print_row("layer1", name, &group.layer1, Some(LAYER1_LIMIT_US));
    print_row("source", name, &group.source, Some(SOURCE_LIMIT_US));
    print_row("rehash", name, &group.rehash, None);
    print_row("sync", name, &group.sync, None);
    print_row("download", name, &group.download, None);
    print_row("upper", name, &group.upper, Some(UPPER_LIMIT_US));
}

fn accounted(work: &Work) -> usize {
    let upper = if work.upper_alias { 0 } else { work.upper.len() };
    work.pack_a.len() + work.pack_b.len() + work.formal.len() + work.trust.len() + work.rep.len() + upper + work.slice_len
}

fn main() {
    let opts = parse_args();
    let work = build(&opts);
    let mut sink = 0u8;
    let _ = layer1(&work, &work.formal, &work.trust, &work.pack_a).unwrap_or_else(|err| die(&err));
    let _ = source_once(&work).unwrap_or_else(|err| die(&err));
    let _ = rehash(&work.formal).unwrap_or_else(|err| die(&err));
    sink ^= touch(&work.formal) ^ touch(&work.trust) ^ touch(&work.pack_a) ^ touch(&work.pack_b) ^ touch(&work.rep) ^ touch(&work.upper);
    let _ = run_block(&work, &opts, false, &mut sink);
    let mut peak = None;
    let mut rss_seen = false;
    note_rss(&mut peak, &mut rss_seen);
    let warm = run_group(&work, &opts, false, &mut sink, &mut peak, &mut rss_seen);
    let cold = run_group(&work, &opts, true, &mut sink, &mut peak, &mut rss_seen);
    println!("e6b_v10 synthetic");
    println!("Synthetic benchmark only; passing path flags does not imply an approved representative pack.");
    println!("40 ms rehash threshold is informational. Reference targets: layer1 p99 < {LAYER1_LIMIT_US} us, source p99 < {SOURCE_LIMIT_US} us, upper p99 < {UPPER_LIMIT_US} us.");
    println!("blocks={} warmup=1 order=layer1,source,rehash,sync,download,upper", opts.blocks);
    println!("cold-cache group (per-sample buffer copy; not OS cold page cache)");
    println!("deterministic build verified seals={} trust_bytes={}", work.seals.len(), work.trust.len());
    print_group("warm", &warm);
    print_group("cold", &cold);
    if rss_seen {
        println!("peak_rss_kb={} accounted_bytes={}", peak.unwrap_or(0), accounted(&work));
    } else {
        println!("peak_rss=unavailable accounted_bytes={}", accounted(&work));
    }
    println!("not run by this example: app-level device checks");
    println!("not run by this example: three-run phone checks and the one-hour CI headroom check (pending, unverified)");
    println!("replay timings are comparable only within the same mode (CI vs non-CI)");
    if p99(&warm.rehash) > REHASH_NOTE_US {
        println!("rehash p99 exceeded 40 ms informational threshold");
    }
    println!("sink={sink}");
}
