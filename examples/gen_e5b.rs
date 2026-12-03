// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Fixture generator for replay and rebuild speed benchmarks.
//!
//! Builds three artifacts from one parameter set:
//! a partitioned dump of the stall table, a snapshot that changes `touch`
//! records in the first partition, and a Git repository whose `main`
//! branch is a root commit plus `commits` first-parent steps. Each step
//! rewrites `touch` records in partition `(step - 1) % partitions`.
//! A `spread` branch from the root changes `spread-each` records in each
//! of the first `spread-buckets` partitions. A single-file dump of the
//! same records is written beside the partitioned dump.
//!
//! Nonces are test data. They come from [`SplitMix64`] seeded with the
//! constants below (two big-endian `u64`s per nonce). This is not an
//! operating-system nonce, not `nonce-merge`, and not the derived nonce
//! of a synthetic `unattributed` header.
//!
//! The frozen protocol keeps every record key and applies `weight += 100`
//! on each selected id. It does not delete or insert records, so this
//! generator does not either. Across `main`, changes cover every
//! partition in turn; the `spread` branch is the one-commit cross-partition
//! contrast. Shuffle uses `next_u64 % (index + 1)` from the last index
//! down to index 1, which is the protocol's modulo form.
//!
//! Seeds:
//! - `0xE5B30001` stall nonces, consumed in `(record index, field order)`
//! - `0xE5B30002` shuffle for the 200-id increment (partition 0)
//! - `0xE5B30002 + bucket` shuffle for the spread arm
//! - `0xE5B30012` nonces of the increment's weight updates
//! - `0xE5B30013` nonces of the spread arm's weight updates
//! - `0xE5B31000 + step` shuffle for step `step` (1-based)
//! - `0xE5B31100` one nonce stream for every step's weight updates,
//!   consumed in step order then ascending record index
//! - `0xE5B30100 + group` nonces of each root session header
//! - `0xE5B30200 + step` nonces of that step's session header
//! - `0xE5B30300` / `0xE5B30400` nonces of the increment and spread headers
//! - `0xE5B30004` low-compress `body` characters (`--shape low`)
//! - `0xE5B30003` capacity-probe pad characters (`--shape probe`)
//!
//! `--shape main3` is the default. Its id is `stall.snag:rNNN:sNNNN`:
//! index `i` is partition `i / per` and sequence `i % per`, with `per` equal
//! to `records / partitions`. One partition is therefore one contiguous id
//! range. `--shape interleaved` keeps the previous id (`s` plus seven
//! digits) and partition `i % partitions`, so ids that sort next to each
//! other sit in different partitions. Seeds, field formulas, the touch
//! count, and the commit clock are the same on every shape. `low` and
//! `probe` keep that interleaved placement.
//!
//! `--shape low` keeps every field width of the main3 shape and replaces
//! `body` with characters drawn from
//! `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_`.
//! One [`SplitMix64`] stream, seed `0xE5B30004`, is consumed in order of
//! `i` with `next_u64 % 64` (exact, since 64 divides `2^64`). Nonces stay
//! on the `0xE5B30001` stream. `--shape probe` keeps the six fields and
//! appends `mark`, `pad`, `pair`, and `items`. `mark` is 12 copies of
//! `測` (36 bytes). `pad` is 128 `a` bytes plus 128 characters drawn from
//! the ASCII alphanumeric alphabet with seed `0xE5B30003` and
//! `next_u64 % 62`, in order of `i`. `pair` is a map stored as `b=2`
//! then `a=1`. `items` is a list of two maps and the scalar `"x"`. The
//! engine rejects a bare element key, so the maps use `_k`
//! `000000000000-1` and `000000000000-2` with `v` integers 1 and 2.
//! Those `v` integers are not drawn from the seed.
//!
//! Git author and committer are the synthetic identity `fixture`, at
//! `2025-01-01T00:00:00Z` plus the step number in seconds. Commit objects
//! are written with `git fast-import` (tree, parent, author, committer,
//! message) and then checked out. The same arguments write the same dump
//! bytes and, with the same Git, the same commit ids.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use cretula::ce::{self, Value};
use cretula::dump::{self, DumpOptions, Guard, Item, Layout, Partition, Plan};
use cretula::hash::sha256::sha256;
use cretula::rand::SplitMix64;
use cretula::record::Record;
use cretula::session::{Session, SessionKind};
use cretula::systables::SystemRecord;
use cretula::Hash;

const VERSION: &str = "e5b-gen-3";
const EPOCH_SECS: u64 = 1_735_689_600;
const EPOCH_MS: i64 = 1_735_689_600_000;
const SESSION_SPAN: usize = 5_000;
const SEED_STALL: u64 = 0xE5B3_0001;
const SEED_INCR_SHUFFLE: u64 = 0xE5B3_0002;
const SEED_PROBE: u64 = 0xE5B3_0003;
const SEED_LOW_BODY: u64 = 0xE5B3_0004;
const SEED_INCR_NONCE: u64 = 0xE5B3_0012;
const SEED_SPREAD_NONCE: u64 = 0xE5B3_0013;
const SEED_STEP_SHUFFLE: u64 = 0xE5B3_1000;
const SEED_STEP_NONCE: u64 = 0xE5B3_1100;
const SEED_ROOT_SESSION: u64 = 0xE5B3_0100;
const SEED_STEP_SESSION: u64 = 0xE5B3_0200;
const SEED_INCR_SESSION: u64 = 0xE5B3_0300;
const SEED_SPREAD_SESSION: u64 = 0xE5B3_0400;
const FIELD_NAMES: [&str; 6] = ["region", "kind", "weight", "ratio", "body", "tags"];
const PROBE_FIELDS: [&str; 4] = ["mark", "pad", "pair", "items"];
const LOW_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const ALNUM_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Main3,
    Interleaved,
    Low,
    Probe,
}

impl Shape {
    fn parse(text: &str) -> Out<Self> {
        match text {
            "main3" => Ok(Self::Main3),
            "interleaved" => Ok(Self::Interleaved),
            "low" => Ok(Self::Low),
            "probe" => Ok(Self::Probe),
            other => Err(format!("unknown shape {other}")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Main3 => "main3",
            Self::Interleaved => "interleaved",
            Self::Low => "low",
            Self::Probe => "probe",
        }
    }

    fn groups_partitions(self) -> bool {
        self == Self::Main3
    }
}

type Out<T> = Result<T, String>;

struct Args {
    out: PathBuf,
    records: usize,
    partitions: usize,
    commits: u64,
    touch: usize,
    spread_buckets: usize,
    spread_each: usize,
    single: bool,
    spread: bool,
    pack: bool,
    check: bool,
    root_only: bool,
    shape: Shape,
}

struct Built {
    records: Vec<Record>,
    buckets: Vec<Vec<u32>>,
    ce: [Vec<u64>; 6],
    extra: [Vec<u64>; 4],
}

struct Arm {
    plan: Plan,
    ids: Vec<String>,
}

struct Committed {
    r0: String,
    head: String,
    incr_head: String,
    spread_head: String,
    spread_ids: Vec<String>,
    incr: Option<Arm>,
    incr_changed: Vec<String>,
    oids: String,
    git_files: usize,
    git_secs: f64,
}

struct Report<'a> {
    args: &'a Args,
    built: &'a Built,
    root: &'a Plan,
    committed: &'a Committed,
    vtx: &'a [u64],
    root_sessions: usize,
    dump_bytes: u64,
    incr_bytes: u64,
    worktree: u64,
    loose_git: u64,
    packed_git: u64,
    pack_line: &'a str,
    single_r0: u64,
    single_r1: u64,
    dump_secs: f64,
    secs: f64,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        let _ = io::stderr().flush();
        std::process::exit(1);
    }
}

fn run() -> Out<()> {
    let args = parse_args()?;
    if args.out.exists() {
        return Err(format!("output already exists: {}", args.out.display()));
    }
    fs::create_dir_all(&args.out).map_err(|e| e.to_string())?;
    let started = Instant::now();
    log(&format!(
        "phase build records={records} partitions={partitions} shape={shape}",
        records = args.records,
        partitions = args.partitions,
        shape = args.shape.name()
    ));
    let built = build_stall(&args)?;
    log(&format!("phase root sessions span={SESSION_SPAN}"));
    let mut names = BTreeSet::new();
    let root_sessions = root_sessions(&args, &mut names)?;
    let partitioned = layout_scope();
    log("phase plan root dump");
    let root_plan = plan_all(&built.records, &root_sessions, &partitioned)?;
    expect_files(&root_plan, args.partitions + root_sessions.len(), "root dump")?;
    let stall_files = root_plan.files().filter(|(path, _)| path.starts_with("db/stall/")).count();
    if stall_files != args.partitions {
        return Err(format!("stall files {stall_files}, expected {}", args.partitions));
    }
    if root_plan.files().any(|(path, _)| path.contains("_sessions") && !path.contains("/2025-01/")) {
        return Err("a root session file is not in 2025-01".to_owned());
    }
    let dump_dir = args.out.join("dump");
    let dump_started = Instant::now();
    write_dump(&dump_dir, &root_plan)?;
    let dump_secs = dump_started.elapsed().as_secs_f64();
    if args.check {
        log("phase check root dump");
        check_dump(&dump_dir, &partitioned, args.records + root_sessions.len())?;
    }
    let vtx = stall_lengths(&root_plan);
    let mut single_r0 = 0u64;
    let mut single_r1 = 0u64;
    if args.single {
        log("phase single-file dumps");
        (single_r0, single_r1) = write_single(&args, &built, &root_sessions, &names)?;
    }
    let committed = commit_all(&args, &built, &mut names, &root_sessions, &root_plan, &partitioned, &dump_dir)?;
    let repo = args.out.join("repo");
    let loose_git;
    let packed_git;
    let pack_line;
    if args.pack {
        log("phase loose objects");
        explode_packs(&repo)?;
        log("phase pack");
        let loose = args.out.join("repo-loose");
        copy_tree(&repo, &loose)?;
        git(
            &repo,
            &[
                "-c",
                "pack.threads=1",
                "-c",
                "pack.window=10",
                "-c",
                "pack.depth=50",
                "-c",
                "pack.compression=6",
                "repack",
                "-adf",
            ],
            None,
        )?;
        let loose_head = git(&loose, &["rev-parse", "HEAD"], None)?;
        if loose_head != committed.head {
            return Err(format!("packed head {} differs from loose head {loose_head}", committed.head));
        }
        loose_git = dir_bytes(&loose.join(".git"))?;
        packed_git = dir_bytes(&repo.join(".git"))?;
        pack_line = pack_summary(&repo)?;
    } else {
        packed_git = dir_bytes(&repo.join(".git"))?;
        loose_git = packed_git;
        pack_line = "packs=0".to_owned();
    }

    let secs = started.elapsed().as_secs_f64();
    let report = Report {
        args: &args,
        built: &built,
        root: &root_plan,
        committed: &committed,
        vtx: &vtx,
        root_sessions: root_sessions.len(),
        dump_bytes: dir_bytes(&dump_dir)?,
        incr_bytes: dir_bytes(&args.out.join("incr"))?,
        worktree: dir_bytes(&repo.join("db"))?,
        loose_git,
        packed_git,
        pack_line: &pack_line,
        single_r0,
        single_r1,
        dump_secs,
        secs,
    };
    write_manifest(&report)?;
    print_stats(&report);
    Ok(())
}

fn parse_args() -> Out<Args> {
    let mut args = Args {
        out: PathBuf::new(),
        records: 100_000,
        partitions: 200,
        commits: 1_000,
        touch: 200,
        spread_buckets: 20,
        spread_each: 10,
        single: true,
        spread: true,
        pack: true,
        check: true,
        root_only: false,
        shape: Shape::Main3,
    };
    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--out" => args.out = PathBuf::from(need(&mut it, "--out")?),
            "--records" => args.records = number(&need(&mut it, "--records")?)?,
            "--partitions" => args.partitions = number(&need(&mut it, "--partitions")?)?,
            "--commits" => args.commits = number(&need(&mut it, "--commits")?)? as u64,
            "--touch" => args.touch = number(&need(&mut it, "--touch")?)?,
            "--spread-buckets" => args.spread_buckets = number(&need(&mut it, "--spread-buckets")?)?,
            "--spread-each" => args.spread_each = number(&need(&mut it, "--spread-each")?)?,
            "--no-single" => args.single = false,
            "--no-spread" => args.spread = false,
            "--no-pack" => args.pack = false,
            "--no-check" => args.check = false,
            "--root-only" => args.root_only = true,
            "--shape" => args.shape = Shape::parse(&need(&mut it, "--shape")?)?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if args.out.as_os_str().is_empty() {
        return Err("--out is required".to_owned());
    }
    if args.records == 0 || args.partitions == 0 || args.touch == 0 {
        return Err("records, partitions, and touch must be at least 1".to_owned());
    }
    if args.partitions > 1_000 {
        return Err("partitions must be at most 1000 so region stays 4 bytes".to_owned());
    }
    if !args.records.is_multiple_of(args.partitions) {
        return Err("records must divide evenly across partitions".to_owned());
    }
    let per = args.records / args.partitions;
    if args.shape.groups_partitions() {
        if per > 10_000 {
            return Err("main3 keeps a 4-digit sequence, so a partition holds at most 10000 records".to_owned());
        }
    } else if args.records > 9_999_999 {
        return Err("records must stay within 7-digit ids".to_owned());
    }
    if args.touch > per {
        return Err(format!("touch {} is larger than the {per} records in one partition", args.touch));
    }
    if args.spread && (args.spread_buckets == 0 || args.spread_buckets > args.partitions || args.spread_each == 0 || args.spread_each > per) {
        return Err("spread buckets must fit in the partitions and spread-each must fit in one partition".to_owned());
    }
    Ok(args)
}

fn need(it: &mut impl Iterator<Item = String>, flag: &str) -> Out<String> {
    it.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn number(text: &str) -> Out<usize> {
    text.parse::<usize>().map_err(|_| format!("not a number: {text}"))
}

fn log(message: &str) {
    println!("{message}");
    let _ = io::stdout().flush();
}

fn next_nonce(rng: &mut SplitMix64) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&rng.next_u64().to_be_bytes());
    nonce[8..].copy_from_slice(&rng.next_u64().to_be_bytes());
    nonce
}

fn layout_scope() -> Layout {
    Layout::new().with("stall", Partition::ByScope { field: "region".to_owned() })
}

fn layout_single() -> Layout {
    Layout::new().with("stall", Partition::Single)
}

fn build_stall(args: &Args) -> Out<Built> {
    if LOW_ALPHABET.len() != 64 || ALNUM_ALPHABET.len() != 62 {
        return Err("character alphabets drifted".to_owned());
    }
    let mut rng = SplitMix64::new(SEED_STALL);
    let mut draw = match args.shape {
        Shape::Low => SplitMix64::new(SEED_LOW_BODY),
        Shape::Probe => SplitMix64::new(SEED_PROBE),
        Shape::Main3 | Shape::Interleaved => SplitMix64::new(0),
    };
    let mut records = Vec::with_capacity(args.records);
    let mut buckets = vec![Vec::new(); args.partitions];
    let mut ce = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut extra = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for i in 0..args.records {
        let rec = stall_record(args, i as u32, &mut rng, &mut draw, &mut ce, &mut extra)?;
        buckets[partition_index(args, i)].push(i as u32);
        records.push(rec);
    }
    check_ids(args, &records)?;
    if "stall.snag".len() != 10 {
        return Err("kind is not 10 bytes".to_owned());
    }
    Ok(Built { records, buckets, ce, extra })
}

fn draw_chars(rng: &mut SplitMix64, alphabet: &[u8], n: usize) -> String {
    let span = alphabet.len() as u64;
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        let index = (rng.next_u64() % span) as usize;
        out.push(alphabet[index] as char);
    }
    out
}

fn stall_body(i: u32, shape: Shape, draw: &mut SplitMix64) -> String {
    let sentence = format!("Hang on, the code went to my old phone #{i}.");
    if shape == Shape::Low {
        draw_chars(draw, LOW_ALPHABET, sentence.len())
    } else {
        sentence
    }
}

fn probe_values(draw: &mut SplitMix64) -> Out<Vec<(String, Value)>> {
    let mark = "測".repeat(12);
    if mark.len() != 36 {
        return Err(format!("mark is {} bytes, expected 36", mark.len()));
    }
    let mut pad = "a".repeat(128);
    pad.push_str(&draw_chars(draw, ALNUM_ALPHABET, 128));
    if pad.len() != 256 {
        return Err(format!("pad is {} bytes, expected 256", pad.len()));
    }
    Ok(vec![
        (PROBE_FIELDS[0].to_owned(), Value::Str(mark)),
        (PROBE_FIELDS[1].to_owned(), Value::Str(pad)),
        (
            PROBE_FIELDS[2].to_owned(),
            Value::Map(vec![("b".to_owned(), Value::Int(2)), ("a".to_owned(), Value::Int(1))]),
        ),
        (
            PROBE_FIELDS[3].to_owned(),
            Value::List(vec![
                Value::Map(vec![
                    ("_k".to_owned(), Value::Str("000000000000-1".to_owned())),
                    ("v".to_owned(), Value::Int(1)),
                ]),
                Value::Map(vec![
                    ("_k".to_owned(), Value::Str("000000000000-2".to_owned())),
                    ("v".to_owned(), Value::Int(2)),
                ]),
                Value::Str("x".to_owned()),
            ]),
        ),
    ])
}

fn partition_index(args: &Args, i: usize) -> usize {
    let per = args.records / args.partitions;
    if args.shape.groups_partitions() { i / per } else { i % args.partitions }
}

fn record_id(args: &Args, i: u32) -> String {
    let part = partition_index(args, i as usize);
    if args.shape.groups_partitions() {
        let per = args.records / args.partitions;
        let seq = i as usize % per;
        format!("stall.snag:r{part:03}:s{seq:04}")
    } else {
        format!("s{i:07}")
    }
}

fn check_ids(args: &Args, records: &[Record]) -> Out<()> {
    let Some(first) = records.first() else {
        return Err("no records".to_owned());
    };
    let per = args.records / args.partitions;
    if args.shape.groups_partitions() {
        if first.id != "stall.snag:r000:s0000" || first.id.len() != 21 {
            return Err(format!("main3 first id is {}", first.id));
        }
        if per > 1 && records[1].id != "stall.snag:r000:s0001" {
            return Err(format!("main3 second id is {}", records[1].id));
        }
        if args.partitions > 1 && records[per].id != "stall.snag:r001:s0000" {
            return Err(format!("main3 next partition id is {}", records[per].id));
        }
    } else if first.id != "s0000000" {
        return Err(format!("id 0 is {}", first.id));
    } else if args.partitions > 1 && records.len() > 1 && partition_index(args, 0) == partition_index(args, 1) {
        return Err("interleaved neighbors share a partition".to_owned());
    }
    Ok(())
}

fn stall_record(
    args: &Args,
    i: u32,
    rng: &mut SplitMix64,
    draw: &mut SplitMix64,
    ce_lens: &mut [Vec<u64>; 6],
    extra: &mut [Vec<u64>; 4],
) -> Out<Record> {
    let shape = args.shape;
    let id = record_id(args, i);
    let region = format!("r{:03}", partition_index(args, i as usize));
    let mut values = vec![
        ("region".to_owned(), Value::Str(region)),
        ("kind".to_owned(), Value::Str("stall.snag".to_owned())),
        ("weight".to_owned(), Value::Int(i64::from(i % 97))),
        ("ratio".to_owned(), Value::Num(format!("{}.{}", i % 13, i % 7))),
        ("body".to_owned(), Value::Str(stall_body(i, shape, draw))),
        ("tags".to_owned(), Value::List(vec![Value::Str("a".to_owned()), Value::Str("b".to_owned())])),
    ];
    if shape == Shape::Probe {
        values.extend(probe_values(draw)?);
    }
    for (slot, (_, value)) in values.iter().enumerate() {
        let bytes = ce::encode(value).map_err(|e| e.to_string())?;
        let width = bytes.len() as u64;
        if slot < FIELD_NAMES.len() {
            ce_lens[slot].push(width);
        } else {
            extra[slot - FIELD_NAMES.len()].push(width);
        }
    }
    let mut fresh = || Ok(next_nonce(rng));
    Record::from_values("stall", &id, values, None, &mut fresh).map_err(|e| e.to_string())
}

fn root_sessions(args: &Args, names: &mut BTreeSet<(String, String)>) -> Out<Vec<Record>> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut group = 0u64;
    while start < args.records {
        let end = (start + SESSION_SPAN).min(args.records);
        let touched = (start..end).map(|i| ("stall".to_owned(), record_id(args, i as u32))).collect();
        let rec = session_record(&format!("fixture-r0-{group:02}"), touched, EPOCH_MS, SEED_ROOT_SESSION + group)?;
        remember(names, &rec, EPOCH_MS)?;
        out.push(rec);
        start = end;
        group += 1;
    }
    Ok(out)
}

fn session_record(instruction_ref: &str, touched: Vec<(String, String)>, started_ms: i64, seed: u64) -> Out<Record> {
    let session = Session {
        actor: "fixture".to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: instruction_ref.to_owned(),
        instruction_hash: Hash(sha256(b"e5b-fixture-instruction")),
        tool: "fixture".to_owned(),
        proposal_hash: None,
        scope: None,
        touched,
        deletes: Vec::new(),
        started_ms,
    };
    let mut rng = SplitMix64::new(seed);
    let mut fresh = || Ok(next_nonce(&mut rng));
    SystemRecord::to_record(&session, &mut fresh).map_err(|e| e.to_string())
}

fn remember(names: &mut BTreeSet<(String, String)>, rec: &Record, started_ms: i64) -> Out<()> {
    if rec.id.len() != 64 {
        return Err(format!("session id {} is not 64 hex digits", rec.id));
    }
    let month = dump::year_month(started_ms);
    let prefix = rec.id[..12].to_owned();
    if !names.insert((month.clone(), prefix.clone())) {
        return Err(format!("session file name collision in {month}: {prefix}"));
    }
    Ok(())
}

fn plan_all(records: &[Record], sessions: &[Record], layout: &Layout) -> Out<Plan> {
    let mut items = Vec::with_capacity(records.len() + sessions.len());
    for rec in records.iter().chain(sessions.iter()) {
        items.push(Item::full(rec.clone()).map_err(|e| e.to_string())?);
    }
    dump::plan(items, &DumpOptions::new(layout)).map_err(|e| e.to_string())
}

fn plan_bucket(records: &[Record], indexes: &[u32], layout: &Layout, bucket: usize) -> Out<(String, Vec<u8>)> {
    let mut items = Vec::with_capacity(indexes.len());
    for &index in indexes {
        items.push(Item::full(records[index as usize].clone()).map_err(|e| e.to_string())?);
    }
    let plan = dump::plan(items, &DumpOptions::new(layout)).map_err(|e| e.to_string())?;
    let expected = format!("db/stall/r{bucket:03}.vtx");
    one_file(&plan, &expected)
}

fn plan_session(rec: &Record, layout: &Layout, started_ms: i64) -> Out<(String, Vec<u8>)> {
    let item = Item::full(rec.clone()).map_err(|e| e.to_string())?;
    let plan = dump::plan(vec![item], &DumpOptions::new(layout)).map_err(|e| e.to_string())?;
    let month = dump::year_month(started_ms);
    let expected = format!("db/_sessions/{month}/{}.vtx", &rec.id[..12]);
    one_file(&plan, &expected)
}

fn one_file(plan: &Plan, expected: &str) -> Out<(String, Vec<u8>)> {
    if plan.len() != 1 {
        return Err(format!("expected 1 file {expected}, planned {}", plan.len()));
    }
    let (path, bytes) = plan.files().next().ok_or_else(|| "empty plan".to_owned())?;
    if path != expected {
        return Err(format!("planned {path}, expected {expected}"));
    }
    Ok((path.to_owned(), bytes.to_vec()))
}

fn expect_files(plan: &Plan, n: usize, what: &str) -> Out<()> {
    if plan.len() != n {
        return Err(format!("{what} has {} files, expected {n}", plan.len()));
    }
    Ok(())
}

fn write_dump(dir: &Path, plan: &Plan) -> Out<()> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let report = dump::write_dir(dir, plan, Guard::default()).map_err(|e| e.to_string())?;
    if report.written.len() != plan.len() || !report.deleted.is_empty() || report.unchanged != 0 || !report.warnings.is_empty() {
        return Err(format!(
            "write {} wrote {} unchanged {} deleted {} warnings {}",
            dir.display(),
            report.written.len(),
            report.unchanged,
            report.deleted.len(),
            report.warnings.len()
        ));
    }
    if report.digest != plan.digest() {
        return Err("write digest differs from the plan".to_owned());
    }
    Ok(())
}

fn check_dump(dir: &Path, layout: &Layout, records: usize) -> Out<()> {
    let snap = dump::load_dir(dir, Some(layout)).map_err(|e| e.to_string())?;
    snap.check_strict().map_err(|e| e.to_string())?;
    if !snap.warnings.is_empty() {
        return Err(format!("dump warnings: {}", snap.warnings.join(" | ")));
    }
    if snap.records.len() != records {
        return Err(format!("loaded {} records, expected {records}", snap.records.len()));
    }
    Ok(())
}

fn write_single(args: &Args, built: &Built, root_sessions: &[Record], names: &BTreeSet<(String, String)>) -> Out<(u64, u64)> {
    let layout = layout_single();
    let root = plan_all(&built.records, root_sessions, &layout)?;
    let user = root.get("db/stall.vtx").ok_or_else(|| "single dump has no db/stall.vtx".to_owned())?;
    if user.len() > dump::MAX_FILE_BYTES {
        return Err(format!("single file is {} bytes, over {}", user.len(), dump::MAX_FILE_BYTES));
    }
    let r0_bytes = user.len() as u64;
    write_dump(&args.out.join("single-r0"), &root)?;
    if args.check {
        check_dump(&args.out.join("single-r0"), &layout, args.records + root_sessions.len())?;
    }
    let incr = increment(args, built, root_sessions, names, &layout)?;
    let changed = changed_paths(&root, &incr.plan);
    if changed.len() != 2 {
        return Err(format!("single-file increment changed {} paths, expected 2", changed.len()));
    }
    let again = incr.plan.get("db/stall.vtx").ok_or_else(|| "single r1 has no db/stall.vtx".to_owned())?;
    if again.len() > dump::MAX_FILE_BYTES {
        return Err(format!("single r1 is {} bytes, over {}", again.len(), dump::MAX_FILE_BYTES));
    }
    let r1_bytes = again.len() as u64;
    write_dump(&args.out.join("single-r1"), &incr.plan)?;
    Ok((r0_bytes, r1_bytes))
}

fn select(bucket: &[u32], seed: u64, k: usize) -> Vec<u32> {
    let mut order = bucket.to_vec();
    let mut rng = SplitMix64::new(seed);
    let n = order.len();
    for i in (1..n).rev() {
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        order.swap(i, j);
    }
    order.truncate(k);
    order.sort_unstable();
    order
}

fn apply_weight(records: &mut [Record], picked: &[u32], rng: &mut SplitMix64) -> Out<()> {
    for &index in picked {
        let rec = &mut records[index as usize];
        let field = rec.fields.iter_mut().find(|f| f.name == "weight").ok_or_else(|| format!("{} has no weight", rec.id))?;
        match &mut field.value {
            Value::Int(w) => *w += 100,
            _ => return Err(format!("{} weight is not an int", rec.id)),
        }
        field.nonce = next_nonce(rng);
    }
    Ok(())
}

fn ids_of(args: &Args, picked: &[u32]) -> Vec<String> {
    picked.iter().map(|i| record_id(args, *i)).collect()
}

fn touched_of(ids: &[String]) -> Vec<(String, String)> {
    ids.iter().map(|id| ("stall".to_owned(), id.clone())).collect()
}

fn increment(args: &Args, built: &Built, root_sessions: &[Record], names: &BTreeSet<(String, String)>, layout: &Layout) -> Out<Arm> {
    let picked = select(&built.buckets[0], SEED_INCR_SHUFFLE, args.touch);
    let mut records = built.records.clone();
    let mut rng = SplitMix64::new(SEED_INCR_NONCE);
    apply_weight(&mut records, &picked, &mut rng)?;
    let ids = ids_of(args, &picked);
    let rec = session_record("fixture-incr", touched_of(&ids), EPOCH_MS + 1_000, SEED_INCR_SESSION)?;
    remember(&mut names.clone(), &rec, EPOCH_MS + 1_000)?;
    let mut sessions = root_sessions.to_vec();
    sessions.push(rec);
    let plan = plan_all(&records, &sessions, layout)?;
    Ok(Arm { plan, ids })
}

fn spread_arm(args: &Args, built: &Built, root_sessions: &[Record], names: &BTreeSet<(String, String)>, layout: &Layout) -> Out<Arm> {
    let mut picked = Vec::new();
    for bucket in 0..args.spread_buckets {
        let seed = SEED_INCR_SHUFFLE.wrapping_add(bucket as u64);
        picked.extend(select(&built.buckets[bucket], seed, args.spread_each));
    }
    picked.sort_unstable();
    let mut records = built.records.clone();
    let mut rng = SplitMix64::new(SEED_SPREAD_NONCE);
    apply_weight(&mut records, &picked, &mut rng)?;
    let ids = ids_of(args, &picked);
    let rec = session_record("fixture-spread", touched_of(&ids), EPOCH_MS + 1_000, SEED_SPREAD_SESSION)?;
    remember(&mut names.clone(), &rec, EPOCH_MS + 1_000)?;
    let mut sessions = root_sessions.to_vec();
    sessions.push(rec);
    let plan = plan_all(&records, &sessions, layout)?;
    Ok(Arm { plan, ids })
}

fn history(args: &Args, built: &Built, names: &mut BTreeSet<(String, String)>, layout: &Layout, import: &mut Import, parent: u64) -> Out<u64> {
    let mut records = built.records.clone();
    let mut nonces = SplitMix64::new(SEED_STEP_NONCE);
    let mut parent = parent;
    for step in 1..=args.commits {
        let bucket = (step as usize - 1) % args.partitions;
        let picked = select(&built.buckets[bucket], SEED_STEP_SHUFFLE.wrapping_add(step), args.touch);
        apply_weight(&mut records, &picked, &mut nonces)?;
        let (stall_path, stall_bytes) = plan_bucket(&records, &built.buckets[bucket], layout, bucket)?;
        let started = EPOCH_MS + (step as i64) * 1_000;
        let ids = ids_of(args, &picked);
        let session = session_record(&format!("fixture-h-{step}"), touched_of(&ids), started, SEED_STEP_SESSION.wrapping_add(step))?;
        remember(names, &session, started)?;
        let (session_path, session_bytes) = plan_session(&session, layout, started)?;
        let message = format!("fixture {step}");
        let mark = import.commit(&Note { branch: "main", parent: Some(parent), step, message: &message })?;
        import.blob(&stall_path, &stall_bytes)?;
        import.blob(&session_path, &session_bytes)?;
        parent = mark;
        if step.is_multiple_of(100) || step == args.commits {
            log(&format!("phase history {step}/{}", args.commits));
        }
    }
    Ok(parent)
}

fn changed_paths(before: &Plan, after: &Plan) -> Vec<String> {
    let mut out = Vec::new();
    for (path, bytes) in after.files() {
        match before.get(path) {
            Some(prev) if prev == bytes => {}
            _ => out.push(path.to_owned()),
        }
    }
    for (path, _) in before.files() {
        if after.get(path).is_none() {
            out.push(path.to_owned());
        }
    }
    out.sort();
    out
}

struct Note<'a> {
    branch: &'a str,
    parent: Option<u64>,
    step: u64,
    message: &'a str,
}

struct Import {
    out: BufWriter<fs::File>,
    mark: u64,
}

impl Import {
    fn create(path: &Path) -> Out<Self> {
        let file = fs::File::create(path).map_err(|e| e.to_string())?;
        Ok(Self { out: BufWriter::new(file), mark: 0 })
    }

    fn line(&mut self, text: &str) -> Out<()> {
        writeln!(self.out, "{text}").map_err(|e| e.to_string())
    }

    fn commit(&mut self, note: &Note) -> Out<u64> {
        self.mark += 1;
        let mark = self.mark;
        let when = EPOCH_SECS + note.step;
        let who = format!("fixture <fixture@example.invalid> {when} +0000");
        let message = format!("{}\n", note.message);
        self.line(&format!("commit refs/heads/{}", note.branch))?;
        self.line(&format!("mark :{mark}"))?;
        self.line(&format!("author {who}"))?;
        self.line(&format!("committer {who}"))?;
        self.line(&format!("data {}", message.len()))?;
        self.out.write_all(message.as_bytes()).map_err(|e| e.to_string())?;
        if let Some(parent) = note.parent {
            self.line(&format!("from :{parent}"))?;
        }
        Ok(mark)
    }

    fn blob(&mut self, path: &str, bytes: &[u8]) -> Out<()> {
        if !path_token(path) {
            return Err(format!("path is not a fast-import token: {path}"));
        }
        self.line(&format!("M 100644 inline {path}"))?;
        self.line(&format!("data {}", bytes.len()))?;
        self.out.write_all(bytes).map_err(|e| e.to_string())?;
        self.out.write_all(b"\n").map_err(|e| e.to_string())?;
        Ok(())
    }

    fn reset_ref(&mut self, name: &str, mark: u64) -> Out<()> {
        self.line(&format!("reset refs/heads/{name}"))?;
        self.line(&format!("from :{mark}"))?;
        Ok(())
    }

    fn finish(&mut self) -> Out<()> {
        self.line("done")?;
        self.out.flush().map_err(|e| e.to_string())
    }
}

fn path_token(path: &str) -> bool {
    !path.is_empty() && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn import_plan(import: &mut Import, note: &Note, plan: &Plan, only: Option<&[String]>) -> Out<u64> {
    let mark = import.commit(note)?;
    if let Some(paths) = only {
        for path in paths {
            let bytes = plan.get(path).ok_or_else(|| format!("missing planned file {path}"))?;
            import.blob(path, bytes)?;
        }
    } else {
        for (path, bytes) in plan.files() {
            import.blob(path, bytes)?;
        }
    }
    Ok(mark)
}

fn stall_lengths(plan: &Plan) -> Vec<u64> {
    let mut out: Vec<u64> = plan
        .files()
        .filter(|(path, _)| path.starts_with("db/stall/"))
        .map(|(_, bytes)| bytes.len() as u64)
        .collect();
    out.sort_unstable();
    out
}

fn ranks(sorted: &[u64]) -> (u64, u64, u64, u64) {
    let n = sorted.len();
    let at = |percent: u64| -> u64 {
        let rank = (percent * n as u64).div_ceil(100) as usize;
        sorted[rank.saturating_sub(1).min(n - 1)]
    };
    (sorted[0], at(50), at(95), sorted[n - 1])
}

fn fmt_ranks(sorted: &[u64]) -> String {
    let (min, p50, p95, max) = ranks(sorted);
    format!("{min},{p50},{p95},{max}")
}

fn commit_all(
    args: &Args,
    built: &Built,
    names: &mut BTreeSet<(String, String)>,
    root_sessions: &[Record],
    root_plan: &Plan,
    layout: &Layout,
    dump_dir: &Path,
) -> Out<Committed> {
    let repo = args.out.join("repo");
    git_init(&repo)?;
    let stream = args.out.join("import.stream");
    let git_started = Instant::now();
    let root_mark = {
        let mut import = Import::create(&stream)?;
        let root_mark = import_plan(&mut import, &Note { branch: "main", parent: None, step: 0, message: "fixture 0" }, root_plan, None)?;
        import.reset_ref("r0", root_mark)?;
        let mut incr_arm = None;
        let mut incr_changed = Vec::new();
        if !args.root_only {
            log("phase increment");
            let incr = increment(args, built, root_sessions, names, layout)?;
            write_dump(&args.out.join("incr"), &incr.plan)?;
            if args.check {
                check_dump(&args.out.join("incr"), layout, args.records + root_sessions.len() + 1)?;
            }
            expect_files(&incr.plan, args.partitions + root_sessions.len() + 1, "increment")?;
            incr_changed = changed_paths(root_plan, &incr.plan);
            if incr_changed.len() != 2 {
                return Err(format!("increment changed {} paths, expected 2: {}", incr_changed.len(), incr_changed.join(", ")));
            }
            import_plan(
                &mut import,
                &Note { branch: "incr", parent: Some(root_mark), step: 1, message: "fixture incr" },
                &incr.plan,
                Some(&incr_changed),
            )?;
            if args.spread {
                log("phase spread");
                let spread = spread_arm(args, built, root_sessions, names, layout)?;
                let spread_changed = changed_paths(root_plan, &spread.plan);
                let expect = args.spread_buckets + 1;
                if spread_changed.len() != expect {
                    return Err(format!("spread changed {} paths, expected {expect}", spread_changed.len()));
                }
                import_plan(
                    &mut import,
                    &Note { branch: "spread", parent: Some(root_mark), step: 1, message: "fixture spread" },
                    &spread.plan,
                    Some(&spread_changed),
                )?;
                incr_arm = Some((incr, spread.ids));
            } else {
                incr_arm = Some((incr, Vec::new()));
            }
            if args.commits > 0 {
                log(&format!("phase history steps={}", args.commits));
                history(args, built, names, layout, &mut import, root_mark)?;
            }
        }
        import.finish()?;
        (root_mark, incr_arm, incr_changed)
    };
    let incr_arm = root_mark.1;
    let incr_changed = root_mark.2;
    log("phase fast-import");
    let file = fs::File::open(&stream).map_err(|e| e.to_string())?;
    git_cmd(Some(&repo), &["fast-import", "--quiet", "--done"], None, Some(file))?;
    let _ = fs::remove_file(&stream);
    log("phase checkout");
    git(&repo, &["reset", "--hard", "main"], None)?;
    let dumped = dump_dir.join("db/stall/r000.vtx");
    let dumped_s = dumped.display().to_string();
    let blob = git_cmd(None, &["hash-object", &dumped_s], None, None)?;
    let committed_blob = git(&repo, &["rev-parse", "r0:db/stall/r000.vtx"], None)?;
    if blob != committed_blob {
        return Err(format!("dump r000 blob {blob} differs from git {committed_blob}"));
    }
    let r0 = git(&repo, &["rev-parse", "r0"], None)?;
    let head = git(&repo, &["rev-parse", "HEAD"], None)?;
    let (incr_head, spread_head, spread_ids, incr) = if let Some((incr, spread_ids)) = incr_arm {
        let incr_head = git(&repo, &["rev-parse", "incr"], None)?;
        let incr_parent = git(&repo, &["rev-parse", "incr^"], None)?;
        if incr_parent != r0 {
            return Err(format!("incr parent {incr_parent} is not root {r0}"));
        }
        let spread_head = if spread_ids.is_empty() && !args.spread {
            String::new()
        } else if args.spread {
            let spread_head = git(&repo, &["rev-parse", "spread"], None)?;
            let parent = git(&repo, &["rev-parse", "spread^"], None)?;
            if parent != r0 {
                return Err(format!("spread parent {parent} is not root {r0}"));
            }
            spread_head
        } else {
            String::new()
        };
        (incr_head, spread_head, spread_ids, Some(incr))
    } else {
        (String::new(), String::new(), Vec::new(), None)
    };
    let expected = if args.root_only { 1 } else { args.commits + 1 };
    let main_count: u64 = git(&repo, &["rev-list", "--count", "main"], None)?.parse().map_err(|e: std::num::ParseIntError| e.to_string())?;
    let first_parent: u64 = git(&repo, &["rev-list", "--first-parent", "--count", "main"], None)?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    if main_count != expected || first_parent != main_count {
        return Err(format!("main commits {main_count}, first-parent {first_parent}, expected {expected}"));
    }
    let git_files = git(&repo, &["ls-files"], None)?.lines().filter(|line| !line.is_empty()).count();
    let history_files = if args.root_only { 0 } else { args.commits as usize };
    let expect_files_n = args.partitions + root_sessions.len() + history_files;
    if git_files != expect_files_n {
        return Err(format!("main lists {git_files} files, expected {expect_files_n}"));
    }
    let oids = git(&repo, &["rev-list", "--reverse", "main"], None)?;
    let git_secs = git_started.elapsed().as_secs_f64();
    Ok(Committed { r0, head, incr_head, spread_head, spread_ids, incr, incr_changed, oids, git_files, git_secs })
}

fn git_init(repo: &Path) -> Out<()> {
    let path = repo.display().to_string();
    git_cmd(None, &["init", "-b", "main", &path], None, None)?;
    for (key, value) in [
        ("user.name", "fixture"),
        ("user.email", "fixture@example.invalid"),
        ("commit.gpgsign", "false"),
        ("core.autocrlf", "false"),
        ("core.compression", "6"),
        ("gc.auto", "0"),
        ("pack.threads", "1"),
        ("pack.window", "10"),
        ("pack.depth", "50"),
        ("pack.compression", "6"),
        ("fastimport.unpackLimit", "100000000"),
    ] {
        git(repo, &["config", key, value], None)?;
    }
    Ok(())
}

fn git(repo: &Path, args: &[&str], step: Option<u64>) -> Out<String> {
    git_cmd(Some(repo), args, step, None)
}

fn git_cmd(repo: Option<&Path>, args: &[&str], step: Option<u64>, stdin: Option<fs::File>) -> Out<String> {
    let mut cmd = Command::new("git");
    if let Some(repo) = repo {
        cmd.current_dir(repo);
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_GLOBAL", null);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_AUTHOR_NAME", "fixture");
    cmd.env("GIT_AUTHOR_EMAIL", "fixture@example.invalid");
    cmd.env("GIT_COMMITTER_NAME", "fixture");
    cmd.env("GIT_COMMITTER_EMAIL", "fixture@example.invalid");
    cmd.env("GIT_PAGER", "cat");
    if let Some(step) = step {
        let date = format!("{} +0000", EPOCH_SECS + step);
        cmd.env("GIT_AUTHOR_DATE", &date);
        cmd.env("GIT_COMMITTER_DATE", &date);
    }
    if let Some(file) = stdin {
        cmd.stdin(Stdio::from(file));
    }
    cmd.arg("-c").arg("safe.directory=*");
    cmd.args(args);
    let output = cmd.output().map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let tail = err.chars().rev().take(500).collect::<String>().chars().rev().collect::<String>();
        return Err(format!("git {} exited {}: {tail}", args.join(" "), output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn copy_tree(src: &Path, dst: &Path) -> Out<()> {
    let output = Command::new("cp").arg("-a").arg(src).arg(dst).output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("cp failed: {}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(())
}

fn dir_bytes(path: &Path) -> Out<u64> {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    Ok(total)
}

struct PackStats {
    blobs: u64,
    deltas: u64,
    raw: u64,
    packed: u64,
    max_depth: u64,
    objects: u64,
    all_raw: u64,
    all_packed: u64,
}

fn parse_u64(text: &str) -> Out<u64> {
    text.parse::<u64>().map_err(|_| format!("not a u64: {text}"))
}

fn parse_verify_pack(text: &str) -> Out<PackStats> {
    let mut stats = PackStats { blobs: 0, deltas: 0, raw: 0, packed: 0, max_depth: 0, objects: 0, all_raw: 0, all_packed: 0 };
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(oid) = cols.first() else { continue };
        if oid.len() < 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if cols.len() < 5 {
            return Err(format!("short verify-pack line: {line}"));
        }
        let kind = cols[1];
        let size = parse_u64(cols[2])?;
        let in_pack = parse_u64(cols[3])?;
        let _offset = parse_u64(cols[4])?;
        stats.objects += 1;
        stats.all_raw += size;
        stats.all_packed += in_pack;
        if kind != "blob" {
            continue;
        }
        stats.blobs += 1;
        stats.raw += size;
        stats.packed += in_pack;
        if cols.len() == 5 {
            continue;
        }
        if cols.len() < 7 || !cols[5].bytes().all(|b| b.is_ascii_digit()) || cols[6].len() < 40 {
            return Err(format!("unexpected blob columns: {line}"));
        }
        let depth = parse_u64(cols[5])?;
        stats.deltas += 1;
        stats.max_depth = stats.max_depth.max(depth);
    }
    Ok(stats)
}

fn pack_summary(repo: &Path) -> Out<String> {
    let pack_dir = repo.join(".git/objects/pack");
    let mut indexes = Vec::new();
    let mut pack_bytes = 0u64;
    let mut idx_bytes = 0u64;
    if pack_dir.is_dir() {
        for entry in fs::read_dir(&pack_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let len = entry.metadata().map_err(|e| e.to_string())?.len();
            if ext == "idx" {
                indexes.push(path);
                idx_bytes += len;
            } else if ext == "pack" {
                pack_bytes += len;
            }
        }
    }
    if indexes.len() != 1 {
        return Err(format!("expected 1 pack index, found {}", indexes.len()));
    }
    let idx = indexes[0].to_str().ok_or_else(|| "pack index path is not utf-8".to_owned())?;
    let text = git(repo, &["verify-pack", "-v", idx], None)?;
    let stats = parse_verify_pack(&text)?;
    if stats.blobs == 0 {
        return Err("verify-pack reported no blobs".to_owned());
    }
    if stats.all_packed > pack_bytes {
        return Err(format!("size-in-pack sum {} exceeds pack file {pack_bytes}", stats.all_packed));
    }
    let overhead = pack_bytes - stats.all_packed;
    let ratio = stats.packed as f64 / stats.raw as f64;
    let file_ratio = if stats.all_raw == 0 { 0.0 } else { pack_bytes as f64 / stats.all_raw as f64 };
    Ok(format!(
        "blobs={} deltas={} raw={} packed={} max_depth={} ratio={ratio:.4} pack_bytes={pack_bytes} idx_bytes={idx_bytes} overhead={overhead} objects={} all_raw={} all_packed={} file_ratio={file_ratio:.4}",
        stats.blobs, stats.deltas, stats.raw, stats.packed, stats.max_depth, stats.objects, stats.all_raw, stats.all_packed
    ))
}

fn explode_packs(repo: &Path) -> Out<()> {
    let pack_dir = repo.join(".git/objects/pack");
    let mut entries = Vec::new();
    if pack_dir.is_dir() {
        for entry in fs::read_dir(&pack_dir).map_err(|e| e.to_string())? {
            entries.push(entry.map_err(|e| e.to_string())?.path());
        }
    }
    if !entries.is_empty() {
        // Move the pack aside first. unpack-objects skips any object it can
        // already see in .git/objects/pack, and deleting that pack afterwards
        // would drop the only copy.
        let hold = repo.join(".git/pack-hold");
        fs::create_dir_all(&hold).map_err(|e| e.to_string())?;
        let mut packs = Vec::new();
        for path in entries {
            let name = path.file_name().ok_or_else(|| "pack entry has no name".to_owned())?;
            let dest = hold.join(name);
            fs::rename(&path, &dest).map_err(|e| e.to_string())?;
            if dest.extension().and_then(|ext| ext.to_str()) == Some("pack") {
                packs.push(dest);
            }
        }
        for pack in &packs {
            let file = fs::File::open(pack).map_err(|e| e.to_string())?;
            git_cmd(Some(repo), &["unpack-objects", "-q"], None, Some(file))?;
        }
        fs::remove_dir_all(&hold).map_err(|e| e.to_string())?;
    }
    let listed = git(repo, &["count-objects", "-v"], None)?;
    if !listed.lines().any(|line| line == "packs: 0") {
        return Err(format!("loose checkout still has packs:\n{listed}"));
    }
    git(repo, &["rev-list", "--count", "--all"], None)?;
    Ok(())
}

fn write_manifest(report: &Report) -> Out<()> {
    let args = report.args;
    let committed = report.committed;
    let history_steps = if args.root_only { 0 } else { args.commits };
    let mut text = String::new();
    text.push_str(&format!("generator {VERSION}\n"));
    text.push_str("nonces test-data SplitMix64 not a production nonce source\n");
    text.push_str("deletes 0\n");
    text.push_str("inserts 0\n");
    text.push_str(&format!("shape {}\n", args.shape.name()));
    text.push_str(&format!("root_only {}\n", u8::from(args.root_only)));
    text.push_str("low_body_seed e5b30004\n");
    text.push_str("probe_seed e5b30003\n");
    text.push_str("probe_element_key 000000000000-1 000000000000-2\n");
    text.push_str(&format!("records {}\n", args.records));
    text.push_str(&format!("partitions {}\n", args.partitions));
    text.push_str(&format!("per_bucket {}\n", args.records / args.partitions));
    text.push_str(&format!("commits {}\n", args.commits));
    text.push_str(&format!("history_steps {history_steps}\n"));
    text.push_str(&format!("touch {}\n", args.touch));
    text.push_str(&format!("root_sessions {}\n", report.root_sessions));
    text.push_str(&format!("root_digest {}\n", report.root.digest().to_hex()));
    match &committed.incr {
        Some(incr) => {
            text.push_str(&format!("incr_digest {}\n", incr.plan.digest().to_hex()));
            text.push_str(&format!("incr_ids {}\n", incr.ids.join(" ")));
        }
        None => {
            text.push_str("incr_digest none\n");
            text.push_str("incr_ids\n");
        }
    }
    text.push_str(&format!("r0 {}\n", committed.r0));
    text.push_str(&format!("main {}\n", committed.head));
    text.push_str(&format!("incr {}\n", committed.incr_head));
    text.push_str(&format!("spread {}\n", committed.spread_head));
    text.push_str(&format!("incr_changed {}\n", committed.incr_changed.join(" ")));
    text.push_str(&format!("spread_ids {}\n", committed.spread_ids.join(" ")));
    text.push_str("main_oids\n");
    text.push_str(&committed.oids);
    if !committed.oids.ends_with('\n') {
        text.push('\n');
    }
    fs::write(args.out.join("manifest.txt"), text).map_err(|e| e.to_string())
}

fn print_stats(report: &Report) {
    let args = report.args;
    let committed = report.committed;
    let incr_ids = committed.incr.as_ref().map(|arm| arm.ids.len()).unwrap_or(0);
    let incr_files = if args.root_only { 0 } else { args.partitions + report.root_sessions + 1 };
    println!("result version={VERSION}");
    println!("result shape={}", args.shape.name());
    println!("result root_only={}", u8::from(args.root_only));
    println!("result records={}", args.records);
    println!("result partitions={}", args.partitions);
    println!("result per_bucket={}", args.records / args.partitions);
    println!("result commits={}", args.commits);
    println!("result touch={}", args.touch);
    println!("result root_sessions={}", report.root_sessions);
    println!("result dump_files={}", args.partitions + report.root_sessions);
    println!("result dump_bytes={}", report.dump_bytes);
    println!("result incr_files={incr_files}");
    println!("result incr_bytes={}", report.incr_bytes);
    println!("result incr_changed={}", committed.incr_changed.len());
    println!("result incr_ids={incr_ids}");
    println!("result git_files={}", committed.git_files);
    println!("result worktree_bytes={}", report.worktree);
    println!("result loose_git_bytes={}", report.loose_git);
    println!("result packed_git_bytes={}", report.packed_git);
    println!("result {}", report.pack_line);
    println!("result r0={}", committed.r0);
    println!("result main={}", committed.head);
    println!("result incr={}", committed.incr_head);
    println!("result spread={}", committed.spread_head);
    println!("result single_r0_bytes={}", report.single_r0);
    println!("result single_r1_bytes={}", report.single_r1);
    for (name, lens) in FIELD_NAMES.iter().zip(report.built.ce.iter()) {
        let mut sorted = lens.clone();
        sorted.sort_unstable();
        println!("result ce_{name}={}", fmt_ranks(&sorted));
    }
    for (name, lens) in PROBE_FIELDS.iter().zip(report.built.extra.iter()) {
        if lens.is_empty() {
            continue;
        }
        let mut sorted = lens.clone();
        sorted.sort_unstable();
        println!("result ce_{name}={}", fmt_ranks(&sorted));
    }
    println!("result vtx_file={}", fmt_ranks(report.vtx));
    println!("result dump_seconds={:.3}", report.dump_secs);
    println!("result git_seconds={:.3}", committed.git_secs);
    println!("result seconds={:.3}", report.secs);
    let _ = io::stdout().flush();
}
