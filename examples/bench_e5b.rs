// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Timing harness for replay, dump, and rebuild speed thresholds. One sample
//! per process; the caller loops, copies stores, and wraps runs in `/usr/bin/time -l`.
//!
//! ```text
//! bench_e5b load <repo> <rev> mem|log <store dir> [--base <rev>]
//! bench_e5b dump <store dir> <new output dir>
//! bench_e5b rebuild <repo> <rev> <store dir>
//! bench_e5b atgit <repo> <rev> <store dir>
//! ```
//!
//! `load` with `log` opens `<store dir>/b.vlog`, creating it when missing;
//! `--base` replays a revision first, outside the timed part. Output is one
//! line of `key=value` (milliseconds).

use std::env;
use std::path::Path;
use std::time::{Duration, Instant};

use cretula::Hash;
use cretula::dump::{self, DumpOptions, Guard, Layout, Partition};
use cretula::error::Result;
use cretula::gitsrc::Git;
use cretula::j1_anchor::Candidate;
use cretula::rebuild::{self, RebuildOptions, RebuildOutcome};
use cretula::replay::{self, GitCommit, Options, PathChange, Source};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::probe;
use cretula::storage::vfs::OsVfs;
use cretula::storage::{Backend, ReadStore};

const NAME: &str = "b";

fn cfg() -> cretula::storage::BackendConfig {
    replay::engine_config([0xe5; 16], Hash::ZERO)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Times the Git side of a replay.
struct Timed<'a> {
    git: &'a mut Git,
    chain: Duration,
    changes: Duration,
    commits: u64,
    paths: u64,
    records: u64,
}

impl Source for Timed<'_> {
    fn id_len(&self) -> usize {
        self.git.id_len()
    }

    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>> {
        let t = Instant::now();
        let r = self.git.resolve_rev(rev);
        self.chain += t.elapsed();
        r
    }

    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
        let t = Instant::now();
        let r = self.git.first_parents(target, stop);
        self.chain += t.elapsed();
        r
    }

    fn commit_changes(&mut self, c: &GitCommit) -> Result<Vec<PathChange>> {
        let t = Instant::now();
        let r = self.git.commit_changes(c);
        self.changes += t.elapsed();
        self.commits += 1;
        if let Ok(v) = &r {
            self.paths += v.len() as u64;
            for ch in v {
                if let replay::PathRead::Usable { file, .. } = &ch.read {
                    self.records += file.dump.records.len() as u64;
                }
            }
        }
        r
    }

    fn anchor_candidate(&mut self, c: &GitCommit) -> Result<Option<Candidate>> {
        let t = Instant::now();
        let r = self.git.anchor_candidate(c);
        self.changes += t.elapsed();
        r
    }
}

fn layout() -> Layout {
    Layout::new().with("stall", Partition::ByScope { field: "region".to_owned() })
}

fn load(args: &[String]) -> Result<()> {
    let (repo, rev, backend, dir) = (&args[0], &args[1], args[2].as_str(), Path::new(&args[3]));
    let base = args.iter().position(|a| a == "--base").and_then(|i| args.get(i + 1));
    let t_all = Instant::now();
    let t = Instant::now();
    let mut git = Git::open(Path::new(repo))?;
    let git_open = t.elapsed();
    let t = Instant::now();
    let mut b: Box<dyn Backend> = match backend {
        "mem" => Box::new(MemBackend::new(cfg())?),
        _ => {
            if dir.join(format!("{NAME}.vlog")).exists() {
                Box::new(LogBackend::open(OsVfs, dir, NAME, cfg())?)
            } else {
                std::fs::create_dir_all(dir)?;
                Box::new(LogBackend::create(OsVfs, dir, NAME, cfg())?)
            }
        }
    };
    let store_open = t.elapsed();
    if let Some(base) = base {
        replay::load_git(&mut *b, &mut git, base, &Options::e8(1))?;
    }
    let mut src = Timed {
        git: &mut git,
        chain: Duration::ZERO,
        changes: Duration::ZERO,
        commits: 0,
        paths: 0,
        records: 0,
    };
    probe::take();
    let t = Instant::now();
    let rep = replay::load_git(&mut *b, &mut src, rev, &Options::e8(1))?;
    let total = t.elapsed();
    let end_to_end = t_all.elapsed();
    // Parts of the timed load (`seg_paths` includes `seg_encode`,
    // `seg_commit` includes `seg_sync`); `compute_ms` is the total without
    // the file syncs.
    let segs = probe::take();
    let sync = segs.iter().find(|(g, _, _)| *g == probe::Seg::Sync).map_or(Duration::ZERO, |(_, d, _)| *d);
    let mut seg_line = format!(
        "off={} compute_ms={:.1}",
        env::var("CRETULA_OFF").unwrap_or_default(),
        ms(total.saturating_sub(sync))
    );
    for (g, d, n) in &segs {
        seg_line.push_str(&format!(" seg_{}_ms={:.1}", g.name(), ms(*d)));
        if *g == probe::Seg::Sync {
            seg_line.push_str(&format!(" sync_n={n}"));
        }
    }
    let s = b.snapshot()?;
    let st = replay::state(&*s)?.map(|s| s.id()).transpose()?.map(|h| h.to_hex()).unwrap_or_default();
    // Every step's engine commit (it commits to the data root, the time,
    // the session, and the attribution) and replay_id, in order.
    let mut d = cretula::hash::sha256::Sha256::new();
    for step in &rep.steps {
        d.update(&step.commit.0);
        d.update(&step.replay_id.0);
    }
    let steps_digest = Hash(d.finalize()).to_hex();
    println!(
        "mode=load backend={backend} rev={rev} steps={} total_ms={:.1} git_chain_ms={:.1} git_read_parse_ms={:.1} engine_ms={:.1} store_open_ms={:.1} git_open_ms={:.1} e2e_ms={:.1} commits={} paths={} records_parsed={} open={} blocking={} head={} replay_id={st} steps_digest={steps_digest} {seg_line}",
        rep.steps.len(),
        ms(total),
        ms(src.chain),
        ms(src.changes),
        ms(total.saturating_sub(src.chain + src.changes)),
        ms(store_open),
        ms(git_open),
        ms(end_to_end),
        src.commits,
        src.paths,
        src.records,
        rep.open,
        rep.blocking,
        s.head().db_root.to_hex(),
    );
    Ok(())
}

fn dump_cmd(args: &[String]) -> Result<()> {
    let (dir, out) = (Path::new(&args[0]), Path::new(&args[1]));
    let t = Instant::now();
    let b = LogBackend::open(OsVfs, dir, NAME, cfg())?;
    let open = t.elapsed();
    let s = b.snapshot()?;
    let t = Instant::now();
    let items = dump::commit_items(&*s, &s.head().commit)?;
    let read = t.elapsed();
    let n = items.len();
    let l = layout();
    let opts = DumpOptions::new(&l);
    let t = Instant::now();
    let plan = dump::plan(items, &opts)?;
    let t_plan = t.elapsed();
    std::fs::create_dir_all(out)?;
    let t = Instant::now();
    let rep = dump::write_dir(out, &plan, Guard::default())?;
    let t_write = t.elapsed();
    let files = std::fs::read_dir(out.join("db/stall"))?.count();
    println!(
        "mode=dump items={n} plan_files={} written={} unchanged={} stall_files_on_disk={files} plan_ms={:.1} write_ms={:.1} plan_write_ms={:.1} read_items_ms={:.1} open_ms={:.1}",
        plan.len(),
        rep.written.len(),
        rep.unchanged,
        ms(t_plan),
        ms(t_write),
        ms(t_plan + t_write),
        ms(read),
        ms(open),
    );
    Ok(())
}

fn rebuild_cmd(args: &[String]) -> Result<()> {
    let (repo, rev, dir) = (&args[0], &args[1], Path::new(&args[2]));
    let mut git = Git::open(Path::new(repo))?;
    if !dir.join(format!("{NAME}.vlog")).exists() {
        std::fs::create_dir_all(dir)?;
        drop(LogBackend::create(OsVfs, dir, NAME, cfg())?);
    }
    let t = Instant::now();
    let out = rebuild::rebuild_from_git(&OsVfs, dir, NAME, &cfg(), &mut git, rev, &RebuildOptions::new(Options::e8(1)))?;
    let total = t.elapsed();
    match out {
        RebuildOutcome::Published(r) => println!(
            "mode=rebuild steps={} total_ms={:.1} backup={:?}",
            r.steps,
            ms(total),
            r.backup
        ),
        RebuildOutcome::Different { diff, .. } => println!("mode=rebuild different step={}", diff.step),
    }
    Ok(())
}

fn atgit_cmd(args: &[String]) -> Result<()> {
    let (repo, rev, dir) = (&args[0], &args[1], Path::new(&args[2]));
    let mut git = Git::open(Path::new(repo))?;
    let b = LogBackend::open(OsVfs, dir, NAME, cfg())?;
    let s = b.snapshot()?;
    let t = Instant::now();
    let snap = rebuild::at_git(&*s, &mut git, rev)?;
    let total = t.elapsed();
    match snap {
        Ok(g) => println!("mode=atgit total_ms={:.1} records={} masked={} root={}", ms(total), g.records, g.masked, g.db_root.to_hex()),
        Err(e) => println!("mode=atgit invalid problems={}", e.problems.len()),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    let r = match args.first().map(String::as_str) {
        Some("load") if rest.len() >= 4 => load(rest),
        Some("dump") if rest.len() >= 2 => dump_cmd(rest),
        Some("rebuild") if rest.len() >= 3 => rebuild_cmd(rest),
        Some("atgit") if rest.len() >= 3 => atgit_cmd(rest),
        _ => {
            eprintln!("usage: see the file header");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
