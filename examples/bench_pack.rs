// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Time pack open, point lookup, and bundle fetch.
//!
//! Argument 1 is a directory of `.vtx` dumps. The program builds two packs:
//! every string block hot, and every partition cold with VLZ.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use cretula::build::{
    BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, build_pack_report,
};
use cretula::frozen::pack::{Frozen, OpenCheck};
use cretula::rand::SplitMix64;
use cretula::vtx;

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn collect(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => die(&format!("read {}: {err}", dir.display())),
    };
    let mut paths: Vec<_> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("vtx") {
            out.push(path);
        }
    }
}

fn pct(samples: &mut [u128], p: usize) -> u128 {
    samples.sort_unstable();
    if samples.is_empty() {
        return 0;
    }
    let rank = samples.len().saturating_mul(p).div_ceil(100);
    let index = rank.saturating_sub(1).min(samples.len() - 1);
    samples[index]
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| die("usage: bench_pack <vtx-dir>"));
    let mut files = Vec::new();
    collect(Path::new(&dir), &mut files);
    if files.is_empty() {
        die("no .vtx files");
    }

    let mut src = DumpSource::new();
    let mut ids: Vec<(String, String)> = Vec::new();
    let mut by_part: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap_or_else(|err| die(&format!("{}: {err}", path.display())));
        let dump = vtx::parse_loose(&text).unwrap_or_else(|err| die(&format!("{}: {err}", path.display())));
        for rec in &dump.records {
            ids.push((dump.table.clone(), rec.id().to_owned()));
            by_part
                .entry((dump.table.clone(), dump.scope.clone()))
                .or_default()
                .push(rec.id().to_owned());
        }
        src.add_dump(dump).unwrap_or_else(|err| die(&format!("{}: {err}", path.display())));
    }

    let mut keys = Vec::new();
    for ((table, part), rows) in &by_part {
        let key = format!("{table}/{part}");
        if key.len() > 64 {
            continue;
        }
        let items = rows
            .iter()
            .take(32)
            .map(|id| BundlePick {
                table: table.clone(),
                id: id.clone(),
                field: String::new(),
            })
            .collect();
        keys.push(BundleKey { key, items });
    }
    let mut hot_profile = FreezeProfile::default();
    hot_profile.compress_cold = false;
    hot_profile.bundles = vec![BundleSpec {
        name: "meal".to_owned(),
        keys: keys.clone(),
    }];
    let mut cold_profile = FreezeProfile::default();
    cold_profile.compress_cold = true;
    cold_profile.cold = by_part.keys().cloned().collect();
    cold_profile.bundles = vec![BundleSpec {
        name: "meal".to_owned(),
        keys,
    }];

    let hot_started = Instant::now();
    let (hot_bytes, hot_report) = build_pack_report(&src, &hot_profile).unwrap_or_else(|err| die(&err.to_string()));
    let build_hot_ms = hot_started.elapsed().as_millis();
    let cold_started = Instant::now();
    let (cold_bytes, cold_report) = build_pack_report(&src, &cold_profile).unwrap_or_else(|err| die(&err.to_string()));
    let build_cold_ms = cold_started.elapsed().as_millis();
    println!("build_hot_ms {build_hot_ms}");
    println!("build_cold_ms {build_cold_ms}");
    println!("records {}", hot_report.records);
    println!("files {}", files.len());
    println!("pack_hot_bytes {}", hot_bytes.len());
    println!("pack_cold_bytes {}", cold_bytes.len());
    for section in &hot_report.sections {
        println!("hot_section {} {}", section.name, section.bytes);
    }
    for section in &cold_report.sections {
        println!("cold_section {} {}", section.name, section.bytes);
    }

    let pack = Frozen::from_bytes(&hot_bytes, OpenCheck::Full).unwrap_or_else(|err| die(&err.to_string()));
    for (table, id) in &ids {
        black_box(pack.get(table, id).ok());
    }
    let mut lookup = Vec::new();
    let mut rng = SplitMix64::new(1);
    let mut seen = 0u32;
    let started = Instant::now();
    while seen < 4000 && started.elapsed().as_millis() < 1000 {
        let index = (rng.next_u64() as usize) % ids.len();
        let (table, id) = &ids[index];
        let t0 = Instant::now();
        let row = pack.get(table, id).unwrap_or_else(|err| die(&err.to_string()));
        let text = row.unwrap_or_else(|| die("missing id")).id().unwrap_or_else(|err| die(&err.to_string()));
        lookup.push(t0.elapsed().as_nanos());
        black_box(text);
        seen += 1;
    }

    let meal_key = by_part
        .keys()
        .find_map(|(table, part)| {
            let key = format!("{table}/{part}");
            if key.len() > 64 { None } else { Some(key) }
        })
        .unwrap_or_else(|| die("no bundle key"));
    black_box(pack.bundle("meal", &meal_key).ok());
    let mut bundles = Vec::new();
    for _ in 0..2000 {
        let t0 = Instant::now();
        let bundle = pack.bundle("meal", &meal_key).unwrap_or_else(|err| die(&err.to_string()));
        let n = bundle.unwrap_or_else(|| die("missing bundle")).len();
        bundles.push(t0.elapsed().as_nanos());
        black_box(n);
    }

    let mut opens = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let opened = Frozen::from_bytes(&hot_bytes, OpenCheck::Full).unwrap_or_else(|err| die(&err.to_string()));
        opens.push(t0.elapsed().as_nanos());
        black_box(opened.len());
    }
    let mut cold_opens = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let opened = Frozen::from_bytes(&cold_bytes, OpenCheck::Crc).unwrap_or_else(|err| die(&err.to_string()));
        cold_opens.push(t0.elapsed().as_nanos());
        black_box(opened.len());
    }

    println!("lookup_samples {}", lookup.len());
    println!("lookup_p50_ns {}", pct(&mut lookup, 50));
    println!("lookup_p99_ns {}", pct(&mut lookup, 99));
    println!("bundle_p50_ns {}", pct(&mut bundles, 50));
    println!("bundle_p99_ns {}", pct(&mut bundles, 99));
    println!("open_hot_p50_ns {}", pct(&mut opens, 50));
    println!("open_hot_p99_ns {}", pct(&mut opens, 99));
    println!("open_cold_p50_ns {}", pct(&mut cold_opens, 50));
    println!("open_cold_p99_ns {}", pct(&mut cold_opens, 99));
}
