// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Build time, section size, load time, and per-text search time.
//!
//! Arguments are JSON files or directories of them. Keyword strings are the
//! first entry of each `words` row, every `context_keywords` and `phrases`
//! string, and each `text` under `red_flag_keywords`. The engine matches
//! those bytes as they are.

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Instant;

use cretula::frozen::automaton::{pattern_list_hash, Automaton, AutomatonRef, Hit};
use cretula::frozen::fallback::FallbackMatcher;

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: bench_automaton <json-or-dir>...");
        exit(1);
    }
    let mut files = Vec::new();
    for arg in &args {
        collect(Path::new(arg), &mut files);
    }
    files.sort();
    let mut owned = Vec::new();
    for path in &files {
        let bytes = fs::read(path).unwrap_or_else(|err| die(&format!("{}: {err}", path.display())));
        if !take_patterns(&bytes, &mut owned) {
            die(&format!("{}: not the expected json", path.display()));
        }
    }
    owned.sort();
    owned.dedup();
    if owned.len() < 100 {
        die(&format!("only {} patterns", owned.len()));
    }
    let refs: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
    println!("patterns {}", refs.len());

    let _ = Automaton::build(&refs).unwrap_or_else(|err| die(&format!("build {err}")));
    let mut build_ns = Vec::new();
    for _ in 0..8 {
        let start = Instant::now();
        let built = Automaton::build(black_box(&refs)).unwrap_or_else(|err| die(&format!("build {err}")));
        build_ns.push(start.elapsed().as_nanos());
        black_box(built.section().len());
    }
    let ac = Automaton::build(&refs).unwrap();
    let section = ac.section().to_vec();
    println!("states {}", AutomatonRef::parse(&section).unwrap().state_count());
    println!("section_bytes {}", section.len());
    report("build_us", &mut build_ns, 1_000);

    let _ = AutomatonRef::parse(&section).unwrap();
    let mut load_ns = Vec::new();
    for _ in 0..40 {
        let start = Instant::now();
        let view = AutomatonRef::parse(black_box(&section)).unwrap_or_else(|err| die(&format!("load {err}")));
        load_ns.push(start.elapsed().as_nanos());
        black_box(view.state_count());
    }
    report("load_us", &mut load_ns, 1_000);

    let view = AutomatonRef::parse_cache(&section, 0, 0, &refs)
        .unwrap_or_else(|err| die(&format!("cache {err}")));
    if view.view_id().unwrap_or(1) != 0 || view.norm_version().unwrap_or(1) != 0 {
        die("cache binding");
    }
    if view.pattern_hash().unwrap_or([0u8; 32]) != pattern_list_hash(&refs).unwrap_or([1u8; 32]) {
        die("pattern list hash");
    }
    if AutomatonRef::parse_cache(&section, 1, 0, &refs).is_ok() {
        die("wrong view accepted");
    }
    let fb = FallbackMatcher::build(&refs).unwrap();
    let sentences = sentences(&owned);
    let mut scratch = vec![Hit::default(); 8192];
    for (name, text) in &sentences {
        let hits = count_hits(&view, text, &mut scratch);
        let fb_hits = count_fb(&fb, text, &mut scratch);
        if hits != fb_hits {
            die(&format!("{name}: automaton {hits} fallback {fb_hits}"));
        }
        if *name == "short" {
            let brute_hits = brute(&refs, text);
            if brute_hits != hits {
                die(&format!("short: automaton {hits} direct {brute_hits}"));
            }
            println!("oracle short ok");
        }
        let ac_ns = time_find(64, 40, |buf| {
            black_box(view.find(black_box(text), buf).unwrap());
        });
        let fb_ns = time_find(32, 20, |buf| {
            black_box(fb.find(black_box(text), buf).unwrap());
        });
        println!(
            "find {name} bytes {} hits {hits} ac_ns p50 {} p99 {} fb_ns p50 {} p99 {}",
            text.len(),
            pct(&ac_ns, 50),
            pct(&ac_ns, 99),
            pct(&fb_ns, 50),
            pct(&fb_ns, 99)
        );
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1);
}

fn collect(path: &Path, files: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let mut kids = Vec::new();
        if let Ok(read) = fs::read_dir(path) {
            for entry in read.flatten() {
                kids.push(entry.path());
            }
        }
        kids.sort();
        for kid in kids {
            collect(&kid, files);
        }
        return;
    }
    if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
        files.push(path.to_path_buf());
    }
}

fn sentences(owned: &[Vec<u8>]) -> Vec<(&'static str, Vec<u8>)> {
    let mut cjk: &[u8] = b"";
    let mut ascii: &[u8] = b"";
    for pat in owned {
        let Ok(text) = std::str::from_utf8(pat) else {
            continue;
        };
        if cjk.is_empty() && text.chars().any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch)) && text.chars().count() <= 12 {
            cjk = pat;
        }
        if ascii.is_empty()
            && text.is_ascii()
            && text.bytes().any(|byte| byte.is_ascii_alphabetic())
            && (4..=24).contains(&text.len())
        {
            ascii = pat;
        }
    }
    let mut short = b"note ".to_vec();
    if !cjk.is_empty() {
        short.extend_from_slice(cjk);
    }
    short.extend_from_slice(b" please ");
    if !ascii.is_empty() {
        short.extend_from_slice(ascii);
    }
    short.extend_from_slice(b" thanks");
    let mut hundred = short.clone();
    while hundred.len() < 100 {
        hundred.extend_from_slice(b" note");
        if !cjk.is_empty() {
            hundred.extend_from_slice(b" ");
            hundred.extend_from_slice(cjk);
        }
    }
    hundred.truncate(100);
    let mut wide = hundred.clone();
    while wide.len() < 500 {
        wide.extend_from_slice(&hundred);
    }
    wide.truncate(500);
    vec![
        ("empty", Vec::new()),
        ("short", short),
        ("b100", hundred),
        ("b500", wide),
    ]
}

fn count_hits(view: &AutomatonRef<'_>, text: &[u8], buf: &mut [Hit]) -> usize {
    match view.find(text, buf) {
        Ok(n) => n,
        Err(_) => {
            let mut big = vec![Hit::default(); text.len().saturating_mul(64).max(1)];
            view.find(text, &mut big).unwrap_or(big.len())
        }
    }
}

fn count_fb(fb: &FallbackMatcher<'_>, text: &[u8], buf: &mut [Hit]) -> usize {
    match fb.find(text, buf) {
        Ok(n) => n,
        Err(_) => {
            let mut big = vec![Hit::default(); text.len().saturating_mul(64).max(1)];
            fb.find(text, &mut big).unwrap_or(big.len())
        }
    }
}

fn brute(patterns: &[&[u8]], text: &[u8]) -> usize {
    let mut hits = 0usize;
    for pat in patterns {
        if pat.len() > text.len() {
            continue;
        }
        let last = text.len() - pat.len();
        for start in 0..=last {
            if &text[start..start + pat.len()] == *pat {
                hits += 1;
            }
        }
    }
    hits
}

fn time_find(batch: u32, rounds: usize, mut body: impl FnMut(&mut [Hit])) -> Vec<u128> {
    let mut buf = vec![Hit::default(); 8192];
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        for _ in 0..batch {
            body(&mut buf);
        }
        samples.push(start.elapsed().as_nanos() / u128::from(batch));
    }
    samples
}

fn report(label: &str, samples: &mut [u128], div: u128) {
    println!("{label} p50 {} p99 {}", pct(samples, 50) / div, pct(samples, 99) / div);
}

fn pct(samples: &[u128], numer: usize) -> u128 {
    let mut owned = samples.to_vec();
    owned.sort_unstable();
    if owned.is_empty() {
        return 0;
    }
    let index = (owned.len() - 1) * numer / 100;
    owned[index]
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn take_patterns(bytes: &[u8], out: &mut Vec<Vec<u8>>) -> bool {
    let mut cur = Cursor { s: bytes, i: 0 };
    if cur.s.starts_with(&[0xef, 0xbb, 0xbf]) {
        cur.i = 3;
    }
    cur.skip_ws();
    let ok = cur.value(Take::No, out);
    cur.skip_ws();
    ok && cur.i == cur.s.len()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    No,
    Words,
    Strings,
    Flags,
}

struct Cursor<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn value(&mut self, take: Take, out: &mut Vec<Vec<u8>>) -> bool {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(take, out),
            Some(b'[') => self.array(take, out),
            Some(b'"') => {
                let Some(text) = self.string() else {
                    return false;
                };
                if take == Take::Strings {
                    keep(&text, out);
                }
                true
            }
            Some(b't') => self.lit(b"true"),
            Some(b'f') => self.lit(b"false"),
            Some(b'n') => self.lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => false,
        }
    }

    fn object(&mut self, take: Take, out: &mut Vec<Vec<u8>>) -> bool {
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return true;
        }
        loop {
            self.skip_ws();
            let Some(key) = self.string() else {
                return false;
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return false;
            }
            self.i += 1;
            let child = match key.as_str() {
                "words" => Take::Words,
                "context_keywords" | "phrases" => Take::Strings,
                "red_flag_keywords" => Take::Flags,
                "text" if take == Take::Flags => Take::Strings,
                _ => Take::No,
            };
            if !self.value(child, out) {
                return false;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn array(&mut self, take: Take, out: &mut Vec<Vec<u8>>) -> bool {
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return true;
        }
        loop {
            let ok = if take == Take::Words {
                self.word_row(out)
            } else {
                self.value(take, out)
            };
            if !ok {
                return false;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn word_row(&mut self, out: &mut Vec<Vec<u8>>) -> bool {
        self.skip_ws();
        if self.peek() == Some(b'"') {
            let Some(text) = self.string() else {
                return false;
            };
            keep(&text, out);
            return true;
        }
        if self.peek() != Some(b'[') {
            return self.value(Take::No, out);
        }
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return true;
        }
        if self.peek() == Some(b'"') {
            let Some(text) = self.string() else {
                return false;
            };
            keep(&text, out);
        } else if !self.value(Take::No, out) {
            return false;
        }
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                    if !self.value(Take::No, out) {
                        return false;
                    }
                }
                Some(b']') => {
                    self.i += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.i += 1;
        let mut raw = Vec::new();
        while self.i < self.s.len() {
            let byte = self.s[self.i];
            self.i += 1;
            if byte == b'"' {
                return String::from_utf8(raw).ok();
            }
            if byte == b'\\' {
                let esc = *self.s.get(self.i)?;
                self.i += 1;
                match esc {
                    b'"' | b'\\' | b'/' => raw.push(esc),
                    b'b' => raw.push(0x08),
                    b'f' => raw.push(0x0c),
                    b'n' => raw.push(b'\n'),
                    b'r' => raw.push(b'\r'),
                    b't' => raw.push(b'\t'),
                    b'u' => {
                        let cp = self.hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&cp) {
                            if self.s.get(self.i) != Some(&b'\\') || self.s.get(self.i + 1) != Some(&b'u') {
                                return None;
                            }
                            self.i += 2;
                            let low = self.hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            let u = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            char::from_u32(u)?
                        } else {
                            char::from_u32(cp)?
                        };
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return None,
                }
            } else if byte < 0x20 {
                return None;
            } else {
                raw.push(byte);
            }
        }
        None
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = *self.s.get(self.i)?;
            self.i += 1;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | u32::from(digit);
        }
        Some(value)
    }

    fn lit(&mut self, text: &[u8]) -> bool {
        if self.s.get(self.i..self.i + text.len()) == Some(text) {
            self.i += text.len();
            true
        } else {
            false
        }
    }

    fn number(&mut self) -> bool {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let digits = self.i;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i == digits {
            self.i = start;
            return false;
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            let frac = self.i;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.i += 1;
            }
            if self.i == frac {
                return false;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let exp = self.i;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.i += 1;
            }
            if self.i == exp {
                return false;
            }
        }
        true
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
}

fn keep(text: &str, out: &mut Vec<Vec<u8>>) {
    let trimmed = text.trim();
    if trimmed.chars().count() >= 2 {
        out.push(trimmed.as_bytes().to_vec());
    }
}
