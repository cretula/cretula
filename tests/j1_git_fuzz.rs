// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of the nine-line gate verdict file.
//!
//! Seeds are fixed [`SplitMix64`] streams. Each generated or mutated buffer
//! is one variant. A buffer the reader accepts re-encodes to those same
//! bytes and stays inside the module limits. A buffer it refuses is the
//! first rule of [`Verdict::parse`]: size, UTF-8, the final newline, the
//! line count, each line's shape, then [`Verdict`]'s checks, then
//! `result` against `exit`.
//!
//! Mutation length stays within [`MAX_VERDICT_BYTES`] plus [`PAST`] bytes.
//! Legal configs draw at most [`MAX_REASONS`] reasons, each at most
//! [`MAX_REASON_LEN`], one object-id width, and a canonical `t`.

#![cfg(feature = "build")]
#![forbid(unsafe_code)]

use std::hint::black_box;

use cretula::gitsrc::Oid;
use cretula::j1_git::{
    self, MAX_REASON_LEN, MAX_REASONS, MAX_VERDICT_BYTES, REASONS, VERDICT_VECTORS, Verdict, VerdictError,
};
use cretula::rand::SplitMix64;

const SEED_LEGAL: u64 = 0x4A31_F122_0001;
const SEED_BITS: u64 = 0x4A31_F122_0002;
const SEED_SHAPE: u64 = 0x4A31_F122_0003;
const SEED_CANON: u64 = 0x4A31_F122_0004;

const LEGAL_N: u64 = 20_000;
const BITS_N: u64 = 30_000;
const SHAPE_N: u64 = 30_000;
const CANON_N: u64 = 25_000;

/// Bytes a mutated input may extend past [`MAX_VERDICT_BYTES`].
const PAST: usize = 64;

const _: () = assert!(LEGAL_N + BITS_N + SHAPE_N + CANON_N >= 100_000);

const KIND_TRUNC: u64 = 0;
const KIND_FLIP: u64 = 1;
const KIND_LEN: u64 = 2;
const KIND_INS: u64 = 3;
const KIND_DUP: u64 = 4;
const KIND_OVER: u64 = 5;
const KIND_NONCANON: u64 = 6;

struct Text<'a> {
    b: &'a str,
    h: &'a str,
    t: &'a str,
    result: &'a str,
    exit: &'a str,
    reasons: &'a str,
    report: &'a str,
    time: &'a str,
}

fn text(v: Text<'_>) -> Vec<u8> {
    let Text { b, h, t, result, exit, reasons, report, time } = v;
    format!("v=1\nB={b}\nH={h}\nT={t}\nresult={result}\nexit={exit}\nreasons={reasons}\nreport={report}\nt={time}\n").into_bytes()
}

fn same(id: &str, result: &str, exit: &str, reasons: &str, report: &str, time: &str) -> Vec<u8> {
    text(Text { b: id, h: id, t: id, result, exit, reasons, report, time })
}

fn oid_fill(byte: u8, width: usize) -> Oid {
    Oid::from_bytes(&vec![byte; width]).expect("oid width")
}

fn plain() -> Verdict {
    Verdict {
        base: oid_fill(0x11, 20),
        head: oid_fill(0x22, 20),
        tree: oid_fill(0x33, 20),
        exit: 0,
        reasons: Vec::new(),
        report: None,
        t_ms: 0,
    }
}

fn reason_index(name: &str) -> usize {
    REASONS.iter().position(|r| *r == name).unwrap_or_else(|| panic!("missing {name}"))
}

fn draw_reasons(rng: &mut SplitMix64, exit: u8) -> Vec<String> {
    let n = REASONS.len();
    assert!((MAX_REASONS..=32).contains(&n), "reason table");
    let mut on = [false; 32];
    let want = rng.next_below(MAX_REASONS as u64 + 1) as usize;
    let mut filled = 0;
    let mut guard = 0u32;
    while filled < want {
        guard += 1;
        assert!(guard < 10_000, "reason draw");
        let i = rng.next_below(n as u64) as usize;
        if !on[i] {
            on[i] = true;
            filled += 1;
        }
    }
    let time = reason_index("time-clamped");
    let owner = reason_index("needs-owner-confirm");
    let maint = reason_index("needs-maintainer-confirm");
    if exit != 0 {
        on[time] = false;
    }
    if exit == 2 && !on[owner] && !on[maint] {
        let count = on.iter().filter(|c| **c).count();
        if count >= MAX_REASONS {
            let drop = on.iter().position(|c| *c).expect("reason");
            on[drop] = false;
        }
        if rng.next_below(2) == 0 {
            on[owner] = true;
        } else {
            on[maint] = true;
        }
    }
    REASONS.iter().enumerate().filter(|(i, _)| on[*i]).map(|(_, s)| (*s).to_owned()).collect()
}

fn draw_t(rng: &mut SplitMix64) -> i64 {
    match rng.next_below(5) {
        0 => 0,
        1 => 1,
        2 => i64::MAX,
        3 => i64::from(u32::MAX),
        _ => i64::try_from(rng.next_u64() >> 1).expect("t"),
    }
}

fn draw_report(rng: &mut SplitMix64) -> Option<[u8; 32]> {
    if rng.next_below(3) == 0 {
        return None;
    }
    let mut out = [0u8; 32];
    for b in &mut out {
        *b = rng.next_u64() as u8;
    }
    Some(out)
}

fn draw_verdict(rng: &mut SplitMix64) -> Verdict {
    let width = if rng.next_below(2) == 0 { 20 } else { 32 };
    let mut raw = [0u8; 32];
    let oid = |rng: &mut SplitMix64, raw: &mut [u8; 32]| {
        for b in &mut raw[..width] {
            *b = rng.next_u64() as u8;
        }
        Oid::from_bytes(&raw[..width]).expect("oid")
    };
    let exit = rng.next_below(7) as u8;
    Verdict {
        base: oid(rng, &mut raw),
        head: oid(rng, &mut raw),
        tree: oid(rng, &mut raw),
        exit,
        reasons: draw_reasons(rng, exit),
        report: draw_report(rng),
        t_ms: draw_t(rng),
    }
}

fn within_limits(v: &Verdict) {
    let width = v.base.as_bytes().len();
    assert!(width == 20 || width == 32, "width {width}");
    assert_eq!(v.head.as_bytes().len(), width, "head width");
    assert_eq!(v.tree.as_bytes().len(), width, "tree width");
    assert!(v.exit <= 6, "exit {}", v.exit);
    assert!(v.reasons.len() <= MAX_REASONS, "reasons {}", v.reasons.len());
    assert!(v.t_ms >= 0, "t");
    assert_eq!(v.result() == "pass", v.exit == 0, "result");
    let mut prev: Option<&str> = None;
    for r in &v.reasons {
        assert!(r.len() <= MAX_REASON_LEN && REASONS.contains(&r.as_str()), "{r}");
        if let Some(p) = prev {
            assert!(p < r.as_str(), "{p} then {r}");
        }
        prev = Some(r.as_str());
    }
    if v.exit == 2 {
        let role = v.reasons.iter().any(|r| r == "needs-owner-confirm" || r == "needs-maintainer-confirm");
        assert!(role, "exit 2");
    }
    if v.exit != 0 {
        assert!(!v.reasons.iter().any(|r| r == "time-clamped"), "time-clamped");
    }
}

fn preview(bytes: &[u8]) -> String {
    let n = bytes.len().min(80);
    String::from_utf8_lossy(&bytes[..n]).replace('\n', "\\n")
}

fn fail(bytes: &[u8], detail: &str) -> ! {
    panic!("{detail} len {} head {}", bytes.len(), preview(bytes));
}

fn check_one(bytes: &[u8]) {
    let got = Verdict::parse(black_box(bytes));
    let want = fault_of(bytes);
    match (&got, want) {
        (Ok(v), None) => {
            within_limits(v);
            let again = match v.encode() {
                Ok(b) => b,
                Err(e) => fail(bytes, &format!("encode after parse: {}", e.0)),
            };
            if again.as_slice() != bytes {
                fail(bytes, &format!("roundtrip out {}", again.len()));
            }
        }
        (Err(e), Some(class)) if e.0 == class => {}
        (Err(e), Some(class)) => fail(bytes, &format!("got {} want {class}", e.0)),
        (Ok(_), Some(class)) => fail(bytes, &format!("accepted {class}")),
        (Err(e), None) => fail(bytes, &format!("rejected legal as {}", e.0)),
    }
}

fn reason_token(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(first) = b.first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && b.len() <= MAX_REASON_LEN
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn hex32(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 64 {
        return false;
    }
    let digit = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
    b.chunks(2).all(|pair| digit(pair[0]) && digit(pair[1]))
}

fn nine(bytes: &[u8]) -> Result<[&str; 9], &'static str> {
    if bytes.len() > MAX_VERDICT_BYTES {
        return Err("size");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "utf8")?;
    let body = text.strip_suffix('\n').ok_or("final-newline")?;
    let lines: Vec<&str> = body.split('\n').collect();
    lines.try_into().map_err(|_| "line-count")
}

fn fault_of(bytes: &[u8]) -> Option<&'static str> {
    let lines = match nine(bytes) {
        Ok(lines) => lines,
        Err(class) => return Some(class),
    };
    line_fault(&lines)
}

fn line_fault(l: &[&str; 9]) -> Option<&'static str> {
    let [l1, l2, l3, l4, l5, l6, l7, l8, l9] = *l;
    if l1 != "v=1" {
        return Some("v");
    }
    let Some(base) = l2.strip_prefix("B=").and_then(Oid::from_hex) else {
        return Some("oid");
    };
    let Some(head) = l3.strip_prefix("H=").and_then(Oid::from_hex) else {
        return Some("oid");
    };
    let Some(tree) = l4.strip_prefix("T=").and_then(Oid::from_hex) else {
        return Some("oid");
    };
    let pass = match l5 {
        "result=pass" => true,
        "result=fail" => false,
        _ => return Some("result"),
    };
    let exit = match l6.strip_prefix("exit=").map(str::as_bytes) {
        Some(&[d @ b'0'..=b'6']) => d - b'0',
        _ => return Some("exit"),
    };
    let Some(list) = l7.strip_prefix("reasons=") else {
        return Some("reasons");
    };
    let reasons: Vec<&str> = if list == "-" {
        Vec::new()
    } else {
        let parts: Vec<&str> = list.split(',').collect();
        if parts.iter().any(|p| !reason_token(p)) {
            return Some("reasons");
        }
        parts
    };
    match l8.strip_prefix("report=") {
        Some("-") => {}
        Some(h) if hex32(h) => {}
        Some(_) | None => return Some("report"),
    }
    let Some(t_ms) = l9.strip_prefix("t=").and_then(j1_git::canonical_decimal) else {
        return Some("t");
    };
    rule_fault(base.as_bytes().len(), head.as_bytes().len(), tree.as_bytes().len(), exit, &reasons, t_ms, pass)
}

fn rule_fault(base_w: usize, head_w: usize, tree_w: usize, exit: u8, reasons: &[&str], t_ms: i64, pass: bool) -> Option<&'static str> {
    if head_w != base_w || tree_w != base_w {
        return Some("width");
    }
    if exit > 6 {
        return Some("exit");
    }
    if reasons.len() > MAX_REASONS {
        return Some("reasons-count");
    }
    if reasons.iter().any(|r| !REASONS.contains(r)) {
        return Some("reason-unknown");
    }
    if reasons.windows(2).any(|p| p[0] >= p[1]) {
        return Some("reasons-order");
    }
    if exit == 2 && !reasons.contains(&"needs-owner-confirm") && !reasons.contains(&"needs-maintainer-confirm") {
        return Some("exit2-role");
    }
    if exit != 0 && reasons.contains(&"time-clamped") {
        return Some("time-clamped-fail");
    }
    if t_ms < 0 {
        return Some("t");
    }
    if pass != (exit == 0) {
        return Some("result-exit");
    }
    None
}

fn vector_class(name: &str) -> Option<&'static str> {
    match name {
        "empty" | "no-final-newline" => Some("final-newline"),
        "ten-lines" | "eight-lines" => Some("line-count"),
        "crlf" | "bom" | "v2" => Some("v"),
        "blank-in-line" | "t-negative" | "t-empty" | "t-leading-zero" | "t-overflow" => Some("t"),
        "mixed-width-head" | "mixed-width-tree" => Some("width"),
        "short-oid" | "upper-oid" | "keys-swapped" => Some("oid"),
        "pass-with-exit4" | "fail-with-exit0" => Some("result-exit"),
        "exit7" => Some("exit"),
        "exit2-no-role" => Some("exit2-role"),
        "clamped-on-fail" => Some("time-clamped-fail"),
        "reasons-unsorted" | "reasons-repeated" => Some("reasons-order"),
        "reason-unknown" => Some("reason-unknown"),
        "reasons-empty" => Some("reasons"),
        "reasons-seventeen" => Some("reasons-count"),
        "report-short" | "report-upper" => Some("report"),
        _ => None,
    }
}

fn expect_class(bytes: &[u8], class: &'static str) {
    assert_eq!(fault_of(bytes), Some(class), "{}", preview(bytes));
    assert_eq!(Verdict::parse(black_box(bytes)), Err(VerdictError(class)));
}

fn expect_roundtrip(v: &Verdict) {
    within_limits(v);
    let bytes = v.encode().expect("encode");
    assert!(bytes.len() <= MAX_VERDICT_BYTES, "encoded {}", bytes.len());
    assert_eq!(fault_of(&bytes), None);
    assert_eq!(Verdict::parse(black_box(&bytes)), Ok(v.clone()));
    assert_eq!(v.encode().expect("again"), bytes);
}

fn reasons_csv(n: usize) -> String {
    let mut out = String::new();
    for (i, r) in REASONS.iter().take(n).enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r);
    }
    out
}

fn make_pool(seed: u64) -> Vec<Vec<u8>> {
    let mut rng = SplitMix64::new(seed);
    let mut pool = Vec::with_capacity(32);
    for _ in 0..32 {
        let v = draw_verdict(&mut rng);
        within_limits(&v);
        let bytes = v.encode().unwrap_or_else(|e| panic!("pool {}", e.0));
        assert!(bytes.len() <= MAX_VERDICT_BYTES, "pool {}", bytes.len());
        check_one(&bytes);
        pool.push(bytes);
    }
    pool
}

fn run_kinds(seed: u64, rounds: u64, kinds: &[u64]) {
    let pool = make_pool(seed ^ 0xD1CE_0000_0000_0001);
    let mut rng = SplitMix64::new(seed);
    for round in 0..rounds {
        let src = &pool[rng.next_below(pool.len() as u64) as usize];
        let kind = kinds[(round % kinds.len() as u64) as usize];
        let buf = apply(kind, src, &mut rng);
        check_one(&buf);
    }
}

fn apply(kind: u64, src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = match kind {
        KIND_TRUNC => truncate(src, rng),
        KIND_FLIP => flip_bits(src, rng),
        KIND_LEN => tweak_len(src, rng),
        KIND_INS => insert(src, rng),
        KIND_DUP => duplicate(src, rng),
        KIND_OVER => over_limit(rng),
        _ => noncanonical(src, rng),
    };
    let cap = MAX_VERDICT_BYTES + PAST;
    if buf.len() > cap {
        buf.truncate(cap);
    }
    buf
}

fn truncate(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }
    let n = rng.next_below(src.len() as u64) as usize;
    src[..n].to_vec()
}

fn flip_bits(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = src.to_vec();
    if buf.is_empty() {
        buf.push(rng.next_u64() as u8);
        return buf;
    }
    let n = 1 + rng.next_below(3);
    for _ in 0..n {
        let at = rng.next_below(buf.len() as u64) as usize;
        let bit = rng.next_below(8) as u8;
        buf[at] ^= 1u8 << bit;
    }
    buf
}

fn tweak_len(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    if rng.next_below(8) == 0 {
        return mixed_width(rng);
    }
    let mut buf = src.to_vec();
    let key: &[u8] = match rng.next_below(7) {
        0 => b"B=",
        1 => b"H=",
        2 => b"T=",
        3 => b"exit=",
        4 => b"reasons=",
        5 => b"report=",
        _ => b"t=",
    };
    resize_field(&mut buf, key, rng);
    buf
}

/// `report=` ends in the bytes `t=`, so a key matches only at the start of a line.
fn find_key(hay: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + key.len() <= hay.len() {
        let at_line = i == 0 || hay[i - 1] == b'\n';
        if at_line && hay[i..].starts_with(key) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn resize_field(buf: &mut Vec<u8>, key: &[u8], rng: &mut SplitMix64) {
    let Some(i) = find_key(buf, key) else {
        buf.push(b'0');
        return;
    };
    let start = i + key.len();
    let end = buf[start..].iter().position(|c| *c == b'\n').map(|p| start + p).unwrap_or(buf.len());
    if rng.next_below(2) == 0 && start < end {
        buf.remove(end - 1);
    } else {
        let byte = match rng.next_below(4) {
            0 => b'0',
            1 => b'a',
            2 => b'A',
            _ => b'9',
        };
        buf.insert(end, byte);
    }
}

fn mixed_width(rng: &mut SplitMix64) -> Vec<u8> {
    let narrow = "ab".repeat(20);
    let wide = "cd".repeat(32);
    let time = rng.next_below(1_000_000).to_string();
    match rng.next_below(3) {
        0 => text(Text { b: &wide, h: &narrow, t: &narrow, result: "pass", exit: "0", reasons: "-", report: "-", time: &time }),
        1 => text(Text { b: &narrow, h: &wide, t: &narrow, result: "pass", exit: "0", reasons: "-", report: "-", time: &time }),
        _ => text(Text {
            b: &narrow,
            h: &narrow,
            t: &wide,
            result: "fail",
            exit: "4",
            reasons: "reject",
            report: "-",
            time: &time,
        }),
    }
}

fn insert_byte(rng: &mut SplitMix64) -> u8 {
    match rng.next_below(6) {
        0 => b'\n',
        1 => b'\r',
        2 => b',',
        3 => b'0',
        4 => b'A',
        _ => rng.next_u64() as u8,
    }
}

fn insert(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = src.to_vec();
    let at = rng.next_below(buf.len() as u64 + 1) as usize;
    let n = 1 + rng.next_below(8) as usize;
    let piece: Vec<u8> = (0..n).map(|_| insert_byte(rng)).collect();
    buf.splice(at..at, piece);
    buf
}

fn dup_line(buf: &mut Vec<u8>) {
    let Some(end) = buf.iter().position(|c| *c == b'\n') else {
        buf.extend_from_within(..);
        return;
    };
    let line = buf[..=end].to_vec();
    buf.splice(0..0, line);
}

fn dup_reason(buf: &mut Vec<u8>) {
    let Some(i) = find_key(buf, b"reasons=") else {
        buf.extend_from_within(..);
        return;
    };
    let start = i + b"reasons=".len();
    let end = buf[start..].iter().position(|c| *c == b'\n').map(|p| start + p).unwrap_or(buf.len());
    if start == end {
        buf.insert(start, b'x');
        return;
    }
    let token_end = buf[start..end].iter().position(|c| *c == b',').map(|p| start + p).unwrap_or(end);
    let mut piece = buf[start..token_end].to_vec();
    piece.push(b',');
    buf.splice(start..start, piece);
}

fn duplicate(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    if src.is_empty() {
        return vec![b'\n'];
    }
    let mut buf = src.to_vec();
    match rng.next_below(3) {
        0 => dup_line(&mut buf),
        1 => dup_reason(&mut buf),
        _ => {
            let start = rng.next_below(buf.len() as u64) as usize;
            let len = 1 + rng.next_below((buf.len() - start) as u64) as usize;
            let piece = buf[start..start + len].to_vec();
            let at = rng.next_below(buf.len() as u64 + 1) as usize;
            buf.splice(at..at, piece);
        }
    }
    buf
}

fn over_size(rng: &mut SplitMix64) -> Vec<u8> {
    let extra = 1 + rng.next_below(48) as usize;
    let mut buf = vec![0u8; MAX_VERDICT_BYTES + extra];
    let at = rng.next_below(buf.len() as u64) as usize;
    buf[at] = rng.next_u64() as u8;
    buf
}

fn over_reasons(rng: &mut SplitMix64) -> Vec<u8> {
    let n = MAX_REASONS + 1 + rng.next_below((REASONS.len() - MAX_REASONS) as u64) as usize;
    let id = "11".repeat(20);
    let reasons = reasons_csv(n);
    let time = rng.next_below(1_000_000).to_string();
    same(&id, "fail", "4", &reasons, "-", &time)
}

fn over_token(rng: &mut SplitMix64) -> Vec<u8> {
    let n = MAX_REASON_LEN + 1 + rng.next_below(8) as usize;
    let ch = b'a' + (rng.next_below(26) as u8);
    let token = vec![ch; n];
    let token = String::from_utf8(token).expect("token");
    let id = "22".repeat(20);
    let time = rng.next_below(1_000_000).to_string();
    same(&id, "fail", "4", &token, "-", &time)
}

fn over_time(rng: &mut SplitMix64) -> Vec<u8> {
    let mut t = String::with_capacity(20);
    t.push(char::from(b'1' + (rng.next_below(9) as u8)));
    for _ in 1..20 {
        t.push(char::from(b'0' + (rng.next_below(10) as u8)));
    }
    let id = "33".repeat(20);
    same(&id, "pass", "0", "-", "-", &t)
}

fn over_limit(rng: &mut SplitMix64) -> Vec<u8> {
    match rng.next_below(4) {
        0 => over_size(rng),
        1 => over_reasons(rng),
        2 => over_token(rng),
        _ => over_time(rng),
    }
}

fn upper_one(buf: &mut [u8], rng: &mut SplitMix64) -> bool {
    let hits: Vec<usize> = buf.iter().enumerate().filter(|(_, c)| c.is_ascii_lowercase()).map(|(i, _)| i).collect();
    if hits.is_empty() {
        return false;
    }
    let i = hits[rng.next_below(hits.len() as u64) as usize];
    buf[i] = buf[i].to_ascii_uppercase();
    true
}

fn to_crlf(buf: &mut Vec<u8>) -> bool {
    if !buf.contains(&b'\n') {
        return false;
    }
    let mut out = Vec::with_capacity(buf.len() + 16);
    for b in &*buf {
        if *b == b'\n' {
            out.push(b'\r');
        }
        out.push(*b);
    }
    *buf = out;
    true
}

fn lead_zero_t(buf: &mut Vec<u8>) -> bool {
    let Some(i) = find_key(buf, b"t=") else {
        return false;
    };
    let at = i + 2;
    if at < buf.len() && buf[at].is_ascii_digit() {
        buf.insert(at, b'0');
        return true;
    }
    false
}

fn flip_result(buf: &mut [u8]) -> bool {
    if let Some(i) = find_key(buf, b"result=pass") {
        buf[i + 7..i + 11].copy_from_slice(b"fail");
        return true;
    }
    if let Some(i) = find_key(buf, b"result=fail") {
        buf[i + 7..i + 11].copy_from_slice(b"pass");
        return true;
    }
    false
}

fn trail_space(buf: &mut Vec<u8>) -> bool {
    let Some(i) = buf.iter().rposition(|c| *c == b'\n') else {
        return false;
    };
    buf.insert(i, b' ');
    true
}

fn noncanonical(src: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut buf = src.to_vec();
    let touched = match rng.next_below(6) {
        0 => upper_one(&mut buf, rng),
        1 => to_crlf(&mut buf),
        2 => {
            buf.splice(0..0, [0xEF, 0xBB, 0xBF]);
            true
        }
        3 => lead_zero_t(&mut buf),
        4 => flip_result(&mut buf),
        _ => trail_space(&mut buf),
    };
    if !touched {
        buf.push(b'\r');
    }
    buf
}

#[test]
fn legal_configs_roundtrip_inside_limits() {
    let mut rng = SplitMix64::new(SEED_LEGAL);
    for _ in 0..LEGAL_N {
        let v = draw_verdict(&mut rng);
        within_limits(&v);
        let bytes = v.encode().unwrap_or_else(|e| panic!("legal {}", e.0));
        assert!(bytes.len() <= MAX_VERDICT_BYTES, "{}", bytes.len());
        assert!(v.reasons.len() <= MAX_REASONS);
        check_one(&bytes);
        assert_eq!(Verdict::parse(black_box(&bytes)), Ok(v));
    }
}

#[test]
fn truncate_bitflip_and_length_fields_keep_class() {
    run_kinds(SEED_BITS, BITS_N, &[KIND_TRUNC, KIND_FLIP, KIND_LEN]);
}

#[test]
fn insert_duplicate_and_over_limit_keep_class() {
    run_kinds(SEED_SHAPE, SHAPE_N, &[KIND_INS, KIND_DUP, KIND_OVER]);
}

#[test]
fn noncanonical_bytes_keep_class() {
    run_kinds(SEED_CANON, CANON_N, &[KIND_NONCANON]);
}

#[test]
fn directed_classes_pin_the_limits() {
    let mut invalid = 0u64;
    for (name, bytes, valid) in VERDICT_VECTORS {
        let class = vector_class(name);
        assert_eq!(class.is_none(), *valid, "{name}");
        if let Some(class) = class {
            expect_class(bytes, class);
            invalid += 1;
        } else {
            let v = Verdict::parse(bytes).unwrap_or_else(|e| panic!("{name} {}", e.0));
            expect_roundtrip(&v);
        }
    }
    assert!(invalid >= 20, "{invalid}");

    let encoded = plain().encode().expect("plain");
    expect_roundtrip(&plain());
    expect_class(&encoded[..encoded.len() - 1], "final-newline");
    let mut high = encoded.clone();
    high[0] |= 0x80;
    expect_class(&high, "utf8");
    let mut short_oid = encoded.clone();
    let b = find_key(&short_oid, b"B=").expect("B");
    short_oid.remove(b + 2);
    expect_class(&short_oid, "oid");
    let mut extra_line = encoded.clone();
    extra_line.splice(0..0, b"v=1\n".to_vec());
    expect_class(&extra_line, "line-count");

    let mut at_cap = vec![0xffu8; MAX_VERDICT_BYTES];
    expect_class(&at_cap, "utf8");
    at_cap.push(0xff);
    expect_class(&at_cap, "size");
    let mut padded = encoded.clone();
    padded.resize(MAX_VERDICT_BYTES + 1, 0);
    expect_class(&padded, "size");
    expect_class(&vec![b'\n'; MAX_VERDICT_BYTES], "line-count");

    let mut sixteen = plain();
    sixteen.exit = 4;
    sixteen.reasons = REASONS.iter().take(MAX_REASONS).map(|s| (*s).to_owned()).collect();
    sixteen.t_ms = 5;
    expect_roundtrip(&sixteen);
    let mut seventeen = sixteen.clone();
    seventeen.reasons = REASONS.iter().take(MAX_REASONS + 1).map(|s| (*s).to_owned()).collect();
    assert_eq!(seventeen.encode(), Err(VerdictError("reasons-count")));
    expect_class(&over_reasons(&mut SplitMix64::new(1)), "reasons-count");

    let long = "a".repeat(MAX_REASON_LEN);
    let id = "11".repeat(20);
    expect_class(&same(&id, "fail", "4", &long, "-", "1"), "reason-unknown");
    expect_class(&same(&id, "fail", "4", &"a".repeat(MAX_REASON_LEN + 1), "-", "1"), "reasons");

    expect_class(&mixed_width(&mut SplitMix64::new(2)), "width");
    let mut wide = plain();
    wide.head = oid_fill(0x22, 32);
    assert_eq!(wide.encode(), Err(VerdictError("width")));
    wide.head = oid_fill(0x22, 20);
    wide.tree = oid_fill(0x33, 32);
    assert_eq!(wide.encode(), Err(VerdictError("width")));

    let mut bad = plain();
    bad.exit = 7;
    assert_eq!(bad.encode(), Err(VerdictError("exit")));
    bad.exit = 0;
    bad.t_ms = -1;
    assert_eq!(bad.encode(), Err(VerdictError("t")));
    bad.t_ms = 0;
    bad.exit = 2;
    bad.reasons = vec!["guard-unconfirmed".to_owned()];
    assert_eq!(bad.encode(), Err(VerdictError("exit2-role")));
    bad.exit = 4;
    bad.reasons = vec!["reject".to_owned(), "time-clamped".to_owned()];
    assert_eq!(bad.encode(), Err(VerdictError("time-clamped-fail")));
    bad.reasons = vec!["reject".to_owned(), "missing-object".to_owned()];
    assert_eq!(bad.encode(), Err(VerdictError("reasons-order")));
    bad.reasons = vec!["not-a-reason".to_owned()];
    assert_eq!(bad.encode(), Err(VerdictError("reason-unknown")));

    let mut both = plain();
    both.exit = 2;
    both.reasons = vec!["needs-maintainer-confirm".to_owned(), "needs-owner-confirm".to_owned()];
    both.t_ms = i64::MAX;
    expect_roundtrip(&both);
    let mut clamped = plain();
    clamped.reasons = vec!["store-discarded".to_owned(), "time-clamped".to_owned()];
    clamped.t_ms = i64::MAX;
    expect_roundtrip(&clamped);

    expect_class(&over_time(&mut SplitMix64::new(3)), "t");
    expect_class(&over_token(&mut SplitMix64::new(4)), "reasons");
    expect_class(&over_size(&mut SplitMix64::new(5)), "size");
}
