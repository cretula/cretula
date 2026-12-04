// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline check of one pre-signed test pack, as a device would do it.
//!
//! The pack and the trust material are separate files under
//! `testdata/offline_pack_demo/`. A device obtains the trust bundle, the
//! genesis, the lowest anchor, the release profile, and the required list
//! from the publisher, and only then reads the pack. This program uses
//! `cretula::frozen::offline` and the default build. It does not open a
//! store, call Git, or use the network.
//!
//! The files are a fixture from the same builder as
//! `tests/verify_cli_pack.rs`. Every key there comes from a fixed test
//! seed. There is no production key and no secret in the fixture.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use cretula::digest::Hash;
use cretula::frozen::offline::{self, PackFault, PackInputs};

const PACK: &[u8] = include_bytes!("../testdata/offline_pack_demo/test-only-pack.vpk");
const TRUST: &[u8] = include_bytes!("../testdata/offline_pack_demo/test-only-trust.vtb");
const PROFILE: &[u8] = include_bytes!("../testdata/offline_pack_demo/test-only-profile.ce");
const MANIFEST: &[u8] = include_bytes!("../testdata/offline_pack_demo/test-only-manifest.txt");
const PINS: &str = include_str!("../testdata/offline_pack_demo/test-only-pins.txt");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("offline pack demo: {message}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let (genesis, min_anchor) = read_pins(PINS)?;
    let inputs = PackInputs {
        trust_bundle: TRUST,
        genesis,
        min_anchor,
        profile: PROFILE,
        manifest: MANIFEST,
    };
    println!("offline pack demo");
    println!("fixture: test-only");
    let report = offline::verify_pack(PACK, &inputs).map_err(|fault| fault_line("the test pack was refused", &fault))?;
    println!("verdict: accepted");
    println!("level: {}", report.level.name());
    println!("anchor-head: {}:{}", report.anchor_head.0, report.anchor_head.1.to_hex());
    println!("release-seal: {}", report.release_seal_seq);

    let mut tampered = PACK.to_vec();
    if tampered.len() < 96 {
        return Err("test pack is shorter than a header".to_owned());
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&tampered[92..96]);
    let at = (u32::from_le_bytes(len_bytes) as usize) / 2;
    let Some(byte) = tampered.get_mut(at) else {
        return Err("test pack body is out of range".to_owned());
    };
    *byte ^= 1;
    match offline::verify_pack(&tampered, &inputs) {
        Err(fault) if fault.exit_code() == 2 => {
            println!("tampered-pack");
            print_fault(&fault);
        }
        Err(fault) => return Err(fault_line("a changed byte should fail the math", &fault)),
        Ok(_) => return Err("a changed byte was accepted".to_owned()),
    }

    let wrong = PackInputs {
        min_anchor: (min_anchor.0 + 1, genesis),
        ..inputs
    };
    match offline::verify_pack(PACK, &wrong) {
        Err(fault) if fault.exit_code() == 3 && fault.reason() == "anchor-behind" => {
            println!("wrong-min-anchor");
            print_fault(&fault);
        }
        Err(fault) => return Err(fault_line("a higher lowest anchor should fail trust", &fault)),
        Ok(_) => return Err("a higher lowest anchor was accepted".to_owned()),
    }
    Ok(())
}

fn print_fault(fault: &PackFault) {
    println!("verdict: {}", fault.verdict());
    println!("exit: {}", fault.exit_code());
    println!("reason: {}", fault.reason());
}

fn fault_line(what: &str, fault: &PackFault) -> String {
    format!("{what}: {} exit {} {}", fault.verdict(), fault.exit_code(), fault.reason())
}

fn read_pins(text: &str) -> Result<(Hash, (u64, Hash)), String> {
    let mut genesis = None;
    let mut min_anchor = None;
    for (number, line) in text.lines().enumerate() {
        let at = number + 1;
        if let Some(hex) = line.strip_prefix("genesis ") {
            genesis = Some(parse_hash(hex).ok_or_else(|| format!("pins line {at}: bad genesis"))?);
        } else if let Some(rest) = line.strip_prefix("min-anchor ") {
            let (seq, hex) = rest.split_once(':').ok_or_else(|| format!("pins line {at}: want <seq>:<64 hex>"))?;
            if seq.is_empty() || !seq.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("pins line {at}: bad seq"));
            }
            let seq: u64 = seq.parse().map_err(|_| format!("pins line {at}: bad seq"))?;
            let id = parse_hash(hex).ok_or_else(|| format!("pins line {at}: bad anchor id"))?;
            min_anchor = Some((seq, id));
        }
    }
    let genesis = genesis.ok_or_else(|| "pins: missing genesis".to_owned())?;
    let min_anchor = min_anchor.ok_or_else(|| "pins: missing min-anchor".to_owned())?;
    Ok((genesis, min_anchor))
}

fn parse_hash(text: &str) -> Option<Hash> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for i in 0..32 {
        let hi = hex_digit(bytes[i * 2])?;
        let lo = hex_digit(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(Hash(out))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
