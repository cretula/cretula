// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline check of one Member file, one proof text, one slice, one
//! recompute container, one formal pack, or one file's SSH signature.
//!
//! Reads a single file and writes a report on standard output. Does not open
//! a database, invoke Git, or use the network. The trusted root and the
//! genesis anchor id are flags.
//!
//! Exit `0` when math and trust both pass, `2` when math or the framing
//! fails, `3` when math passes and trust does not, `4` for usage, `5` when
//! a version or an algorithm is not supported.
//!
//! `member`, `proof`, and `slice` verify no signature: they take no seal and
//! no trust bundle. Their trust column only checks that the caller's own
//! `--anchor`, `--role`, `--scope`, `--state`, and `--view` are consistent
//! with the rebuilt root, and says so (`trust claim-consistent`,
//! `signature unchecked`). Whether that root was signed is for the caller to
//! establish apart (`pack` and `file` do check signatures).
//!
//! `recomputed` prints an exact level only when the container rebuilds the
//! caller's root under the caller's anchor and the engine finds no timed
//! confirmation and no missing first-seen evidence. Anything else exits `3`
//! without a level. It does not know erasure holds: a held version still in
//! the slice is graded as an ordinary row, so the level can differ from the
//! engine's (planned for 0.3).
//!
//! No command has a time judgement, so none takes `--as-of-ms`; passing it
//! is a usage error.
//!
//! `pack` checks a VPK 1.1 pack in three layers through
//! `cretula::frozen::offline`: structure and hashes, the release chain from
//! the trust bundle to the trusted genesis and lowest anchor, and the
//! trusted profile and required list. `--trust`, `--genesis`,
//! `--min-anchor`, `--profile`, and `--manifest` are all required and come
//! from the publisher apart from the pack; when they come from the same
//! place as the pack, a pass only says the pack agrees with that place.
//! `--min-anchor 0:<genesis id>` pins the genesis only and prints
//! `pin: genesis-only`. That trusts every key that was ever an owner key on
//! the chain: one of them can fork the chain from the statement where it
//! was an owner and name new keys for every role, and a revocation only
//! binds a check whose minimum anchor is at or above the statement that
//! made it. Keep the `anchor-head` an accepted check prints and pass it as
//! the next `--min-anchor`. Compare the printed `anchor-head`,
//! `release-seal-id`, and `pack-hash` (not the seq alone: two seals can
//! share one) with what the publisher announces now: an offline check
//! knows only the revocations in the trust bundle it was given. `accepted`
//! means acceptable under the given trust material, not the newest release:
//! `release-head` is the bundle's last release and `superseded: yes` says
//! the pack is older than it (the exit stays `0`). `--release <seq>:<id>`
//! accepts only that one release seal and exits `3` (`release-pin`) for any
//! other. A trusted
//! input file over its cap is a usage error and is not read (`--trust`
//! included: the caller chose the file, as with `--profile`).
//!
//! `file` checks an SSH signature (`ssh-keygen -Y sign`) over a file
//! through `cretula::sshsig::verify_armored_key`: Ed25519, or RSA-4096 with
//! `rsa-sha2-512`. `--key` holds exactly one OpenSSH public key line or one
//! allowed_signers line (blank lines and `#` comments around it are
//! skipped); `--namespace` has no default and must not be empty; `--sig`
//! is the armored signature. Exit `2` when the signature or its framing is
//! wrong, `3` when it is not by that key or not in that namespace, `4` for
//! usage (including a `--key` file that is not one key line), `5` for a key
//! type or an allowed_signers option this does not take.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use cretula::digest::Hash;
use cretula::error::Error;
use cretula::frozen::member::{self, Columns, Expect, Role, Scope, Trust, TrustColumn};
use cretula::frozen::recomputed::{self, Verdict, MAX_CONTAINER_LEN};
use cretula::proof::{Tree, MAX_PROOF_LEN, MAX_SLICE_LEN};

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok((code, report)) => {
            print!("{report}");
            ExitCode::from(code as u8)
        }
        Err(message) => {
            eprintln!("cretula-verify: {message}");
            eprintln!(
                "usage: cretula-verify <member|slice|proof> --root <64 hex> --state <64 hex> --scope snapshot --role maintainer|owner --view <64 hex> [--anchor <64 hex>] <file>"
            );
            eprintln!(
                "member and proof also take --version <64 hex> --level <u8> --table <name> --id <id>"
            );
            eprintln!("slice also takes --tree db|level:<u8>");
            eprintln!("member, proof, and slice check no signature: their trust is claim-consistent only");
            eprintln!(
                "usage: cretula-verify recomputed --root <64 hex> --anchor <64 hex> --table <name> --id <id> <file>"
            );
            eprintln!(
                "usage: cretula-verify pack --trust <vtb> --genesis <64 hex> --min-anchor <seq>:<64 hex> --profile <file> --manifest <file> [--release <seq>:<64 hex>] <pack>"
            );
            eprintln!(
                "usage: cretula-verify file --key <public key or allowed_signers line> --namespace <ns> --sig <file.sig> <file>"
            );
            eprintln!("no command takes --as-of-ms");
            eprintln!("exit 0 accepted, 2 math, 3 trust or evidence, 4 usage, 5 unsupported");
            ExitCode::from(4)
        }
    }
}

fn run<I>(args: I) -> Result<(i32, String), String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let command = args.next().ok_or_else(|| "missing command".to_owned())?;
    let flags = parse_flags(args)?;
    match command.as_str() {
        "member" => member_cmd(&flags),
        "proof" => proof_cmd(&flags),
        "slice" => slice_cmd(&flags),
        "pack" => pack_cmd(&flags),
        "recomputed" => recomputed_cmd(&flags),
        "file" => file_cmd(&flags),
        other => Err(format!("unknown command {other}")),
    }
}

struct Flags {
    root: Option<String>,
    version: Option<String>,
    level: Option<String>,
    anchor: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    role: Option<String>,
    view: Option<String>,
    table: Option<String>,
    id: Option<String>,
    tree: Option<String>,
    trust: Option<String>,
    genesis: Option<String>,
    min_anchor: Option<String>,
    profile: Option<String>,
    manifest: Option<String>,
    release: Option<String>,
    key: Option<String>,
    namespace: Option<String>,
    sig: Option<String>,
    file: Option<String>,
}

fn parse_flags<I>(args: I) -> Result<Flags, String>
where
    I: IntoIterator<Item = String>,
{
    let mut flags = Flags {
        root: None,
        version: None,
        level: None,
        anchor: None,
        state: None,
        scope: None,
        role: None,
        view: None,
        table: None,
        id: None,
        tree: None,
        trust: None,
        genesis: None,
        min_anchor: None,
        profile: None,
        manifest: None,
        release: None,
        key: None,
        namespace: None,
        sig: None,
        file: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(name) = arg.strip_prefix("--") else {
            if flags.file.is_some() {
                return Err("too many files".to_owned());
            }
            flags.file = Some(arg);
            continue;
        };
        let value = args.next().ok_or_else(|| format!("missing value for --{name}"))?;
        if value.starts_with("--") {
            return Err(format!("missing value for --{name}"));
        }
        let slot = match name {
            "root" => &mut flags.root,
            "version" => &mut flags.version,
            "level" => &mut flags.level,
            "anchor" => &mut flags.anchor,
            "state" => &mut flags.state,
            "scope" => &mut flags.scope,
            "role" => &mut flags.role,
            "view" => &mut flags.view,
            "table" => &mut flags.table,
            "id" => &mut flags.id,
            "tree" => &mut flags.tree,
            "as-of-ms" => return Err("--as-of-ms is not taken: no command has a time judgement".to_owned()),
            "trust" => &mut flags.trust,
            "genesis" => &mut flags.genesis,
            "min-anchor" => &mut flags.min_anchor,
            "profile" => &mut flags.profile,
            "manifest" => &mut flags.manifest,
            "release" => &mut flags.release,
            "key" => &mut flags.key,
            "namespace" => &mut flags.namespace,
            "sig" => &mut flags.sig,
            _ => return Err(format!("unknown flag --{name}")),
        };
        if slot.is_some() {
            return Err(format!("repeated flag --{name}"));
        }
        *slot = Some(value);
    }
    Ok(flags)
}

fn member_cmd(flags: &Flags) -> Result<(i32, String), String> {
    let expect = expect_of(flags)?;
    let trust = trust_of(flags)?;
    let path = file_of(flags)?;
    let bytes = match read_bounded(path, MAX_PROOF_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => {
            return Ok(limit_report("member", "member length", MAX_PROOF_LEN as u64));
        }
        Err(ReadError::Message(message)) => return Err(message),
    };
    let cols = member::verify_member(&bytes, &expect, &trust);
    Ok((code_of(&cols), cols.render("member")))
}

/// [`Columns::exit_code`], with `5` for a version or an algorithm this
/// build does not read.
fn code_of(cols: &Columns) -> i32 {
    if matches!(cols.math, Err(Error::Unsupported { .. })) {
        5
    } else {
        cols.exit_code()
    }
}

fn proof_cmd(flags: &Flags) -> Result<(i32, String), String> {
    let expect = expect_of(flags)?;
    let trust = trust_of(flags)?;
    let path = file_of(flags)?;
    let max = MAX_PROOF_LEN.saturating_mul(2);
    let bytes = match read_bounded(path, max) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => return Ok(limit_report("proof", "proof text", max as u64)),
        Err(ReadError::Message(message)) => return Err(message),
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(_) => {
            let cols = Columns {
                math: Err(Error::invalid("proof text is not utf-8")),
                trust: TrustColumn::Unchecked,
            };
            return Ok((code_of(&cols), cols.render("proof")));
        }
    };
    let cols = member::verify_proof_text(text, &expect, &trust);
    Ok((code_of(&cols), cols.render("proof")))
}

fn slice_cmd(flags: &Flags) -> Result<(i32, String), String> {
    let root = required_hash(flags.root.as_deref(), "--root")?;
    let tree = parse_tree(flags.tree.as_deref().ok_or_else(|| "missing --tree".to_owned())?)?;
    let trust = trust_of(flags)?;
    let path = file_of(flags)?;
    let bytes = match read_bounded(path, MAX_SLICE_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => return Ok(limit_report("slice", "slice length", MAX_SLICE_LEN as u64)),
        Err(ReadError::Message(message)) => return Err(message),
    };
    let cols = member::verify_slice_bytes(&bytes, &root, tree, &trust);
    Ok((code_of(&cols), cols.render("slice")))
}

#[cfg(feature = "build")]
fn pack_cmd(flags: &Flags) -> Result<(i32, String), String> {
    use cretula::frozen::offline::{self, PackFault, PackInputs};

    let unused = [
        ("--root", &flags.root),
        ("--version", &flags.version),
        ("--level", &flags.level),
        ("--anchor", &flags.anchor),
        ("--state", &flags.state),
        ("--scope", &flags.scope),
        ("--role", &flags.role),
        ("--view", &flags.view),
        ("--table", &flags.table),
        ("--id", &flags.id),
        ("--tree", &flags.tree),
        ("--key", &flags.key),
        ("--namespace", &flags.namespace),
        ("--sig", &flags.sig),
    ];
    for (name, slot) in unused {
        if slot.is_some() {
            return Err(format!("pack does not take {name}"));
        }
    }
    let trust_path = flags.trust.as_deref().ok_or_else(|| "missing --trust".to_owned())?;
    let genesis = required_hash(flags.genesis.as_deref(), "--genesis")?;
    let min_anchor = parse_min_anchor(flags.min_anchor.as_deref().ok_or_else(|| {
        "missing --min-anchor (to pin the genesis only, give --min-anchor 0:<genesis id>)".to_owned()
    })?)?;
    let profile_path = flags.profile.as_deref().ok_or_else(|| "missing --profile".to_owned())?;
    let manifest_path = flags.manifest.as_deref().ok_or_else(|| "missing --manifest".to_owned())?;
    let pinned_release = match flags.release.as_deref() {
        None => None,
        Some(text) => Some(parse_seq_id(text, "--release")?),
    };
    let path = file_of(flags)?;
    let trust = read_input(trust_path, offline::MAX_TRUST_LEN, "--trust")?;
    let profile = read_input(profile_path, offline::MAX_PROFILE_LEN, "--profile")?;
    let manifest = read_input(manifest_path, offline::MAX_MANIFEST_LEN, "--manifest")?;
    let bytes = match read_bounded(path, offline::MAX_PACK_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => {
            let fault = PackFault::Corrupt(format!("pack file exceeds {}", offline::MAX_PACK_LEN));
            return Ok((i32::from(fault.exit_code()), render_pack_fault(&fault)));
        }
        Err(ReadError::Message(message)) => return Err(message),
    };
    let inputs = PackInputs {
        trust_bundle: &trust,
        genesis,
        min_anchor,
        profile: &profile,
        manifest: &manifest,
    };
    match offline::verify_pack(&bytes, &inputs) {
        Ok(report) => {
            if pinned_release.is_some_and(|pin| pin != (report.release_seal_seq, report.release_seal_id)) {
                let fault = PackFault::Untrusted { passed: report.level, code: "release-pin" };
                return Ok((i32::from(fault.exit_code()), render_pack_fault(&fault)));
            }
            let mut out = String::from("cretula-verify 1\ninput pack\nverdict: accepted\n");
            out.push_str(&format!("level: {}\n", report.level.name()));
            out.push_str(&format!("anchor-head: {}:{}\n", report.anchor_head.0, report.anchor_head.1.to_hex()));
            out.push_str(&format!("release-seal: {}\n", report.release_seal_seq));
            if report.genesis_only {
                out.push_str("pin: genesis-only\n");
            }
            out.push_str(&format!("release-seal-id: {}\n", report.release_seal_id.to_hex()));
            out.push_str(&format!("pack-hash: {}\n", report.pack_hash.to_hex()));
            out.push_str(&format!("release-head: {}:{}\n", report.release_head.0, report.release_head.1.to_hex()));
            if report.superseded {
                out.push_str("superseded: yes\n");
            }
            Ok((0, out))
        }
        Err(PackFault::Input(message)) => Err(message),
        Err(fault) => Ok((i32::from(fault.exit_code()), render_pack_fault(&fault))),
    }
}

#[cfg(not(feature = "build"))]
fn pack_cmd(_: &Flags) -> Result<(i32, String), String> {
    Err("pack needs a build with the `build` feature".to_owned())
}

#[cfg(feature = "build")]
fn render_pack_fault(fault: &cretula::frozen::offline::PackFault) -> String {
    let mut out = String::from("cretula-verify 1\ninput pack\n");
    out.push_str(&format!("verdict: {}\n", fault.verdict()));
    if let Some(level) = fault.passed() {
        out.push_str(&format!("level: {}\n", level.name()));
    }
    out.push_str(&format!("reason: {}\n", fault.reason().escape_debug()));
    out
}

#[cfg(feature = "build")]
fn parse_min_anchor(text: &str) -> Result<(u64, Hash), String> {
    parse_seq_id(text, "--min-anchor")
}

/// `<seq>:<64 hex>`, the seq in decimal digits.
#[cfg(feature = "build")]
fn parse_seq_id(text: &str, flag: &str) -> Result<(u64, Hash), String> {
    let bad = || format!("bad {flag} (want <seq>:<64 hex>)");
    let (seq, id) = text.split_once(':').ok_or_else(bad)?;
    if seq.is_empty() || !seq.bytes().all(|byte| byte.is_ascii_digit()) || (seq.len() > 1 && seq.starts_with('0')) {
        return Err(bad());
    }
    let seq: u64 = seq.parse().map_err(|_| bad())?;
    Ok((seq, parse_hash(id).ok_or_else(bad)?))
}

/// A trusted input file. Over its cap is a usage error: it is not read.
#[cfg(feature = "build")]
fn read_input(path: &str, max: usize, flag: &str) -> Result<Vec<u8>, String> {
    match read_bounded(path, max) {
        Ok(bytes) => Ok(bytes),
        Err(ReadError::Limit) => Err(format!("{flag} file exceeds {max} bytes")),
        Err(ReadError::Message(message)) => Err(format!("{flag}: {message}")),
    }
}

fn recomputed_cmd(flags: &Flags) -> Result<(i32, String), String> {
    let unused = [
        ("--version", &flags.version),
        ("--level", &flags.level),
        ("--state", &flags.state),
        ("--scope", &flags.scope),
        ("--role", &flags.role),
        ("--view", &flags.view),
        ("--tree", &flags.tree),
        ("--trust", &flags.trust),
        ("--genesis", &flags.genesis),
        ("--min-anchor", &flags.min_anchor),
        ("--profile", &flags.profile),
        ("--manifest", &flags.manifest),
        ("--release", &flags.release),
        ("--key", &flags.key),
        ("--namespace", &flags.namespace),
        ("--sig", &flags.sig),
    ];
    for (name, slot) in unused {
        if slot.is_some() {
            return Err(format!("recomputed does not take {name}"));
        }
    }
    let root = required_hash(flags.root.as_deref(), "--root")?;
    let anchor = required_hash(flags.anchor.as_deref(), "--anchor")?;
    let table = flags.table.as_deref().ok_or_else(|| "missing --table".to_owned())?;
    let id = flags.id.as_deref().ok_or_else(|| "missing --id".to_owned())?;
    let path = file_of(flags)?;
    let bytes = match read_bounded(path, MAX_CONTAINER_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => {
            return Ok(limit_report("recomputed", "recomputed container", MAX_CONTAINER_LEN as u64));
        }
        Err(ReadError::Message(message)) => return Err(message),
    };
    let input = recomputed::Input {
        container: &bytes,
        signed_root: &root,
        anchor_id: &anchor,
        table,
        id,
        as_of_ms: 0,
    };
    match recomputed::recompute(&input) {
        Ok(verdict) => Ok(render_verdict(&verdict, table, id, &root, &anchor)),
        Err(err) => {
            let cols = Columns { math: Err(err), trust: TrustColumn::Unchecked };
            Ok((code_of(&cols), cols.render("recomputed")))
        }
    }
}

fn render_verdict(verdict: &Verdict, table: &str, id: &str, root: &Hash, anchor: &Hash) -> (i32, String) {
    let mut out = String::from("cretula-verify 1\ninput recomputed\n");
    out.push_str(&format!("table {}\n", table.escape_debug()));
    out.push_str(&format!("id {}\n", id.escape_debug()));
    out.push_str(&format!("root {}\n", root.to_hex()));
    out.push_str(&format!("anchor {}\n", anchor.to_hex()));
    match verdict {
        Verdict::Exact { level, name, why } => {
            out.push_str("verdict exact\n");
            out.push_str(&format!("level {level}\n"));
            out.push_str(&format!("name {}\n", name.escape_debug()));
            out.push_str(&format!("why {}\n", hex(why)));
            (0, out)
        }
        Verdict::Insufficient(reason) => {
            out.push_str("verdict insufficient\n");
            out.push_str(&format!("reason {reason}\n"));
            (3, out)
        }
        Verdict::Unknown => {
            out.push_str("verdict unknown\n");
            (3, out)
        }
    }
}

/// Most bytes read from `--key`.
const MAX_KEY_FILE_LEN: usize = 64 * 1024;
/// Most bytes read from `--sig`.
const MAX_SIG_FILE_LEN: usize = 64 * 1024;
/// Most bytes of the signed file.
const MAX_SIGNED_FILE_LEN: usize = 256 * 1024 * 1024;

fn file_cmd(flags: &Flags) -> Result<(i32, String), String> {
    use cretula::sshsig::{self, Error as SigError, KeyKind};

    let unused = [
        ("--root", &flags.root),
        ("--version", &flags.version),
        ("--level", &flags.level),
        ("--anchor", &flags.anchor),
        ("--state", &flags.state),
        ("--scope", &flags.scope),
        ("--role", &flags.role),
        ("--view", &flags.view),
        ("--table", &flags.table),
        ("--id", &flags.id),
        ("--tree", &flags.tree),
        ("--trust", &flags.trust),
        ("--genesis", &flags.genesis),
        ("--min-anchor", &flags.min_anchor),
        ("--profile", &flags.profile),
        ("--manifest", &flags.manifest),
        ("--release", &flags.release),
    ];
    for (name, slot) in unused {
        if slot.is_some() {
            return Err(format!("file does not take {name}"));
        }
    }
    let key_path = flags.key.as_deref().ok_or_else(|| "missing --key".to_owned())?;
    let namespace = flags.namespace.as_deref().ok_or_else(|| "missing --namespace (there is no default)".to_owned())?;
    if namespace.is_empty() {
        return Err("empty --namespace".to_owned());
    }
    let sig_path = flags.sig.as_deref().ok_or_else(|| "missing --sig".to_owned())?;
    let path = file_of(flags)?;
    let key_file = match read_bounded(key_path, MAX_KEY_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => return Err(format!("--key file exceeds {MAX_KEY_FILE_LEN} bytes")),
        Err(ReadError::Message(message)) => return Err(format!("--key: {message}")),
    };
    let key_line = one_key_line(&key_file)?;
    let armored = match read_bounded(sig_path, MAX_SIG_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => {
            let reason = format!("signature file exceeds {MAX_SIG_FILE_LEN} bytes");
            return Ok((2, file_report("bad-signature", namespace, None, Some(&reason))));
        }
        Err(ReadError::Message(message)) => return Err(format!("--sig: {message}")),
    };
    let message = match read_bounded(path, MAX_SIGNED_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(ReadError::Limit) => {
            let reason = format!("signed file exceeds {MAX_SIGNED_FILE_LEN} bytes");
            return Ok((2, file_report("bad-signature", namespace, None, Some(&reason))));
        }
        Err(ReadError::Message(message)) => return Err(message),
    };
    match sshsig::verify_armored_key(key_line, namespace.as_bytes(), &message, &armored) {
        Ok(kind) => {
            let key = match kind {
                KeyKind::Ed25519 => "ed25519",
                KeyKind::Rsa4096 => "rsa-4096",
            };
            Ok((0, file_report("accepted", namespace, Some(key), None)))
        }
        Err(SigError::BadPublicKey) => {
            Err("--key does not hold an OpenSSH public key line or an allowed_signers line".to_owned())
        }
        Err(err) => {
            let (code, verdict) = match err {
                SigError::NamespaceMismatch | SigError::KeyMismatch => (3, "untrusted"),
                SigError::UnsupportedKey | SigError::UnsupportedSignerOption => (5, "unsupported"),
                _ => (2, "bad-signature"),
            };
            Ok((code, file_report(verdict, namespace, None, Some(&err.to_string()))))
        }
    }
}

/// The one key line of a `--key` file: blank lines and `#` comments are
/// skipped, and exactly one line must remain.
fn one_key_line(bytes: &[u8]) -> Result<&[u8], String> {
    let mut found = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        if found.is_some() {
            return Err("--key holds more than one key line; give a file with the one key to check against".to_owned());
        }
        found = Some(line);
    }
    found.ok_or_else(|| "--key holds no key line".to_owned())
}

fn file_report(verdict: &str, namespace: &str, key: Option<&str>, reason: Option<&str>) -> String {
    let mut out = String::from("cretula-verify 1\ninput file\n");
    out.push_str(&format!("verdict: {verdict}\n"));
    if let Some(key) = key {
        out.push_str(&format!("key: {key}\n"));
    }
    out.push_str(&format!("namespace: {}\n", namespace.escape_debug()));
    if let Some(reason) = reason {
        out.push_str(&format!("reason: {}\n", reason.escape_debug()));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

fn expect_of(flags: &Flags) -> Result<Expect, String> {
    let level = flags.level.as_deref().ok_or_else(|| "missing --level".to_owned())?;
    let threshold: u8 = level.parse().map_err(|_| "bad --level".to_owned())?;
    Ok(Expect {
        root: required_hash(flags.root.as_deref(), "--root")?,
        table: flags.table.clone().ok_or_else(|| "missing --table".to_owned())?,
        id: flags.id.clone().ok_or_else(|| "missing --id".to_owned())?,
        version: required_hash(flags.version.as_deref(), "--version")?,
        threshold,
    })
}

fn trust_of(flags: &Flags) -> Result<Trust, String> {
    let anchor_id = match flags.anchor.as_deref() {
        None => None,
        Some(text) => Some(parse_hash(text).ok_or_else(|| "bad --anchor".to_owned())?),
    };
    Ok(Trust {
        anchor_id,
        role: parse_role(flags.role.as_deref().ok_or_else(|| "missing --role".to_owned())?)?,
        scope: parse_scope(flags.scope.as_deref().ok_or_else(|| "missing --scope".to_owned())?)?,
        state: required_hash(flags.state.as_deref(), "--state")?,
        view: required_hash(flags.view.as_deref(), "--view")?,
    })
}

fn file_of(flags: &Flags) -> Result<&str, String> {
    flags.file.as_deref().ok_or_else(|| "missing file".to_owned())
}

fn required_hash(text: Option<&str>, flag: &str) -> Result<Hash, String> {
    let text = text.ok_or_else(|| format!("missing {flag}"))?;
    parse_hash(text).ok_or_else(|| format!("bad {flag}"))
}

fn parse_hash(text: &str) -> Option<Hash> {
    if text.len() != 64 {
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
        _ => None,
    }
}

fn parse_role(text: &str) -> Result<Role, String> {
    match text {
        "owner" => Ok(Role::Owner),
        "maintainer" => Ok(Role::Maintainer),
        "release" => Ok(Role::Release),
        "batch" => Ok(Role::Batch),
        _ => Err("bad --role".to_owned()),
    }
}

fn parse_scope(text: &str) -> Result<Scope, String> {
    match text {
        "snapshot" => Ok(Scope::Snapshot),
        "release" => Ok(Scope::Release),
        "pack" => Ok(Scope::Pack),
        "record" => Ok(Scope::Record),
        _ => Err("bad --scope".to_owned()),
    }
}

fn parse_tree(text: &str) -> Result<Tree, String> {
    if text == "db" {
        return Ok(Tree::Db);
    }
    let Some(level) = text.strip_prefix("level:") else {
        return Err("bad --tree".to_owned());
    };
    let level: u8 = level.parse().map_err(|_| "bad --tree".to_owned())?;
    Ok(Tree::Level(level))
}

fn limit_report(input: &str, what: &'static str, max: u64) -> (i32, String) {
    let cols = Columns {
        math: Err(Error::Limit { what, max }),
        trust: TrustColumn::Unchecked,
    };
    (cols.exit_code(), cols.render(input))
}

enum ReadError {
    Limit,
    Message(String),
}

/// Reads at most `max` bytes of one regular file. A path that is not a
/// regular file is refused before it is opened. The file is then opened
/// once (non-blocking where the flag's value is confirmed, so a FIFO swapped
/// in after that check does not hang the open), its type and size are taken
/// from that handle, and the read itself stops one byte past `max`: a file
/// that grows or is replaced after the check is still cut off.
fn read_bounded(path: &str, max: usize) -> Result<Vec<u8>, ReadError> {
    use std::io::Read;

    let named = std::fs::metadata(path).map_err(|err| ReadError::Message(format!("cannot stat file: {err}")))?;
    if !named.is_file() {
        return Err(ReadError::Message("path is not a file".to_owned()));
    }
    let file = open_nonblocking(Path::new(path)).map_err(|err| ReadError::Message(format!("cannot stat file: {err}")))?;
    let meta = file.metadata().map_err(|err| ReadError::Message(format!("cannot stat file: {err}")))?;
    if !meta.is_file() {
        return Err(ReadError::Message("path is not a file".to_owned()));
    }
    if meta.len() > max as u64 {
        return Err(ReadError::Limit);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(max).min(max));
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes).map_err(|err| ReadError::Message(format!("cannot read file: {err}")))?;
    if bytes.len() > max {
        return Err(ReadError::Limit);
    }
    Ok(bytes)
}

/// `O_NONBLOCK`: opening a FIFO with no writer returns at once instead of
/// waiting. A regular file reads the same either way. The value differs
/// between systems and between Linux architectures (on SPARC Linux `0o4000`
/// is `O_EXCL`), so it is set only where it is confirmed: Linux on x86,
/// x86-64, ARM, AArch64, and RISC-V, which use the generic `0o4000`, and
/// macOS and the BSDs (`0x0004`). Elsewhere the flag is not set and the
/// open is the plain one, after the path check of [`read_bounded`]: a FIFO
/// put at the path between that check and the open can still hold it.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
const O_NONBLOCK: i32 = 0x0004;

#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path)
}

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}
