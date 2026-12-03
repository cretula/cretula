// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline check of one Member file, one proof text, one slice, or one
//! recompute container.
//!
//! Reads a single file and writes a report on standard output. Does not open
//! a database, invoke Git, or use the network. The trusted root and the
//! genesis anchor id are flags.
//!
//! Exit `0` when math and trust both pass, `2` when math or the framing
//! fails, `3` when math passes and trust does not, `4` for usage. Formal
//! pack verification is refused until the verified-pack API is wired.
//!
//! `recomputed` prints an exact level only when the container rebuilds the
//! caller's root under the caller's anchor and the engine finds no timed
//! confirmation and no missing first-seen evidence. Anything else exits `3`
//! without a level. `--as-of-ms` is accepted and has no effect on the report.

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
            eprintln!(
                "usage: cretula-verify recomputed --root <64 hex> --anchor <64 hex> --table <name> --id <id> <file>"
            );
            eprintln!("pack verification is not available yet; --as-of-ms is accepted and ignored");
            eprintln!("exit 0 accepted, 2 math, 3 trust or evidence, 4 usage");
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
    as_of_ms: Option<String>,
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
        as_of_ms: None,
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
            "as-of-ms" => &mut flags.as_of_ms,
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
    Ok((cols.exit_code(), cols.render("member")))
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
            return Ok((cols.exit_code(), cols.render("proof")));
        }
    };
    let cols = member::verify_proof_text(text, &expect, &trust);
    Ok((cols.exit_code(), cols.render("proof")))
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
    Ok((cols.exit_code(), cols.render("slice")))
}

fn pack_cmd(flags: &Flags) -> Result<(i32, String), String> {
    let _ = file_of(flags)?;
    let cols = Columns {
        math: Err(Error::invalid("formal pack verification is not wired")),
        trust: TrustColumn::Unchecked,
    };
    Ok((cols.exit_code(), cols.render("pack")))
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
    let as_of_ms: i64 = match flags.as_of_ms.as_deref() {
        None => 0,
        Some(text) => text.parse().map_err(|_| "bad --as-of-ms".to_owned())?,
    };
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
        as_of_ms,
    };
    match recomputed::recompute(&input) {
        Ok(verdict) => Ok(render_verdict(&verdict, table, id, &root, &anchor)),
        Err(err) => {
            let cols = Columns { math: Err(err), trust: TrustColumn::Unchecked };
            Ok((cols.exit_code(), cols.render("recomputed")))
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

fn read_bounded(path: &str, max: usize) -> Result<Vec<u8>, ReadError> {
    let meta = std::fs::metadata(path).map_err(|err| ReadError::Message(format!("cannot stat file: {err}")))?;
    if !meta.is_file() {
        return Err(ReadError::Message("path is not a file".to_owned()));
    }
    if meta.len() > max as u64 {
        return Err(ReadError::Limit);
    }
    let bytes = std::fs::read(Path::new(path)).map_err(|err| ReadError::Message(format!("cannot read file: {err}")))?;
    if bytes.len() > max {
        return Err(ReadError::Limit);
    }
    Ok(bytes)
}
