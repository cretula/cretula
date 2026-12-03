// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Text dump (`.vtx`), version `cretula-text 1`.
//!
//! A file is a header, then records in id byte order. Each field block is
//! `@ path`, an optional nonce line, a value, and `/ path`. The nonce line
//! `~` plus 32 lower-case hex digits belongs on the first block of each
//! top-level field, immediately after that block's `@` line. Map key order
//! in a value is the order already stored on that value. The layer above
//! this one must call [`reorder_fields`] before it stores a value. [`write`]
//! then exports that stored order and does not sort keys. [`parse`] accepts
//! only the canonical text; [`fmt`] rewrites a structurally valid file into
//! that text.
//!
//! List elements that are maps carry `_k`, checked with
//! [`record::is_element_key`]. The dump writes the key on the path as
//! `[k=…]` and does not emit a `_k` field. Scalar elements and nested lists
//! use `[+]`. A nested list opens with `= []`; its elements follow on
//! `…[+]…` and belong to that opening. Scalars and keyed maps may share one
//! list. Placeholder keys `new-<u64>` are rejected here; proposal files
//! accept them.

use std::cmp::Ordering;
use std::fmt::Write as _;

use crate::base64;
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::record;

/// Longest record id, in bytes.
pub const MAX_ID_BYTES: usize = 512;
/// Longest string value, in bytes.
pub const MAX_STRING_BYTES: usize = 4 * 1024 * 1024;
/// Deepest nesting accepted in one value. Matches [`ce::MAX_DEPTH`].
pub const MAX_DEPTH: usize = ce::MAX_DEPTH;
/// Largest dump accepted by the parser, in bytes.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// One `.vtx` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dump {
    /// Table name from the header.
    pub table: String,
    /// Scope name from the header.
    pub scope: String,
    /// Records in the order they were parsed. [`write`] emits them by id.
    pub records: Vec<Record>,
}

/// A live record or a masked record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// A record with field values.
    Live {
        /// Record id.
        id: String,
        /// Top-level fields in stored order, each with its nonce.
        fields: Vec<record::Field>,
    },
    /// A masked record: value commitments and no values.
    Masked {
        /// Record id.
        id: String,
        /// 64 lowercase hex digits. The file writes them as `v1:` plus this.
        record_hash: String,
        /// Top-level field names and value commitments, in stored order.
        leaves: Vec<Leaf>,
    },
}

/// One masked leaf: a top-level field name and its value commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// Top-level field name.
    pub name: String,
    /// 64 lowercase hex digits, the value commitment.
    pub hash: String,
}

impl Record {
    /// Record id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Live { id, .. } | Self::Masked { id, .. } => id,
        }
    }

    /// Live fields as a [`record::Record`]. `table` is the dump table.
    /// A masked record has no field values, so this returns [`None`].
    #[must_use]
    pub fn to_record(&self, table: &str) -> Option<record::Record> {
        match self {
            Self::Live { id, fields } => Some(record::Record {
                table: table.to_owned(),
                id: id.clone(),
                fields: fields.clone(),
            }),
            Self::Masked { .. } => None,
        }
    }
}

/// A dump or proposal text was rejected. `line` is 1-based.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// 1-based line, or 1 when the failure is not on a line.
    pub line: u32,
    /// What was wrong.
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for Error {}

fn err(line: u32, message: impl Into<String>) -> Error {
    Error {
        line,
        message: message.into(),
    }
}

/// One step of a field path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    /// Map key.
    Key(String),
    /// Next scalar element of a list (`[+]`).
    Item,
    /// Map element of a list (`[k=…]`).
    Elem(String),
}

/// Parses canonical dump text.
///
/// # Errors
///
/// Returns a line number when the text is not canonical or not valid.
#[must_use = "parse errors must be checked"]
pub fn parse(input: &str) -> Result<Dump, Error> {
    let dump = parse_dump(input, false)?;
    let written = write(&dump)?;
    if written != input {
        return Err(err(first_diff_line(&written, input), "input is not canonical"));
    }
    Ok(dump)
}

/// Parses dump text that may use CRLF, extra blank lines, trailing spaces,
/// or a non-canonical record and field order.
///
/// Structural errors (a missing element start, a duplicate element key, an
/// unknown escape, a tab, a conflict marker) still fail.
///
/// # Errors
///
/// Returns a line number when the text is not a dump.
pub fn parse_loose(input: &str) -> Result<Dump, Error> {
    parse_dump(input, true)
}

/// Parses bytes, rejecting input that is not UTF-8.
///
/// # Errors
///
/// Returns a line number when the bytes are not a canonical dump.
pub fn parse_bytes(input: &[u8]) -> Result<Dump, Error> {
    let text = std::str::from_utf8(input).map_err(|_| err(1, "input is not utf-8"))?;
    parse(text)
}

/// Loose form of [`parse_bytes`].
///
/// # Errors
///
/// Returns a line number when the bytes are not a dump.
pub fn parse_loose_bytes(input: &[u8]) -> Result<Dump, Error> {
    let text = std::str::from_utf8(input).map_err(|_| err(1, "input is not utf-8"))?;
    parse_loose(text)
}

/// Writes a dump in canonical form.
///
/// Records are ordered by id bytes. Fields keep the order stored in each
/// map. Two calls on the same dump return the same bytes.
///
/// # Errors
///
/// Returns an error when a value cannot be represented: a duplicate id, a
/// map element without `_k`, a value the record layer rejects, or a value
/// nested deeper than [`MAX_DEPTH`].
pub fn write(dump: &Dump) -> Result<String, Error> {
    if !is_name(&dump.table) || !is_name(&dump.scope) {
        return Err(err(1, "table or scope is not a name"));
    }
    let mut order: Vec<usize> = (0..dump.records.len()).collect();
    order.sort_by(|&i, &j| dump.records[i].id().cmp(dump.records[j].id()).then(i.cmp(&j)));
    for pair in order.windows(2) {
        if dump.records[pair[0]].id() == dump.records[pair[1]].id() {
            return Err(err(1, "duplicate record id"));
        }
    }
    let mut out = String::new();
    push_line(
        &mut out,
        &format!("cretula-text 1 table={} scope={}", dump.table, dump.scope),
    );
    for index in order {
        out.push('\n');
        match &dump.records[index] {
            Record::Live { id, fields } => {
                validate_record_id(id, 1)?;
                push_line(&mut out, &format!("record {id}"));
                write_live_fields(&mut out, fields)?;
                admit(&dump.table, id, fields, 1)?;
                push_line(&mut out, "end");
            }
            Record::Masked {
                id,
                record_hash,
                leaves,
            } => {
                validate_record_id(id, 1)?;
                if !is_hex64(record_hash) {
                    return Err(err(1, "record hash must be 64 hex digits"));
                }
                let mut names = Vec::with_capacity(leaves.len());
                for leaf in leaves {
                    if !is_hex64(&leaf.hash) {
                        return Err(err(1, "leaf hash must be 64 hex digits"));
                    }
                    check_leaf_name(&leaf.name, 1)?;
                    if names.iter().any(|name: &String| name == &leaf.name) {
                        return Err(err(1, "duplicate leaf name"));
                    }
                    names.push(leaf.name.clone());
                }
                check_masked_hash(&dump.table, id, leaves, record_hash, 1)?;
                push_line(&mut out, &format!("masked {id} v1:{record_hash}"));
                for leaf in leaves {
                    push_line(
                        &mut out,
                        &format!("leaf {} {}", render_top_key(&leaf.name), leaf.hash),
                    );
                }
                push_line(&mut out, "end");
            }
        }
    }
    Ok(out)
}

/// Rewrites structurally valid dump text into canonical form.
///
/// # Errors
///
/// Returns a line number when the text is not a dump.
pub fn fmt(input: &str) -> Result<String, Error> {
    let dump = parse_loose(input)?;
    write(&dump)
}

/// Declared key order for the map at one path.
///
/// `path` walks map keys from the record root. An empty path is the root.
/// A list of maps uses the list field's path for every element's keys.
#[derive(Clone, Copy, Debug)]
pub struct FieldOrder<'a> {
    /// Keys from the root. Empty is the root map.
    pub path: &'a [&'a str],
    /// Names that come first, in this order. Absent names are skipped.
    pub keys: &'a [&'a str],
}

/// Reorders maps to the section 3.2 rule.
///
/// Each [`FieldOrder`] is the declared template for one map path. At that
/// map, listed names come first in that order, skipping names that are
/// absent, and every other key follows in UTF-8 byte order. A map with no
/// matching entry, including a nested map the caller did not mention, is
/// ordered entirely by key bytes. Lists keep element order.
///
/// The caller must run this before storing a value. [`write`] exports the
/// stored order and does not sort keys.
pub fn reorder_fields(value: &mut Value, orders: &[FieldOrder<'_>]) {
    reorder_at(value, &[], orders);
}

fn reorder_at(value: &mut Value, path: &[String], orders: &[FieldOrder<'_>]) {
    match value {
        Value::Map(pairs) => {
            let declared = orders
                .iter()
                .find(|order| same_path(order.path, path))
                .map(|order| order.keys);
            for (key, child) in pairs.iter_mut() {
                let mut child_path = Vec::with_capacity(path.len() + 1);
                child_path.extend_from_slice(path);
                child_path.push(key.clone());
                reorder_at(child, &child_path, orders);
            }
            pairs.sort_by(|left, right| match declared {
                Some(order) => cmp_declared(&left.0, &right.0, order),
                None => left.0.cmp(&right.0),
            });
        }
        Value::List(items) => {
            for item in items {
                reorder_at(item, path, orders);
            }
        }
        _ => {}
    }
}

fn same_path(declared: &[&str], path: &[String]) -> bool {
    declared.len() == path.len() && declared.iter().zip(path.iter()).all(|(want, have)| *want == have)
}

fn cmp_declared(left: &str, right: &str, declared: &[&str]) -> Ordering {
    let left_at = declared.iter().position(|name| *name == left);
    let right_at = declared.iter().position(|name| *name == right);
    match (left_at, right_at) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.cmp(right),
    }
}

pub(crate) fn prepare(input: &str, loose: bool) -> Result<Vec<(u32, String)>, Error> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(err(1, "file exceeds size limit"));
    }
    if input.starts_with('\u{feff}') {
        return Err(err(
            1,
            "byte order mark is not allowed; check git autocrlf",
        ));
    }
    let mut lines = Vec::new();
    for (idx, raw) in input.split('\n').enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let mut text = raw;
        if let Some(stripped) = text.strip_suffix('\r') {
            if !loose {
                return Err(err(
                    line_no,
                    "carriage return is not allowed; check git autocrlf",
                ));
            }
            text = stripped;
        }
        if text.chars().any(|ch| ch == '\r') {
            return Err(err(
                line_no,
                "carriage return is not allowed; check git autocrlf",
            ));
        }
        if text.chars().any(|ch| ch == '\t') {
            return Err(err(
                line_no,
                "tab indentation is not allowed; check git autocrlf",
            ));
        }
        if text
            .chars()
            .any(|ch| ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}')
        {
            return Err(err(line_no, "control character is not allowed"));
        }
        if loose {
            text = text.trim_end_matches(' ');
        } else if text.ends_with(' ') {
            return Err(err(line_no, "trailing whitespace"));
        }
        if is_conflict(text) {
            return Err(err(line_no, "conflict marker"));
        }
        lines.push((line_no, text.to_string()));
    }
    if input.ends_with('\n') {
        lines.pop();
    }
    Ok(lines)
}

fn is_conflict(line: &str) -> bool {
    line.starts_with("<<<<<<<") || line.starts_with(">>>>>>>") || line.starts_with("=======")
}

fn parse_dump(input: &str, loose: bool) -> Result<Dump, Error> {
    let lines = prepare(input, loose)?;
    if lines.is_empty() {
        return Err(err(1, "missing header"));
    }
    let (table, scope) = parse_header(&lines[0].1, lines[0].0)?;
    let mut index = 1;
    let mut records = Vec::new();
    while index < lines.len() {
        if lines[index].1.is_empty() {
            if loose {
                index += 1;
                continue;
            }
            let next_blank = index + 1 >= lines.len() || lines[index + 1].1.is_empty();
            if next_blank {
                let line_no = if index + 1 < lines.len() {
                    lines[index + 1].0
                } else {
                    lines[index].0
                };
                return Err(err(line_no, "extra blank line"));
            }
            index += 1;
            if index >= lines.len() {
                break;
            }
        } else if !loose {
            return Err(err(lines[index].0, "missing blank line"));
        }
        let (record, next, at) = parse_block(&lines, index, &table, loose)?;
        if records.iter().any(|have: &Record| have.id() == record.id()) {
            return Err(err(at, "duplicate record id"));
        }
        let out_of_order = !loose
            && records
                .last()
                .is_some_and(|prev| prev.id().as_bytes() >= record.id().as_bytes());
        if out_of_order {
            return Err(err(at, "record id out of order"));
        }
        records.push(record);
        index = next;
    }
    Ok(Dump {
        table,
        scope,
        records,
    })
}

fn parse_header(line: &str, line_no: u32) -> Result<(String, String), Error> {
    let Some(rest) = line.strip_prefix("cretula-text 1 table=") else {
        return Err(err(line_no, "header must be cretula-text 1"));
    };
    let Some((table, scope)) = rest.split_once(" scope=") else {
        return Err(err(line_no, "header is missing scope"));
    };
    if !is_name(table) || !is_name(scope) {
        return Err(err(line_no, "table or scope is not a name"));
    }
    Ok((table.to_owned(), scope.to_owned()))
}

fn parse_block(
    lines: &[(u32, String)],
    index: usize,
    table: &str,
    loose: bool,
) -> Result<(Record, usize, u32), Error> {
    let (line_no, text) = &lines[index];
    if let Some(rest) = text.strip_prefix("record ") {
        parse_live(lines, index, table, rest, *line_no, loose)
    } else if let Some(rest) = text.strip_prefix("masked ") {
        parse_masked(lines, index, table, rest, *line_no, loose)
    } else {
        Err(err(*line_no, "expected record or masked"))
    }
}

fn parse_live(
    lines: &[(u32, String)],
    index: usize,
    table: &str,
    id: &str,
    line_no: u32,
    loose: bool,
) -> Result<(Record, usize, u32), Error> {
    validate_record_id(id, line_no)?;
    let mut root = Node::Empty;
    let mut started: Vec<String> = Vec::new();
    let mut nonces: Vec<(String, record::Nonce)> = Vec::new();
    let mut cursor = index + 1;
    loop {
        cursor = skip_loose_blanks(lines, cursor, loose)?;
        if cursor >= lines.len() {
            return Err(err(line_no, "record is missing end"));
        }
        let (at, text) = &lines[cursor];
        if text == "end" {
            let fields = finish_fields(root, nonces, *at)?;
            admit(table, id, &fields, *at)?;
            return Ok((
                Record::Live {
                    id: id.to_owned(),
                    fields,
                },
                cursor + 1,
                line_no,
            ));
        }
        if text.starts_with("~ ") {
            return Err(err(*at, "nonce is not on the first block"));
        }
        let Some(path_text) = text.strip_prefix("@ ") else {
            return Err(err(*at, "expected field or end"));
        };
        if path_text.is_empty() {
            return Err(err(*at, "field path is empty"));
        }
        let segs = parse_path(path_text, false, *at)?;
        let top = match segs.first() {
            Some(Seg::Key(name)) => name.clone(),
            _ => return Err(err(*at, "field path must start with a name")),
        };
        let first = !started.iter().any(|name| name == &top);
        cursor += 1;
        cursor = skip_loose_blanks(lines, cursor, loose)?;
        if cursor >= lines.len() {
            return Err(err(*at, "missing nonce"));
        }
        if lines[cursor].1.starts_with("~ ") {
            let nonce_line = lines[cursor].0;
            if !first {
                return Err(err(nonce_line, "a field has two nonce lines"));
            }
            let body = lines[cursor].1.strip_prefix("~ ").unwrap_or("");
            let nonce = parse_nonce(body, nonce_line)?;
            nonces.push((top.clone(), nonce));
            started.push(top);
            cursor += 1;
            cursor = skip_loose_blanks(lines, cursor, loose)?;
            if cursor < lines.len() && lines[cursor].1.starts_with("~ ") {
                return Err(err(lines[cursor].0, "a field has two nonce lines"));
            }
        } else if first {
            let where_line = lines.get(cursor).map_or(*at, |line| line.0);
            return Err(err(where_line, "missing nonce"));
        }
        let (value, next) = take_value(lines, cursor)?;
        cursor = skip_loose_blanks(lines, next, loose)?;
        if cursor >= lines.len() {
            return Err(err(*at, "field is missing its end line"));
        }
        let (end_at, end_text) = &lines[cursor];
        if end_text.starts_with("~ ") {
            return Err(err(*end_at, "nonce is not on the first block"));
        }
        let Some(end_path) = end_text.strip_prefix("/ ") else {
            return Err(err(*end_at, "expected field end"));
        };
        if end_path != path_text {
            return Err(err(*end_at, "field end path does not match"));
        }
        insert_field(&mut root, &segs, value, *at)?;
        cursor += 1;
    }
}

fn parse_masked(
    lines: &[(u32, String)],
    index: usize,
    table: &str,
    rest: &str,
    line_no: u32,
    loose: bool,
) -> Result<(Record, usize, u32), Error> {
    let Some((id, token)) = rest.split_once(' ') else {
        return Err(err(line_no, "masked record is missing a hash"));
    };
    validate_record_id(id, line_no)?;
    let Some(hex) = token.strip_prefix("v1:") else {
        return Err(err(line_no, "record hash must start with v1:"));
    };
    if !is_hex64(hex) {
        return Err(err(line_no, "record hash must be 64 hex digits"));
    }
    let record_hash = hex.to_ascii_lowercase();
    let mut leaves = Vec::new();
    let mut cursor = index + 1;
    loop {
        cursor = skip_loose_blanks(lines, cursor, loose)?;
        if cursor >= lines.len() {
            return Err(err(line_no, "masked record is missing end"));
        }
        let (at, text) = &lines[cursor];
        if text == "end" {
            check_masked_hash(table, id, &leaves, &record_hash, line_no)?;
            return Ok((
                Record::Masked {
                    id: id.to_owned(),
                    record_hash,
                    leaves,
                },
                cursor + 1,
                line_no,
            ));
        }
        let Some(body) = text.strip_prefix("leaf ") else {
            return Err(err(*at, "expected leaf or end"));
        };
        let Some((path_text, hash)) = body.rsplit_once(' ') else {
            return Err(err(*at, "leaf is missing a hash"));
        };
        if !is_hex64(hash) {
            return Err(err(*at, "leaf hash must be 64 hex digits"));
        }
        let name = leaf_name(path_text, *at)?;
        if leaves.iter().any(|leaf| leaf.name == name) {
            return Err(err(*at, "duplicate leaf name"));
        }
        leaves.push(Leaf {
            name,
            hash: hash.to_ascii_lowercase(),
        });
        cursor += 1;
    }
}

fn skip_loose_blanks(
    lines: &[(u32, String)],
    mut index: usize,
    loose: bool,
) -> Result<usize, Error> {
    if loose {
        while index < lines.len() && lines[index].1.is_empty() {
            index += 1;
        }
        return Ok(index);
    }
    if index < lines.len() && lines[index].1.is_empty() {
        return Err(err(lines[index].0, "unexpected blank line"));
    }
    Ok(index)
}

pub(crate) fn take_value(lines: &[(u32, String)], index: usize) -> Result<(Value, usize), Error> {
    if index >= lines.len() {
        return Err(err(1, "expected value"));
    }
    let (line_no, text) = &lines[index];
    if text == "=|" {
        read_multiline(lines, index + 1, *line_no)
    } else if let Some(body) = text.strip_prefix("= ") {
        let value = parse_scalar(body, *line_no)?;
        Ok((value, index + 1))
    } else {
        Err(err(*line_no, "expected value"))
    }
}

fn read_multiline(
    lines: &[(u32, String)],
    mut index: usize,
    open_line: u32,
) -> Result<(Value, usize), Error> {
    let mut parts = Vec::new();
    while index < lines.len() {
        let (line_no, text) = &lines[index];
        if text == "|" {
            parts.push(String::new());
            index += 1;
            continue;
        }
        if let Some(body) = text.strip_prefix("| ") {
            parts.push(unescape_eline(body, *line_no)?);
            index += 1;
            continue;
        }
        if text.starts_with('|') {
            return Err(err(*line_no, "malformed multiline line"));
        }
        break;
    }
    if index >= lines.len() && parts.is_empty() {
        return Err(err(open_line, "multiline value is not closed"));
    }
    let text = parts.join("\n");
    if text.len() > MAX_STRING_BYTES {
        return Err(err(open_line, "string is longer than 4 MiB"));
    }
    Ok((Value::Str(text), index))
}

pub(crate) fn parse_scalar(text: &str, line_no: u32) -> Result<Value, Error> {
    if text == "null" {
        return Ok(Value::Null);
    }
    if text == "true" {
        return Ok(Value::Bool(true));
    }
    if text == "false" {
        return Ok(Value::Bool(false));
    }
    if text == "[]" {
        return Ok(Value::List(Vec::new()));
    }
    if text == "{}" {
        return Ok(Value::Map(Vec::new()));
    }
    if let Some(body) = text.strip_prefix('#') {
        if !is_json_number(body) {
            return Err(err(line_no, "num is not a json number"));
        }
        return Ok(Value::Num(body.to_owned()));
    }
    if let Some(body) = text.strip_prefix('&') {
        validate_ref(body, line_no)?;
        return Ok(Value::Ref(body.to_owned()));
    }
    if let Some(body) = text.strip_prefix("b64:") {
        let bytes = base64::decode(body.as_bytes()).map_err(|_| err(line_no, "invalid base64"))?;
        return Ok(Value::Bytes(bytes));
    }
    if text.starts_with('"') {
        let owned = parse_quoted(text, line_no)?;
        if owned.len() > MAX_STRING_BYTES {
            return Err(err(line_no, "string is longer than 4 MiB"));
        }
        return Ok(Value::Str(owned));
    }
    if is_canonical_int_shape(text) {
        let number = text
            .parse::<i64>()
            .map_err(|_| err(line_no, "integer is outside i64"))?;
        return Ok(Value::Int(number));
    }
    Err(err(line_no, "invalid value"))
}

pub(crate) fn parse_quoted(text: &str, line_no: u32) -> Result<String, Error> {
    if !text.starts_with('"') {
        return Err(err(line_no, "expected a quoted string"));
    }
    let (owned, next) = scan_quoted(text, 0, line_no)?;
    if next != text.len() {
        return Err(err(line_no, "trailing junk after string"));
    }
    Ok(owned)
}

fn scan_quoted(text: &str, start: usize, line_no: u32) -> Result<(String, usize), Error> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return Err(err(line_no, "expected a quoted string"));
    }
    let mut index = start + 1;
    let mut out = String::new();
    while index < bytes.len() {
        let Some(rest) = text.get(index..) else {
            return Err(err(line_no, "unterminated string"));
        };
        let Some(ch) = rest.chars().next() else {
            return Err(err(line_no, "unterminated string"));
        };
        index += ch.len_utf8();
        match ch {
            '"' => return Ok((out, index)),
            '\\' => {
                let Some(rest) = text.get(index..) else {
                    return Err(err(line_no, "unknown escape"));
                };
                let Some(esc) = rest.chars().next() else {
                    return Err(err(line_no, "unknown escape"));
                };
                index += esc.len_utf8();
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'u' => {
                        let (decoded, next) = scan_u_escape(text, index, line_no)?;
                        index = next;
                        out.push(decoded);
                    }
                    _ => return Err(err(line_no, "unknown escape")),
                }
            }
            other => out.push(other),
        }
    }
    Err(err(line_no, "unterminated string"))
}

fn scan_u_escape(text: &str, index: usize, line_no: u32) -> Result<(char, usize), Error> {
    let bytes = text.as_bytes();
    if bytes.get(index) != Some(&b'{') || index.saturating_add(6) > bytes.len() {
        return Err(err(line_no, "unknown escape"));
    }
    let hex = &bytes[index + 1..index + 5];
    if !hex.iter().all(|byte| byte.is_ascii_hexdigit()) || bytes[index + 5] != b'}' {
        return Err(err(line_no, "unknown escape"));
    }
    let Ok(hex_text) = std::str::from_utf8(hex) else {
        return Err(err(line_no, "unknown escape"));
    };
    let Ok(code) = u32::from_str_radix(hex_text, 16) else {
        return Err(err(line_no, "unknown escape"));
    };
    let Some(ch) = char::from_u32(code) else {
        return Err(err(line_no, "escape is not a unicode scalar"));
    };
    Ok((ch, index + 6))
}

fn unescape_eline(text: &str, line_no: u32) -> Result<String, Error> {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('r') => out.push('\r'),
            Some('u') => {
                let rest: String = chars.clone().collect();
                let (decoded, used) = scan_u_escape(&rest, 0, line_no)?;
                let mut left = used;
                while left > 0 {
                    let Some(skipped) = chars.next() else {
                        return Err(err(line_no, "unknown escape"));
                    };
                    left = left.checked_sub(skipped.len_utf8()).ok_or_else(|| {
                        err(line_no, "unknown escape")
                    })?;
                }
                out.push(decoded);
            }
            _ => return Err(err(line_no, "unknown escape")),
        }
    }
    Ok(out)
}

pub(crate) fn parse_path(text: &str, allow_new: bool, line_no: u32) -> Result<Vec<Seg>, Error> {
    if text.is_empty() {
        return Err(err(line_no, "field path is empty"));
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut segs = Vec::new();
    if bytes.first() == Some(&b'.') {
        index = take_dot_seg(text, index, &mut segs, line_no)?;
    } else if bytes.first() == Some(&b'[') {
        index = take_bracket(text, index, &mut segs, allow_new, line_no)?;
    } else {
        let (name, next) = take_name(text, index, line_no)?;
        segs.push(Seg::Key(name));
        index = next;
    }
    while index < bytes.len() {
        if path_depth(&segs) > MAX_DEPTH {
            return Err(err(line_no, "value is nested deeper than 64"));
        }
        if bytes[index] == b'.' {
            index = take_dot_seg(text, index, &mut segs, line_no)?;
        } else if bytes[index] == b'[' {
            index = take_bracket(text, index, &mut segs, allow_new, line_no)?;
        } else {
            return Err(err(line_no, "invalid field path"));
        }
    }
    if path_depth(&segs) > MAX_DEPTH {
        return Err(err(line_no, "value is nested deeper than 64"));
    }
    Ok(segs)
}

/// Containers a path passes through: each segment sits inside one list or
/// map (the first one inside the record's own map). An element segment's own
/// map is counted by the key segment after it, or by the `{}` value it gets.
fn path_depth(segs: &[Seg]) -> usize {
    segs.len()
}

fn take_name(text: &str, start: usize, line_no: u32) -> Result<(String, usize), Error> {
    let bytes = text.as_bytes();
    let mut index = start;
    while index < bytes.len() && is_name_byte(bytes[index]) {
        index += 1;
    }
    if index == start {
        return Err(err(line_no, "invalid field path"));
    }
    let Some(name) = text.get(start..index) else {
        return Err(err(line_no, "invalid field path"));
    };
    Ok((name.to_owned(), index))
}

fn take_dot_seg(
    text: &str,
    start: usize,
    segs: &mut Vec<Seg>,
    line_no: u32,
) -> Result<usize, Error> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'.') || start + 1 >= bytes.len() {
        return Err(err(line_no, "invalid field path"));
    }
    if bytes[start + 1] == b'"' {
        let (key, next) = scan_quoted(text, start + 1, line_no)?;
        segs.push(Seg::Key(key));
        Ok(next)
    } else {
        let (name, next) = take_name(text, start + 1, line_no)?;
        segs.push(Seg::Key(name));
        Ok(next)
    }
}

fn take_bracket(
    text: &str,
    start: usize,
    segs: &mut Vec<Seg>,
    allow_new: bool,
    line_no: u32,
) -> Result<usize, Error> {
    let bytes = text.as_bytes();
    let end = start.saturating_add(3);
    if bytes.get(start..end) == Some(b"[+]") {
        segs.push(Seg::Item);
        return Ok(end);
    }
    let Some(rest) = text.get(start..).and_then(|slice| slice.strip_prefix("[k=")) else {
        return Err(err(line_no, "invalid field path"));
    };
    let Some(end) = rest.find(']') else {
        return Err(err(line_no, "invalid field path"));
    };
    let key = &rest[..end];
    if !is_element_key(key, allow_new) {
        return Err(err(line_no, "invalid element key"));
    }
    segs.push(Seg::Elem(key.to_owned()));
    Ok(start + 3 + end + 1)
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

pub(crate) fn is_name(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_name_byte)
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && is_lower_hex(text)
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

fn parse_nonce(text: &str, line_no: u32) -> Result<record::Nonce, Error> {
    if text.len() != 32 || !is_lower_hex(text) {
        return Err(err(line_no, "nonce must be 32 lowercase hex digits"));
    }
    let bytes = text.as_bytes();
    let mut nonce = [0u8; record::NONCE_LEN];
    for index in 0..record::NONCE_LEN {
        nonce[index] = (hex_val(bytes[index * 2]) << 4) | hex_val(bytes[index * 2 + 1]);
    }
    Ok(nonce)
}

fn parse_hash(text: &str) -> Hash {
    let bytes = text.as_bytes();
    let mut hash = [0u8; 32];
    for index in 0..32 {
        hash[index] = (hex_val(bytes[index * 2]) << 4) | hex_val(bytes[index * 2 + 1]);
    }
    Hash(hash)
}

fn hex_nonce(nonce: &record::Nonce) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in nonce {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn leaf_name(text: &str, line_no: u32) -> Result<String, Error> {
    let segs = parse_path(text, false, line_no)?;
    match segs.as_slice() {
        [Seg::Key(name)] => Ok(name.clone()),
        _ => Err(err(line_no, "leaf name must be a top-level field")),
    }
}

fn check_leaf_name(name: &str, line_no: u32) -> Result<(), Error> {
    let rendered = render_top_key(name);
    let segs = parse_path(&rendered, false, line_no)?;
    match segs.as_slice() {
        [Seg::Key(got)] if got == name => Ok(()),
        _ => Err(err(line_no, "leaf name must be a top-level field")),
    }
}

fn admit(table: &str, id: &str, fields: &[record::Field], line_no: u32) -> Result<(), Error> {
    let rec = record::Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields.to_vec(),
    };
    // Check record validity without computing the hash; the storage layer
    // encodes and hashes it once on write.
    let checked = if record::speed_off('E') { rec.hash().map(|_| ()) } else { rec.check() };
    checked.map_err(|error| err(line_no, error.to_string()))
}

fn check_masked_hash(
    table: &str,
    id: &str,
    leaves: &[Leaf],
    expect: &str,
    line_no: u32,
) -> Result<(), Error> {
    let masked = record::Masked {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: leaves
            .iter()
            .map(|leaf| (leaf.name.clone(), parse_hash(&leaf.hash)))
            .collect(),
    };
    let bytes = masked
        .encode()
        .map_err(|error| err(line_no, error.to_string()))?;
    let got = record::hash_masked(&bytes).map_err(|error| err(line_no, error.to_string()))?;
    if got.to_hex() != expect {
        return Err(err(line_no, "record hash does not match"));
    }
    Ok(())
}

fn is_canonical_int_shape(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    if text == "-0" {
        return false;
    }
    !(digits.len() > 1 && digits.starts_with('0'))
}

pub(crate) fn is_element_key(text: &str, allow_new: bool) -> bool {
    record::is_element_key(text) || (allow_new && is_new_key(text))
}

fn is_new_key(text: &str) -> bool {
    let Some(serial) = text.strip_prefix("new-") else {
        return false;
    };
    is_u64_decimal(serial)
}

/// Decimal form of a `u64`: 1 to 20 digits, no leading zero, at most
/// `u64::MAX`. Zero itself is the single digit `0`.
fn is_u64_decimal(text: &str) -> bool {
    const MAX_DEC: &[u8] = b"18446744073709551615";
    let bytes = text.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_DEC.len()
        || !bytes.iter().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return false;
    }
    bytes.len() < MAX_DEC.len() || bytes <= MAX_DEC
}

fn is_json_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    if bytes.first() == Some(&b'-') {
        index = 1;
    }
    if index >= bytes.len() {
        return false;
    }
    if bytes[index] == b'0' {
        index += 1;
    } else if bytes[index].is_ascii_digit() {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    } else {
        return false;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            index += 1;
        }
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    index == bytes.len()
}

fn validate_record_id(id: &str, line_no: u32) -> Result<(), Error> {
    if id.is_empty() {
        return Err(err(line_no, "record id is empty"));
    }
    if id.len() > MAX_ID_BYTES {
        return Err(err(line_no, "record id is longer than 512 bytes"));
    }
    if id.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(err(line_no, "record id contains whitespace"));
    }
    Ok(())
}

fn validate_ref(id: &str, line_no: u32) -> Result<(), Error> {
    if id.len() > MAX_ID_BYTES {
        return Err(err(line_no, "ref is longer than 512 bytes"));
    }
    if id.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(err(line_no, "ref contains whitespace"));
    }
    Ok(())
}

enum Node {
    Empty,
    Leaf(Value),
    Map(Vec<(String, Node)>),
    List(Vec<Slot>),
}

enum Slot {
    Scalar(Value),
    Elem(String, Node),
    List(Node),
}

/// Collects proposal or dump fields into one map value.
pub(crate) struct FieldBuilder {
    root: Node,
}

impl FieldBuilder {
    pub(crate) fn new() -> Self {
        Self { root: Node::Empty }
    }

    pub(crate) fn push(&mut self, segs: &[Seg], value: Value, line_no: u32) -> Result<(), Error> {
        if !matches!(segs.first(), Some(Seg::Key(_))) {
            return Err(err(line_no, "field path must start with a name"));
        }
        insert_field(&mut self.root, segs, value, line_no)
    }

    pub(crate) fn finish(self, line_no: u32) -> Result<Value, Error> {
        finish(self.root, line_no)
    }
}

fn insert_field(
    root: &mut Node,
    segs: &[Seg],
    value: Value,
    line_no: u32,
) -> Result<(), Error> {
    if segs.is_empty() {
        return Err(err(line_no, "field path is empty"));
    }
    let mut depth = path_depth(segs);
    if matches!(value, Value::Map(_) | Value::List(_)) {
        depth += 1;
    }
    if depth > MAX_DEPTH {
        return Err(err(line_no, "value is nested deeper than 64"));
    }
    insert_at(root, segs, value, line_no)
}

fn insert_at(node: &mut Node, segs: &[Seg], value: Value, line_no: u32) -> Result<(), Error> {
    let Some((first, rest)) = segs.split_first() else {
        return Err(err(line_no, "field path is empty"));
    };
    if rest.is_empty() {
        return assign_terminal(node, first, value, line_no);
    }
    match first {
        Seg::Key(key) => {
            let pairs = ensure_map(node, line_no)?;
            if let Some(pos) = pairs.iter().position(|(name, _)| name == key) {
                insert_at(&mut pairs[pos].1, rest, value, line_no)
            } else {
                let mut child = Node::Empty;
                insert_at(&mut child, rest, value, line_no)?;
                pairs.push((key.clone(), child));
                Ok(())
            }
        }
        Seg::Item => {
            let slots = ensure_list(node, line_no)?;
            match slots.last_mut() {
                Some(Slot::List(inner)) => insert_at(inner, rest, value, line_no),
                _ => Err(err(line_no, "nested list cannot be anchored")),
            }
        }
        Seg::Elem(key) => {
            let slots = ensure_list(node, line_no)?;
            let Some(Slot::Elem(_, body)) = slots
                .iter_mut()
                .find(|slot| matches!(slot, Slot::Elem(name, _) if name == key))
            else {
                return Err(err(line_no, "element field has no start"));
            };
            insert_at(body, rest, value, line_no)
        }
    }
}

fn assign_terminal(
    node: &mut Node,
    seg: &Seg,
    value: Value,
    line_no: u32,
) -> Result<(), Error> {
    match seg {
        Seg::Key(key) => {
            let pairs = ensure_map(node, line_no)?;
            if pairs.iter().any(|(name, _)| name == key) {
                return Err(err(line_no, "duplicate field"));
            }
            pairs.push((key.clone(), Node::Leaf(value)));
            Ok(())
        }
        Seg::Item => {
            if matches!(value, Value::Map(_)) {
                return Err(err(line_no, "map element is missing an element key"));
            }
            if matches!(value, Value::List(ref items) if !items.is_empty()) {
                return Err(err(line_no, "nested list cannot be anchored"));
            }
            let slots = ensure_list(node, line_no)?;
            if value == Value::List(Vec::new()) {
                slots.push(Slot::List(Node::List(Vec::new())));
            } else {
                slots.push(Slot::Scalar(value));
            }
            Ok(())
        }
        Seg::Elem(key) => {
            if value != Value::Map(Vec::new()) {
                return Err(err(line_no, "element start must be {}"));
            }
            let slots = ensure_list(node, line_no)?;
            if slots
                .iter()
                .any(|slot| matches!(slot, Slot::Elem(name, _) if name == key))
            {
                return Err(err(line_no, "duplicate element key"));
            }
            slots.push(Slot::Elem(key.clone(), Node::Map(Vec::new())));
            Ok(())
        }
    }
}

fn ensure_map(node: &mut Node, line_no: u32) -> Result<&mut Vec<(String, Node)>, Error> {
    if matches!(node, Node::Empty) {
        *node = Node::Map(Vec::new());
    }
    match node {
        Node::Map(pairs) => Ok(pairs),
        _ => Err(err(line_no, "path conflicts with an existing value")),
    }
}

fn ensure_list(node: &mut Node, line_no: u32) -> Result<&mut Vec<Slot>, Error> {
    if matches!(node, Node::Empty) {
        *node = Node::List(Vec::new());
    }
    match node {
        Node::List(slots) => Ok(slots),
        _ => Err(err(line_no, "path conflicts with an existing value")),
    }
}

fn finish(node: Node, line_no: u32) -> Result<Value, Error> {
    match node {
        Node::Empty => Ok(Value::Map(Vec::new())),
        Node::Leaf(value) => Ok(value),
        Node::Map(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            for (key, child) in pairs {
                out.push((key, finish(child, line_no)?));
            }
            Ok(Value::Map(out))
        }
        Node::List(slots) => Ok(Value::List(finish_slots(slots, line_no)?)),
    }
}

fn finish_slots(slots: Vec<Slot>, line_no: u32) -> Result<Vec<Value>, Error> {
    let mut items = Vec::with_capacity(slots.len());
    for slot in slots {
        match slot {
            Slot::Scalar(value) => items.push(value),
            Slot::List(inner) => {
                let Node::List(nested) = inner else {
                    return Err(err(line_no, "element body is not a list"));
                };
                items.push(Value::List(finish_slots(nested, line_no)?));
            }
            Slot::Elem(key, body) => {
                let Value::Map(mut pairs) = finish(body, line_no)? else {
                    return Err(err(line_no, "element body is not a map"));
                };
                if pairs.iter().any(|(name, _)| name == "_k") {
                    return Err(err(line_no, "element key is not a field"));
                }
                pairs.insert(0, ("_k".to_owned(), Value::Str(key)));
                items.push(Value::Map(pairs));
            }
        }
    }
    Ok(items)
}

fn finish_fields(
    root: Node,
    nonces: Vec<(String, record::Nonce)>,
    line_no: u32,
) -> Result<Vec<record::Field>, Error> {
    let Value::Map(pairs) = finish(root, line_no)? else {
        return Err(err(line_no, "record value must be a map"));
    };
    if pairs.len() != nonces.len() {
        return Err(err(line_no, "missing nonce"));
    }
    let mut fields = Vec::with_capacity(pairs.len());
    for ((name, value), (nonce_name, nonce)) in pairs.into_iter().zip(nonces) {
        if name != nonce_name {
            return Err(err(line_no, "missing nonce"));
        }
        fields.push(record::Field { name, nonce, value });
    }
    Ok(fields)
}

pub(crate) fn write_fields(out: &mut String, value: &Value, allow_new: bool) -> Result<(), Error> {
    match value {
        Value::Map(pairs) => write_map_fields(out, "", pairs, false, 1, allow_new, &mut None),
        _ => Err(err(1, "record value must be a map")),
    }
}

fn write_live_fields(out: &mut String, fields: &[record::Field]) -> Result<(), Error> {
    let pairs: Vec<(String, Value)> = fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect();
    if duplicate_names(&pairs) {
        return Err(err(1, "duplicate field"));
    }
    for field in fields {
        let mut nonce = Some(field.nonce);
        let path = render_top_key(&field.name);
        write_at(out, &path, &field.value, 1, false, &mut nonce)?;
        if nonce.is_some() {
            return Err(err(1, "missing nonce"));
        }
    }
    Ok(())
}

fn write_map_fields(
    out: &mut String,
    prefix: &str,
    pairs: &[(String, Value)],
    skip_k: bool,
    depth: usize,
    allow_new: bool,
    nonce: &mut Option<record::Nonce>,
) -> Result<(), Error> {
    if duplicate_names(pairs) {
        return Err(err(1, "duplicate field"));
    }
    for (key, child) in pairs {
        if skip_k && key == "_k" {
            continue;
        }
        let path = join_key(prefix, key);
        write_at(out, &path, child, depth, allow_new, nonce)?;
    }
    Ok(())
}

fn duplicate_names(pairs: &[(String, Value)]) -> bool {
    let mut names: Vec<&str> = pairs.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    names.windows(2).any(|pair| pair[0] == pair[1])
}

fn write_at(
    out: &mut String,
    path: &str,
    value: &Value,
    parent_depth: usize,
    allow_new: bool,
    nonce: &mut Option<record::Nonce>,
) -> Result<(), Error> {
    match value {
        Value::Map(pairs) if pairs.is_empty() => {
            if parent_depth + 1 > MAX_DEPTH {
                return Err(err(1, "value is nested deeper than 64"));
            }
            write_scalar_field_in(out, path, value, nonce)
        }
        Value::List(items) if items.is_empty() => {
            if parent_depth + 1 > MAX_DEPTH {
                return Err(err(1, "value is nested deeper than 64"));
            }
            write_scalar_field_in(out, path, value, nonce)
        }
        Value::Map(pairs) => {
            let depth = parent_depth + 1;
            if depth > MAX_DEPTH {
                return Err(err(1, "value is nested deeper than 64"));
            }
            write_map_fields(out, path, pairs, false, depth, allow_new, nonce)
        }
        Value::List(items) => {
            let depth = parent_depth + 1;
            if depth > MAX_DEPTH {
                return Err(err(1, "value is nested deeper than 64"));
            }
            write_list(out, path, items, depth, allow_new, nonce)
        }
        other => write_scalar_field_in(out, path, other, nonce),
    }
}

fn write_list(
    out: &mut String,
    path: &str,
    items: &[Value],
    depth: usize,
    allow_new: bool,
    nonce: &mut Option<record::Nonce>,
) -> Result<(), Error> {
    let mut seen_keys = Vec::new();
    for item in items {
        match item {
            Value::List(inner) => {
                let child_depth = depth + 1;
                if child_depth > MAX_DEPTH {
                    return Err(err(1, "value is nested deeper than 64"));
                }
                let child = format!("{path}[+]");
                write_scalar_field_in(out, &child, &Value::List(Vec::new()), nonce)?;
                let mut none = None;
                write_list(out, &child, inner, child_depth, allow_new, &mut none)?;
            }
            Value::Map(pairs) => {
                let key = element_key(pairs, allow_new)?;
                if seen_keys.iter().any(|have: &String| have == key) {
                    return Err(err(1, "duplicate element key"));
                }
                seen_keys.push(key.to_owned());
                let child = format!("{path}[k={key}]");
                write_scalar_field_in(out, &child, &Value::Map(Vec::new()), nonce)?;
                let child_depth = depth + 1;
                if child_depth > MAX_DEPTH {
                    return Err(err(1, "value is nested deeper than 64"));
                }
                let mut none = None;
                write_map_fields(out, &child, pairs, true, child_depth, allow_new, &mut none)?;
            }
            other => {
                let child = format!("{path}[+]");
                write_scalar_field_in(out, &child, other, nonce)?;
            }
        }
    }
    Ok(())
}

fn element_key(pairs: &[(String, Value)], allow_new: bool) -> Result<&str, Error> {
    let Some((_, value)) = pairs.iter().find(|(name, _)| name == "_k") else {
        return Err(err(1, "map element is missing an element key"));
    };
    let Value::Str(key) = value else {
        return Err(err(1, "element key must be a string"));
    };
    if !is_element_key(key, allow_new) {
        return Err(err(1, "invalid element key"));
    }
    Ok(key)
}

pub(crate) fn quote_text(text: &str) -> String {
    format!("\"{}\"", escape_quoted(text))
}

pub(crate) fn write_scalar_field(out: &mut String, path: &str, value: &Value) -> Result<(), Error> {
    write_scalar_field_in(out, path, value, &mut None)
}

fn write_scalar_field_in(
    out: &mut String,
    path: &str,
    value: &Value,
    nonce: &mut Option<record::Nonce>,
) -> Result<(), Error> {
    push_line(out, &format!("@ {path}"));
    if let Some(bytes) = nonce.take() {
        push_line(out, &format!("~ {}", hex_nonce(&bytes)));
    }
    match value {
        Value::Str(text) if text.contains('\n') => {
            if text.len() > MAX_STRING_BYTES {
                return Err(err(1, "string is longer than 4 MiB"));
            }
            push_line(out, "=|");
            for part in text.split('\n') {
                if part.is_empty() {
                    push_line(out, "|");
                } else {
                    push_line(out, &format!("| {}", escape_eline(part)));
                }
            }
        }
        other => {
            let rendered = render_scalar(other)?;
            push_line(out, &format!("= {rendered}"));
        }
    }
    push_line(out, &format!("/ {path}"));
    Ok(())
}

pub(crate) fn render_scalar(value: &Value) -> Result<String, Error> {
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(true) => Ok("true".to_owned()),
        Value::Bool(false) => Ok("false".to_owned()),
        Value::Int(number) => Ok(number.to_string()),
        Value::Num(text) => {
            if !is_json_number(text) {
                return Err(err(1, "num is not a json number"));
            }
            Ok(format!("#{text}"))
        }
        Value::Str(text) => {
            if text.contains('\n') {
                return Err(err(1, "multiline string has no path"));
            }
            if text.len() > MAX_STRING_BYTES {
                return Err(err(1, "string is longer than 4 MiB"));
            }
            Ok(format!("\"{}\"", escape_quoted(text)))
        }
        Value::Bytes(bytes) => Ok(format!("b64:{}", base64::encode(bytes))),
        Value::List(items) if items.is_empty() => Ok("[]".to_owned()),
        Value::Map(pairs) if pairs.is_empty() => Ok("{}".to_owned()),
        Value::Ref(id) => {
            validate_ref(id, 1)?;
            Ok(format!("&{id}"))
        }
        _ => Err(err(1, "value is not a scalar")),
    }
}

fn join_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        render_top_key(key)
    } else {
        format!("{prefix}{}", render_nested_key(key))
    }
}

fn render_top_key(key: &str) -> String {
    if is_name(key) {
        key.to_owned()
    } else {
        format!(".\"{}\"", escape_quoted(key))
    }
}

fn render_nested_key(key: &str) -> String {
    if is_name(key) {
        format!(".{key}")
    } else {
        format!(".\"{}\"", escape_quoted(key))
    }
}

pub(crate) fn render_path(segs: &[Seg]) -> String {
    let mut out = String::new();
    for (index, seg) in segs.iter().enumerate() {
        match seg {
            Seg::Key(key) => {
                if index == 0 {
                    out.push_str(&render_top_key(key));
                } else {
                    out.push_str(&render_nested_key(key));
                }
            }
            Seg::Item => out.push_str("[+]"),
            Seg::Elem(key) => {
                out.push_str("[k=");
                out.push_str(key);
                out.push(']');
            }
        }
    }
    out
}

fn escape_quoted(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() || other == '\u{2028}' || other == '\u{2029}' => {
                let _ = write!(out, "\\u{{{:04x}}}", other as u32);
            }
            other => out.push(other),
        }
    }
    out
}

fn escape_eline(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut end = chars.len();
    while end > 0 && chars[end - 1] == ' ' {
        end -= 1;
    }
    let mut out = String::new();
    for ch in &chars[..end] {
        match *ch {
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            other if other.is_control() || other == '\u{2028}' || other == '\u{2029}' => {
                let _ = write!(out, "\\u{{{:04x}}}", other as u32);
            }
            other => out.push(other),
        }
    }
    for _ in end..chars.len() {
        out.push_str("\\u{0020}");
    }
    out
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

fn first_diff_line(left: &str, right: &str) -> u32 {
    let mut line = 1u32;
    let left_bytes = left.as_bytes();
    let right_bytes = right.as_bytes();
    let shared = left_bytes.len().min(right_bytes.len());
    for index in 0..shared {
        if left_bytes[index] != right_bytes[index] {
            return line;
        }
        if left_bytes[index] == b'\n' {
            line = line.saturating_add(1);
        }
    }
    line
}
