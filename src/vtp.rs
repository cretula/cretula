// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Proposal file (`.vtp`), version `cretula-proposal 1`.
//!
//! The field lines are the same three-line form as [`.vtx`](crate::vtx).
//! A `patch` section may also delete a field with `- path`. A new list
//! element uses the placeholder key `[k=new-<serial>]`, where `<serial>` is
//! a `u64` in decimal with no leading zero. The placeholder is unique inside
//! the section, and the patch must open it with `@ …[k=new-<serial>]` / `= {}`
//! before any field of that element on the same prefix. A deletion cannot
//! use a placeholder.
//! Absence of a field is not a deletion.
//!
//! `instruction` is required. `grant` may be omitted when the session has
//! no grant. `base` is a git branch name from `[A-Za-z0-9._/-]`: it does
//! not start with `/` or `.`, and it contains neither `..` nor `//`, and
//! it does not end with `/` or `.lock`.

use crate::ce::Value;
use crate::systables;
use crate::vtx::{self, FieldBuilder};

/// One proposal file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Git base name from the header.
    pub base: String,
    /// Instruction name from the header.
    pub instruction: String,
    /// Grant name from the header. Empty when the header omits `grant`.
    pub grant: String,
    /// Sections in file order.
    pub sections: Vec<Section>,
}

/// One section, with the 1-based line of its action header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// Line of the `insert` / `patch` / `replace` / `delete` / `claim` line.
    pub line: u32,
    /// The action.
    pub action: Action,
}

/// A proposal action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Insert a record. `value` is the field map.
    Insert {
        /// Record id.
        id: String,
        /// Field map.
        value: Value,
    },
    /// Change some fields of an existing record.
    ///
    /// Operations keep the file order. An assignment's value is the scalar
    /// written on that one field, including `{}` and `[]`.
    Patch {
        /// Record id.
        id: String,
        /// Assignments and deletions in file order.
        ops: Vec<PatchOp>,
    },
    /// Replace a record. `why` is required. `value` is the field map.
    Replace {
        /// Record id.
        id: String,
        /// Why the record is replaced.
        why: String,
        /// Field map.
        value: Value,
    },
    /// Delete a record. `reason` is a reason code ([`systables::reason_code`]); the closed list is not checked here.
    Delete {
        /// Record id.
        id: String,
        /// Reason code.
        reason: String,
    },
    /// Suggest a claim. No signature is carried in the file.
    Claim {
        /// Claim kind.
        kind: String,
        /// Record id.
        id: String,
        /// Result name.
        result: String,
    },
}

/// One line-group inside a patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchOp {
    /// Set the field at `path` to `value`.
    Assign {
        /// Canonical path.
        path: String,
        /// Scalar value, or an empty list or map.
        value: Value,
    },
    /// Delete the field at `path`.
    Delete {
        /// Canonical path.
        path: String,
    },
}

/// A proposal was rejected. `section` is 1-based, or 0 for the file header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// 1-based section number, or 0 when the header is at fault.
    pub section: u32,
    /// 1-based line.
    pub line: u32,
    /// What was wrong.
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "section {} line {}: {}",
            self.section, self.line, self.message
        )
    }
}

impl std::error::Error for Error {}

fn failure(section: u32, line: u32, message: impl Into<String>) -> Error {
    Error {
        section,
        line,
        message: message.into(),
    }
}

fn lift(section: u32, error: vtx::Error) -> Error {
    failure(section, error.line, error.message)
}

/// Parses proposal text.
///
/// # Errors
///
/// Returns the section number and line number when the text is not a proposal.
pub fn parse(input: &str) -> Result<Proposal, Error> {
    if !input.ends_with('\n') {
        let line = u32::try_from(input.bytes().filter(|byte| *byte == b'\n').count())
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        return Err(failure(0, line, "missing trailing newline"));
    }
    let lines = vtx::prepare(input, false).map_err(|error| lift(0, error))?;
    if lines.is_empty() {
        return Err(failure(0, 1, "missing header"));
    }
    let (base, instruction, grant) = parse_header(&lines[0].1, lines[0].0)?;
    let mut index = 1;
    let mut sections = Vec::new();
    let mut section_no = 0u32;
    while index < lines.len() {
        if lines[index].1.is_empty() {
            let next_blank = index + 1 >= lines.len() || lines[index + 1].1.is_empty();
            if next_blank {
                let line_no = if index + 1 < lines.len() {
                    lines[index + 1].0
                } else {
                    lines[index].0
                };
                return Err(failure(section_no, line_no, "extra blank line"));
            }
            index += 1;
            if index >= lines.len() {
                break;
            }
        } else {
            return Err(failure(section_no, lines[index].0, "missing blank line"));
        }
        section_no += 1;
        let (section, next) = parse_section(&lines, index, section_no)?;
        sections.push(section);
        index = next;
    }
    Ok(Proposal {
        base,
        instruction,
        grant,
        sections,
    })
}

/// Parses bytes, rejecting input that is not UTF-8.
///
/// # Errors
///
/// Returns the section and line when the bytes are not a proposal.
pub fn parse_bytes(input: &[u8]) -> Result<Proposal, Error> {
    let text = std::str::from_utf8(input).map_err(|_| failure(0, 1, "input is not utf-8"))?;
    parse(text)
}

/// Writes a proposal in canonical form.
///
/// Sections stay in the order given. Patch operations stay in the order given.
///
/// # Errors
///
/// Returns an error when a record value cannot be written as fields.
pub fn write(proposal: &Proposal) -> Result<String, Error> {
    if !is_branch_base(&proposal.base) || !vtx::is_name(&proposal.instruction) {
        return Err(failure(0, 1, "header name is invalid"));
    }
    if !proposal.grant.is_empty() && !vtx::is_name(&proposal.grant) {
        return Err(failure(0, 1, "header name is invalid"));
    }
    let mut out = String::new();
    let header = if proposal.grant.is_empty() {
        format!(
            "cretula-proposal 1 base={} instruction={}",
            proposal.base, proposal.instruction
        )
    } else {
        format!(
            "cretula-proposal 1 base={} instruction={} grant={}",
            proposal.base, proposal.instruction, proposal.grant
        )
    };
    push_line(&mut out, &header);
    for (index, section) in proposal.sections.iter().enumerate() {
        let section_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        out.push('\n');
        write_section(&mut out, section, section_no)?;
    }
    Ok(out)
}

/// Records for each `insert` and `replace`, against the base version
/// `base` returns for an id:
///
/// - `insert` requires the base to have no such record; every field takes
///   a new nonce.
/// - `replace` requires the base record; a top-level field whose CE equals
///   the base field of the same name keeps the base nonce, and only the
///   others take new ones.
/// - `patch` requires the base record too. Applying a patch is not done
///   here; a patch section yields no record.
///
/// There is no fallback to "every nonce new" when the base is missing.
/// New nonces come from [`record::os_nonce`](crate::record::os_nonce), so
/// this fails where the operating system has no cryptographic random
/// source. Delete and claim sections are not records.
///
/// # Errors
///
/// Returns the section and line when a value is not a record, when the
/// base does not have (or, for `insert`, has) the record, or when a nonce
/// cannot be drawn.
pub fn emit(
    proposal: &Proposal,
    table: &str,
    base: &dyn Fn(&str) -> Option<crate::record::Record>,
) -> Result<Vec<crate::record::Record>, Error> {
    emit_with(proposal, table, base, &mut crate::record::os_nonce)
}

/// [`emit`] with the source of new nonces given.
///
/// # Errors
///
/// As [`emit`].
pub fn emit_with(
    proposal: &Proposal,
    table: &str,
    base: &dyn Fn(&str) -> Option<crate::record::Record>,
    fresh: &mut dyn FnMut() -> crate::error::Result<crate::record::Nonce>,
) -> Result<Vec<crate::record::Record>, Error> {
    if !vtx::is_name(table) {
        return Err(failure(0, 1, "table or scope is not a name"));
    }
    let mut out = Vec::new();
    for (index, section) in proposal.sections.iter().enumerate() {
        let section_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let (id, value, prev) = match &section.action {
            Action::Insert { id, value } => {
                if base(id).is_some() {
                    return Err(failure(section_no, section.line, "insert: the base already has this record"));
                }
                (id, value, None)
            }
            Action::Replace { id, value, .. } => {
                let Some(prev) = base(id) else {
                    return Err(failure(section_no, section.line, "replace needs the base version of the record"));
                };
                (id, value, Some(prev))
            }
            Action::Patch { id, .. } => {
                if base(id).is_none() {
                    return Err(failure(section_no, section.line, "patch needs the base version of the record"));
                }
                continue;
            }
            Action::Delete { .. } | Action::Claim { .. } => continue,
        };
        let Value::Map(pairs) = value else {
            return Err(failure(section_no, section.line, "record value must be a map"));
        };
        if prev.as_ref().is_some_and(|p| p.table != table || p.id != *id) {
            return Err(failure(section_no, section.line, "base version is another record"));
        }
        let record = crate::record::Record::from_values(table, id, pairs.clone(), prev.as_ref(), fresh)
            .map_err(|error| failure(section_no, section.line, error.to_string()))?;
        record
            .hash()
            .map_err(|error| failure(section_no, section.line, error.to_string()))?;
        out.push(record);
    }
    Ok(out)
}

/// Applies the operations of one `patch` section to the top-level fields of
/// its base record, in file order, and returns the new field list.
///
/// Fields not named stay as they are, in their order; a new top-level field
/// goes last. A path must reach an existing map or list: nothing is made on
/// the way except the element a `[k=new-<serial>]` start opens. `new_key` is
/// called once for each placeholder, with its serial, and returns the
/// persistent element key that takes its place. A deletion of a field or of
/// a whole `[k=…]` element that is not there is an error, and so is any
/// write to `_k`.
///
/// # Errors
///
/// Returns the 1-based operation number and what failed.
pub fn apply_patch(
    base: &[(String, Value)],
    ops: &[PatchOp],
    new_key: &mut dyn FnMut(u64) -> Result<String, String>,
) -> Result<Vec<(String, Value)>, String> {
    let mut root = Value::Map(base.to_vec());
    let mut minted: Vec<(String, String)> = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        let (path, value) = match op {
            PatchOp::Assign { path, value } => (path, Some(value)),
            PatchOp::Delete { path } => (path, None),
        };
        let at = |message: String| format!("operation {}: {message}", index + 1);
        let segs = vtx::parse_path(path, value.is_some(), 1).map_err(|error| at(error.message))?;
        if !matches!(segs.first(), Some(vtx::Seg::Key(_))) {
            return Err(at("the path must start with a field name".to_owned()));
        }
        walk(&mut root, &segs, value, &mut minted, new_key).map_err(at)?;
    }
    match root {
        Value::Map(pairs) => Ok(pairs),
        _ => Err("the record is not a map".to_owned()),
    }
}

fn element_key_of(value: &Value) -> Option<&str> {
    let Value::Map(pairs) = value else {
        return None;
    };
    match pairs.iter().find(|(name, _)| name == crate::record::ELEMENT_KEY) {
        Some((_, Value::Str(key))) => Some(key.as_str()),
        _ => None,
    }
}

fn walk(
    node: &mut Value,
    segs: &[vtx::Seg],
    value: Option<&Value>,
    minted: &mut Vec<(String, String)>,
    new_key: &mut dyn FnMut(u64) -> Result<String, String>,
) -> Result<(), String> {
    let Some((first, rest)) = segs.split_first() else {
        return Err("the path is empty".to_owned());
    };
    match first {
        vtx::Seg::Key(key) => {
            if key == crate::record::ELEMENT_KEY {
                return Err("_k cannot be written".to_owned());
            }
            let Value::Map(pairs) = node else {
                return Err(format!("{key}: the parent is not a map"));
            };
            let at = pairs.iter().position(|(name, _)| name == key);
            if rest.is_empty() {
                return match (at, value) {
                    (Some(i), Some(v)) => {
                        pairs[i].1 = v.clone();
                        Ok(())
                    }
                    (None, Some(v)) => {
                        pairs.push((key.clone(), v.clone()));
                        Ok(())
                    }
                    (Some(i), None) => {
                        pairs.remove(i);
                        Ok(())
                    }
                    (None, None) => Err(format!("{key}: there is no such field to delete")),
                };
            }
            let Some(i) = at else {
                return Err(format!("{key}: the field does not exist"));
            };
            walk(&mut pairs[i].1, rest, value, minted, new_key)
        }
        vtx::Seg::Item => {
            let Value::List(items) = node else {
                return Err("[+]: the parent is not a list".to_owned());
            };
            if !rest.is_empty() {
                return Err("[+]: a patch cannot reach inside a list item".to_owned());
            }
            match value {
                None => Err("[+]: a list item cannot be deleted by position".to_owned()),
                Some(Value::Map(_)) => Err("[+]: a map element needs an element key".to_owned()),
                Some(v) => {
                    items.push(v.clone());
                    Ok(())
                }
            }
        }
        vtx::Seg::Elem(key) => {
            let Value::List(items) = node else {
                return Err(format!("[k={key}]: the parent is not a list"));
            };
            let placeholder = key.starts_with("new-");
            if placeholder && rest.is_empty() {
                if value != Some(&Value::Map(Vec::new())) {
                    return Err(format!("[k={key}]: an element start must be {{}}"));
                }
                if minted.iter().any(|(held, _)| held == key) {
                    return Err(format!("[k={key}]: the placeholder is used twice"));
                }
                let serial: u64 = key["new-".len()..].parse().map_err(|_| format!("[k={key}]: bad placeholder"))?;
                let real = new_key(serial)?;
                if !crate::record::is_element_key(&real) {
                    return Err(format!("[k={key}]: {real} is not an element key"));
                }
                if items.iter().any(|item| element_key_of(item) == Some(real.as_str())) {
                    return Err(format!("[k={key}]: the list already has element {real}"));
                }
                items.push(Value::Map(vec![(crate::record::ELEMENT_KEY.to_owned(), Value::Str(real.clone()))]));
                minted.push((key.clone(), real));
                return Ok(());
            }
            let real = if placeholder {
                match minted.iter().find(|(held, _)| held == key) {
                    Some((_, real)) => real.clone(),
                    None => return Err(format!("[k={key}]: the element field has no start")),
                }
            } else {
                key.clone()
            };
            let Some(at) = items.iter().position(|item| element_key_of(item) == Some(real.as_str())) else {
                return Err(format!("[k={key}]: the list has no such element"));
            };
            if rest.is_empty() {
                return match value {
                    None => {
                        items.remove(at);
                        Ok(())
                    }
                    Some(_) => Err(format!("[k={key}]: the element exists; assign its fields")),
                };
            }
            walk(&mut items[at], rest, value, minted, new_key)
        }
    }
}

fn parse_header(line: &str, line_no: u32) -> Result<(String, String, String), Error> {
    let Some(rest) = line.strip_prefix("cretula-proposal 1 base=") else {
        return Err(failure(0, line_no, "header must be cretula-proposal 1"));
    };
    let Some((base, rest)) = rest.split_once(" instruction=") else {
        return Err(failure(0, line_no, "header is missing instruction"));
    };
    if !is_branch_base(base) {
        return Err(failure(0, line_no, "base is invalid"));
    }
    if let Some((instruction, grant)) = rest.split_once(" grant=") {
        if !vtx::is_name(instruction) || !vtx::is_name(grant) {
            return Err(failure(0, line_no, "header name is invalid"));
        }
        return Ok((base.to_owned(), instruction.to_owned(), grant.to_owned()));
    }
    if !vtx::is_name(rest) {
        return Err(failure(0, line_no, "header name is invalid"));
    }
    Ok((base.to_owned(), rest.to_owned(), String::new()))
}

fn is_branch_base(text: &str) -> bool {
    if text.is_empty() || text.starts_with('/') || text.starts_with('.') {
        return false;
    }
    if text.ends_with('/') || text.ends_with(".lock") {
        return false;
    }
    if text.contains("..") || text.contains("//") {
        return false;
    }
    text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b'-')
    })
}

fn parse_section(
    lines: &[(u32, String)],
    index: usize,
    section_no: u32,
) -> Result<(Section, usize), Error> {
    let (line_no, text) = &lines[index];
    let action_kind = parse_action_header(text, *line_no, section_no)?;
    let body = index + 1;
    let mut seen_new = Vec::new();
    let (action, next) = match action_kind {
        Header::Insert(id) => {
            let (value, next) = parse_value_body(lines, body, section_no, &mut seen_new)?;
            (Action::Insert { id, value }, next)
        }
        Header::Patch(id) => {
            let (ops, next) = parse_patch_body(lines, body, section_no)?;
            (Action::Patch { id, ops }, next)
        }
        Header::Replace { id, why } => {
            let (value, next) = parse_value_body(lines, body, section_no, &mut seen_new)?;
            (Action::Replace { id, why, value }, next)
        }
        Header::Delete { id, reason } => {
            let next = parse_empty_body(lines, body, section_no)?;
            (Action::Delete { id, reason }, next)
        }
        Header::Claim { kind, id, result } => {
            let next = parse_empty_body(lines, body, section_no)?;
            (
                Action::Claim {
                    kind,
                    id,
                    result,
                },
                next,
            )
        }
    };
    Ok((
        Section {
            line: *line_no,
            action,
        },
        next,
    ))
}

enum Header {
    Insert(String),
    Patch(String),
    Replace { id: String, why: String },
    Delete { id: String, reason: String },
    Claim { kind: String, id: String, result: String },
}

fn parse_action_header(text: &str, line_no: u32, section_no: u32) -> Result<Header, Error> {
    if let Some(id) = text.strip_prefix("insert ") {
        validate_id(id, line_no, section_no)?;
        return Ok(Header::Insert(id.to_owned()));
    }
    if let Some(id) = text.strip_prefix("patch ") {
        validate_id(id, line_no, section_no)?;
        return Ok(Header::Patch(id.to_owned()));
    }
    if let Some(rest) = text.strip_prefix("replace ") {
        let Some((id, why_text)) = rest.split_once(" why=") else {
            return Err(failure(section_no, line_no, "replace is missing why"));
        };
        validate_id(id, line_no, section_no)?;
        let why = vtx::parse_quoted(why_text, line_no).map_err(|error| lift(section_no, error))?;
        return Ok(Header::Replace {
            id: id.to_owned(),
            why,
        });
    }
    if let Some(rest) = text.strip_prefix("delete ") {
        let Some((id, reason)) = rest.split_once(" reason=") else {
            return Err(failure(section_no, line_no, "delete is missing reason"));
        };
        validate_id(id, line_no, section_no)?;
        if systables::reason_code(reason, "reason").is_err() {
            return Err(failure(section_no, line_no, "reason is not a reason code"));
        }
        return Ok(Header::Delete {
            id: id.to_owned(),
            reason: reason.to_owned(),
        });
    }
    if let Some(rest) = text.strip_prefix("claim ") {
        let Some((kind, rest)) = rest.split_once(' ') else {
            return Err(failure(section_no, line_no, "claim is missing a record id"));
        };
        if !vtx::is_name(kind) {
            return Err(failure(section_no, line_no, "claim kind is not a name"));
        }
        let Some((id, result)) = rest.split_once(" result=") else {
            return Err(failure(section_no, line_no, "claim is missing result"));
        };
        validate_id(id, line_no, section_no)?;
        if !vtx::is_name(result) {
            return Err(failure(section_no, line_no, "result is not a name"));
        }
        return Ok(Header::Claim {
            kind: kind.to_owned(),
            id: id.to_owned(),
            result: result.to_owned(),
        });
    }
    Err(failure(section_no, line_no, "expected an action"))
}

fn validate_id(id: &str, line_no: u32, section_no: u32) -> Result<(), Error> {
    if id.is_empty() {
        return Err(failure(section_no, line_no, "record id is empty"));
    }
    if id.len() > vtx::MAX_ID_BYTES {
        return Err(failure(
            section_no,
            line_no,
            "record id is longer than 512 bytes",
        ));
    }
    if id.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(failure(
            section_no,
            line_no,
            "record id contains whitespace",
        ));
    }
    Ok(())
}

fn parse_value_body(
    lines: &[(u32, String)],
    mut index: usize,
    section_no: u32,
    seen_new: &mut Vec<String>,
) -> Result<(Value, usize), Error> {
    let mut builder = FieldBuilder::new();
    loop {
        if index >= lines.len() {
            return Err(failure(
                section_no,
                lines.last().map_or(1, |line| line.0),
                "section is missing end",
            ));
        }
        let (line_no, text) = &lines[index];
        if text.is_empty() {
            return Err(failure(section_no, *line_no, "unexpected blank line"));
        }
        if text == "end" {
            let value = builder
                .finish(*line_no)
                .map_err(|error| lift(section_no, error))?;
            return Ok((value, index + 1));
        }
        if text.starts_with("- ") {
            return Err(failure(
                section_no,
                *line_no,
                "only a patch may delete a field",
            ));
        }
        let (segs, value, next) = read_assign(lines, index, section_no)?;
        note_new(&segs, seen_new, *line_no, section_no)?;
        builder
            .push(&segs, value, *line_no)
            .map_err(|error| lift(section_no, error))?;
        index = next;
    }
}

fn parse_patch_body(
    lines: &[(u32, String)],
    mut index: usize,
    section_no: u32,
) -> Result<(Vec<PatchOp>, usize), Error> {
    let mut ops = Vec::new();
    let mut seen_new = Vec::new();
    loop {
        if index >= lines.len() {
            return Err(failure(
                section_no,
                lines.last().map_or(1, |line| line.0),
                "section is missing end",
            ));
        }
        let (line_no, text) = &lines[index];
        if text.is_empty() {
            return Err(failure(section_no, *line_no, "unexpected blank line"));
        }
        if text == "end" {
            return Ok((ops, index + 1));
        }
        if let Some(path_text) = text.strip_prefix("- ") {
            let segs = vtx::parse_path(path_text, false, *line_no)
                .map_err(|error| lift(section_no, error))?;
            if !matches!(segs.first(), Some(vtx::Seg::Key(_))) {
                return Err(failure(section_no, *line_no, "field path must start with a name"));
            }
            ops.push(PatchOp::Delete {
                path: vtx::render_path(&segs),
            });
            index += 1;
            continue;
        }
        let (segs, value, next) = read_assign(lines, index, section_no)?;
        note_patch_assign(&segs, &value, &mut seen_new, *line_no, section_no)?;
        ops.push(PatchOp::Assign {
            path: vtx::render_path(&segs),
            value,
        });
        index = next;
    }
}

fn parse_empty_body(
    lines: &[(u32, String)],
    index: usize,
    section_no: u32,
) -> Result<usize, Error> {
    if index >= lines.len() {
        return Err(failure(
            section_no,
            lines.last().map_or(1, |line| line.0),
            "section is missing end",
        ));
    }
    let (line_no, text) = &lines[index];
    if text == "end" {
        return Ok(index + 1);
    }
    Err(failure(section_no, *line_no, "expected end"))
}

fn read_assign(
    lines: &[(u32, String)],
    index: usize,
    section_no: u32,
) -> Result<(Vec<vtx::Seg>, Value, usize), Error> {
    let (line_no, text) = &lines[index];
    let Some(path_text) = text.strip_prefix("@ ") else {
        return Err(failure(section_no, *line_no, "expected field or end"));
    };
    let segs = vtx::parse_path(path_text, true, *line_no).map_err(|error| lift(section_no, error))?;
    if !matches!(segs.first(), Some(vtx::Seg::Key(_))) {
        return Err(failure(
            section_no,
            *line_no,
            "field path must start with a name",
        ));
    }
    let (value, next) = vtx::take_value(lines, index + 1).map_err(|error| lift(section_no, error))?;
    if next >= lines.len() {
        return Err(failure(section_no, *line_no, "field is missing its end line"));
    }
    let (end_at, end_text) = &lines[next];
    let Some(end_path) = end_text.strip_prefix("/ ") else {
        return Err(failure(section_no, *end_at, "expected field end"));
    };
    if end_path != path_text {
        return Err(failure(section_no, *end_at, "field end path does not match"));
    }
    Ok((segs, value, next + 1))
}

struct Placeholder {
    key: String,
    prefix: String,
}

fn note_patch_assign(
    segs: &[vtx::Seg],
    value: &Value,
    seen: &mut Vec<Placeholder>,
    line_no: u32,
    section_no: u32,
) -> Result<(), Error> {
    let spots: Vec<usize> = segs
        .iter()
        .enumerate()
        .filter_map(|(index, seg)| match seg {
            vtx::Seg::Elem(key) if key.starts_with("new-") => Some(index),
            _ => None,
        })
        .collect();
    if spots.is_empty() {
        return Ok(());
    }
    let terminal = spots.last().copied() == Some(segs.len() - 1);
    if terminal && !matches!(value, Value::Map(pairs) if pairs.is_empty()) {
        return Err(failure(section_no, line_no, "element start must be {}"));
    }
    let referenced = if terminal { &spots[..spots.len() - 1] } else { &spots[..] };
    for &index in referenced {
        let vtx::Seg::Elem(key) = &segs[index] else {
            continue;
        };
        let prefix = vtx::render_path(&segs[..index]);
        let opened = seen.iter().any(|have| have.key == *key && have.prefix == prefix);
        if !opened {
            return Err(failure(section_no, line_no, "element field has no start"));
        }
    }
    if !terminal {
        return Ok(());
    }
    let vtx::Seg::Elem(key) = &segs[segs.len() - 1] else {
        return Err(failure(section_no, line_no, "element field has no start"));
    };
    if seen.iter().any(|have| have.key == *key) {
        return Err(failure(section_no, line_no, "duplicate placeholder key"));
    }
    seen.push(Placeholder {
        key: key.clone(),
        prefix: vtx::render_path(&segs[..segs.len() - 1]),
    });
    Ok(())
}

fn note_new(
    segs: &[vtx::Seg],
    seen: &mut Vec<String>,
    line_no: u32,
    section_no: u32,
) -> Result<(), Error> {
    let Some(vtx::Seg::Elem(key)) = segs.last() else {
        return Ok(());
    };
    if !key.starts_with("new-") {
        return Ok(());
    }
    if seen.iter().any(|have| have == key) {
        return Err(failure(section_no, line_no, "duplicate placeholder key"));
    }
    seen.push(key.clone());
    Ok(())
}

fn write_section(out: &mut String, section: &Section, section_no: u32) -> Result<(), Error> {
    match &section.action {
        Action::Insert { id, value } => {
            validate_id(id, 1, section_no)?;
            push_line(out, &format!("insert {id}"));
            vtx::write_fields(out, value, true).map_err(|error| lift(section_no, error))?;
            push_line(out, "end");
        }
        Action::Patch { id, ops } => {
            validate_id(id, 1, section_no)?;
            push_line(out, &format!("patch {id}"));
            for op in ops {
                match op {
                    PatchOp::Assign { path, value } => {
                        write_one_field(out, path, value, section_no)?;
                    }
                    PatchOp::Delete { path } => {
                        check_patch_path(path, section_no, false)?;
                        push_line(out, &format!("- {path}"));
                    }
                }
            }
            push_line(out, "end");
        }
        Action::Replace { id, why, value } => {
            validate_id(id, 1, section_no)?;
            push_line(out, &format!("replace {id} why={}", vtx::quote_text(why)));
            vtx::write_fields(out, value, true).map_err(|error| lift(section_no, error))?;
            push_line(out, "end");
        }
        Action::Delete { id, reason } => {
            validate_id(id, 1, section_no)?;
            if systables::reason_code(reason, "reason").is_err() {
                return Err(failure(section_no, 1, "reason is not a reason code"));
            }
            push_line(out, &format!("delete {id} reason={reason}"));
            push_line(out, "end");
        }
        Action::Claim { kind, id, result } => {
            validate_id(id, 1, section_no)?;
            if !vtx::is_name(kind) {
                return Err(failure(section_no, 1, "claim kind is not a name"));
            }
            if !vtx::is_name(result) {
                return Err(failure(section_no, 1, "result is not a name"));
            }
            push_line(out, &format!("claim {kind} {id} result={result}"));
            push_line(out, "end");
        }
    }
    Ok(())
}

fn check_patch_path(path: &str, section_no: u32, allow_new: bool) -> Result<(), Error> {
    let segs = vtx::parse_path(path, allow_new, 1).map_err(|error| lift(section_no, error))?;
    if !matches!(segs.first(), Some(vtx::Seg::Key(_))) {
        return Err(failure(section_no, 1, "field path must start with a name"));
    }
    Ok(())
}

fn write_one_field(
    out: &mut String,
    path: &str,
    value: &Value,
    section_no: u32,
) -> Result<(), Error> {
    check_patch_path(path, section_no, true)?;
    vtx::write_scalar_field(out, path, value).map_err(|error| lift(section_no, error))
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}
