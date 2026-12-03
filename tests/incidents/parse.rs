// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Line parser for `testdata/incidents/*.scn`.
//!
//! Embedded vtx and vtp are parsed too, but every surrounding field is kept.

use std::collections::BTreeMap;

use super::fill::{expand_id, fill_template, id_range};
use super::model::{
    ClaimSpec, Grant, HistoryOp, ParseError, Retained, Scenario, Step, Value, VtpDoc, VtpOp, VtxDoc,
    VtxField, VtxRecord, Case,
};

struct SrcLine {
    no: usize,
    indent: usize,
    text: String,
    raw: String,
}

struct RawLine {
    no: usize,
    text: String,
}

pub fn parse_scenario(text: &str) -> Result<Scenario, ParseError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let raw = line.strip_suffix('\r').unwrap_or(line);
        let indent = raw.chars().take_while(|ch| *ch == ' ').count();
        lines.push(SrcLine {
            no: index + 1,
            indent,
            text: raw.trim().to_string(),
            raw: raw.to_string(),
        });
    }
    Parser { lines, i: 0 }.parse_file()
}

struct Parser {
    lines: Vec<SrcLine>,
    i: usize,
}

impl Parser {
    fn parse_file(&mut self) -> Result<Scenario, ParseError> {
        let mut scenario = Scenario {
            basis: String::new(),
            header: BTreeMap::new(),
            policy: BTreeMap::new(),
            premise: BTreeMap::new(),
            start: Vec::new(),
            claims: Vec::new(),
            history: Vec::new(),
            grants: Vec::new(),
            cases: Vec::new(),
            retained: Vec::new(),
        };
        let mut case_index: Option<usize> = None;
        self.bump();
        while !self.done() {
            let text = self.text().to_string();
            let no = self.no();
            if text.starts_with("依據") || text.starts_with("依据") {
                if !scenario.basis.is_empty() {
                    return Err(self.err("second basis line"));
                }
                scenario.basis = text;
                self.i += 1;
            } else if text == "vtx" {
                self.i += 1;
                let raw = self.capture_raw()?;
                scenario.start.push(parse_vtx_doc(&raw)?);
            } else if text == "policy" || text == "policy:" {
                self.i += 1;
                scenario.policy = self.parse_map(0)?;
            } else if text == "premise" || text == "premise:" {
                self.i += 1;
                let map = self.parse_map(0)?;
                if let Some(index) = case_index {
                    scenario.cases[index].premise = Some(map);
                } else {
                    scenario.premise = map;
                }
            } else if text == "claims" {
                self.i += 1;
                let claims = self.parse_claims()?;
                if let Some(index) = case_index {
                    scenario.cases[index].claims = Some(claims);
                } else {
                    scenario.claims = claims;
                }
            } else if text == "history" {
                self.i += 1;
                let history = self.parse_history()?;
                if let Some(index) = case_index {
                    scenario.cases[index].history = Some(history);
                } else {
                    scenario.history = history;
                }
            } else if let Some(name) = text.strip_prefix("grant ") {
                self.i += 1;
                let grant = Grant {
                    line: no,
                    name: name.trim().to_string(),
                    fields: self.parse_scalar_block()?,
                };
                if let Some(index) = case_index {
                    scenario.cases[index].grants.get_or_insert_with(Vec::new).push(grant);
                } else {
                    scenario.grants.push(grant);
                }
            } else if let Some(name) = text.strip_prefix("case ") {
                self.i += 1;
                scenario.cases.push(Case {
                    line: no,
                    name: name.trim().to_string(),
                    premise: None,
                    history: None,
                    grants: None,
                    claims: None,
                    steps: Vec::new(),
                });
                case_index = Some(scenario.cases.len() - 1);
            } else if let Some(number) = text.strip_prefix("step ") {
                let number = number.trim().parse::<u64>().map_err(|_| {
                    ParseError::new(no, format!("step number `{number}` is not an integer"))
                })?;
                let step = self.parse_step(no, number)?;
                let index = if let Some(index) = case_index {
                    index
                } else {
                    scenario.cases.push(Case {
                        line: no,
                        name: String::new(),
                        premise: None,
                        history: None,
                        grants: None,
                        claims: None,
                        steps: Vec::new(),
                    });
                    case_index = Some(scenario.cases.len() - 1);
                    scenario.cases.len() - 1
                };
                scenario.cases[index].steps.push(step);
            } else if text == "retained" {
                self.i += 1;
                scenario.retained.push(Retained {
                    line: no,
                    fields: self.parse_block_fields()?,
                });
            } else if is_section_start(&text) {
                return Err(self.err("section is not valid at the top of the file"));
            } else {
                let (key, value) = split_entry(&text).ok_or_else(|| self.err("expected a field"))?;
                self.i += 1;
                self.store_entry(&mut scenario.header, key, value, 0)?;
            }
            self.bump();
        }
        if scenario.basis.is_empty() {
            return Err(ParseError::new(1, "missing basis line"));
        }
        Ok(scenario)
    }

    fn parse_step(&mut self, line: usize, number: u64) -> Result<Step, ParseError> {
        self.i += 1;
        let mut fields = BTreeMap::new();
        let mut vtx = None;
        let mut vtp = None;
        loop {
            self.bump();
            if self.done() {
                break;
            }
            if self.indent() == 0 && is_section_start(self.text()) {
                break;
            }
            if self.indent() != 0 {
                return Err(self.err("step field is indented"));
            }
            let text = self.text().to_string();
            if text == "vtx:" || text == "vtp:" {
                let kind_vtx = text == "vtx:";
                self.i += 1;
                let raw = self.capture_raw()?;
                if kind_vtx {
                    vtx = Some(parse_vtx_doc(&raw)?);
                } else {
                    vtp = Some(parse_vtp_doc(&raw)?);
                }
                continue;
            }
            let (key, value) = split_entry(&text).ok_or_else(|| self.err("expected a step field"))?;
            self.i += 1;
            self.store_entry(&mut fields, key, value, 0)?;
        }
        Ok(Step {
            line,
            number,
            fields,
            vtx,
            vtp,
        })
    }

    fn parse_claims(&mut self) -> Result<Vec<ClaimSpec>, ParseError> {
        let mut claims = Vec::new();
        loop {
            self.bump();
            if self.done() || (self.indent() == 0 && is_section_start(self.text())) {
                break;
            }
            let text = self.text().to_string();
            let no = self.no();
            if text.starts_with("claim ") || text.starts_with("claim_repeat ") {
                claims.push(parse_claim(&text, no)?);
                self.i += 1;
            } else {
                return Err(self.err("expected claim or claim_repeat"));
            }
        }
        Ok(claims)
    }

    fn parse_history(&mut self) -> Result<Vec<HistoryOp>, ParseError> {
        let mut ops = Vec::new();
        loop {
            self.bump();
            if self.done() || (self.indent() == 0 && is_section_start(self.text())) {
                break;
            }
            let text = self.text().to_string();
            let no = self.no();
            if text.starts_with("write ") {
                ops.push(parse_write(&text, no)?);
                self.i += 1;
            } else if text.starts_with("delete ") {
                ops.push(parse_delete(&text, no)?);
                self.i += 1;
            } else if text.starts_with("insert ") {
                ops.push(self.parse_insert(no, &text)?);
            } else if text.starts_with("landed ") {
                ops.push(self.parse_landed(no, &text)?);
            } else if text.starts_with("rewrite ") {
                ops.push(parse_rewrite(&text, no)?);
                self.i += 1;
            } else if text.starts_with("suspend ") {
                ops.push(parse_suspend(&text, no)?);
                self.i += 1;
            } else if text.starts_with("freeze ") {
                ops.push(parse_freeze(&text, no)?);
                self.i += 1;
            } else if text.starts_with("claim ") || text.starts_with("claim_repeat ") {
                ops.push(HistoryOp::Claim(parse_claim(&text, no)?));
                self.i += 1;
            } else {
                return Err(self.err("unknown history line"));
            }
        }
        Ok(ops)
    }

    fn parse_insert(&mut self, line: usize, text: &str) -> Result<HistoryOp, ParseError> {
        let attrs = keyed_attrs(text, line)?;
        let session = required_attr(&attrs, "session", line)?;
        let id = bare_tail(text, line)?;
        self.i += 1;
        let fields = self.take_field_block()?;
        Ok(HistoryOp::Insert {
            line,
            session,
            id,
            fields,
        })
    }

    fn parse_landed(&mut self, line: usize, text: &str) -> Result<HistoryOp, ParseError> {
        let attrs = keyed_attrs(text, line)?;
        let ids = ids_from_attrs(&attrs, line)?;
        self.i += 1;
        let template = self.take_field_block()?;
        Ok(HistoryOp::Landed {
            line,
            attrs,
            template,
            ids,
        })
    }

    fn take_field_block(&mut self) -> Result<Vec<VtxField>, ParseError> {
        let mut raw = Vec::new();
        loop {
            self.bump();
            if self.done() {
                return Err(self.err("field block ended before `end`"));
            }
            if self.text() == "end" {
                self.i += 1;
                break;
            }
            raw.push(RawLine {
                no: self.no(),
                text: self.text().to_string(),
            });
            self.i += 1;
        }
        let mut index = 0;
        let fields = take_fields(&raw, &mut index)?;
        if index != raw.len() {
            return Err(ParseError::new(raw[index].no, "extra line in a field block"));
        }
        Ok(fields)
    }

    fn parse_block_fields(&mut self) -> Result<BTreeMap<String, Value>, ParseError> {
        let mut map = BTreeMap::new();
        loop {
            self.bump();
            if self.done() || (self.indent() == 0 && is_section_start(self.text())) {
                break;
            }
            if self.indent() != 0 {
                return Err(self.err("block field is indented without a parent"));
            }
            let text = self.text().to_string();
            let (key, value) = split_entry(&text).ok_or_else(|| self.err("expected a field"))?;
            self.i += 1;
            self.store_entry(&mut map, key, value, 0)?;
        }
        Ok(map)
    }

    fn parse_scalar_block(&mut self) -> Result<BTreeMap<String, Value>, ParseError> {
        let mut map = BTreeMap::new();
        loop {
            self.bump();
            if self.done() || (self.indent() == 0 && is_section_start(self.text())) {
                break;
            }
            if self.indent() != 0 {
                return Err(self.err("grant field is indented"));
            }
            let text = self.text().to_string();
            let (key, value) = split_entry(&text).ok_or_else(|| self.err("expected a grant field"))?;
            if value.is_empty() {
                return Err(self.err("grant field needs a value on the same line"));
            }
            self.i += 1;
            insert_value(&mut map, key, classify_scalar(&value));
        }
        Ok(map)
    }

    fn parse_map(&mut self, owner_indent: usize) -> Result<BTreeMap<String, Value>, ParseError> {
        let mut map = BTreeMap::new();
        loop {
            self.bump();
            if self.done() {
                break;
            }
            let line = &self.lines[self.i];
            if line.indent <= owner_indent {
                break;
            }
            if line.text.starts_with("- ") || line.text == "-" {
                return Err(self.err("list item where a map field was expected"));
            }
            let text = line.text.clone();
            let indent = line.indent;
            if let Some((key, value)) = split_entry(&text) {
                self.i += 1;
                self.store_entry(&mut map, key, value, indent)?;
            } else {
                insert_value(&mut map, text, Value::Scalar(String::new()));
                self.i += 1;
            }
        }
        Ok(map)
    }

    fn parse_list(&mut self, dash_indent: usize) -> Result<Vec<Value>, ParseError> {
        let mut items = Vec::new();
        loop {
            self.bump();
            if self.done() {
                break;
            }
            let line = &self.lines[self.i];
            if line.indent != dash_indent {
                break;
            }
            if line.text != "-" && !line.text.starts_with("- ") {
                break;
            }
            items.push(self.parse_dash_item(dash_indent)?);
        }
        Ok(items)
    }

    fn parse_dash_item(&mut self, dash_indent: usize) -> Result<Value, ParseError> {
        let text = self.text().to_string();
        let rest = text.strip_prefix("- ").unwrap_or("").trim().to_string();
        self.i += 1;
        if rest.is_empty() {
            return Ok(Value::Map(self.parse_map(dash_indent)?));
        }
        if let Some((key, value)) = split_entry(&rest) {
            let mut map = BTreeMap::new();
            self.store_entry(&mut map, key, value, dash_indent)?;
            loop {
                self.bump();
                if self.done() {
                    break;
                }
                let line = &self.lines[self.i];
                if line.indent <= dash_indent || line.text.starts_with("- ") || line.text == "-" {
                    break;
                }
                let nested = line.text.clone();
                let indent = line.indent;
                let (key, value) = split_entry(&nested).ok_or_else(|| self.err("expected a field in a list item"))?;
                self.i += 1;
                self.store_entry(&mut map, key, value, indent)?;
            }
            return Ok(Value::Map(map));
        }
        Ok(Value::Scalar(unquote(&rest)))
    }

    fn store_entry(
        &mut self,
        map: &mut BTreeMap<String, Value>,
        key: String,
        value: String,
        key_indent: usize,
    ) -> Result<(), ParseError> {
        if !value.is_empty() {
            insert_value(map, key, classify_scalar(&value));
            return Ok(());
        }
        self.bump();
        if self.done() || self.indent() <= key_indent {
            insert_value(map, key, Value::Scalar(String::new()));
            return Ok(());
        }
        let next = self.text().to_string();
        if next.starts_with("- ") || next == "-" {
            let items = self.parse_list(self.indent())?;
            insert_value(map, key, Value::List(items));
        } else {
            let nested = self.parse_map(key_indent)?;
            insert_value(map, key, Value::Map(nested));
        }
        Ok(())
    }

    fn capture_raw(&mut self) -> Result<Vec<RawLine>, ParseError> {
        let mut raw = Vec::new();
        while !self.done() {
            let line = &self.lines[self.i];
            if line.text == "---" {
                self.i += 1;
                return Ok(raw);
            }
            if !line.text.starts_with('#') {
                raw.push(RawLine {
                    no: line.no,
                    text: line.raw.clone(),
                });
            }
            self.i += 1;
        }
        Err(self.err("document ended before `---`"))
    }

    fn bump(&mut self) {
        while !self.done() {
            let text = self.text();
            if text.is_empty() || text.starts_with('#') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn done(&self) -> bool {
        self.i >= self.lines.len()
    }

    fn text(&self) -> &str {
        &self.lines[self.i].text
    }

    fn indent(&self) -> usize {
        self.lines[self.i].indent
    }

    fn no(&self) -> usize {
        self.lines[self.i].no
    }

    fn err(&self, message: &str) -> ParseError {
        let line = if self.done() {
            self.lines.last().map(|item| item.no).unwrap_or(1)
        } else {
            self.no()
        };
        let hint = if self.done() {
            message.to_string()
        } else {
            format!("{message}: `{}`", self.text())
        };
        ParseError::new(line, hint)
    }
}

fn is_section_start(text: &str) -> bool {
    text.starts_with("step ")
        || text.starts_with("case ")
        || text.starts_with("grant ")
        || text == "retained"
        || text == "history"
        || text == "claims"
        || text == "policy"
        || text == "policy:"
        || text == "premise"
        || text == "premise:"
        || text == "vtx"
        || text.starts_with("依據")
        || text.starts_with("依据")
}

fn insert_value(map: &mut BTreeMap<String, Value>, key: String, value: Value) {
    match map.remove(&key) {
        None => {
            map.insert(key, value);
        }
        Some(Value::List(mut items)) => {
            items.push(value);
            map.insert(key, Value::List(items));
        }
        Some(previous) => {
            map.insert(key, Value::List(vec![previous, value]));
        }
    }
}

fn classify_scalar(value: &str) -> Value {
    let value = value.trim();
    if value.starts_with('[') && value.ends_with(']') {
        let inner = &value[1..value.len() - 1];
        if inner.trim().is_empty() {
            return Value::List(Vec::new());
        }
        let items = split_commas(inner)
            .into_iter()
            .map(|item| Value::Scalar(unquote(item.trim())))
            .collect();
        return Value::List(items);
    }
    Value::Scalar(unquote(value))
}

fn split_commas(text: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_quote = false;
    for (index, ch) in text.char_indices() {
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch == ',' && !in_quote {
            items.push(&text[start..index]);
            start = index + 1;
        }
    }
    items.push(&text[start..]);
    items
}

fn split_entry(text: &str) -> Option<(String, String)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(key) = text.strip_suffix(':')
        && !key.is_empty()
        && !key.contains(": ")
    {
        return Some((unquote_key(key.trim()), String::new()));
    }
    let bytes = text.as_bytes();
    let mut in_quote = false;
    let mut last = None;
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] == b'"' {
            in_quote = !in_quote;
        }
        if !in_quote && bytes[index] == b':' && bytes[index + 1] == b' ' {
            last = Some(index);
        }
        index += 1;
    }
    let split = last?;
    let key = unquote_key(text[..split].trim());
    if key.is_empty() {
        return None;
    }
    Some((key, text[split + 2..].trim().to_string()))
}

fn unquote_key(key: &str) -> String {
    unquote(key)
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

fn split_ws_quotes(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quote = !in_quote;
            current.push(ch);
            continue;
        }
        if ch.is_whitespace() && !in_quote {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_named_attr(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let mut bytes = key.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() || first == b'_' => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn keyed_attrs(line: &str, no: usize) -> Result<BTreeMap<String, String>, ParseError> {
    let mut attrs = BTreeMap::new();
    for token in split_ws_quotes(line).into_iter().skip(1) {
        if let Some((key, value)) = token.split_once('=') {
            if key.is_empty() {
                return Err(ParseError::new(no, format!("empty attribute in `{line}`")));
            }
            attrs.insert(key.to_string(), unquote(value));
        }
    }
    Ok(attrs)
}

fn required_attr(attrs: &BTreeMap<String, String>, key: &str, line: usize) -> Result<String, ParseError> {
    attrs
        .get(key)
        .cloned()
        .ok_or_else(|| ParseError::new(line, format!("missing `{key}`")))
}

fn bare_tail(line: &str, no: usize) -> Result<String, ParseError> {
    let mut bare = Vec::new();
    for token in split_ws_quotes(line).into_iter().skip(1) {
        if !token.contains('=') {
            bare.push(token);
        }
    }
    if bare.len() != 1 {
        return Err(ParseError::new(no, format!("expected one id, found {}", bare.len())));
    }
    Ok(bare.remove(0))
}

fn ids_from_attrs(attrs: &BTreeMap<String, String>, line: usize) -> Result<Vec<String>, ParseError> {
    let from = required_attr(attrs, "from", line)?
        .parse::<u64>()
        .map_err(|_| ParseError::new(line, "from is not an integer"))?;
    let to = required_attr(attrs, "to", line)?
        .parse::<u64>()
        .map_err(|_| ParseError::new(line, "to is not an integer"))?;
    let template = required_attr(attrs, "id", line)?;
    id_range(from, to, &template, line)
}

fn parse_write(line: &str, no: usize) -> Result<HistoryOp, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    let session = required_attr(&attrs, "session", no)?;
    let grant = attrs.get("grant").cloned();
    let mut bare = Vec::new();
    for token in split_ws_quotes(line).into_iter().skip(1) {
        if is_named_attr(&token) {
            continue;
        }
        bare.push(unquote(&token));
    }
    if bare.len() < 3 {
        return Err(ParseError::new(no, "write needs an id, a field, and a value"));
    }
    let id = bare[0].clone();
    let field = bare[1].clone();
    let value = bare[2..].join(" ");
    Ok(HistoryOp::Write {
        line: no,
        session,
        grant,
        id,
        field,
        value,
    })
}

fn parse_delete(line: &str, no: usize) -> Result<HistoryOp, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    let session = required_attr(&attrs, "session", no)?;
    let id = bare_tail(line, no)?;
    Ok(HistoryOp::Delete {
        line: no,
        session,
        id,
    })
}

fn parse_rewrite(line: &str, no: usize) -> Result<HistoryOp, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    let ids = ids_from_attrs(&attrs, no)?;
    Ok(HistoryOp::Rewrite {
        line: no,
        attrs,
        ids,
    })
}

fn parse_suspend(line: &str, no: usize) -> Result<HistoryOp, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    Ok(HistoryOp::Suspend {
        line: no,
        session: required_attr(&attrs, "session", no)?,
        target: required_attr(&attrs, "target", no)?,
    })
}

fn parse_freeze(line: &str, no: usize) -> Result<HistoryOp, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    Ok(HistoryOp::Freeze {
        line: no,
        session: required_attr(&attrs, "session", no)?,
    })
}

fn parse_claim(line: &str, no: usize) -> Result<ClaimSpec, ParseError> {
    let attrs = keyed_attrs(line, no)?;
    for token in split_ws_quotes(line).into_iter().skip(1) {
        if !token.contains('=') {
            return Err(ParseError::new(no, format!("claim token `{token}` is not key=value")));
        }
    }
    let ids = if attrs.contains_key("from") {
        ids_from_attrs(&attrs, no)?
    } else if let Some(id) = attrs.get("id") {
        vec![id.clone()]
    } else {
        Vec::new()
    };
    Ok(ClaimSpec {
        line: no,
        raw: line.to_string(),
        attrs,
        ids,
    })
}

fn parse_vtx_doc(raw: &[RawLine]) -> Result<VtxDoc, ParseError> {
    let mut index = 0;
    while index < raw.len() && raw[index].text.trim().is_empty() {
        index += 1;
    }
    if index >= raw.len() {
        return Err(ParseError::new(1, "empty vtx document"));
    }
    let header_line = raw[index].text.trim();
    let header_no = raw[index].no;
    if !header_line.starts_with("cretula-text ") {
        return Err(ParseError::new(header_no, "vtx document does not start with cretula-text"));
    }
    let (version, attrs) = parse_doc_header(header_line, header_no)?;
    index += 1;
    let mut records = Vec::new();
    while index < raw.len() {
        if raw[index].text.trim().is_empty() {
            index += 1;
            continue;
        }
        let text = raw[index].text.trim();
        if text.starts_with("repeat ") {
            let no = raw[index].no;
            let attrs = keyed_attrs(text, no)?;
            let ids = ids_from_attrs(&attrs, no)?;
            let id_template = required_attr(&attrs, "id", no)?;
            index += 1;
            let template_fields = take_fields(raw, &mut index)?;
            if index >= raw.len() || raw[index].text.trim() != "end" {
                return Err(ParseError::new(no, "repeat block ended before `end`"));
            }
            index += 1;
            let from = required_attr(&attrs, "from", no)?
                .parse::<u64>()
                .map_err(|_| ParseError::new(no, "from is not an integer"))?;
            for (offset, id) in ids.into_iter().enumerate() {
                let n = from + offset as u64;
                let record_id = fill_template(&id_template, n);
                records.push(VtxRecord {
                    id,
                    fields: expand_fields(&template_fields, n, &record_id),
                });
            }
        } else if let Some(id) = text.strip_prefix("record ") {
            let no = raw[index].no;
            let id = id.trim().to_string();
            if id.is_empty() {
                return Err(ParseError::new(no, "record is missing an id"));
            }
            index += 1;
            let fields = take_fields(raw, &mut index)?;
            if index >= raw.len() || raw[index].text.trim() != "end" {
                return Err(ParseError::new(no, "record ended before `end`"));
            }
            index += 1;
            records.push(VtxRecord { id, fields });
        } else {
            return Err(ParseError::new(raw[index].no, format!("unexpected vtx line `{text}`")));
        }
    }
    Ok(VtxDoc {
        line: header_no,
        raw: join_raw(raw),
        header: header_line.to_string(),
        version,
        attrs,
        records,
    })
}

fn parse_vtp_doc(raw: &[RawLine]) -> Result<VtpDoc, ParseError> {
    let mut index = 0;
    while index < raw.len() && raw[index].text.trim().is_empty() {
        index += 1;
    }
    if index >= raw.len() {
        return Err(ParseError::new(1, "empty vtp document"));
    }
    let header_line = raw[index].text.trim();
    let header_no = raw[index].no;
    if !header_line.starts_with("cretula-proposal ") {
        return Err(ParseError::new(header_no, "vtp document does not start with cretula-proposal"));
    }
    let (version, attrs) = parse_doc_header(header_line, header_no)?;
    index += 1;
    let mut ops = Vec::new();
    while index < raw.len() {
        if raw[index].text.trim().is_empty() {
            index += 1;
            continue;
        }
        let text = raw[index].text.trim().to_string();
        let no = raw[index].no;
        if let Some(rest) = text.strip_prefix("vtp_repeat ") {
            ops.extend(parse_vtp_repeat(raw, &mut index, no, rest)?);
            continue;
        }
        let tokens = split_ws_quotes(&text);
        let action = tokens.first().map(String::as_str).unwrap_or("");
        if !matches!(action, "insert" | "patch" | "replace" | "delete" | "claim") {
            return Err(ParseError::new(no, format!("unexpected vtp line `{text}`")));
        }
        let id = tokens.get(1).cloned().unwrap_or_default();
        let args = tail_args(&tokens);
        index += 1;
        let fields = if action == "delete" || action == "claim" {
            Vec::new()
        } else {
            take_fields(raw, &mut index)?
        };
        while index < raw.len() && raw[index].text.trim().is_empty() {
            index += 1;
        }
        if index >= raw.len() || raw[index].text.trim() != "end" {
            return Err(ParseError::new(no, format!("{action} ended before `end`")));
        }
        index += 1;
        ops.push(VtpOp {
            action: action.to_string(),
            id,
            args,
            fields,
            raw: text,
        });
    }
    Ok(VtpDoc {
        line: header_no,
        raw: join_raw(raw),
        header: header_line.to_string(),
        version,
        attrs,
        ops,
    })
}

fn parse_vtp_repeat(
    raw: &[RawLine],
    index: &mut usize,
    line: usize,
    rest: &str,
) -> Result<Vec<VtpOp>, ParseError> {
    let header = format!("vtp_repeat {rest}");
    let attrs = keyed_attrs(&header, line)?;
    let action = required_attr(&attrs, "action", line)?;
    let from = required_attr(&attrs, "from", line)?
        .parse::<u64>()
        .map_err(|_| ParseError::new(line, "from is not an integer"))?;
    let ids = ids_from_attrs(&attrs, line)?;
    *index += 1;
    if action == "delete" {
        let reason = attrs.get("reason").cloned().unwrap_or_default();
        let mut ops = Vec::new();
        for id in ids {
            let mut args = BTreeMap::new();
            if !reason.is_empty() {
                args.insert("reason".to_string(), reason.clone());
            }
            ops.push(VtpOp {
                action: action.clone(),
                id,
                args,
                fields: Vec::new(),
                raw: header.clone(),
            });
        }
        return Ok(ops);
    }
    let body_at = *index;
    while *index < raw.len() && raw[*index].text.trim() != "end" {
        *index += 1;
    }
    if *index >= raw.len() {
        return Err(ParseError::new(line, "vtp_repeat ended before `end`"));
    }
    let body = &raw[body_at..*index];
    *index += 1;
    let mut ops = Vec::new();
    for (offset, id) in ids.into_iter().enumerate() {
        let n = from + offset as u64;
        if action == "claim" {
            let rendered = body
                .iter()
                .map(|item| expand_id(item.text.trim(), n, &id))
                .collect::<Vec<_>>()
                .join("\n");
            ops.push(VtpOp {
                action: action.clone(),
                id,
                args: attrs.clone(),
                fields: Vec::new(),
                raw: rendered,
            });
        } else {
            let mut field_index = 0;
            let template_fields = take_fields(body, &mut field_index)?;
            if field_index != body.len() {
                return Err(ParseError::new(body[field_index].no, "extra line in vtp_repeat"));
            }
            ops.push(VtpOp {
                action: action.clone(),
                id: id.clone(),
                args: attrs.clone(),
                fields: expand_fields(&template_fields, n, &id),
                raw: header.clone(),
            });
        }
    }
    Ok(ops)
}

fn expand_fields(fields: &[VtxField], n: u64, record_id: &str) -> Vec<VtxField> {
    fields
        .iter()
        .map(|field| VtxField {
            path: expand_id(&field.path, n, record_id),
            nonce: field.nonce.as_ref().map(|nonce| expand_id(nonce, n, record_id)),
            value: expand_id(&field.value, n, record_id),
        })
        .collect()
}

fn tail_args(tokens: &[String]) -> BTreeMap<String, String> {
    let mut args = BTreeMap::new();
    for token in tokens.iter().skip(2) {
        if let Some((key, value)) = token.split_once('=') {
            args.insert(key.to_string(), unquote(value));
        }
    }
    args
}

fn parse_doc_header(line: &str, no: usize) -> Result<(String, BTreeMap<String, String>), ParseError> {
    let tokens = split_ws_quotes(line);
    if tokens.len() < 2 {
        return Err(ParseError::new(no, "document header is missing a version"));
    }
    let version = tokens[1].clone();
    let mut attrs = BTreeMap::new();
    for token in tokens.iter().skip(2) {
        if let Some((key, value)) = token.split_once('=') {
            attrs.insert(key.to_string(), unquote(value));
        } else {
            return Err(ParseError::new(no, format!("header token `{token}` is not key=value")));
        }
    }
    Ok((version, attrs))
}

fn join_raw(raw: &[RawLine]) -> String {
    let mut out = String::new();
    for line in raw {
        out.push_str(&line.text);
        out.push('\n');
    }
    out
}

fn take_fields(raw: &[RawLine], index: &mut usize) -> Result<Vec<VtxField>, ParseError> {
    let mut fields = Vec::new();
    while *index < raw.len() {
        let text = raw[*index].text.trim();
        if text.is_empty() {
            *index += 1;
            continue;
        }
        if text == "end" || text.starts_with("record ") || text.starts_with("repeat ") {
            break;
        }
        let Some(path) = text.strip_prefix("@ ") else {
            return Err(ParseError::new(raw[*index].no, format!("expected `@ path`, found `{text}`")));
        };
        let path = path.trim().to_string();
        let no = raw[*index].no;
        *index += 1;
        let mut nonce = None;
        if *index < raw.len() && raw[*index].text.trim().starts_with('~') {
            let token = raw[*index].text.trim();
            let hex = token.strip_prefix('~').unwrap_or(token).trim();
            if hex.is_empty() {
                return Err(ParseError::new(raw[*index].no, "nonce line is empty"));
            }
            nonce = Some(hex.to_string());
            *index += 1;
        }
        if *index >= raw.len() {
            return Err(ParseError::new(no, format!("field `{path}` ended before a value")));
        }
        let value_line = raw[*index].text.trim();
        let value = if value_line == "=|" {
            *index += 1;
            let mut parts = Vec::new();
            while *index < raw.len() && !raw[*index].text.trim().starts_with('/') {
                let row = raw[*index].text.trim();
                let Some(body) = row.strip_prefix('|') else {
                    return Err(ParseError::new(raw[*index].no, "multiline value line does not start with `|`"));
                };
                parts.push(decode_bar(body.trim_start()));
                *index += 1;
            }
            parts.join("\n")
        } else if let Some(rest) = value_line.strip_prefix("= ") {
            *index += 1;
            unquote(rest)
        } else if let Some(rest) = value_line.strip_prefix('=') {
            *index += 1;
            unquote(rest.trim())
        } else {
            return Err(ParseError::new(raw[*index].no, format!("expected `=` for `{path}`")));
        };
        if *index >= raw.len() || !raw[*index].text.trim().starts_with('/') {
            return Err(ParseError::new(no, format!("field `{path}` ended before `/`")));
        }
        let close = raw[*index].text.trim();
        let close_path = close.strip_prefix('/').unwrap_or(close).trim();
        if close_path != path {
            return Err(ParseError::new(
                raw[*index].no,
                format!("field close `{close_path}` does not match `{path}`"),
            ));
        }
        *index += 1;
        fields.push(VtxField { path, nonce, value });
    }
    Ok(fields)
}

fn decode_bar(text: &str) -> String {
    if let Some(head) = text.strip_suffix("\\r") {
        format!("{head}\r")
    } else {
        text.to_string()
    }
}
