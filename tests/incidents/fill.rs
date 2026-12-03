// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `{000}` / `{n}` / `{id}` expansion shared by vtx, vtp, and history templates.

use super::model::ParseError;

/// Widest inclusive range in the scripts is a14's `from=1 to=55000`.
const RANGE_CAP: u64 = 55_000;

pub fn fill_template(template: &str, n: u64) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(rest);
            return out;
        };
        let token = &after[..end];
        if token == "n" {
            out.push_str(&n.to_string());
        } else if !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()) {
            out.push_str(&format!("{n:0width$}", width = token.len()));
        } else {
            out.push('{');
            out.push_str(token);
            out.push('}');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

pub fn expand_id(template: &str, n: u64, record_id: &str) -> String {
    fill_template(&template.replace("{id}", record_id), n)
}

pub fn id_range(
    from: u64,
    to: u64,
    template: &str,
    line: usize,
) -> Result<Vec<String>, ParseError> {
    if to < from {
        return Err(ParseError::new(line, format!("range {from}..{to} is backwards")));
    }
    let count = to - from + 1;
    if count > RANGE_CAP {
        return Err(ParseError::new(line, format!("range {from}..{to} is wider than {RANGE_CAP}")));
    }
    let mut ids = Vec::new();
    for n in from..=to {
        ids.push(fill_template(template, n));
    }
    Ok(ids)
}
