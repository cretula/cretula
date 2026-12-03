// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Recursive-descent parser for the frozen query grammar.
//! Keywords are ASCII lowercase and only in their grammar position.

use super::date::{parse_date, two};
use super::{ErrorKind, QueryError, MAX_DEPTH, MAX_GROUP_FIELDS, MAX_IN, MAX_LIMIT, MAX_QUERY_LEN};

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Ast {
    pub count: bool,
    pub expr: Option<Ex>,
    pub group: Vec<String>,
    pub order: bool,
    pub after: Option<String>,
    pub limit: Option<u32>,
    pub at: Option<At>,
}

#[derive(Clone, Debug)]
pub enum Ex {
    Or(Vec<Ex>),
    And(Vec<Ex>),
    Not(Box<Ex>),
    Pred(Pr),
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub enum Pr {
    Eq(String, Val),
    Prefix(String, String),
    In(String, Vec<Val>),
    Cmp(String, Op, Num),
    Between(String, Num, Num),
    Text(String),
    ValidAt(i32),
    Session(String),
    Cap(String),
}

#[derive(Clone, Debug)]
pub enum Val {
    Bare(String),
    Str(String),
}

impl Val {
    pub fn bare(&self) -> Option<&str> {
        match self {
            Self::Bare(s) => Some(s),
            Self::Str(_) => None,
        }
    }

    pub fn text(&self) -> &str {
        match self {
            Self::Bare(s) | Self::Str(s) => s,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Gt,
    Ge,
    Lt,
    Le,
}

/// A `num` is any bare word. `bind` decides whether it is an int or a date.
#[derive(Clone, Debug)]
pub struct Num {
    pub text: String,
    pub span: (usize, usize),
}

#[derive(Clone, Debug)]
pub enum At {
    Commit(String),
    Time,
    Tag,
    Seal,
    Git,
}

#[derive(Clone, Debug)]
struct Tok {
    kind: Kind,
    span: (usize, usize),
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Bare,
    Str,
    PreBare,
    PreStr,
    Lp,
    Rp,
    Comma,
    Eq,
    Ge,
    Le,
    Gt,
    Lt,
    Tilde,
    Star,
}

struct P<'a> {
    src: &'a str,
    toks: Vec<Tok>,
    i: usize,
}

pub fn parse(src: &str) -> Result<Ast, QueryError> {
    if src.len() > MAX_QUERY_LEN {
        return Err(QueryError::new(ErrorKind::Limit, (0, src.len()), "query is longer than 16 KiB"));
    }
    let toks = tokenize(src)?;
    let mut p = P { src, toks, i: 0 };
    p.query()
}

impl<'a> P<'a> {
    fn query(&mut self) -> Result<Ast, QueryError> {
        self.quote_tail_field()?;
        let count = self.eat_bare("count");
        self.quote_tail_field()?;
        let expr = if self.eof() || self.starts_tail() {
            None
        } else {
            Some(self.parse_or(0)?)
        };
        self.quote_tail_field()?;
        let mut group = Vec::new();
        if self.peek_bare("group") && self.peek_bare_at(1, "by") {
            self.bump();
            self.bump();
            loop {
                group.push(self.parse_field()?);
                if !self.eat_kind(Kind::Comma) {
                    break;
                }
            }
            if group.len() > MAX_GROUP_FIELDS {
                return Err(self.err(ErrorKind::Limit, self.prev_span(), "too many group fields"));
            }
        }
        let order = if self.eat_bare("order") {
            if !self.eat_bare("id") {
                return Err(self.err(ErrorKind::Syntax, self.here(), "order id is the only order"));
            }
            true
        } else {
            false
        };
        let after = if self.peek_bare("after") && self.peek_value_at(1) {
            self.bump();
            Some(self.parse_value()?.text().to_string())
        } else {
            None
        };
        let limit = if self.peek_bare("limit") && self.peek_int_at(1) {
            self.bump();
            Some(self.parse_limit()?)
        } else {
            None
        };
        let at = if self.peek_bare("as") && self.peek_bare_at(1, "of") {
            self.bump();
            self.bump();
            Some(self.parse_at()?)
        } else {
            None
        };
        if !self.eof() {
            return Err(self.err(ErrorKind::Syntax, self.here(), "unexpected trailing input"));
        }
        if count && (order || after.is_some() || limit.is_some()) {
            return Err(QueryError::new(
                ErrorKind::Param,
                (0, self.src.len()),
                "count does not take order, after, or limit",
            ));
        }
        if !group.is_empty() && !count {
            return Err(QueryError::new(ErrorKind::Param, (0, self.src.len()), "group by requires count"));
        }
        Ok(Ast { count, expr, group, order, after, limit, at })
    }

    fn starts_tail(&self) -> bool {
        ["group", "order", "after", "limit", "as"].iter().any(|w| self.peek_bare(w))
    }

    fn quote_tail_field(&self) -> Result<(), QueryError> {
        let Some(word) = self.peek().filter(|t| t.kind == Kind::Bare).map(|t| t.text.clone()) else {
            return Ok(());
        };
        if !matches!(word.as_str(), "count" | "group" | "order" | "after" | "limit" | "as") {
            return Ok(());
        }
        if !self.next_is_operator() {
            return Ok(());
        }
        Err(QueryError::new(
            ErrorKind::Syntax,
            self.here(),
            format!("`{word}` is a keyword here; quote a field with this name: \"{word}\""),
        ))
    }

    fn next_is_operator(&self) -> bool {
        match self.toks.get(self.i + 1).map(|t| &t.kind) {
            Some(Kind::Eq | Kind::Ge | Kind::Le | Kind::Gt | Kind::Lt | Kind::Tilde) => true,
            Some(Kind::Bare) => matches!(self.toks[self.i + 1].text.as_str(), "in" | "between"),
            _ => false,
        }
    }

    fn parse_or(&mut self, depth: u32) -> Result<Ex, QueryError> {
        self.depth(depth)?;
        let mut xs = vec![self.parse_and(depth)?];
        while self.eat_bare("or") {
            xs.push(self.parse_and(depth)?);
        }
        Ok(flatten(xs, true))
    }

    fn parse_and(&mut self, depth: u32) -> Result<Ex, QueryError> {
        self.depth(depth)?;
        let mut xs = vec![self.parse_unary(depth)?];
        while self.eat_bare("and") {
            xs.push(self.parse_unary(depth)?);
        }
        Ok(flatten(xs, false))
    }

    fn parse_unary(&mut self, depth: u32) -> Result<Ex, QueryError> {
        self.depth(depth)?;
        if self.eat_bare("not") {
            return Ok(Ex::Not(Box::new(self.parse_unary(depth + 1)?)));
        }
        if self.eat_kind(Kind::Lp) {
            let e = self.parse_or(depth + 1)?;
            self.expect(Kind::Rp, "unclosed '('")?;
            return Ok(e);
        }
        Ok(Ex::Pred(self.parse_pred()?))
    }

    fn parse_pred(&mut self) -> Result<Pr, QueryError> {
        if self.peek_bare("text") && self.peek_kind_at(1, Kind::Tilde) {
            self.bump();
            self.bump();
            let t = self.expect_kind(Kind::Str, "text ~ wants a string")?;
            return Ok(Pr::Text(t.text));
        }
        if self.peek_bare("valid_at") && self.peek_kind_at(1, Kind::Lp) {
            self.bump();
            self.bump();
            let t = self.expect_kind(Kind::Bare, "valid_at wants a date")?;
            let days = parse_date(&t.text).ok_or_else(|| {
                QueryError::new(ErrorKind::Syntax, t.span, "invalid date")
            })?;
            self.expect(Kind::Rp, "unclosed valid_at")?;
            return Ok(Pr::ValidAt(days));
        }
        if self.peek_bare("session") && self.peek_kind_at(1, Kind::Eq) {
            self.bump();
            self.bump();
            let t = self.expect_kind(Kind::Bare, "session wants a hash")?;
            if !is_hash(&t.text) {
                return Err(QueryError::new(ErrorKind::Syntax, t.span, "session wants 64 lowercase hex digits"));
            }
            return Ok(Pr::Session(t.text));
        }
        if let Some(name) = self.peek_cap() {
            self.bump();
            self.skip_parens()?;
            return Ok(Pr::Cap(name));
        }
        let field = self.parse_field()?;
        if self.eat_kind(Kind::Eq) {
            if self.peek_prefix() {
                let t = self.bump().unwrap();
                return Ok(Pr::Prefix(field, t.text));
            }
            return Ok(Pr::Eq(field, self.parse_value()?));
        }
        if self.eat_bare("in") {
            self.expect(Kind::Lp, "in wants '('")?;
            let mut vals = Vec::new();
            loop {
                vals.push(self.parse_value()?);
                if vals.len() > MAX_IN {
                    return Err(self.err(ErrorKind::Limit, self.here(), "too many in values"));
                }
                if !self.eat_kind(Kind::Comma) {
                    break;
                }
            }
            self.expect(Kind::Rp, "unclosed in")?;
            return Ok(Pr::In(field, vals));
        }
        if let Some(op) = self.eat_op() {
            return Ok(Pr::Cmp(field, op, self.parse_num()?));
        }
        if self.eat_bare("between") {
            let lo = self.parse_num()?;
            if !self.eat_bare("and") {
                return Err(self.err(ErrorKind::Syntax, self.here(), "between wants and"));
            }
            let hi = self.parse_num()?;
            return Ok(Pr::Between(field, lo, hi));
        }
        Err(self.err(ErrorKind::Syntax, self.here(), "expected a predicate"))
    }

    fn parse_at(&mut self) -> Result<At, QueryError> {
        if self.eat_bare("commit") {
            let t = self.expect_kind(Kind::Bare, "commit wants a hash")?;
            if !is_hash(&t.text) {
                return Err(QueryError::new(ErrorKind::Syntax, t.span, "commit wants 64 lowercase hex digits"));
            }
            return Ok(At::Commit(t.text));
        }
        if self.eat_bare("time") {
            let t = self.expect_kind(Kind::Bare, "time wants a timestamp")?;
            if !is_time(&t.text) {
                return Err(QueryError::new(ErrorKind::Syntax, t.span, "invalid time"));
            }
            return Ok(At::Time);
        }
        if self.eat_bare("tag") {
            self.expect_kind(Kind::Bare, "tag wants a name")?;
            return Ok(At::Tag);
        }
        if self.eat_bare("seal") {
            let t = self.expect_kind(Kind::Bare, "seal wants a hash")?;
            if !is_hash(&t.text) {
                return Err(QueryError::new(ErrorKind::Syntax, t.span, "seal wants 64 lowercase hex digits"));
            }
            return Ok(At::Seal);
        }
        if self.eat_bare("git") {
            let t = self.bump().ok_or_else(|| self.err(ErrorKind::Syntax, self.here(), "git wants a revision"))?;
            if !matches!(t.kind, Kind::Bare | Kind::Str) {
                return Err(QueryError::new(ErrorKind::Syntax, t.span, "git wants a revision"));
            }
            return Ok(At::Git);
        }
        Err(self.err(ErrorKind::Syntax, self.here(), "unknown as of"))
    }

    fn parse_field(&mut self) -> Result<String, QueryError> {
        let t = self.bump().ok_or_else(|| self.err(ErrorKind::Syntax, self.here(), "expected a field"))?;
        match t.kind {
            Kind::Bare | Kind::Str => Ok(t.text),
            _ => Err(QueryError::new(ErrorKind::Syntax, t.span, "expected a field")),
        }
    }

    fn parse_value(&mut self) -> Result<Val, QueryError> {
        let t = self.bump().ok_or_else(|| self.err(ErrorKind::Syntax, self.here(), "expected a value"))?;
        match t.kind {
            Kind::Bare => Ok(Val::Bare(t.text)),
            Kind::Str => Ok(Val::Str(t.text)),
            _ => Err(QueryError::new(ErrorKind::Syntax, t.span, "expected a value")),
        }
    }

    fn parse_num(&mut self) -> Result<Num, QueryError> {
        let t = self.expect_kind(Kind::Bare, "expected a number or date")?;
        Ok(Num { text: t.text, span: t.span })
    }

    fn parse_limit(&mut self) -> Result<u32, QueryError> {
        let t = self.expect_kind(Kind::Bare, "limit wants an integer")?;
        if !is_int_shape(&t.text) {
            return Err(QueryError::new(ErrorKind::Syntax, t.span, "limit wants an integer"));
        }
        let Some(n) = parse_i64(&t.text) else {
            return Err(QueryError::new(ErrorKind::Syntax, t.span, "limit wants an integer"));
        };
        if n < 1 {
            return Err(QueryError::new(ErrorKind::Param, t.span, "limit must be at least 1"));
        }
        if n > i64::from(MAX_LIMIT) {
            return Err(QueryError::new(ErrorKind::Limit, t.span, "limit must be 1..=10000"));
        }
        Ok(n as u32)
    }

    fn skip_parens(&mut self) -> Result<(), QueryError> {
        self.expect(Kind::Lp, "expected '('")?;
        let mut depth = 1i32;
        while depth > 0 {
            let Some(t) = self.bump() else {
                return Err(self.err(ErrorKind::Syntax, self.here(), "unclosed '('"));
            };
            match t.kind {
                Kind::Lp => depth += 1,
                Kind::Rp => depth -= 1,
                _ => {}
            }
        }
        Ok(())
    }

    fn depth(&self, depth: u32) -> Result<(), QueryError> {
        if depth > MAX_DEPTH {
            Err(self.err(ErrorKind::Limit, self.here(), "query is nested too deeply"))
        } else {
            Ok(())
        }
    }

    fn peek_cap(&self) -> Option<String> {
        let t = self.peek()?;
        if t.kind != Kind::Bare || !self.peek_kind_at(1, Kind::Lp) {
            return None;
        }
        if matches!(t.text.as_str(), "claim" | "ref_status" | "same_family") {
            Some(t.text.clone())
        } else {
            None
        }
    }

    fn eat_op(&mut self) -> Option<Op> {
        let kind = self.peek()?.kind;
        let op = match kind {
            Kind::Gt => Op::Gt,
            Kind::Ge => Op::Ge,
            Kind::Lt => Op::Lt,
            Kind::Le => Op::Le,
            _ => return None,
        };
        self.bump();
        Some(op)
    }

    fn peek_prefix(&self) -> bool {
        matches!(self.peek().map(|t| t.kind), Some(Kind::PreBare | Kind::PreStr))
    }

    fn peek_value_at(&self, n: usize) -> bool {
        matches!(self.toks.get(self.i + n).map(|t| t.kind), Some(Kind::Bare | Kind::Str))
    }

    fn peek_int_at(&self, n: usize) -> bool {
        match self.toks.get(self.i + n) {
            Some(t) if t.kind == Kind::Bare => parse_i64(&t.text).is_some(),
            _ => false,
        }
    }

    fn peek_kind_at(&self, n: usize, kind: Kind) -> bool {
        self.toks.get(self.i + n).is_some_and(|t| t.kind == kind)
    }

    fn peek_bare_at(&self, n: usize, word: &str) -> bool {
        match self.toks.get(self.i + n) {
            Some(t) if t.kind == Kind::Bare => t.text == word,
            _ => false,
        }
    }

    fn peek_bare(&self, word: &str) -> bool {
        self.peek_bare_at(0, word)
    }

    fn eat_bare(&mut self, word: &str) -> bool {
        if self.peek_bare(word) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn eat_kind(&mut self, kind: Kind) -> bool {
        if self.peek().is_some_and(|t| t.kind == kind) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: Kind, msg: &str) -> Result<(), QueryError> {
        if self.eat_kind(kind) {
            Ok(())
        } else {
            Err(self.err(ErrorKind::Syntax, self.here(), msg))
        }
    }

    fn expect_kind(&mut self, kind: Kind, msg: &str) -> Result<Tok, QueryError> {
        match self.bump() {
            Some(t) if t.kind == kind => Ok(t),
            Some(t) => Err(QueryError::new(ErrorKind::Syntax, t.span, msg)),
            None => Err(self.err(ErrorKind::Syntax, self.here(), msg)),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.i).cloned();
        if t.is_some() {
            self.i += 1;
        }
        t
    }

    fn eof(&self) -> bool {
        self.i >= self.toks.len()
    }

    fn here(&self) -> (usize, usize) {
        self.peek().map(|t| t.span).unwrap_or_else(|| {
            let n = self.src.len();
            (n, n)
        })
    }

    fn prev_span(&self) -> (usize, usize) {
        if self.i == 0 {
            return self.here();
        }
        self.toks.get(self.i - 1).map(|t| t.span).unwrap_or_else(|| self.here())
    }

    fn err(&self, kind: ErrorKind, span: (usize, usize), msg: &str) -> QueryError {
        QueryError::new(kind, span, msg)
    }
}

fn flatten(xs: Vec<Ex>, or: bool) -> Ex {
    if xs.len() == 1 {
        xs.into_iter().next().unwrap()
    } else if or {
        Ex::Or(xs)
    } else {
        Ex::And(xs)
    }
}

pub fn is_int_shape(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_date_shape(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

pub fn parse_i64(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (neg, digs) = if b[0] == b'-' {
        if b.len() == 1 {
            return None;
        }
        (true, &b[1..])
    } else {
        (false, b)
    };
    if digs.is_empty() || !digs.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut n: u64 = 0;
    for c in digs {
        n = n.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    if neg {
        if n == 0 {
            return Some(0);
        }
        if n == i64::MAX as u64 + 1 {
            return Some(i64::MIN);
        }
        if n > i64::MAX as u64 {
            return None;
        }
        Some(-(n as i64))
    } else if n > i64::MAX as u64 {
        None
    } else {
        Some(n as i64)
    }
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    let frac = if b.len() == 20 {
        false
    } else if b.len() == 24 {
        true
    } else {
        return false;
    };
    if parse_date(s.get(..10).unwrap_or("")).is_none() {
        return false;
    }
    if b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let Some(hh) = two(b, 11) else { return false };
    let Some(mm) = two(b, 14) else { return false };
    let Some(ss) = two(b, 17) else { return false };
    if hh > 23 || mm > 59 || ss > 59 {
        return false;
    }
    if frac {
        b[19] == b'.' && b[23] == b'Z' && b[20..23].iter().all(|c| c.is_ascii_digit())
    } else {
        b[19] == b'Z'
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>, QueryError> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = ch_at(src, i);
        let clen = c.len_utf8();
        if matches!(c, ' ' | '\t' | '\n' | '\r') {
            i += 1;
            continue;
        }
        if is_bad_gap(c) {
            return Err(QueryError::new(ErrorKind::Syntax, (i, i + clen), "illegal character outside a string"));
        }
        if c == '"' {
            let (text, ni, prefix) = parse_string(src, i)?;
            let kind = if prefix { Kind::PreStr } else { Kind::Str };
            out.push(Tok { kind, span: (i, ni), text });
            i = ni;
            continue;
        }
        if let Some((kind, n)) = punct(b, i) {
            out.push(Tok { kind, span: (i, i + n), text: src[i..i + n].to_string() });
            i += n;
            continue;
        }
        let start = i;
        while i < b.len() {
            let c = ch_at(src, i);
            if stops_bare(c) {
                break;
            }
            i += c.len_utf8();
        }
        if start == i {
            return Err(QueryError::new(ErrorKind::Syntax, (i, i + clen), "unexpected character"));
        }
        let mut end = i;
        let prefix = i < b.len() && b[i] == b'*';
        if prefix {
            end += 1;
            i += 1;
        }
        let kind = if prefix { Kind::PreBare } else { Kind::Bare };
        out.push(Tok { kind, span: (start, end), text: src[start..if prefix { end - 1 } else { end }].to_string() });
    }
    Ok(out)
}

fn parse_string(src: &str, start: usize) -> Result<(String, usize, bool), QueryError> {
    let b = src.as_bytes();
    let mut i = start + 1;
    let mut out = String::new();
    while i < b.len() {
        let c = ch_at(src, i);
        if c == '"' {
            i += 1;
            let prefix = i < b.len() && b[i] == b'*';
            if prefix {
                i += 1;
            }
            return Ok((out, i, prefix));
        }
        if c == '\\' {
            i += 1;
            if i >= b.len() {
                return Err(QueryError::new(ErrorKind::Syntax, (start, src.len()), "bad escape"));
            }
            let e = ch_at(src, i);
            match e {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let (ch, ni) = parse_u(src, i)?;
                    out.push(ch);
                    i = ni;
                    continue;
                }
                _ => {
                    return Err(QueryError::new(ErrorKind::Syntax, (i - 1, i + e.len_utf8()), "bad escape"));
                }
            }
            i += e.len_utf8();
            continue;
        }
        if (c as u32) < 0x20 || c == '\u{7F}' {
            return Err(QueryError::new(
                ErrorKind::Syntax,
                (i, i + c.len_utf8()),
                "raw control character in a string",
            ));
        }
        out.push(c);
        i += c.len_utf8();
    }
    Err(QueryError::new(ErrorKind::Syntax, (start, src.len()), "unclosed string"))
}

fn parse_u(src: &str, u_at: usize) -> Result<(char, usize), QueryError> {
    let b = src.as_bytes();
    if u_at + 1 >= b.len() || b[u_at + 1] != b'{' {
        return Err(QueryError::new(ErrorKind::Syntax, (u_at - 1, u_at + 1), "bad unicode escape"));
    }
    let hex_at = u_at + 2;
    let mut i = hex_at;
    while i < b.len() && i - hex_at < 6 && b[i].is_ascii_hexdigit() {
        i += 1;
    }
    if i == hex_at || i >= b.len() || b[i] != b'}' {
        return Err(QueryError::new(ErrorKind::Syntax, (u_at - 1, i.min(b.len())), "bad unicode escape"));
    }
    let hex = &src[hex_at..i];
    let code = u32::from_str_radix(hex, 16).map_err(|_| {
        QueryError::new(ErrorKind::Syntax, (u_at - 1, i + 1), "bad unicode escape")
    })?;
    let Some(ch) = char::from_u32(code) else {
        return Err(QueryError::new(ErrorKind::Syntax, (u_at - 1, i + 1), "not a unicode scalar"));
    };
    Ok((ch, i + 1))
}

fn punct(b: &[u8], i: usize) -> Option<(Kind, usize)> {
    let c = b[i];
    if c == b'>' && b.get(i + 1) == Some(&b'=') {
        return Some((Kind::Ge, 2));
    }
    if c == b'<' && b.get(i + 1) == Some(&b'=') {
        return Some((Kind::Le, 2));
    }
    let kind = match c {
        b'(' => Kind::Lp,
        b')' => Kind::Rp,
        b',' => Kind::Comma,
        b'=' => Kind::Eq,
        b'>' => Kind::Gt,
        b'<' => Kind::Lt,
        b'~' => Kind::Tilde,
        b'*' => Kind::Star,
        _ => return None,
    };
    Some((kind, 1))
}

fn stops_bare(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '"' | '(' | ')' | ',' | '=' | '>' | '<' | '~' | '*')
        || is_bad_gap(c)
}

fn is_bad_gap(c: char) -> bool {
    let u = c as u32;
    (u < 0x20 && !matches!(c, ' ' | '\t' | '\n' | '\r')) || c == '\u{7F}' || c == '\u{A0}' || c == '\u{3000}'
}

fn ch_at(s: &str, i: usize) -> char {
    s[i..].chars().next().unwrap()
}
