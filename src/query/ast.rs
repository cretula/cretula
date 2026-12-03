// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The grammar and the syntax tree.
//!
//! ```text
//! query := ["count"] [or] ["group" "by" field {"," field}] ["order" "id"]
//!          ["after" value] ["limit" INT] ["as" "of" at] EOF
//! or    := and {"or" and}
//! and   := unary {"and" unary}
//! unary := "not" unary | "(" or ")" | pred
//! pred  := field "=" value | field "=" prefix | field "in" "(" value {"," value} ")"
//!        | field (">=" | "<=" | ">" | "<") num | field "between" num "and" num
//!        | "text" "~" STRING | "valid_at" "(" DATE ")" | "session" "=" HASH
//!        | ("claim" | "ref_status" | "same_family") "(" arg {"," arg} ")"
//! arg   := (BARE | STRING | "=") {BARE | STRING | "="}
//! field := BARE | STRING          value := BARE | STRING          num := BARE
//! at    := "commit" HASH | "time" TIME | "tag" BARE | "seal" HASH | "git" (BARE | STRING)
//! ```
//!
//! Keywords are ASCII lower case and only keywords where the grammar
//! expects them. Where an optional `or` may start, the tail keywords
//! `group`, `order`, `after`, `limit`, and `as` win, a leading `count` is
//! the keyword, and in a predicate position `not` and the built-in names
//! win; quote a field with one of those names (`"limit" = 5`,
//! `"count" = 1`, `"session" = x`). A prefix is a value followed *directly*
//! (no space) by `*`, and only after `=`.
//!
//! What parse checks: the grammar, the forms of `HASH`, `TIME`, the
//! `DATE` of `valid_at`, and `limit`, and the size limits. `num` is any
//! `BARE`: whether it is an `INT` or a `DATE` depends on the field and is
//! checked by [`Ast::bind`]. A query is usable only after parse **and**
//! bind both pass (and, when run, the capabilities it names exist);
//! callers such as stored scopes must not act on a parse alone.
//!
//! Provider arguments reach the provider as decoded tokens with spans
//! (escapes resolved, spacing gone); the provider checks their meaning and
//! reports mistakes as query errors at those spans.

use super::lex::{Tok, Token, lex};
use super::lit;
use super::{ErrorKind, MAX_DEPTH, MAX_GROUP_FIELDS, MAX_IN, MAX_LIMIT, MAX_QUERY_LEN, QueryError};
use crate::digest::Hash;

/// Byte range into the query text.
pub type Span = (usize, usize);

/// Whether a literal was written bare or in quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LitKind {
    /// `BARE`.
    Bare,
    /// `STRING` (escapes resolved).
    Quoted,
}

/// A literal or a field name as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lit {
    /// Text (escapes resolved).
    pub text: String,
    /// Bare or quoted.
    pub kind: LitKind,
    /// Where it is.
    pub span: Span,
}

/// A comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeOp {
    /// `>=`
    Ge,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `<`
    Lt,
}

/// Something answered by a registered provider, not by the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// `claim(...)`
    Claim,
    /// `ref_status(...)`
    RefStatus,
    /// `same_family(...)`
    SameFamily,
    /// `as of seal HASH`
    AsOfSeal,
    /// `as of git REV`
    AsOfGit,
}

impl Capability {
    /// Name as written in a query.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::RefStatus => "ref_status",
            Self::SameFamily => "same_family",
            Self::AsOfSeal => "as of seal",
            Self::AsOfGit => "as of git",
        }
    }
}

/// One token of a provider argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgToken {
    /// A bare or quoted word.
    Word(Lit),
    /// `=`
    Eq,
}

/// One comma-separated provider argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arg {
    /// Its tokens, in order.
    pub tokens: Vec<ArgToken>,
    /// Where it is.
    pub span: Span,
}

/// A predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PredKind {
    /// `field = value`
    Eq {
        /// Field.
        field: Lit,
        /// Value.
        value: Lit,
    },
    /// `field = prefix*`
    Prefix {
        /// Field.
        field: Lit,
        /// Prefix (without the `*`).
        prefix: Lit,
    },
    /// `field in (v, ...)`
    In {
        /// Field.
        field: Lit,
        /// Values.
        values: Vec<Lit>,
    },
    /// `field op num`
    Range {
        /// Field.
        field: Lit,
        /// Operator.
        op: RangeOp,
        /// Bound.
        value: Lit,
    },
    /// `field between lo and hi`
    Between {
        /// Field.
        field: Lit,
        /// Low end (included).
        lo: Lit,
        /// High end (included).
        hi: Lit,
    },
    /// `text ~ "..."`
    Text(Lit),
    /// `valid_at(DATE)`
    ValidAt(Lit),
    /// `session = HASH`
    Session(Hash),
    /// `claim(...)`, `ref_status(...)`, `same_family(...)`
    Call {
        /// Which provider.
        cap: Capability,
        /// Arguments as written.
        args: Vec<Arg>,
    },
}

/// A predicate and its span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pred {
    /// What it tests.
    pub kind: PredKind,
    /// Where it is.
    pub span: Span,
}

/// A boolean expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// Every part holds (two or more).
    And(Vec<Expr>),
    /// Some part holds (two or more).
    Or(Vec<Expr>),
    /// The part does not hold, among visible rows.
    Not(Box<Expr>),
    /// One predicate.
    Pred(Pred),
}

/// The snapshot `as of` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At {
    /// `commit HASH`
    Commit(Hash),
    /// `time TIME`, UTC milliseconds.
    Time(i64),
    /// `tag NAME` (the reference `tag/NAME`).
    Tag(String),
    /// `seal HASH`
    Seal(Hash),
    /// `git REV`
    Git(String),
}

/// One tail clause and its span, for error messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail {
    /// `group by ...`
    Group,
    /// `order id`
    Order,
    /// `after ...`
    After,
    /// `limit ...`
    Limit,
    /// `as of ...`
    AsOf,
}

const TAILS: [(&str, Tail); 5] = [
    ("group", Tail::Group),
    ("order", Tail::Order),
    ("after", Tail::After),
    ("limit", Tail::Limit),
    ("as", Tail::AsOf),
];

/// A parsed query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ast {
    /// `count` was given.
    pub count: bool,
    /// The condition; `None` is the whole table.
    pub expr: Option<Expr>,
    /// Fields after `group by`.
    pub group_by: Vec<Lit>,
    /// `order id` was written (it is the only order either way).
    pub order_id: bool,
    /// Value after `after`.
    pub after: Option<Lit>,
    /// `limit` and its span.
    pub limit: Option<(u32, Span)>,
    /// `as of` target and its span.
    pub at: Option<(At, Span)>,
}

fn err(kind: ErrorKind, span: Span, msg: impl Into<String>) -> QueryError {
    QueryError::new(kind, span, msg)
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
}

const BUILTINS: [&str; 6] = ["text", "valid_at", "session", "claim", "ref_status", "same_family"];

impl Parser {
    fn peek(&self) -> &Token {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(&self.peek().tok, Tok::Bare(s) if s == w)
    }

    fn eat_word(&mut self, w: &str) -> bool {
        if self.is_word(w) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, tok: &Tok, what: &str) -> Result<Token, QueryError> {
        if &self.peek().tok == tok {
            Ok(self.next())
        } else {
            Err(self.unexpected(what))
        }
    }

    fn expect_word(&mut self, w: &str) -> Result<Token, QueryError> {
        if self.is_word(w) {
            Ok(self.next())
        } else {
            Err(self.unexpected(&format!("`{w}`")))
        }
    }

    fn unexpected(&self, what: &str) -> QueryError {
        let t = self.peek();
        let found = match &t.tok {
            Tok::Eof => "end of query".to_owned(),
            Tok::Bare(s) => format!("`{s}`"),
            Tok::Str(_) => "a string".to_owned(),
            Tok::Star => "`*` (a prefix `*` goes right after the value of `=`)".to_owned(),
            other => format!("{other:?}"),
        };
        err(ErrorKind::Syntax, t.span, format!("expected {what}, found {found}"))
    }

    fn tail_here(&self) -> Option<Tail> {
        TAILS.iter().find(|(w, _)| self.is_word(w)).map(|(_, t)| *t)
    }

    /// A `BARE` or `STRING`.
    fn lit(&mut self, what: &str) -> Result<Lit, QueryError> {
        let t = self.peek().clone();
        let (text, kind) = match t.tok {
            Tok::Bare(s) => (s, LitKind::Bare),
            Tok::Str(s) => (s, LitKind::Quoted),
            _ => return Err(self.unexpected(what)),
        };
        self.next();
        Ok(Lit { text, kind, span: t.span })
    }

    fn bare(&mut self, what: &str) -> Result<Lit, QueryError> {
        if matches!(self.peek().tok, Tok::Bare(_)) {
            self.lit(what)
        } else {
            Err(self.unexpected(what))
        }
    }

    fn or(&mut self) -> Result<Expr, QueryError> {
        let mut parts = vec![self.and()?];
        while self.eat_word("or") {
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::Or(parts) })
    }

    fn and(&mut self) -> Result<Expr, QueryError> {
        let mut parts = vec![self.unary()?];
        while self.eat_word("and") {
            parts.push(self.unary()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Expr::And(parts) })
    }

    fn unary(&mut self) -> Result<Expr, QueryError> {
        let start = self.peek().span;
        let nests = self.is_word("not") || self.peek().tok == Tok::LParen;
        if nests {
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err(err(ErrorKind::Limit, start, format!("nesting deeper than {MAX_DEPTH}")));
            }
        }
        let out = if self.eat_word("not") {
            Expr::Not(Box::new(self.unary()?))
        } else if self.peek().tok == Tok::LParen {
            self.next();
            let e = self.or()?;
            self.expect(&Tok::RParen, "`)`")?;
            e
        } else {
            Expr::Pred(self.pred()?)
        };
        if nests {
            self.depth -= 1;
        }
        Ok(out)
    }

    fn pred(&mut self) -> Result<Pred, QueryError> {
        let start = self.peek().span.0;
        if let Tok::Bare(name) = &self.peek().tok
            && BUILTINS.contains(&name.as_str())
        {
            let name = name.clone();
            self.next();
            let kind = self.builtin(&name)?;
            return Ok(Pred {
                kind,
                span: (start, self.toks[self.pos - 1].span.1),
            });
        }
        let field = self.lit("a field, `not`, or `(`")?;
        let kind = match self.peek().tok.clone() {
            Tok::Eq => {
                self.next();
                let value = self.lit("a value")?;
                let star = self.peek();
                if star.tok == Tok::Star && star.span.0 == value.span.1 {
                    self.next();
                    PredKind::Prefix { field, prefix: value }
                } else {
                    PredKind::Eq { field, value }
                }
            }
            Tok::Ge | Tok::Le | Tok::Gt | Tok::Lt => {
                let op = match self.next().tok {
                    Tok::Ge => RangeOp::Ge,
                    Tok::Le => RangeOp::Le,
                    Tok::Gt => RangeOp::Gt,
                    _ => RangeOp::Lt,
                };
                let value = self.bare("a number or a date")?;
                PredKind::Range { field, op, value }
            }
            Tok::Bare(w) if w == "in" => {
                self.next();
                self.expect(&Tok::LParen, "`(`")?;
                let mut values = vec![self.in_value()?];
                while self.peek().tok == Tok::Comma {
                    self.next();
                    let v = self.in_value()?;
                    if values.len() == MAX_IN {
                        return Err(err(ErrorKind::Limit, v.span, format!("more than {MAX_IN} values in `in`")));
                    }
                    values.push(v);
                }
                self.expect(&Tok::RParen, "`,` or `)`")?;
                PredKind::In { field, values }
            }
            Tok::Bare(w) if w == "between" => {
                self.next();
                let lo = self.bare("a number or a date")?;
                self.expect_word("and")?;
                let hi = self.bare("a number or a date")?;
                PredKind::Between { field, lo, hi }
            }
            _ => return Err(self.unexpected("`=`, `in`, `between`, or a comparison")),
        };
        Ok(Pred {
            kind,
            span: (start, self.toks[self.pos - 1].span.1),
        })
    }

    fn in_value(&mut self) -> Result<Lit, QueryError> {
        let v = self.lit("a value")?;
        let star = self.peek();
        if star.tok == Tok::Star && star.span.0 == v.span.1 {
            return Err(err(ErrorKind::Syntax, star.span, "a prefix `*` is allowed only after `=`, not in `in (...)`"));
        }
        Ok(v)
    }

    fn builtin(&mut self, name: &str) -> Result<PredKind, QueryError> {
        match name {
            "text" => {
                self.expect(&Tok::Tilde, "`~`")?;
                match self.peek().tok {
                    Tok::Str(_) => Ok(PredKind::Text(self.lit("a string")?)),
                    _ => Err(self.unexpected("a quoted string")),
                }
            }
            "valid_at" => {
                self.expect(&Tok::LParen, "`(`")?;
                let d = self.bare("a date")?;
                if lit::parse_date(&d.text).is_none() {
                    return Err(err(ErrorKind::Syntax, d.span, "expected an existing date YYYY-MM-DD"));
                }
                self.expect(&Tok::RParen, "`)`")?;
                Ok(PredKind::ValidAt(d))
            }
            "session" => {
                self.expect(&Tok::Eq, "`=`")?;
                let h = self.bare("a 64-digit lower-case hex hash")?;
                let hash = lit::parse_hash(&h.text)
                    .ok_or_else(|| err(ErrorKind::Syntax, h.span, "expected a 64-digit lower-case hex hash"))?;
                Ok(PredKind::Session(hash))
            }
            _ => {
                let cap = match name {
                    "claim" => Capability::Claim,
                    "ref_status" => Capability::RefStatus,
                    _ => Capability::SameFamily,
                };
                self.expect(&Tok::LParen, "`(`")?;
                let mut args = Vec::new();
                loop {
                    args.push(self.arg()?);
                    if self.peek().tok == Tok::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RParen, "`,` or `)`")?;
                Ok(PredKind::Call { cap, args })
            }
        }
    }

    fn arg(&mut self) -> Result<Arg, QueryError> {
        let start = self.peek().span.0;
        let mut tokens = Vec::new();
        loop {
            match self.peek().tok {
                Tok::Bare(_) | Tok::Str(_) => tokens.push(ArgToken::Word(self.lit("an argument")?)),
                Tok::Eq => {
                    self.next();
                    tokens.push(ArgToken::Eq);
                }
                _ => break,
            }
        }
        if tokens.is_empty() {
            return Err(self.unexpected("an argument"));
        }
        Ok(Arg {
            tokens,
            span: (start, self.toks[self.pos - 1].span.1),
        })
    }

    fn at(&mut self) -> Result<At, QueryError> {
        let kind = self.bare("`commit`, `time`, `tag`, `seal`, or `git`")?;
        if !["commit", "time", "tag", "seal", "git"].contains(&kind.text.as_str()) {
            return Err(err(ErrorKind::Syntax, kind.span, "expected `commit`, `time`, `tag`, `seal`, or `git`"));
        }
        let arg = if kind.text == "git" {
            self.lit("a Git revision")?
        } else {
            self.bare("the target of `as of`")?
        };
        let hash = |a: &Lit| {
            lit::parse_hash(&a.text)
                .ok_or_else(|| err(ErrorKind::Syntax, a.span, "expected a 64-digit lower-case hex hash"))
        };
        match kind.text.as_str() {
            "commit" => Ok(At::Commit(hash(&arg)?)),
            "seal" => Ok(At::Seal(hash(&arg)?)),
            "time" => lit::parse_time(&arg.text)
                .map(At::Time)
                .ok_or_else(|| err(ErrorKind::Syntax, arg.span, "expected YYYY-MM-DDTHH:MM:SS[.mmm]Z")),
            "tag" => Ok(At::Tag(arg.text)),
            "git" => Ok(At::Git(arg.text)),
            _ => Err(err(
                ErrorKind::Syntax,
                kind.span,
                "expected `commit`, `time`, `tag`, `seal`, or `git`",
            )),
        }
    }
}

/// Parses query text. Checks the grammar, literal forms that the grammar
/// fixes (`HASH`, `TIME`, the `valid_at` date, `limit`), and the limits;
/// field types are checked by [`Ast::bind`]. A `limit` must be an `INT`
/// (within `i64`) before its range is checked, so a value past `i64` is
/// `Syntax`. Error spans start and end on scalar boundaries.
pub fn parse(text: &str) -> Result<Ast, QueryError> {
    if text.len() > MAX_QUERY_LEN {
        let mut start = MAX_QUERY_LEN;
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        return Err(err(
            ErrorKind::Limit,
            (start, text.len()),
            format!("query longer than {MAX_QUERY_LEN} bytes"),
        ));
    }
    let mut p = Parser {
        toks: lex(text)?,
        pos: 0,
        depth: 0,
    };
    let quote_hint = |p: &Parser, w: &str| {
        let next = p.toks.get(p.pos + 1).map(|t| &t.tok);
        let operator = matches!(next, Some(Tok::Eq | Tok::Ge | Tok::Le | Tok::Gt | Tok::Lt | Tok::Tilde))
            || matches!(next, Some(Tok::Bare(b)) if b == "in" || b == "between");
        operator.then(|| {
            err(
                ErrorKind::Syntax,
                p.peek().span,
                format!("`{w}` is a keyword here; quote a field with this name: \"{w}\""),
            )
        })
    };
    if p.is_word("count")
        && let Some(e) = quote_hint(&p, "count")
    {
        return Err(e);
    }
    let count = p.eat_word("count");
    if let Some(t) = p.tail_here() {
        let w = TAILS.iter().find(|(_, x)| *x == t).map_or("", |(w, _)| *w);
        if let Some(e) = quote_hint(&p, w) {
            return Err(e);
        }
    }
    let expr = if p.tail_here().is_some() || p.peek().tok == Tok::Eof {
        None
    } else {
        Some(p.or()?)
    };
    let mut ast = Ast {
        count,
        expr,
        group_by: Vec::new(),
        order_id: false,
        after: None,
        limit: None,
        at: None,
    };
    let mut spans: Vec<(Tail, Span)> = Vec::new();
    let mut seen = 0;
    while let Some(tail) = p.tail_here() {
        let idx = TAILS.iter().position(|(_, t)| *t == tail).unwrap_or(0);
        let start = p.peek().span;
        if idx < seen || spans.iter().any(|(t, _)| *t == tail) {
            return Err(err(ErrorKind::Syntax, start, "tail clauses go in the order group, order, after, limit, as of, each at most once"));
        }
        seen = idx + 1;
        p.next();
        match tail {
            Tail::Group => {
                p.expect_word("by")?;
                ast.group_by.push(p.lit("a field")?);
                while p.peek().tok == Tok::Comma {
                    p.next();
                    let f = p.lit("a field")?;
                    if ast.group_by.len() == MAX_GROUP_FIELDS {
                        return Err(err(ErrorKind::Limit, f.span, format!("more than {MAX_GROUP_FIELDS} group fields")));
                    }
                    ast.group_by.push(f);
                }
            }
            Tail::Order => {
                p.expect_word("id")?;
                ast.order_id = true;
            }
            Tail::After => ast.after = Some(p.lit("an id")?),
            Tail::Limit => {
                let n = p.bare("a whole number")?;
                let Some(v) = lit::parse_int(&n.text) else {
                    return Err(err(ErrorKind::Syntax, n.span, "expected a whole number"));
                };
                if v < 1 {
                    return Err(err(ErrorKind::Param, n.span, "limit must be at least 1"));
                }
                if v > i64::from(MAX_LIMIT) {
                    return Err(err(ErrorKind::Limit, n.span, format!("limit above {MAX_LIMIT}")));
                }
                ast.limit = Some((u32::try_from(v).unwrap_or(MAX_LIMIT), n.span));
            }
            Tail::AsOf => {
                p.expect_word("of")?;
                let at = p.at()?;
                ast.at = Some((at, (start.0, p.toks[p.pos - 1].span.1)));
            }
        }
        spans.push((tail, (start.0, p.toks[p.pos - 1].span.1)));
    }
    if p.peek().tok != Tok::Eof {
        let what = if ast.expr.is_some() { "`and`, `or`, a tail clause, or the end" } else { "a condition or a tail clause" };
        return Err(p.unexpected(what));
    }
    let span_of = |t: Tail| spans.iter().find(|(x, _)| *x == t).map(|(_, s)| *s);
    if ast.count {
        for t in [Tail::Order, Tail::After, Tail::Limit] {
            if let Some(s) = span_of(t) {
                return Err(err(ErrorKind::Param, s, "`count` takes no `order`, `after`, or `limit`"));
            }
        }
    } else if let Some(s) = span_of(Tail::Group) {
        return Err(err(ErrorKind::Param, s, "`group by` needs `count`"));
    }
    Ok(ast)
}
