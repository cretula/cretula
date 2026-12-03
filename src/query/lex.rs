// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The lexer: byte rules only, no Unicode tables.
//!
//! `!` followed directly by `=` outside quotes is an error (there is no
//! `!=`); a field really named with a trailing `!` is written quoted.

use super::{ErrorKind, QueryError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    LParen,
    RParen,
    Comma,
    Eq,
    Ge,
    Le,
    Gt,
    Lt,
    Tilde,
    Star,
    Bare(String),
    Str(String),
    Eof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    pub tok: Tok,
    pub span: (usize, usize),
}

fn syntax(span: (usize, usize), msg: &str) -> QueryError {
    QueryError::new(ErrorKind::Syntax, span, msg)
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn is_punct(c: char) -> bool {
    matches!(c, '(' | ')' | ',' | '=' | '>' | '<' | '~' | '*' | '"')
}

/// Characters refused outside quotes: other C0 controls, DEL, U+00A0, and
/// U+3000 (input-method slips).
fn is_refused(c: char) -> bool {
    (c < ' ' && !is_space(c)) || c == '\u{7F}' || c == '\u{A0}' || c == '\u{3000}'
}

pub(crate) fn lex(text: &str) -> Result<Vec<Token>, QueryError> {
    let mut out = Vec::new();
    let mut it = text.char_indices().peekable();
    while let Some(&(i, c)) = it.peek() {
        let end = i + c.len_utf8();
        if is_space(c) {
            it.next();
            continue;
        }
        if is_refused(c) {
            let what = match c {
                '\u{A0}' => "no-break space (U+00A0) outside quotes",
                '\u{3000}' => "ideographic space (U+3000) outside quotes",
                _ => "control character outside quotes",
            };
            return Err(syntax((i, end), what));
        }
        let single = match c {
            '(' => Some(Tok::LParen),
            ')' => Some(Tok::RParen),
            ',' => Some(Tok::Comma),
            '=' => Some(Tok::Eq),
            '~' => Some(Tok::Tilde),
            '*' => Some(Tok::Star),
            _ => None,
        };
        if let Some(tok) = single {
            it.next();
            out.push(Token { tok, span: (i, end) });
            continue;
        }
        if c == '>' || c == '<' {
            it.next();
            let eq = matches!(it.peek(), Some(&(_, '=')));
            if eq {
                it.next();
            }
            let tok = match (c, eq) {
                ('>', true) => Tok::Ge,
                ('>', false) => Tok::Gt,
                (_, true) => Tok::Le,
                _ => Tok::Lt,
            };
            out.push(Token {
                tok,
                span: (i, if eq { end + 1 } else { end }),
            });
            continue;
        }
        if c == '"' {
            it.next();
            let mut s = String::new();
            let mut closed = None;
            while let Some((j, d)) = it.next() {
                match d {
                    '"' => {
                        closed = Some(j + 1);
                        break;
                    }
                    '\\' => {
                        let Some((k, e)) = it.next() else {
                            return Err(syntax((j, text.len()), "unterminated escape"));
                        };
                        match e {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'u' => s.push(unicode_escape(text, j, &mut it)?),
                            _ => return Err(syntax((j, k + e.len_utf8()), "unknown escape")),
                        }
                    }
                    d if d < ' ' || d == '\u{7F}' => {
                        return Err(syntax((j, j + 1), "raw control character in a string; use an escape"));
                    }
                    d => s.push(d),
                }
            }
            let Some(close) = closed else {
                return Err(syntax((i, text.len()), "unterminated string"));
            };
            out.push(Token {
                tok: Tok::Str(s),
                span: (i, close),
            });
            continue;
        }
        let mut stop = text.len();
        while let Some(&(j, d)) = it.peek() {
            if is_space(d) || is_punct(d) || is_refused(d) {
                stop = j;
                break;
            }
            if d == '!' && text[j + 1..].starts_with('=') {
                return Err(syntax((j, j + 2), "there is no `!=`; write `not field = value`"));
            }
            it.next();
        }
        out.push(Token {
            tok: Tok::Bare(text[i..stop].to_owned()),
            span: (i, stop),
        });
    }
    out.push(Token {
        tok: Tok::Eof,
        span: (text.len(), text.len()),
    });
    Ok(out)
}

/// `\u{1 to 6 hex digits}` naming a Unicode scalar; `start` is the
/// backslash.
fn unicode_escape(
    text: &str,
    start: usize,
    it: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> Result<char, QueryError> {
    let bad = |end: usize| syntax((start, end), "bad \\u{...} escape");
    match it.next() {
        Some((_, '{')) => {}
        Some((k, c)) => return Err(bad(k + c.len_utf8())),
        None => return Err(bad(text.len())),
    }
    let mut v: u32 = 0;
    let mut n = 0;
    loop {
        match it.next() {
            Some((k, '}')) => {
                if n == 0 {
                    return Err(bad(k + 1));
                }
                return char::from_u32(v).ok_or_else(|| bad(k + 1));
            }
            Some((k, c)) => {
                let Some(d) = c.to_digit(16) else {
                    return Err(bad(k + c.len_utf8()));
                };
                n += 1;
                if n > 6 {
                    return Err(bad(k + 1));
                }
                v = v * 16 + d;
            }
            None => return Err(bad(text.len())),
        }
    }
}
