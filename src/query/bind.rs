// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Type binding: literals become typed keys under the table's spec.
//!
//! - A declared field takes literals of its type: `str` and `ref` any
//!   `BARE` or `STRING`; `int` only an `INT`; `bool` only `true`/`false`;
//!   `date` only a `DATE`. Anything else is `Type`.
//! - An undeclared field (brute force only): a `STRING` is a str; a `BARE`
//!   is an int when it is an `INT`, a bool when it is `true`/`false`, and a
//!   str otherwise.
//! - Values compare by type and canonical value: `Str("1")`, `Int(1)`,
//!   `Num("1.0")`, and `Ref("1")` all differ. A stored value of another
//!   type than declared is simply not equal. `num` fields currently accept
//!   no predicate (`Unsupported`).
//! - Comparisons and `between` need a field declared `int` or `date`.

use super::ast::{Arg, Ast, At, Capability, Expr, Lit, LitKind, PredKind, RangeOp, Span};
use super::lit;
use super::spec::{FieldType, IndexSpec};
use super::{DEFAULT_LIMIT, ErrorKind, QueryError};
use crate::ce::Value;
use crate::digest::Hash;
use crate::record::Record;
use crate::text;

/// A typed value as compared, faceted, and grouped.
///
/// Keys order by type tag first ([`FieldType::tag`]: str, ref, int, bool,
/// date, num), then by value (numbers by value, text by bytes, `false`
/// before `true`); groups come out in this order. An undeclared field
/// keeps `num` values as `Num` keys of their original text, so `1.0` and
/// `1.00` are different groups; a query literal never makes a `Num` key
/// (`x = 1.0` on an undeclared field looks for the str `"1.0"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `str`
    Str(String),
    /// `ref`
    Ref(String),
    /// `int`
    Int(i64),
    /// `bool`
    Bool(bool),
    /// `date`, days from 1970-01-01
    Date(i64),
    /// `num` (original text)
    Num(String),
}

impl Key {
    /// Type tag ([`FieldType::tag`]).
    #[must_use]
    pub fn tag(&self) -> u8 {
        self.field_type().tag()
    }

    /// The field type this key belongs to.
    #[must_use]
    pub fn field_type(&self) -> FieldType {
        match self {
            Self::Bool(_) => FieldType::Bool,
            Self::Int(_) => FieldType::Int,
            Self::Num(_) => FieldType::Num,
            Self::Str(_) => FieldType::Str,
            Self::Ref(_) => FieldType::Ref,
            Self::Date(_) => FieldType::Date,
        }
    }

    /// Canonical bytes: text as UTF-8; `int` and `date` as 8 bytes
    /// big-endian with the sign bit flipped (byte order = number order);
    /// `bool` as one byte.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        match self {
            Self::Bool(b) => vec![u8::from(*b)],
            Self::Int(n) | Self::Date(n) => ((*n as u64) ^ (1 << 63)).to_be_bytes().to_vec(),
            Self::Num(s) | Self::Str(s) | Self::Ref(s) => s.as_bytes().to_vec(),
        }
    }

    /// The key as it would be written in a query.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::Bool(b) => b.to_string(),
            Self::Int(n) => n.to_string(),
            Self::Num(s) | Self::Str(s) | Self::Ref(s) => s.clone(),
            Self::Date(d) => lit::format_date(*d),
        }
    }
}

fn scalar_key(declared: Option<FieldType>, v: &Value) -> Option<Key> {
    match (declared, v) {
        (None | Some(FieldType::Str), Value::Str(s)) => Some(Key::Str(s.clone())),
        (None | Some(FieldType::Ref), Value::Ref(s)) => Some(Key::Ref(s.clone())),
        (None | Some(FieldType::Int), Value::Int(n)) => Some(Key::Int(*n)),
        (None | Some(FieldType::Bool), Value::Bool(b)) => Some(Key::Bool(*b)),
        (None | Some(FieldType::Num), Value::Num(s)) => Some(Key::Num(s.clone())),
        (Some(FieldType::Date), Value::Str(s)) => lit::parse_date(s).map(Key::Date),
        _ => None,
    }
}

/// The distinct keys of a stored field value under its declared type
/// (`None`: undeclared), ascending: the value itself when it is a scalar
/// of the right type, or each such element of a top-level list. Null,
/// bytes, maps, nested lists, and values of another type give nothing.
/// Equality, `in`, facets, and grouping all use this.
#[must_use]
pub fn field_keys(declared: Option<FieldType>, v: &Value) -> Vec<Key> {
    let mut out: Vec<Key> = match v {
        Value::List(items) => items.iter().filter_map(|i| scalar_key(declared, i)).collect(),
        other => scalar_key(declared, other).into_iter().collect(),
    };
    out.sort();
    out.dedup();
    out
}

/// Normalized text columns of `record` for `fields`: one per `str` value
/// and one per `str` element of a top-level list, in field order then
/// element order. Values of any other type give nothing. Full-text
/// matching and the SimHash input both use this.
#[must_use]
pub fn text_columns(record: &Record, fields: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for f in fields {
        match record.field(f) {
            Some(Value::Str(s)) => out.push(text::normalize(s)),
            Some(Value::List(items)) => {
                for i in items {
                    if let Value::Str(s) = i {
                        out.push(text::normalize(s));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// SimHash version 1 of a record under `spec`: [`text_columns`] of the
/// near-duplicate fields ([`IndexSpec::dup_fields`], the text fields when
/// none are given), then [`crate::simhash::fingerprint`].
#[must_use]
pub fn fingerprint_record(record: &Record, spec: &IndexSpec) -> Option<u64> {
    crate::simhash::fingerprint(&text_columns(record, spec.dup_fields()))
}

/// The single `int` or `date` value of a field, if it has one. Lists,
/// other types, and dates that do not parse give `None`: comparisons and
/// scan columns take one scalar only.
#[must_use]
pub fn ordered_value(ty: FieldType, v: Option<&Value>) -> Option<i64> {
    match (ty, v) {
        (FieldType::Int, Some(Value::Int(n))) => Some(*n),
        (FieldType::Date, Some(Value::Str(s))) => lit::parse_date(s),
        _ => None,
    }
}

/// What a query returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Matching rows by id ascending.
    Rows {
        /// Only ids strictly greater than this.
        after: Option<String>,
        /// Most rows on the page.
        limit: u32,
    },
    /// The number of matching rows.
    Count,
    /// Matching rows counted per combination of group field values.
    Groups(Vec<(String, Option<FieldType>)>),
}

/// A typed predicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundPred {
    /// Some key of the field is one of `keys` (`=` and `in`).
    In {
        /// Field.
        field: String,
        /// Declared type.
        declared: Option<FieldType>,
        /// Keys, ascending and distinct.
        keys: Vec<Key>,
    },
    /// Some `str` (or `ref`) key of the field starts with `prefix` (bytes).
    Prefix {
        /// Field.
        field: String,
        /// `Str` or `Ref`.
        ty: FieldType,
        /// Declared type (`None`: undeclared, matched as str).
        declared: Option<FieldType>,
        /// The prefix.
        prefix: String,
    },
    /// The single `int` or `date` value is in `lo..=hi` (empty when
    /// `lo > hi`).
    Range {
        /// Field.
        field: String,
        /// `Int` or `Date`.
        ty: FieldType,
        /// Low end, included.
        lo: i64,
        /// High end, included.
        hi: i64,
    },
    /// Every term matches some text column.
    Text {
        /// Normalized terms.
        terms: Vec<String>,
    },
    /// `valid_from <= day < valid_until`, a missing end unbounded.
    ValidAt {
        /// Day number.
        day: i64,
    },
    /// The current version was written by `session` (history check).
    Session {
        /// The session.
        session: Hash,
        /// Where it is.
        span: Span,
    },
    /// The id is in the set a provider returns.
    Provider {
        /// Which provider.
        cap: Capability,
        /// Arguments.
        args: Vec<Arg>,
        /// Where it is.
        span: Span,
    },
}

/// A typed boolean expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundExpr {
    /// All hold.
    And(Vec<BoundExpr>),
    /// Some holds.
    Or(Vec<BoundExpr>),
    /// Complement among visible rows.
    Not(Box<BoundExpr>),
    /// One predicate.
    Pred(BoundPred),
}

/// A query checked against a spec, ready to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// What to return.
    pub shape: Shape,
    /// Condition; `None` is the whole table.
    pub expr: Option<BoundExpr>,
    /// Snapshot named by `as of`, with its span.
    pub at: Option<(At, Span)>,
    /// The spec it was bound to.
    pub spec: Option<IndexSpec>,
    /// Span of the `group by` fields, for errors found while grouping.
    pub group_span: Span,
}

fn err(kind: ErrorKind, span: Span, msg: impl Into<String>) -> QueryError {
    QueryError::new(kind, span, msg)
}

struct Binder<'a> {
    spec: Option<&'a IndexSpec>,
}

impl Binder<'_> {
    fn declared(&self, field: &Lit) -> Result<Option<FieldType>, QueryError> {
        let Some(spec) = self.spec else {
            return Ok(None);
        };
        match spec.declared(&field.text) {
            Some(t) => Ok(Some(t)),
            None if spec.strict => Err(err(ErrorKind::UnknownField, field.span, format!("unknown field {:?}", field.text))),
            None => Ok(None),
        }
    }

    fn key(declared: Option<FieldType>, v: &Lit) -> Result<Key, QueryError> {
        let bare = v.kind == LitKind::Bare;
        let type_err = |t: FieldType| err(ErrorKind::Type, v.span, format!("{:?} is not a {} literal", v.text, t.name()));
        match declared {
            None if !bare => Ok(Key::Str(v.text.clone())),
            None => Ok(if let Some(n) = lit::parse_int(&v.text) {
                Key::Int(n)
            } else {
                match v.text.as_str() {
                    "true" => Key::Bool(true),
                    "false" => Key::Bool(false),
                    _ => Key::Str(v.text.clone()),
                }
            }),
            Some(FieldType::Str) => Ok(Key::Str(v.text.clone())),
            Some(FieldType::Ref) => Ok(Key::Ref(v.text.clone())),
            Some(FieldType::Int) => Self::int(v),
            Some(FieldType::Bool) if bare && v.text == "true" => Ok(Key::Bool(true)),
            Some(FieldType::Bool) if bare && v.text == "false" => Ok(Key::Bool(false)),
            Some(FieldType::Date) => Self::date(v).map(Key::Date),
            Some(t @ FieldType::Bool) => Err(type_err(t)),
            Some(FieldType::Num) => Err(err(ErrorKind::Unsupported, v.span, "num fields take no predicate yet")),
        }
    }

    fn int(v: &Lit) -> Result<Key, QueryError> {
        if v.kind == LitKind::Bare && lit::is_int_shape(&v.text) {
            return lit::parse_int(&v.text)
                .map(Key::Int)
                .ok_or_else(|| err(ErrorKind::Type, v.span, "integer outside the i64 range"));
        }
        Err(err(ErrorKind::Type, v.span, format!("{:?} is not an int literal", v.text)))
    }

    fn date(v: &Lit) -> Result<i64, QueryError> {
        if v.kind == LitKind::Bare && lit::is_date_shape(&v.text) {
            return lit::parse_date(&v.text)
                .ok_or_else(|| err(ErrorKind::Type, v.span, format!("no such date {:?}", v.text)));
        }
        Err(err(ErrorKind::Type, v.span, format!("{:?} is not a date (YYYY-MM-DD)", v.text)))
    }

    fn ordered(&self, field: &Lit) -> Result<FieldType, QueryError> {
        match self.declared(field)? {
            Some(t @ (FieldType::Int | FieldType::Date)) => Ok(t),
            Some(FieldType::Num) => Err(err(ErrorKind::Unsupported, field.span, "num fields cannot be compared yet")),
            _ => Err(err(ErrorKind::Type, field.span, "comparisons need a field declared int or date")),
        }
    }

    fn number(ty: FieldType, v: &Lit) -> Result<i64, QueryError> {
        match ty {
            FieldType::Date => Self::date(v),
            _ => match Self::int(v)? {
                Key::Int(n) => Ok(n),
                _ => Err(err(ErrorKind::Type, v.span, "not an int")),
            },
        }
    }

    fn expr(&self, e: &Expr) -> Result<BoundExpr, QueryError> {
        Ok(match e {
            Expr::And(p) => BoundExpr::And(p.iter().map(|x| self.expr(x)).collect::<Result<_, _>>()?),
            Expr::Or(p) => BoundExpr::Or(p.iter().map(|x| self.expr(x)).collect::<Result<_, _>>()?),
            Expr::Not(x) => BoundExpr::Not(Box::new(self.expr(x)?)),
            Expr::Pred(p) => BoundExpr::Pred(self.pred(&p.kind, p.span)?),
        })
    }

    fn pred(&self, p: &PredKind, span: Span) -> Result<BoundPred, QueryError> {
        Ok(match p {
            PredKind::Eq { field, value } => self.in_keys(field, std::slice::from_ref(value))?,
            PredKind::In { field, values } => self.in_keys(field, values)?,
            PredKind::Prefix { field, prefix } => {
                let declared = self.declared(field)?;
                let ty = match declared {
                    None | Some(FieldType::Str) => FieldType::Str,
                    Some(FieldType::Ref) => FieldType::Ref,
                    Some(FieldType::Num) => {
                        return Err(err(ErrorKind::Unsupported, field.span, "num fields take no predicate yet"));
                    }
                    Some(t) => {
                        return Err(err(ErrorKind::Type, prefix.span, format!("prefix needs a str or ref field, not {}", t.name())));
                    }
                };
                BoundPred::Prefix {
                    field: field.text.clone(),
                    ty,
                    declared,
                    prefix: prefix.text.clone(),
                }
            }
            PredKind::Range { field, op, value } => {
                let ty = self.ordered(field)?;
                let v = Self::number(ty, value)?;
                let (lo, hi) = match op {
                    RangeOp::Ge => (v, i64::MAX),
                    RangeOp::Le => (i64::MIN, v),
                    RangeOp::Gt => v.checked_add(1).map_or((1, 0), |l| (l, i64::MAX)),
                    RangeOp::Lt => v.checked_sub(1).map_or((1, 0), |h| (i64::MIN, h)),
                };
                BoundPred::Range {
                    field: field.text.clone(),
                    ty,
                    lo,
                    hi,
                }
            }
            PredKind::Between { field, lo, hi } => {
                let ty = self.ordered(field)?;
                let (a, b) = (Self::number(ty, lo)?, Self::number(ty, hi)?);
                if a > b {
                    return Err(err(ErrorKind::Param, (lo.span.0, hi.span.1), "between: low end above high end"));
                }
                BoundPred::Range {
                    field: field.text.clone(),
                    ty,
                    lo: a,
                    hi: b,
                }
            }
            PredKind::Text(q) => {
                if self.spec.is_none_or(|s| s.texts.is_empty()) {
                    return Err(err(ErrorKind::Unsupported, span, "the table declares no text field"));
                }
                let terms = text::query_terms(&q.text);
                if terms.is_empty() {
                    return Err(err(ErrorKind::Param, q.span, "text query is empty after normalization"));
                }
                BoundPred::Text { terms }
            }
            PredKind::ValidAt(d) => {
                if self.spec.is_none_or(|s| s.valid.is_none()) {
                    return Err(err(ErrorKind::Type, span, "the table declares no validity fields"));
                }
                BoundPred::ValidAt { day: Self::date(d)? }
            }
            PredKind::Session(h) => BoundPred::Session { session: *h, span },
            PredKind::Call { cap, args } => BoundPred::Provider {
                cap: *cap,
                args: args.clone(),
                span,
            },
        })
    }

    fn in_keys(&self, field: &Lit, values: &[Lit]) -> Result<BoundPred, QueryError> {
        let declared = self.declared(field)?;
        if declared == Some(FieldType::Num) {
            return Err(err(ErrorKind::Unsupported, field.span, "num fields take no predicate yet"));
        }
        let mut keys = values.iter().map(|v| Self::key(declared, v)).collect::<Result<Vec<_>, _>>()?;
        keys.sort();
        keys.dedup();
        Ok(BoundPred::In {
            field: field.text.clone(),
            declared,
            keys,
        })
    }
}

impl Ast {
    /// Checks the query against `spec` (`None`: the table has no spec and
    /// only the brute-force path runs it).
    pub fn bind(&self, spec: Option<&IndexSpec>) -> Result<Bound, QueryError> {
        let b = Binder { spec };
        let expr = self.expr.as_ref().map(|e| b.expr(e)).transpose()?;
        let shape = if !self.group_by.is_empty() {
            let mut fields: Vec<(String, Option<FieldType>)> = Vec::new();
            for f in &self.group_by {
                let t = b.declared(f)?;
                if t == Some(FieldType::Num) {
                    return Err(err(ErrorKind::Unsupported, f.span, "num fields cannot be grouped yet"));
                }
                if fields.iter().any(|(n, _)| *n == f.text) {
                    return Err(err(ErrorKind::Param, f.span, "field grouped twice"));
                }
                fields.push((f.text.clone(), t));
            }
            Shape::Groups(fields)
        } else if self.count {
            Shape::Count
        } else {
            Shape::Rows {
                after: self.after.as_ref().map(|a| a.text.clone()),
                limit: self.limit.map_or(DEFAULT_LIMIT, |(n, _)| n),
            }
        };
        let group_span = match (self.group_by.first(), self.group_by.last()) {
            (Some(a), Some(b)) => (a.span.0, b.span.1),
            _ => (0, 0),
        };
        Ok(Bound {
            shape,
            expr,
            at: self.at.clone(),
            spec: spec.cloned(),
            group_span,
        })
    }
}
