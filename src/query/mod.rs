// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The query language: lexer, parser, type binding, index specs,
//! and the brute-force executor that every index path must agree with.
//!
//! A query reads one table; the table name is an argument, not part of the
//! text. [`parse`] turns text into an [`Ast`], [`Ast::bind`] checks it
//! against the table's [`IndexSpec`] (or none) and gives a [`Bound`], and
//! [`exec::execute`] runs it on a [`exec::Snapshot`] by reading every
//! record of the table tree. [`exec::query`] does all of it in one call on
//! a fresh snapshot of a backend.
//!
//! Errors in the query itself are [`QueryError`]s with a byte span into
//! the text; storage errors are passed up unchanged ([`Failure::Store`]).

mod ast;
mod bind;
mod lex;
pub mod lit;
pub mod spec;

/// Brute-force execution on a store snapshot.
#[cfg(feature = "store")]
pub mod exec;

use std::fmt;

pub use ast::{Arg, ArgToken, Ast, At, Capability, Expr, Lit, LitKind, Pred, PredKind, RangeOp, Span, Tail, parse};
pub use bind::{
    Bound, BoundExpr, BoundPred, Key, Shape, field_keys, fingerprint_record, ordered_value, text_columns,
};
pub use spec::{FieldType, IndexSpec};
#[cfg(feature = "store")]
pub use spec::{FixedSpecs, SpecSource};

/// Longest query text, in bytes.
pub const MAX_QUERY_LEN: usize = 16 << 10;
/// Deepest nesting of `not` and parentheses.
pub const MAX_DEPTH: usize = 32;
/// Most values in one `in (...)`.
pub const MAX_IN: usize = 1024;
/// Largest `limit`.
pub const MAX_LIMIT: u32 = 10_000;
/// `limit` when the query has none.
pub const DEFAULT_LIMIT: u32 = 50;
/// Most fields after `group by`.
pub const MAX_GROUP_FIELDS: usize = 4;
/// Most groups one query may return.
pub const MAX_GROUPS: usize = 100_000;

/// What kind of mistake a query has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The text is not in the grammar.
    Syntax,
    /// The table does not exist.
    UnknownTable,
    /// The field is not declared and the spec rejects unknown fields.
    UnknownField,
    /// A literal does not fit the field's type, or the field cannot take
    /// this predicate.
    Type,
    /// A parameter is out of its allowed values or combination.
    Param,
    /// The capability is not available here.
    Unsupported,
    /// A size or count limit was exceeded.
    Limit,
}

impl ErrorKind {
    /// Stable name of the kind.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Syntax => "Syntax",
            Self::UnknownTable => "UnknownTable",
            Self::UnknownField => "UnknownField",
            Self::Type => "Type",
            Self::Param => "Param",
            Self::Unsupported => "Unsupported",
            Self::Limit => "Limit",
        }
    }
}

/// A mistake in a query, with the byte range of the text it concerns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryError {
    /// Kind.
    pub kind: ErrorKind,
    /// `(start, end)` byte offsets into the query text; `end` is exclusive.
    pub span: (usize, usize),
    /// What is wrong.
    pub msg: String,
}

impl QueryError {
    /// An error of `kind` at `span` (providers use it for their arguments).
    pub fn new(kind: ErrorKind, span: (usize, usize), msg: impl Into<String>) -> Self {
        Self {
            kind,
            span,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}..{}: {}", self.kind.name(), self.span.0, self.span.1, self.msg)
    }
}

impl std::error::Error for QueryError {}

/// Why running a query failed: the query, or the store under it.
#[derive(Debug)]
pub enum Failure {
    /// The query is wrong or asks for something unavailable.
    Query(QueryError),
    /// Reading the store failed; passed up unchanged.
    Store(crate::Error),
}

impl Failure {
    /// Kind name of a query error, or the store error's code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Query(e) => e.kind.name(),
            Self::Store(e) => e.code(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Query(e) => e.fmt(f),
            Self::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Failure {}

impl From<QueryError> for Failure {
    fn from(e: QueryError) -> Self {
        Self::Query(e)
    }
}

impl From<crate::Error> for Failure {
    fn from(e: crate::Error) -> Self {
        Self::Store(e)
    }
}
