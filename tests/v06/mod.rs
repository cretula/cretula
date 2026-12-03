// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Query oracle: a seeded corpus and an independent query interpreter.
//!
//! The interpreter reads each visible row and applies the frozen query
//! rules. It does not call the engine query or index modules. A
//! [`QueryEngine`] is the seam a later index path can implement; this
//! crate's [`Corpus`] is the expected side.
//!
//! Latin folding is the 276-entry normalization table. `as of commit`
//! accepts only this corpus's snapshot. `as of time/tag/seal/git` (a bare
//! word or a string), `session`, and the cross-line predicates come back
//! `Unsupported`. Deleted ids are gone. Masked rows and held rows stay in
//! the snapshot and are invisible; an answer reports `has_hidden`, not the
//! count. An empty or missing group value leaves the row ungrouped.
//! Equality, `in`, and prefix match any list element. Comparisons and
//! `between` take one scalar only.

#![forbid(unsafe_code)]

mod corpus;
mod date;
mod eval;
mod latin_data;
mod norm;
mod parse;

#[allow(unused_imports)]
pub use corpus::{generate, digest, Corpus, Event, EventKind, Filter, Generated, Summary, TableStats};
pub use date::{date_to_days, days_to_civil, format_date};
pub use eval::{check_valid_until_open, self_check};
#[allow(unused_imports)]
pub use norm::{
    class, latin_entries, latin_table_text, normalize, prepare, prepared_matches, query_terms, quote, term_matches,
    Class, Prepared,
};

/// Generator version stored on every corpus this file writes.
pub const GENERATOR_VERSION: u32 = 1;
/// Projection version stored on every corpus. Specs are fixed in the generator.
pub const PROJECTION_VERSION: u32 = 1;
/// Seed of the 10_000-row harness.
pub const SEED_10K: u64 = 0x5630_3600_0000_0006;

pub const MAX_QUERY_LEN: usize = 16 << 10;
pub const MAX_DEPTH: u32 = 32;
pub const MAX_IN: usize = 1024;
pub const MAX_LIMIT: u32 = 10_000;
pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_GROUP_FIELDS: usize = 4;
pub const MAX_GROUPS: usize = 100_000;

/// What kind of mistake a query has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Syntax,
    UnknownTable,
    UnknownField,
    Type,
    Param,
    Unsupported,
    Limit,
}

impl ErrorKind {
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

/// A mistake in a query, with a byte range into the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryError {
    pub kind: ErrorKind,
    pub span: (usize, usize),
    pub msg: String,
}

impl QueryError {
    pub fn new(kind: ErrorKind, span: (usize, usize), msg: impl Into<String>) -> Self {
        Self { kind, span, msg: msg.into() }
    }
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at {}..{}: {}", self.kind.name(), self.span.0, self.span.1, self.msg)
    }
}

impl std::error::Error for QueryError {}

/// Failure of one oracle execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleError {
    Query(QueryError),
    /// `as of commit` names a commit this corpus does not hold.
    MissingCommit,
}

impl std::fmt::Display for OracleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Query(e) => write!(f, "{e}"),
            Self::MissingCommit => write!(f, "missing commit"),
        }
    }
}

impl std::error::Error for OracleError {}

/// Declared type of a top-level field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Str,
    Int,
    Bool,
    Date,
}

/// One declared field. `list` is a list of that scalar. `text` is a full-text column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: Ty,
    pub list: bool,
    pub text: bool,
}

impl Field {
    pub fn new(name: &str, ty: Ty, list: bool, text: bool) -> Self {
        Self { name: name.to_string(), ty, list, text }
    }
}

/// Per-table projection. Unknown fields are rejected when `reject_unknown` is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub fields: Vec<Field>,
    pub reject_unknown: bool,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
}

impl Spec {
    pub fn new(fields: Vec<Field>) -> Self {
        Self { fields, reject_unknown: true, valid_from: None, valid_until: None }
    }

    pub fn validity(mut self, from: &str, until: &str) -> Self {
        self.valid_from = Some(from.to_string());
        self.valid_until = Some(until.to_string());
        self
    }

    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn has_text(&self) -> bool {
        self.fields.iter().any(|f| f.text)
    }
}

/// A scalar cell value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scalar {
    Str(String),
    Int(i64),
    Bool(bool),
    Date(i32),
}

/// A stored cell. Absence is a missing map key, not `Null`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cell {
    Null,
    One(Scalar),
    List(Vec<Scalar>),
}

/// One record. `hidden` rows are masked: they do not match, and `not` does not bring them back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub hidden: bool,
    pub cells: std::collections::BTreeMap<String, Cell>,
    pub text_cols: Vec<Prepared>,
}

impl Row {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            hidden: false,
            cells: std::collections::BTreeMap::new(),
            text_cols: Vec::new(),
        }
    }

    pub fn set(mut self, field: &str, cell: Cell) -> Self {
        self.cells.insert(field.to_string(), cell);
        self
    }

    pub fn hide(mut self) -> Self {
        self.hidden = true;
        self
    }
}

/// One table in the snapshot.
#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    pub spec: Spec,
    pub rows: Vec<Row>,
    pub hidden_rows: u64,
    ready: bool,
}

impl Table {
    pub fn new(name: &str, spec: Spec) -> Self {
        Self { name: name.to_string(), spec, rows: Vec::new(), hidden_rows: 0, ready: false }
    }

    pub fn push(&mut self, row: Row) {
        self.ready = false;
        self.rows.push(row);
    }

    pub fn finish(&mut self) {
        self.rows.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
        for w in self.rows.windows(2) {
            assert!(w[0].id != w[1].id, "duplicate id in {}: {}", self.name, w[0].id);
        }
        let spec = self.spec.clone();
        for row in &mut self.rows {
            prepare_row(row, &spec);
        }
        self.hidden_rows = self.rows.iter().filter(|r| r.hidden).count() as u64;
        self.ready = true;
    }
}

fn prepare_row(row: &mut Row, spec: &Spec) {
    let mut cols = Vec::new();
    for field in &spec.fields {
        if !field.text {
            continue;
        }
        match row.cells.get(&field.name) {
            Some(Cell::One(Scalar::Str(s))) => cols.push(prepare(s)),
            Some(Cell::List(xs)) => {
                for x in xs {
                    if let Scalar::Str(s) = x {
                        cols.push(prepare(s));
                    }
                }
            }
            _ => {}
        }
    }
    row.text_cols = cols;
}

/// A comparable value. Order is the type tag (str, int, bool, date), then
/// the value, matching the engine key order for these four types.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Str(String),
    Int(i64),
    Bool(bool),
    Date(i32),
}

/// One page. Ids are in byte order. `next_after` is the last id when another page exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub ids: Vec<String>,
    pub next_after: Option<String>,
    pub snapshot: String,
    /// The table has at least one hidden row in the snapshot.
    pub has_hidden: bool,
}

/// A count of visible matching rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Count {
    pub count: u64,
    pub snapshot: String,
    /// The table has at least one hidden row in the snapshot.
    pub has_hidden: bool,
}

/// One group. Keys follow the `group by` field order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub keys: Vec<Key>,
    pub count: u64,
}

/// Grouped counts. `total` is the matching row count. `ungrouped` missed a group value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    pub groups: Vec<Group>,
    pub total: u64,
    pub ungrouped: u64,
    pub snapshot: String,
    /// The table has at least one hidden row in the snapshot.
    pub has_hidden: bool,
}

/// The answer to one query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Rows(Page),
    Count(Count),
    Groups(Groups),
}

/// Something that answers the same query text as [`Corpus`].
///
/// An adapter for the engine maps its page ids, `next_after`, counts,
/// group keys, `has_hidden`, and error kinds onto these types. This
/// oracle has no record bodies: list output is ids. The exact hidden
/// count stays on the table, not on the answer.
pub trait QueryEngine {
    fn execute(&mut self, table: &str, query: &str) -> Result<Answer, OracleError>;
}
