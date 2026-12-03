// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Record-by-record interpreter. One pass over the visible rows of one table.

use std::collections::{BTreeMap, BTreeSet};

use super::norm::{prepared_matches, query_terms, quote};
use super::parse::{self, Ast, Ex, Num, Op, Pr, Val};
use super::{
    Answer, Cell, Corpus, Count, ErrorKind, Field, Filter, Group, Groups, Key, OracleError, Page, QueryError,
    QueryEngine, Scalar, Spec, Ty, DEFAULT_LIMIT, MAX_GROUPS, MAX_LIMIT,
};

impl QueryEngine for Corpus {
    fn execute(&mut self, table: &str, query: &str) -> Result<Answer, OracleError> {
        self.ensure();
        run(self, table, query)
    }
}

fn run(corpus: &Corpus, table_name: &str, query: &str) -> Result<Answer, OracleError> {
    let ast = parse::parse(query).map_err(OracleError::Query)?;
    let table = corpus
        .tables
        .iter()
        .find(|t| t.name == table_name)
        .ok_or_else(|| OracleError::Query(err(ErrorKind::UnknownTable, (0, query.len()), "unknown table")))?;
    let snapshot = resolve_at(&ast, &corpus.snapshot)?;
    let bound = bind_expr(ast.expr.as_ref(), &table.spec, query.len()).map_err(OracleError::Query)?;
    for name in &ast.group {
        field_of(&table.spec, name, query.len()).map_err(OracleError::Query)?;
    }
    let mut hit: Vec<&super::Row> = table
        .rows
        .iter()
        .filter(|row| !row.hidden && match &bound {
            None => true,
            Some(bx) => eval_bx(bx, row, &table.spec),
        })
        .collect();
    hit.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
    let has_hidden = table.hidden_rows > 0;
    if ast.count {
        return if ast.group.is_empty() {
            Ok(Answer::Count(Count { count: hit.len() as u64, snapshot, has_hidden }))
        } else {
            Ok(Answer::Groups(group_by(&hit, &ast.group, &table.spec, &snapshot, has_hidden, query.len())?))
        };
    }
    let mut ids: Vec<String> = hit.into_iter().map(|r| r.id.clone()).collect();
    if let Some(after) = &ast.after {
        ids.retain(|id| id.as_bytes() > after.as_bytes());
    }
    let limit = ast.limit.unwrap_or(DEFAULT_LIMIT) as usize;
    let more = ids.len() > limit;
    if more {
        ids.truncate(limit);
    }
    let next_after = if more { ids.last().cloned() } else { None };
    Ok(Answer::Rows(Page { ids, next_after, snapshot, has_hidden }))
}

fn resolve_at(ast: &Ast, snapshot: &str) -> Result<String, OracleError> {
    match &ast.at {
        None => Ok(snapshot.to_string()),
        Some(parse::At::Commit(h)) if h == snapshot => Ok(h.clone()),
        Some(parse::At::Commit(_)) => Err(OracleError::MissingCommit),
        Some(parse::At::Time | parse::At::Tag | parse::At::Seal | parse::At::Git) => Err(OracleError::Query(err(
            ErrorKind::Unsupported,
            (0, 0),
            "as of has no provider",
        ))),
    }
}

enum Bx {
    Or(Vec<Bx>),
    And(Vec<Bx>),
    Not(Box<Bx>),
    Eq { field: String, key: Key },
    Prefix { field: String, prefix: String },
    In { field: String, keys: Vec<Key> },
    Cmp { field: String, op: Op, n: i64, ty: Ty },
    Between { field: String, lo: i64, hi: i64, ty: Ty },
    Text(Vec<String>),
    ValidAt(i32),
}

fn bind_expr(expr: Option<&Ex>, spec: &Spec, len: usize) -> Result<Option<Bx>, QueryError> {
    match expr {
        None => Ok(None),
        Some(ex) => Ok(Some(bind(ex, spec, len)?)),
    }
}

fn bind(ex: &Ex, spec: &Spec, len: usize) -> Result<Bx, QueryError> {
    Ok(match ex {
        Ex::Or(xs) => Bx::Or(bind_all(xs, spec, len)?),
        Ex::And(xs) => Bx::And(bind_all(xs, spec, len)?),
        Ex::Not(x) => Bx::Not(Box::new(bind(x, spec, len)?)),
        Ex::Pred(p) => bind_pred(p, spec, len)?,
    })
}

fn bind_all(xs: &[Ex], spec: &Spec, len: usize) -> Result<Vec<Bx>, QueryError> {
    xs.iter().map(|x| bind(x, spec, len)).collect()
}

fn bind_pred(p: &Pr, spec: &Spec, len: usize) -> Result<Bx, QueryError> {
    Ok(match p {
        Pr::Eq(name, val) => {
            let key = match field_of(spec, name, len)? {
                Look::Field(field) => expect_key(field, val, len)?,
                Look::Loose => loose_key(val),
            };
            Bx::Eq { field: name.clone(), key }
        }
        Pr::Prefix(name, prefix) => {
            match field_of(spec, name, len)? {
                Look::Field(field) if field.ty != Ty::Str => {
                    return Err(err(ErrorKind::Type, (0, len), "prefix wants a string field"));
                }
                Look::Field(_) | Look::Loose => {}
            }
            Bx::Prefix { field: name.clone(), prefix: prefix.clone() }
        }
        Pr::In(name, vals) => {
            let keys = match field_of(spec, name, len)? {
                Look::Field(field) => vals.iter().map(|v| expect_key(field, v, len)).collect::<Result<Vec<_>, _>>()?,
                Look::Loose => vals.iter().map(loose_key).collect(),
            };
            Bx::In { field: name.clone(), keys }
        }
        Pr::Cmp(name, op, num) => {
            let field = ordered_field(spec, name, len)?;
            let (n, ty) = expect_num(field, num)?;
            Bx::Cmp { field: name.clone(), op: *op, n, ty }
        }
        Pr::Between(name, lo, hi) => {
            let field = ordered_field(spec, name, len)?;
            let (a, ty) = expect_num(field, lo)?;
            let (b, ty2) = expect_num(field, hi)?;
            if ty != ty2 {
                return Err(err(ErrorKind::Type, (lo.span.0, hi.span.1), "between bounds differ in type"));
            }
            if a > b {
                return Err(err(ErrorKind::Param, (lo.span.0, hi.span.1), "between bounds are reversed"));
            }
            Bx::Between { field: name.clone(), lo: a, hi: b, ty }
        }
        Pr::Text(q) => {
            if !spec.has_text() {
                return Err(err(ErrorKind::Unsupported, (0, len), "table has no text field"));
            }
            let terms = query_terms(q);
            if terms.is_empty() {
                return Err(err(ErrorKind::Param, (0, len), "empty text query"));
            }
            Bx::Text(terms)
        }
        Pr::ValidAt(d) => {
            if spec.valid_from.is_none() || spec.valid_until.is_none() {
                return Err(err(ErrorKind::Type, (0, len), "table has no validity fields"));
            }
            Bx::ValidAt(*d)
        }
        Pr::Session(_) => return Err(err(ErrorKind::Unsupported, (0, len), "session has no provider")),
        Pr::Cap(name) => return Err(err(ErrorKind::Unsupported, (0, len), format!("{name} has no provider"))),
    })
}

enum Look<'a> {
    Field(&'a Field),
    Loose,
}

fn field_of<'a>(spec: &'a Spec, name: &str, len: usize) -> Result<Look<'a>, QueryError> {
    match spec.field(name) {
        Some(f) => Ok(Look::Field(f)),
        None if spec.reject_unknown => Err(err(ErrorKind::UnknownField, (0, len), format!("unknown field {name}"))),
        None => Ok(Look::Loose),
    }
}

fn ordered_field<'a>(spec: &'a Spec, name: &str, len: usize) -> Result<&'a Field, QueryError> {
    match field_of(spec, name, len)? {
        Look::Field(f) if matches!(f.ty, Ty::Int | Ty::Date) => Ok(f),
        Look::Field(_) | Look::Loose => {
            Err(err(ErrorKind::Type, (0, len), "comparisons need a field declared int or date"))
        }
    }
}

fn loose_key(val: &Val) -> Key {
    match val {
        Val::Str(s) => Key::Str(s.clone()),
        Val::Bare(s) => {
            if parse::is_int_shape(s)
                && let Some(n) = parse::parse_i64(s)
            {
                return Key::Int(n);
            }
            match s.as_str() {
                "true" => Key::Bool(true),
                "false" => Key::Bool(false),
                _ => Key::Str(s.clone()),
            }
        }
    }
}

fn expect_key(field: &Field, val: &Val, len: usize) -> Result<Key, QueryError> {
    match field.ty {
        Ty::Str => Ok(Key::Str(val.text().to_string())),
        Ty::Int => {
            let s = val.bare().ok_or_else(|| err(ErrorKind::Type, (0, len), "int field wants an integer"))?;
            let n = parse::parse_i64(s).ok_or_else(|| err(ErrorKind::Type, (0, len), "int field wants an integer"))?;
            Ok(Key::Int(n))
        }
        Ty::Bool => {
            let s = val.bare().ok_or_else(|| err(ErrorKind::Type, (0, len), "bool field wants true or false"))?;
            match s {
                "true" => Ok(Key::Bool(true)),
                "false" => Ok(Key::Bool(false)),
                _ => Err(err(ErrorKind::Type, (0, len), "bool field wants true or false")),
            }
        }
        Ty::Date => {
            let s = val.bare().ok_or_else(|| err(ErrorKind::Type, (0, len), "date field wants a date"))?;
            let d = super::date::parse_date(s).ok_or_else(|| err(ErrorKind::Type, (0, len), "date field wants a date"))?;
            Ok(Key::Date(d))
        }
    }
}

fn expect_num(field: &Field, num: &Num) -> Result<(i64, Ty), QueryError> {
    match field.ty {
        Ty::Date => {
            if parse::is_date_shape(&num.text) {
                let d = super::date::parse_date(&num.text).ok_or_else(|| {
                    err(ErrorKind::Type, num.span, format!("no such date {:?}", num.text))
                })?;
                Ok((i64::from(d), Ty::Date))
            } else {
                Err(err(ErrorKind::Type, num.span, format!("{:?} is not a date (YYYY-MM-DD)", num.text)))
            }
        }
        Ty::Int => {
            if parse::is_int_shape(&num.text) {
                let n = parse::parse_i64(&num.text)
                    .ok_or_else(|| err(ErrorKind::Type, num.span, "integer outside the i64 range"))?;
                Ok((n, Ty::Int))
            } else {
                Err(err(ErrorKind::Type, num.span, format!("{:?} is not an int literal", num.text)))
            }
        }
        _ => Err(err(ErrorKind::Type, num.span, "comparisons need a field declared int or date")),
    }
}

fn eval_bx(bx: &Bx, row: &super::Row, spec: &Spec) -> bool {
    match bx {
        Bx::Or(xs) => xs.iter().any(|x| eval_bx(x, row, spec)),
        Bx::And(xs) => xs.iter().all(|x| eval_bx(x, row, spec)),
        Bx::Not(x) => !eval_bx(x, row, spec),
        Bx::Eq { field, key } => cell_has_key(row.cells.get(field), key),
        Bx::Prefix { field, prefix } => cell_has_prefix(row.cells.get(field), prefix),
        Bx::In { field, keys } => keys.iter().any(|k| cell_has_key(row.cells.get(field), k)),
        Bx::Cmp { field, op, n, ty } => cell_num(row.cells.get(field), *ty).is_some_and(|v| cmp(*op, v, *n)),
        Bx::Between { field, lo, hi, ty } => {
            cell_num(row.cells.get(field), *ty).is_some_and(|v| v >= *lo && v <= *hi)
        }
        Bx::Text(terms) => terms.iter().all(|t| row.text_cols.iter().any(|c| prepared_matches(t, c))),
        Bx::ValidAt(d) => valid_at(row, spec, *d),
    }
}

fn cmp(op: Op, v: i64, n: i64) -> bool {
    match op {
        Op::Gt => v > n,
        Op::Ge => v >= n,
        Op::Lt => v < n,
        Op::Le => v <= n,
    }
}

fn cell_has_key(cell: Option<&Cell>, key: &Key) -> bool {
    match cell {
        Some(Cell::One(s)) => scalar_key(s).as_ref() == Some(key),
        Some(Cell::List(xs)) => xs.iter().any(|s| scalar_key(s).as_ref() == Some(key)),
        _ => false,
    }
}

fn cell_has_prefix(cell: Option<&Cell>, prefix: &str) -> bool {
    let one = |s: &Scalar| matches!(s, Scalar::Str(v) if v.starts_with(prefix));
    match cell {
        Some(Cell::One(s)) => one(s),
        Some(Cell::List(xs)) => xs.iter().any(one),
        _ => false,
    }
}

/// Comparisons and `between` take one scalar. A list, a null, or a value of
/// another type does not match.
fn cell_num(cell: Option<&Cell>, ty: Ty) -> Option<i64> {
    match cell {
        Some(Cell::One(s)) => num_of(s, ty),
        _ => None,
    }
}

fn num_of(s: &Scalar, ty: Ty) -> Option<i64> {
    match (ty, s) {
        (Ty::Int, Scalar::Int(n)) => Some(*n),
        (Ty::Date, Scalar::Date(d)) => Some(i64::from(*d)),
        _ => None,
    }
}

fn scalar_key(s: &Scalar) -> Option<Key> {
    Some(match s {
        Scalar::Str(v) => Key::Str(v.clone()),
        Scalar::Int(n) => Key::Int(*n),
        Scalar::Bool(b) => Key::Bool(*b),
        Scalar::Date(d) => Key::Date(*d),
    })
}

fn valid_at(row: &super::Row, spec: &Spec, d: i32) -> bool {
    let lo = match bound(row, spec.valid_from.as_deref()) {
        Some(v) => v,
        None => return false,
    };
    let hi = match bound(row, spec.valid_until.as_deref()) {
        Some(v) => v,
        None => return false,
    };
    match lo {
        Some(x) if d < x => return false,
        _ => {}
    }
    match hi {
        Some(x) if d >= x => return false,
        _ => {}
    }
    true
}

/// `Some(None)` is an unbounded side. `None` is a present value of the wrong type.
fn bound(row: &super::Row, name: Option<&str>) -> Option<Option<i32>> {
    let name = name?;
    Some(match row.cells.get(name) {
        None | Some(Cell::Null) => None,
        Some(Cell::One(Scalar::Date(d))) => Some(*d),
        _ => return None,
    })
}

fn group_by(
    hit: &[&super::Row],
    names: &[String],
    spec: &Spec,
    snapshot: &str,
    has_hidden: bool,
    len: usize,
) -> Result<Groups, OracleError> {
    let fields = names
        .iter()
        .map(|n| match field_of(spec, n, len).map_err(OracleError::Query)? {
            Look::Field(f) => Ok((f.name.clone(), Some(f.ty))),
            Look::Loose => Ok((n.clone(), None)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut map: BTreeMap<Vec<Key>, u64> = BTreeMap::new();
    let mut ungrouped = 0u64;
    for row in hit {
        let cols: Vec<BTreeSet<Key>> = fields.iter().map(|(name, ty)| keys_of(row, name, *ty)).collect();
        if cols.iter().any(|c| c.is_empty()) {
            ungrouped += 1;
            continue;
        }
        for combo in cartesian(&cols) {
            *map.entry(combo).or_insert(0) += 1;
            if map.len() > MAX_GROUPS {
                return Err(OracleError::Query(err(ErrorKind::Limit, (0, len), "too many groups")));
            }
        }
    }
    let groups = map.into_iter().map(|(keys, count)| Group { keys, count }).collect();
    Ok(Groups { groups, total: hit.len() as u64, ungrouped, snapshot: snapshot.to_string(), has_hidden })
}

fn keys_of(row: &super::Row, name: &str, ty: Option<Ty>) -> BTreeSet<Key> {
    let mut set = BTreeSet::new();
    let add = |s: &Scalar, set: &mut BTreeSet<Key>| {
        if let Some(k) = scalar_key(s)
            && ty.is_none_or(|t| key_ty(&k) == t)
        {
            set.insert(k);
        }
    };
    match row.cells.get(name) {
        Some(Cell::One(s)) => add(s, &mut set),
        Some(Cell::List(xs)) => {
            for s in xs {
                add(s, &mut set);
            }
        }
        _ => {}
    }
    set
}

fn key_ty(k: &Key) -> Ty {
    match k {
        Key::Bool(_) => Ty::Bool,
        Key::Int(_) => Ty::Int,
        Key::Date(_) => Ty::Date,
        Key::Str(_) => Ty::Str,
    }
}

fn cartesian(cols: &[BTreeSet<Key>]) -> Vec<Vec<Key>> {
    let mut acc: Vec<Vec<Key>> = vec![Vec::new()];
    for col in cols {
        let mut next = Vec::new();
        for prefix in &acc {
            for key in col {
                let mut row = prefix.clone();
                row.push(key.clone());
                next.push(row);
            }
        }
        acc = next;
    }
    acc
}

fn err(kind: ErrorKind, span: (usize, usize), msg: impl Into<String>) -> QueryError {
    QueryError::new(kind, span, msg)
}

/// Pages of 64 and one page at [`MAX_LIMIT`] carry the same ids; count matches
/// that length. A scalar `group by` sums to that count. A list or a field
/// that can be missing may leave rows ungrouped, and a list may be counted
/// in more than one group.
pub fn self_check(engine: &mut dyn QueryEngine, filters: &[Filter]) -> Result<(), String> {
    for (i, filter) in filters.iter().enumerate() {
        let small = collect(engine, filter, 64)?;
        let full = collect(engine, filter, MAX_LIMIT)?;
        if full.pages != 1 {
            return Err(format!("q{i} {} full page truncated: {}", filter.table, clip(&filter.text)));
        }
        if small.ids != full.ids {
            return Err(format!(
                "q{i} {} page stitch != full fetch ({}; {})",
                filter.table,
                diff_at(&small.ids, &full.ids),
                clip(&filter.text)
            ));
        }
        if small.hidden != full.hidden || small.snapshot != full.snapshot {
            return Err(format!("q{i} snapshot or has_hidden differ across page sizes"));
        }
        let count = match engine.execute(&filter.table, &q_count(&filter.text)).map_err(|e| e.to_string())? {
            Answer::Count(c) => c,
            other => return Err(format!("q{i} count query returned {other:?}")),
        };
        if count.count != full.ids.len() as u64 {
            return Err(format!(
                "q{i} count {} != {} ids ({})",
                count.count,
                full.ids.len(),
                clip(&filter.text)
            ));
        }
        if count.has_hidden != full.hidden || count.snapshot != full.snapshot {
            return Err(format!("q{i} count snapshot or has_hidden differ"));
        }
        let groups = match engine
            .execute(&filter.table, &q_group(&filter.text, &filter.group_fields))
            .map_err(|e| e.to_string())?
        {
            Answer::Groups(g) => g,
            other => return Err(format!("q{i} group query returned {other:?}")),
        };
        let mut sum = 0u64;
        for g in &groups.groups {
            if g.count == 0 {
                return Err(format!("q{i} empty group"));
            }
            sum = sum.checked_add(g.count).ok_or_else(|| format!("q{i} group sum overflow"))?;
        }
        if groups.total != count.count {
            return Err(format!("q{i} group total {} != count {}", groups.total, count.count));
        }
        if filter.scalar_groups {
            if sum != count.count || groups.ungrouped != 0 {
                return Err(format!(
                    "q{i} scalar group sum {sum} ungrouped {} count {}",
                    groups.ungrouped, count.count
                ));
            }
        } else if groups.ungrouped > groups.total || sum < groups.total - groups.ungrouped {
            return Err(format!(
                "q{i} group sum {sum} ungrouped {} total {}",
                groups.ungrouped, groups.total
            ));
        }
        if groups.has_hidden != full.hidden || groups.snapshot != full.snapshot {
            return Err(format!("q{i} group snapshot or has_hidden differ"));
        }
    }
    Ok(())
}

/// `valid_from <= d < valid_until` against the stored ends. A closed right
/// end (`d >= until` written as `d > until`) includes the until day and fails.
pub fn check_valid_until_open(corpus: &mut super::Corpus) -> Result<(), String> {
    corpus.ensure();
    let mut cases = Vec::new();
    for table in &corpus.tables {
        let (Some(from_name), Some(until_name)) = (table.spec.valid_from.clone(), table.spec.valid_until.clone()) else {
            continue;
        };
        for row in &table.rows {
            if row.hidden {
                continue;
            }
            let from = date_of(row, &from_name);
            let until = date_of(row, &until_name);
            if let (Some(from), Some(until)) = (from, until) {
                cases.push((table.name.clone(), row.id.clone(), from, until));
            }
        }
    }
    if cases.is_empty() {
        return Err("no visible row has both validity ends".to_string());
    }
    for (table, id, from, until) in cases {
        if contains(corpus, &table, until, &id)? {
            return Err(format!("{table}/{id} valid_at(until) includes the row"));
        }
        if from < until {
            if !contains(corpus, &table, from, &id)? {
                return Err(format!("{table}/{id} valid_at(from) misses the row"));
            }
            if !contains(corpus, &table, until - 1, &id)? {
                return Err(format!("{table}/{id} valid_at(until-1) misses the row"));
            }
        }
        if from > i32::MIN && contains(corpus, &table, from - 1, &id)? {
            return Err(format!("{table}/{id} valid_at(from-1) includes the row"));
        }
    }
    Ok(())
}

fn date_of(row: &super::Row, name: &str) -> Option<i32> {
    match row.cells.get(name) {
        Some(Cell::One(Scalar::Date(d))) => Some(*d),
        _ => None,
    }
}

fn contains(corpus: &mut super::Corpus, table: &str, day: i32, id: &str) -> Result<bool, String> {
    let q = format!("valid_at({})", super::date::format_date(day));
    match corpus.execute(table, &q).map_err(|e| format!("{e} in {q}"))? {
        Answer::Rows(p) => Ok(p.ids.iter().any(|x| x == id)),
        other => Err(format!("valid_at returned {other:?}")),
    }
}

struct Listed {
    ids: Vec<String>,
    hidden: bool,
    snapshot: String,
    pages: usize,
}

fn collect(engine: &mut dyn QueryEngine, filter: &Filter, limit: u32) -> Result<Listed, String> {
    let mut after: Option<String> = None;
    let mut ids = Vec::new();
    let mut hidden: Option<bool> = None;
    let mut snapshot = None;
    let mut pages = 0usize;
    loop {
        if pages > 20_000 {
            return Err(format!("pagination did not finish on {}", filter.table));
        }
        let q = q_list(&filter.text, after.as_deref(), limit);
        let page = match engine.execute(&filter.table, &q).map_err(|e| format!("{e} in {q}"))? {
            Answer::Rows(p) => p,
            other => return Err(format!("list query returned {other:?}")),
        };
        pages += 1;
        if page.ids.len() > limit as usize {
            return Err(format!("page longer than limit {limit}"));
        }
        if let Some(a) = &after
            && page.ids.iter().any(|id| id.as_bytes() <= a.as_bytes())
        {
            return Err(format!("after {a:?} is not a strict lower bound"));
        }
        for w in page.ids.windows(2) {
            if w[0].as_bytes() >= w[1].as_bytes() {
                return Err("page ids are not strictly increasing".to_string());
            }
        }
        match &hidden {
            None => hidden = Some(page.has_hidden),
            Some(h) if *h != page.has_hidden => return Err("has_hidden changed mid-pagination".to_string()),
            _ => {}
        }
        match &snapshot {
            None => snapshot = Some(page.snapshot.clone()),
            Some(s) if s != &page.snapshot => return Err("snapshot changed mid-pagination".to_string()),
            _ => {}
        }
        let empty = page.ids.is_empty();
        ids.extend(page.ids.iter().cloned());
        match page.next_after {
            None => {
                if !empty && page.ids.len() as u32 > limit {
                    return Err("next_after missing on a full page".to_string());
                }
                break;
            }
            Some(n) => {
                if empty {
                    return Err("empty page advertised a next cursor".to_string());
                }
                if page.ids.last() != Some(&n) {
                    return Err("next_after is not the last id on the page".to_string());
                }
                if let Some(prev) = &after
                    && n.as_bytes() <= prev.as_bytes()
                {
                    return Err("cursor did not advance".to_string());
                }
                after = Some(n);
            }
        }
    }
    Ok(Listed {
        ids,
        hidden: hidden.unwrap_or(false),
        snapshot: snapshot.unwrap_or_default(),
        pages,
    })
}

fn q_list(filter: &str, after: Option<&str>, limit: u32) -> String {
    let mut s = String::new();
    if !filter.is_empty() {
        s.push_str(filter);
        s.push(' ');
    }
    s.push_str("order id");
    if let Some(a) = after {
        s.push_str(" after ");
        s.push_str(&quote(a));
    }
    s.push_str(&format!(" limit {limit}"));
    s
}

fn q_count(filter: &str) -> String {
    if filter.is_empty() {
        "count".to_string()
    } else {
        format!("count {filter}")
    }
}

fn q_group(filter: &str, fields: &[String]) -> String {
    let fields = fields.join(", ");
    if filter.is_empty() {
        format!("count group by {fields}")
    } else {
        format!("count {filter} group by {fields}")
    }
}

fn diff_at(a: &[String], b: &[String]) -> String {
    let n = a.len().min(b.len());
    for i in 0..n {
        if a[i] != b[i] {
            return format!("at {i}: {:?} vs {:?}", a[i], b[i]);
        }
    }
    format!("len {} vs {}", a.len(), b.len())
}

fn clip(s: &str) -> String {
    if s.len() <= 120 {
        s.to_string()
    } else {
        format!("{}…", &s[..120])
    }
}
