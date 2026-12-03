// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Index specs: which top-level fields of a table are typed, faceted,
//! scanned, searched as text, and fingerprinted, and their canonical
//! encoding and hash.
//!
//! ```text
//! spec      := 0x01 | varint normalize | varint simhash | u8 major | u8 minor | u8 update
//!              | u8 strict | list(field) | list(name) facets | list(name) scans
//!              | list(name) texts | list(name) near-dup | u8 0 | u8 1 name name
//! field     := name | u8 type (1 str, 2 ref, 3 int, 4 bool, 5 date, 6 num)
//! name      := varint len | UTF-8
//! list(x)   := varint count | count x x
//! ```
//!
//! Declared fields, facets, and scans are in byte order of their names;
//! texts and near-duplicate fields keep the declared order (it is the
//! order of the fingerprint input). The near-duplicate list is written out
//! in full even when it defaults to the text fields, so both spellings
//! hash alike. `spec_hash = SHA256("cretula/v1/index-spec\0" ‖ spec)`.
//!
//! A spec is a function of the table's data, never of history: the same
//! data root must always give the same spec.

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::record::MAX_NAME_LEN;
use crate::simhash::SIMHASH_VERSION;
use crate::text::NORMALIZE_VERSION;
use crate::varint;

/// Domain of spec hashes.
pub const DOMAIN_SPEC: &[u8] = b"cretula/v1/index-spec\0";
const FORMAT: u8 = 0x01;

/// Declared type of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldType {
    /// UTF-8 text (`Value::Str`).
    Str,
    /// Id of another record (`Value::Ref`).
    Ref,
    /// `i64` (`Value::Int`).
    Int,
    /// `true` or `false` (`Value::Bool`).
    Bool,
    /// `YYYY-MM-DD` text (`Value::Str` of that form).
    Date,
    /// Decimal number text (`Value::Num`); not accepted by query predicates.
    Num,
}

impl FieldType {
    /// Byte of this type in a spec and in a dictionary key.
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Str => 1,
            Self::Ref => 2,
            Self::Int => 3,
            Self::Bool => 4,
            Self::Date => 5,
            Self::Num => 6,
        }
    }

    /// The type of a tag byte.
    #[must_use]
    pub fn from_tag(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Str,
            2 => Self::Ref,
            3 => Self::Int,
            4 => Self::Bool,
            5 => Self::Date,
            6 => Self::Num,
            _ => return None,
        })
    }

    /// Name as written in docs and errors.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Str => "str",
            Self::Ref => "ref",
            Self::Int => "int",
            Self::Bool => "bool",
            Self::Date => "date",
            Self::Num => "num",
        }
    }
}

/// The index spec of one table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexSpec {
    /// Declared fields and types, names ascending.
    pub fields: Vec<(String, FieldType)>,
    /// A query naming an undeclared field is `UnknownField`.
    pub strict: bool,
    /// Faceted fields (dictionary and bitmaps), names ascending. Not `num`.
    pub facets: Vec<String>,
    /// Scanned fields (`int` or `date` column), names ascending.
    pub scans: Vec<String>,
    /// Text fields (`str`), declared order.
    pub texts: Vec<String>,
    /// Near-duplicate fields (`str`), declared order; empty means the text
    /// fields.
    pub near_dups: Vec<String>,
    /// Validity pair `(valid_from, valid_until)`, both `date`.
    pub valid: Option<(String, String)>,
    /// [`NORMALIZE_VERSION`] the spec was made with.
    pub normalize_version: u32,
    /// [`SIMHASH_VERSION`] the spec was made with.
    pub simhash_version: u32,
    /// `char::UNICODE_VERSION` the spec was made with.
    pub unicode_version: (u8, u8, u8),
}

fn bad(what: &str) -> Error {
    Error::invalid(&format!("index spec: {what}"))
}

fn insert_sorted(list: &mut Vec<String>, name: &str) {
    if let Err(i) = list.binary_search_by(|n| n.as_bytes().cmp(name.as_bytes())) {
        list.insert(i, name.to_owned());
    }
}

impl IndexSpec {
    /// A spec declaring `fields`, with no roles, not strict, at this
    /// build's versions.
    #[must_use]
    pub fn new(fields: &[(&str, FieldType)]) -> Self {
        let mut out: Vec<(String, FieldType)> = Vec::new();
        for (n, t) in fields {
            match out.binary_search_by(|(m, _)| m.as_bytes().cmp(n.as_bytes())) {
                Ok(i) => out[i].1 = *t,
                Err(i) => out.insert(i, ((*n).to_owned(), *t)),
            }
        }
        let (a, b, c) = char::UNICODE_VERSION;
        Self {
            fields: out,
            strict: false,
            facets: Vec::new(),
            scans: Vec::new(),
            texts: Vec::new(),
            near_dups: Vec::new(),
            valid: None,
            normalize_version: NORMALIZE_VERSION,
            simhash_version: SIMHASH_VERSION,
            unicode_version: (a, b, c),
        }
    }

    /// Adds facet fields.
    #[must_use]
    pub fn facets(mut self, names: &[&str]) -> Self {
        for n in names {
            insert_sorted(&mut self.facets, n);
        }
        self
    }

    /// Adds scanned fields.
    #[must_use]
    pub fn scans(mut self, names: &[&str]) -> Self {
        for n in names {
            insert_sorted(&mut self.scans, n);
        }
        self
    }

    /// Sets the text fields, in order.
    #[must_use]
    pub fn texts(mut self, names: &[&str]) -> Self {
        self.texts = names.iter().map(|n| (*n).to_owned()).collect();
        self
    }

    /// Sets the near-duplicate fields, in order.
    #[must_use]
    pub fn near_dups(mut self, names: &[&str]) -> Self {
        self.near_dups = names.iter().map(|n| (*n).to_owned()).collect();
        self
    }

    /// Sets the validity pair.
    #[must_use]
    pub fn valid(mut self, from: &str, until: &str) -> Self {
        self.valid = Some((from.to_owned(), until.to_owned()));
        self
    }

    /// Sets strictness.
    #[must_use]
    pub fn strict(mut self, on: bool) -> Self {
        self.strict = on;
        self
    }

    /// Declared type of `name`.
    #[must_use]
    pub fn declared(&self, name: &str) -> Option<FieldType> {
        self.fields
            .binary_search_by(|(n, _)| n.as_bytes().cmp(name.as_bytes()))
            .ok()
            .map(|i| self.fields[i].1)
    }

    /// The near-duplicate fields in effect.
    #[must_use]
    pub fn dup_fields(&self) -> &[String] {
        if self.near_dups.is_empty() { &self.texts } else { &self.near_dups }
    }

    /// Checks names, order, uniqueness, and that every role names a
    /// declared field of a type the role takes.
    pub fn validate(&self) -> Result<()> {
        let name_ok = |n: &str| !n.is_empty() && n.len() <= MAX_NAME_LEN && !n.contains('\0') && n != "_k";
        for w in self.fields.windows(2) {
            if w[0].0.as_bytes() >= w[1].0.as_bytes() {
                return Err(bad("declared fields are not unique and ascending"));
            }
        }
        if self.fields.iter().any(|(n, _)| !name_ok(n)) {
            return Err(bad("bad field name"));
        }
        let ascending = |l: &[String]| l.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes());
        if !ascending(&self.facets) || !ascending(&self.scans) {
            return Err(bad("facets and scans must be unique and ascending"));
        }
        let unique = |l: &[String]| {
            let mut s: Vec<&String> = l.iter().collect();
            s.sort();
            s.windows(2).all(|w| w[0] != w[1])
        };
        if !unique(&self.texts) || !unique(&self.near_dups) {
            return Err(bad("text and near-duplicate fields must be unique"));
        }
        let typed = |n: &str, ok: &dyn Fn(FieldType) -> bool, what: &str| match self.declared(n) {
            Some(t) if ok(t) => Ok(()),
            Some(t) => Err(bad(&format!("{what} {n:?} cannot be {}", t.name()))),
            None => Err(bad(&format!("{what} {n:?} is not declared"))),
        };
        for n in &self.facets {
            typed(n, &|t| t != FieldType::Num, "facet")?;
        }
        for n in &self.scans {
            typed(n, &|t| matches!(t, FieldType::Int | FieldType::Date), "scan field")?;
        }
        for n in self.texts.iter().chain(&self.near_dups) {
            typed(n, &|t| t == FieldType::Str, "text field")?;
        }
        if let Some((a, b)) = &self.valid {
            typed(a, &|t| t == FieldType::Date, "validity field")?;
            typed(b, &|t| t == FieldType::Date, "validity field")?;
            if a == b {
                return Err(bad("validity fields must differ"));
            }
        }
        Ok(())
    }

    /// Canonical bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = vec![FORMAT];
        varint::encode_u64(u64::from(self.normalize_version), &mut out);
        varint::encode_u64(u64::from(self.simhash_version), &mut out);
        out.extend_from_slice(&[self.unicode_version.0, self.unicode_version.1, self.unicode_version.2]);
        out.push(u8::from(self.strict));
        let name = |out: &mut Vec<u8>, n: &str| {
            varint::encode_u64(n.len() as u64, out);
            out.extend_from_slice(n.as_bytes());
        };
        varint::encode_u64(self.fields.len() as u64, &mut out);
        for (n, t) in &self.fields {
            name(&mut out, n);
            out.push(t.tag());
        }
        for list in [&self.facets[..], &self.scans[..], &self.texts[..], self.dup_fields()] {
            varint::encode_u64(list.len() as u64, &mut out);
            for n in list {
                name(&mut out, n);
            }
        }
        match &self.valid {
            None => out.push(0),
            Some((a, b)) => {
                out.push(1);
                name(&mut out, a);
                name(&mut out, b);
            }
        }
        Ok(out)
    }

    /// Decodes canonical bytes; anything else is [`Error::Invalid`].
    pub fn decode(bytes: &[u8]) -> Result<IndexSpec> {
        let mut r = Reader { b: bytes };
        if r.byte()? != FORMAT {
            return Err(bad("unknown format"));
        }
        let normalize_version = u32::try_from(r.varint()?).map_err(|_| bad("version"))?;
        let simhash_version = u32::try_from(r.varint()?).map_err(|_| bad("version"))?;
        let unicode_version = (r.byte()?, r.byte()?, r.byte()?);
        let strict = match r.byte()? {
            0 => false,
            1 => true,
            _ => return Err(bad("strict flag")),
        };
        let mut fields = Vec::new();
        for _ in 0..r.count()? {
            let n = r.name()?;
            let t = FieldType::from_tag(r.byte()?).ok_or_else(|| bad("field type"))?;
            fields.push((n, t));
        }
        let mut lists: Vec<Vec<String>> = Vec::new();
        for _ in 0..4 {
            let mut l = Vec::new();
            for _ in 0..r.count()? {
                l.push(r.name()?);
            }
            lists.push(l);
        }
        let valid = match r.byte()? {
            0 => None,
            1 => Some((r.name()?, r.name()?)),
            _ => return Err(bad("validity flag")),
        };
        if !r.b.is_empty() {
            return Err(bad("trailing bytes"));
        }
        let near_dups = lists.pop().unwrap_or_default();
        let texts = lists.pop().unwrap_or_default();
        let scans = lists.pop().unwrap_or_default();
        let facets = lists.pop().unwrap_or_default();
        let spec = IndexSpec {
            fields,
            strict,
            facets,
            scans,
            texts,
            near_dups,
            valid,
            normalize_version,
            simhash_version,
            unicode_version,
        };
        if spec.encode()? != bytes {
            return Err(bad("not canonical"));
        }
        Ok(spec)
    }

    /// `SHA256("cretula/v1/index-spec\0" ‖ encode())`.
    pub fn hash(&self) -> Result<Hash> {
        let mut h = Sha256::new();
        h.update(DOMAIN_SPEC);
        h.update(&self.encode()?);
        Ok(Hash(h.finalize()))
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self.b.split_first().ok_or_else(|| bad("truncated"))?;
        self.b = rest;
        Ok(first)
    }

    fn varint(&mut self) -> Result<u64> {
        let (v, n) = varint::decode_u64(self.b).map_err(|_| bad("bad varint"))?;
        self.b = &self.b[n..];
        Ok(v)
    }

    fn count(&mut self) -> Result<usize> {
        let n = self.varint()?;
        if n > self.b.len() as u64 {
            return Err(bad("count larger than the input"));
        }
        Ok(n as usize)
    }

    fn name(&mut self) -> Result<String> {
        let n = self.count()?;
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        String::from_utf8(head.to_vec()).map_err(|_| bad("name is not UTF-8"))
    }
}

/// Where a query finds the index spec of a table.
#[cfg(feature = "store")]
pub trait SpecSource {
    /// The spec of `table` in the data root `db_root` read through `r`, or
    /// `None` when the table has none. The same data root must give the
    /// same answer every time.
    fn spec(&self, r: &dyn crate::storage::BackendRead, db_root: &Hash, table: &str) -> Result<Option<IndexSpec>>;
}

/// A fixed table of specs, the same for every data root (tests and tools
/// until specs are read from the data).
#[cfg(feature = "store")]
#[derive(Clone, Debug, Default)]
pub struct FixedSpecs(pub std::collections::BTreeMap<String, IndexSpec>);

#[cfg(feature = "store")]
impl SpecSource for FixedSpecs {
    fn spec(&self, _: &dyn crate::storage::BackendRead, _: &Hash, table: &str) -> Result<Option<IndexSpec>> {
        Ok(self.0.get(table).cloned())
    }
}
