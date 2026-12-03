// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Versioned policy AST and its canonical bytes.
//!
//! [`Policy::build`] accepts caller order and sorts names, roles, and body
//! keys. [`Policy::decode`] accepts only those canonical bytes. The spec hash
//! covers the canonical bytes, so a reordering of consts or flags does not
//! change it, and any real change does.

use std::collections::BTreeMap;

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::hash::sha256;
use crate::varint;

use super::{
    POLICY_DOMAIN, POLICY_MAX_DEPTH, POLICY_MAX_LEVELS, POLICY_MAX_NODES, POLICY_MAX_PATH, POLICY_VERSION,
};

/// How a claim binds the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// Subject is this table, id, and content hash.
    Content,
    /// Subject is this table and id, at any content hash.
    Any,
}

/// Comparison of one field value. Equality is CE equality: int `1`, num `1.0`,
/// and str `"1"` are three values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmp {
    /// Equal to this value.
    Eq(Value),
    /// Not equal to this value.
    Ne(Value),
}

/// A path segment. `each` is the `[]` marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seg {
    /// Field or map key.
    pub name: String,
    /// Walk every element of a list.
    pub each: bool,
}

/// A field path of 1 to 8 segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// Segments from the top-level field.
    pub segs: Vec<Seg>,
}

/// `Claim` after its qualifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimCond {
    /// Claim kind.
    pub kind: String,
    /// Which versions bind.
    pub bound: Bound,
    /// Body fields that must match, sorted by name. `result` is one of these.
    pub eq: Vec<(String, Value)>,
    /// Name of a const. The claim's spec bytes must equal that const.
    pub spec_eq: Option<String>,
    /// Signer family must be outside the record's writer-family set.
    pub family_not_writer: bool,
    /// Disqualify a claim that sits in a batch named by a counting claim of this kind.
    pub not_in_batch_with: Option<String>,
    /// Minimum number of distinct signing actors.
    pub count_ge: u32,
    /// Minimum number of distinct families, if set.
    pub distinct_families: Option<u32>,
}

/// `PerRef`: latest qualified claim per external key, then compare `result`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerRefCond {
    /// Reference namespace.
    pub ns: String,
    /// Claim kind.
    pub kind: String,
    /// Required `result` of the latest qualified claim. Not used to choose it.
    pub result: Value,
    /// Other body fields that must match, sorted by name.
    pub eq: Vec<(String, Value)>,
    /// Const name for spec bytes.
    pub spec_eq: Option<String>,
    /// Signer family must be outside the writer-family set.
    pub family_not_writer: bool,
    /// Same batch qualifier as [`ClaimCond::not_in_batch_with`].
    pub not_in_batch_with: Option<String>,
}

/// `NoOpenClaims`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCond {
    /// Kind that opens a finding on this `(table, id)`, any content hash.
    pub open: String,
    /// Kind that closes one open claim. Subject is `Claim(that id)`.
    pub close: String,
    /// Roles allowed to sign the close. Sorted, unique.
    pub close_roles: Vec<String>,
    /// An open claim needs a close only when its `severity` is one of these.
    pub severity_in: Vec<Value>,
}

/// One closed condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    /// True when every child is true. Empty is true.
    All(Vec<Cond>),
    /// True when some child is true. Empty is false.
    Any(Vec<Cond>),
    /// Kleene negation. [`super::Truth::Limit`] stays limit.
    Not(Box<Cond>),
    /// `Any[Not a, b]`.
    Implies(Box<Cond>, Box<Cond>),
    /// At least one value, and every value matches.
    Field {
        /// Path.
        path: Path,
        /// Comparison.
        cmp: Cmp,
    },
    /// No value at the path equals `eq`. Zero values is true. Unreadable is unknown.
    NoField {
        /// Path.
        path: Path,
        /// Forbidden value.
        eq: Value,
    },
    /// The number of values is between `ge` and `le`, inclusive.
    Count {
        /// Path.
        path: Path,
        /// Lower bound.
        ge: u32,
        /// Upper bound.
        le: u32,
    },
    /// Distinct actors (and maybe families) among qualified claims.
    Claim(ClaimCond),
    /// Latest claim per external key.
    PerRef(PerRefCond),
    /// No qualified claim of this kind on this record.
    NotClaim {
        /// Kind.
        kind: String,
    },
    /// Every selected open finding has a close.
    NoOpen(OpenCond),
    /// A direct pin is missing, unreadable, or its content hash changed.
    UpstreamStale,
}

/// One level. Level 0 has no requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Level {
    /// Id. The policy's ids are `0..n`.
    pub id: u8,
    /// Display name.
    pub name: String,
    /// Requirement. `None` only on level 0.
    pub require: Option<Cond>,
}

/// Why a policy was refused. Grading is never asked to run one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyFault {
    /// Version byte is not 1.
    Version,
    /// Level ids are not `0..n`, `n` is 0 or above 16, or level 0 has a requirement.
    Levels,
    /// Condition tag is outside the closed set.
    UnknownKind,
    /// Path is empty, has an illegal segment, or has more than 8 segments.
    BadPath,
    /// A name, bound, const, or count is inconsistent.
    Param,
    /// Bytes are truncated, trailing, or not in canonical order.
    Encoding,
    /// More than 256 nodes, or deeper than 16.
    Limit(PolicyLimit),
}

/// Which structural cap a policy crossed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyLimit {
    /// More than [`super::POLICY_MAX_NODES`] nodes.
    Nodes,
    /// Deeper than [`super::POLICY_MAX_DEPTH`].
    Depth,
}

impl std::fmt::Display for PolicyFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version => f.write_str("policy version"),
            Self::Levels => f.write_str("policy levels"),
            Self::UnknownKind => f.write_str("unknown condition"),
            Self::BadPath => f.write_str("policy path"),
            Self::Param => f.write_str("policy parameter"),
            Self::Encoding => f.write_str("policy encoding"),
            Self::Limit(PolicyLimit::Nodes) => f.write_str("policy node limit"),
            Self::Limit(PolicyLimit::Depth) => f.write_str("policy depth limit"),
        }
    }
}

impl std::error::Error for PolicyFault {}

/// One compiled policy. Only [`Policy::build`] and [`Policy::decode`] make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    levels: Vec<Level>,
    flags: Vec<(String, Cond)>,
    consts: BTreeMap<String, Vec<u8>>,
}

impl Policy {
    /// Checks the closed grammar and the structural caps, and canonicalizes order.
    ///
    /// # Errors
    ///
    /// [`PolicyFault`] when the policy cannot be graded.
    pub fn build(
        mut levels: Vec<Level>,
        mut flags: Vec<(String, Cond)>,
        consts: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, PolicyFault> {
        if levels.is_empty() || levels.len() > POLICY_MAX_LEVELS {
            return Err(PolicyFault::Levels);
        }
        levels.sort_by_key(|level| level.id);
        for (i, level) in levels.iter().enumerate() {
            if usize::from(level.id) != i || !good_name(&level.name) {
                return Err(PolicyFault::Levels);
            }
            if i == 0 {
                if level.require.is_some() {
                    return Err(PolicyFault::Levels);
                }
            } else if level.require.is_none() {
                return Err(PolicyFault::Levels);
            }
        }
        let mut seen_flag = BTreeMap::<String, ()>::new();
        for (name, cond) in &mut flags {
            if !good_name(name) || seen_flag.insert(name.clone(), ()).is_some() {
                return Err(PolicyFault::Param);
            }
            normalize(cond)?;
        }
        flags.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, bytes) in &consts {
            if !good_name(name) || bytes.is_empty() || bytes.len() > 1024 {
                return Err(PolicyFault::Param);
            }
        }
        let mut nodes = 0usize;
        for level in &mut levels {
            if let Some(cond) = level.require.as_mut() {
                normalize(cond)?;
                walk(cond, 1, &mut nodes, &consts)?;
            }
        }
        for (_, cond) in &flags {
            walk(cond, 1, &mut nodes, &consts)?;
        }
        Ok(Self { levels, flags, consts })
    }

    /// Levels in id order.
    #[must_use]
    pub fn levels(&self) -> &[Level] {
        &self.levels
    }

    /// Flags in name order.
    #[must_use]
    pub fn flags(&self) -> &[(String, Cond)] {
        &self.flags
    }

    /// Spec consts in name order.
    #[must_use]
    pub fn consts(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.consts
    }

    /// Canonical bytes. The version byte is first. Names inside are sorted.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![POLICY_VERSION];
        push_u64(&mut out, self.levels.len() as u64);
        for level in &self.levels {
            out.push(level.id);
            push_str(&mut out, &level.name);
            match &level.require {
                None => out.push(0),
                Some(cond) => {
                    out.push(1);
                    encode_cond(&mut out, cond);
                }
            }
        }
        push_u64(&mut out, self.flags.len() as u64);
        for (name, cond) in &self.flags {
            push_str(&mut out, name);
            encode_cond(&mut out, cond);
        }
        push_u64(&mut out, self.consts.len() as u64);
        for (name, bytes) in &self.consts {
            push_str(&mut out, name);
            push_bytes(&mut out, bytes);
        }
        out
    }

    /// Reads canonical bytes.
    ///
    /// # Errors
    ///
    /// [`PolicyFault`] for a bad version, an unknown kind, a cap, or bytes that
    /// are not canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyFault> {
        let mut cur = Cur { s: bytes, i: 0 };
        let version = cur.u8()?;
        if version != POLICY_VERSION {
            return Err(PolicyFault::Version);
        }
        let n_levels = bounded(cur.u64()?, POLICY_MAX_LEVELS, PolicyFault::Levels)?;
        if n_levels == 0 {
            return Err(PolicyFault::Levels);
        }
        let mut levels = Vec::with_capacity(n_levels);
        let mut nodes = 0usize;
        for _ in 0..n_levels {
            let id = cur.u8()?;
            let name = cur.str_name()?;
            let require = match cur.u8()? {
                0 => None,
                1 => Some(decode_cond(&mut cur, 1, &mut nodes)?),
                _ => return Err(PolicyFault::Param),
            };
            levels.push(Level { id, name, require });
        }
        if levels.windows(2).any(|pair| pair[0].id >= pair[1].id) {
            return Err(PolicyFault::Encoding);
        }
        // A flag is at least one node, so more than the node cap cannot be canonical.
        let n_flags = bounded(cur.u64()?, POLICY_MAX_NODES, PolicyFault::Limit(PolicyLimit::Nodes))?;
        let mut flags = Vec::with_capacity(n_flags);
        let mut prev_flag = String::new();
        for i in 0..n_flags {
            let name = cur.str_name()?;
            if i > 0 && name <= prev_flag {
                return Err(PolicyFault::Encoding);
            }
            prev_flag = name.clone();
            flags.push((name, decode_cond(&mut cur, 1, &mut nodes)?));
        }
        let n_consts_u = cur.u64()?;
        let room = cur.s.len() - cur.i;
        let n_consts = bounded(n_consts_u, room, PolicyFault::Encoding)?;
        let mut consts = BTreeMap::new();
        let mut prev_const = String::new();
        for i in 0..n_consts {
            let name = cur.str_name()?;
            if i > 0 && name <= prev_const {
                return Err(PolicyFault::Encoding);
            }
            prev_const = name.clone();
            let raw = cur.bytes()?;
            if raw.is_empty() || raw.len() > 1024 {
                return Err(PolicyFault::Param);
            }
            consts.insert(name, raw);
        }
        if cur.i != cur.s.len() {
            return Err(PolicyFault::Encoding);
        }
        // Rebuild so structural caps and const references are checked once.
        Self::build(levels, flags, consts)
    }

    /// `SHA256(POLICY_DOMAIN || canonical bytes)`.
    #[must_use]
    pub fn spec_hash(&self) -> Hash {
        let body = self.encode();
        let mut data = Vec::with_capacity(POLICY_DOMAIN.len() + body.len());
        data.extend_from_slice(POLICY_DOMAIN);
        data.extend_from_slice(&body);
        Hash(sha256::sha256(&data))
    }
}

/// Parses `a.b[].c`. More than 8 segments is [`PolicyFault::BadPath`].
///
/// # Errors
///
/// [`PolicyFault::BadPath`] when the text is not a path.
pub fn parse_path(text: &str) -> Result<Path, PolicyFault> {
    if text.is_empty() || text.len() > 512 || text.as_bytes().contains(&0) {
        return Err(PolicyFault::BadPath);
    }
    let mut segs = Vec::new();
    for part in text.split('.') {
        if part.is_empty() {
            return Err(PolicyFault::BadPath);
        }
        let (name, each) = if let Some(bare) = part.strip_suffix("[]") {
            (bare, true)
        } else {
            (part, false)
        };
        if name.is_empty()
            || name.len() > 255
            || name.contains('[')
            || name.contains(']')
            || name.as_bytes().contains(&0)
        {
            return Err(PolicyFault::BadPath);
        }
        segs.push(Seg { name: name.to_owned(), each });
    }
    if segs.is_empty() || segs.len() > POLICY_MAX_PATH {
        return Err(PolicyFault::BadPath);
    }
    Ok(Path { segs })
}

fn good_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.as_bytes().contains(&0)
}

fn good_kind(s: &str) -> bool {
    good_name(s)
}

fn normalize(cond: &mut Cond) -> Result<(), PolicyFault> {
    match cond {
        Cond::All(xs) | Cond::Any(xs) => {
            for child in xs {
                normalize(child)?;
            }
        }
        Cond::Not(inner) => normalize(inner)?,
        Cond::Implies(a, b) => {
            normalize(a)?;
            normalize(b)?;
        }
        Cond::Field { .. } | Cond::NoField { .. } | Cond::Count { .. } | Cond::UpstreamStale => {}
        Cond::Claim(c) => {
            sort_pairs(&mut c.eq)?;
            if let Some(kind) = c.not_in_batch_with.as_ref()
                && !good_kind(kind)
            {
                return Err(PolicyFault::Param);
            }
        }
        Cond::PerRef(c) => {
            sort_pairs(&mut c.eq)?;
            if let Some(kind) = c.not_in_batch_with.as_ref()
                && !good_kind(kind)
            {
                return Err(PolicyFault::Param);
            }
        }
        Cond::NotClaim { .. } => {}
        Cond::NoOpen(c) => {
            c.close_roles.sort();
            c.close_roles.dedup();
            for role in &c.close_roles {
                if !good_name(role) {
                    return Err(PolicyFault::Param);
                }
            }
            sort_values(&mut c.severity_in)?;
        }
    }
    Ok(())
}

fn sort_pairs(pairs: &mut [(String, Value)]) -> Result<(), PolicyFault> {
    for (name, _) in pairs.iter() {
        if !good_name(name) {
            return Err(PolicyFault::Param);
        }
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    for w in pairs.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(PolicyFault::Param);
        }
    }
    Ok(())
}

fn sort_values(values: &mut Vec<Value>) -> Result<(), PolicyFault> {
    let mut keyed = Vec::with_capacity(values.len());
    for value in values.drain(..) {
        let bytes = ce::encode(&value).map_err(|_| PolicyFault::Param)?;
        keyed.push((bytes, value));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.dedup_by(|a, b| a.0 == b.0);
    *values = keyed.into_iter().map(|(_, value)| value).collect();
    Ok(())
}

fn walk(cond: &Cond, depth: usize, nodes: &mut usize, consts: &BTreeMap<String, Vec<u8>>) -> Result<(), PolicyFault> {
    if depth > POLICY_MAX_DEPTH {
        return Err(PolicyFault::Limit(PolicyLimit::Depth));
    }
    *nodes += 1;
    if *nodes > POLICY_MAX_NODES {
        return Err(PolicyFault::Limit(PolicyLimit::Nodes));
    }
    match cond {
        Cond::All(xs) | Cond::Any(xs) => {
            for child in xs {
                walk(child, depth + 1, nodes, consts)?;
            }
        }
        Cond::Not(inner) => walk(inner, depth + 1, nodes, consts)?,
        Cond::Implies(a, b) => {
            walk(a, depth + 1, nodes, consts)?;
            walk(b, depth + 1, nodes, consts)?;
        }
        Cond::Field { path, cmp } => {
            check_path(path)?;
            check_value(match cmp {
                Cmp::Eq(v) | Cmp::Ne(v) => v,
            })?;
        }
        Cond::NoField { path, eq } => {
            check_path(path)?;
            check_value(eq)?;
        }
        Cond::Count { path, ge, le } => {
            check_path(path)?;
            if ge > le {
                return Err(PolicyFault::Param);
            }
        }
        Cond::Claim(c) => check_claim_common(&c.kind, &c.eq, &c.spec_eq, consts)?,
        Cond::PerRef(c) => {
            if !good_kind(&c.ns) {
                return Err(PolicyFault::Param);
            }
            check_value(&c.result)?;
            check_claim_common(&c.kind, &c.eq, &c.spec_eq, consts)?;
        }
        Cond::NotClaim { kind } => {
            if !good_kind(kind) {
                return Err(PolicyFault::Param);
            }
        }
        Cond::NoOpen(c) => {
            if !good_kind(&c.open) || !good_kind(&c.close) {
                return Err(PolicyFault::Param);
            }
            for value in &c.severity_in {
                check_value(value)?;
            }
        }
        Cond::UpstreamStale => {}
    }
    Ok(())
}

fn check_path(path: &Path) -> Result<(), PolicyFault> {
    if path.segs.is_empty() || path.segs.len() > POLICY_MAX_PATH {
        return Err(PolicyFault::BadPath);
    }
    for seg in &path.segs {
        if seg.name.is_empty() || seg.name.len() > 255 || seg.name.contains('[') || seg.name.contains(']') {
            return Err(PolicyFault::BadPath);
        }
    }
    Ok(())
}

fn check_value(v: &Value) -> Result<(), PolicyFault> {
    ce::encode(v).map(|_| ()).map_err(|_| PolicyFault::Param)
}

fn check_claim_common(
    kind: &str,
    eq: &[(String, Value)],
    spec_eq: &Option<String>,
    consts: &BTreeMap<String, Vec<u8>>,
) -> Result<(), PolicyFault> {
    if !good_kind(kind) {
        return Err(PolicyFault::Param);
    }
    for (_, value) in eq {
        check_value(value)?;
    }
    if let Some(name) = spec_eq
        && !consts.contains_key(name)
    {
        return Err(PolicyFault::Param);
    }
    Ok(())
}

fn encode_cond(out: &mut Vec<u8>, cond: &Cond) {
    match cond {
        Cond::All(xs) => encode_list(out, 1, xs),
        Cond::Any(xs) => encode_list(out, 2, xs),
        Cond::Not(inner) => {
            out.push(3);
            encode_cond(out, inner);
        }
        Cond::Implies(a, b) => {
            out.push(4);
            encode_cond(out, a);
            encode_cond(out, b);
        }
        Cond::Field { path, cmp } => {
            out.push(5);
            encode_path(out, path);
            match cmp {
                Cmp::Eq(v) => {
                    out.push(1);
                    push_value(out, v);
                }
                Cmp::Ne(v) => {
                    out.push(2);
                    push_value(out, v);
                }
            }
        }
        Cond::NoField { path, eq } => {
            out.push(6);
            encode_path(out, path);
            push_value(out, eq);
        }
        Cond::Count { path, ge, le } => {
            out.push(7);
            encode_path(out, path);
            push_u64(out, u64::from(*ge));
            push_u64(out, u64::from(*le));
        }
        Cond::Claim(c) => {
            out.push(8);
            push_str(out, &c.kind);
            out.push(match c.bound {
                Bound::Content => 1,
                Bound::Any => 2,
            });
            encode_pairs(out, &c.eq);
            encode_opt_str(out, c.spec_eq.as_deref());
            out.push(u8::from(c.family_not_writer));
            encode_opt_str(out, c.not_in_batch_with.as_deref());
            push_u64(out, u64::from(c.count_ge));
            match c.distinct_families {
                None => out.push(0),
                Some(n) => {
                    out.push(1);
                    push_u64(out, u64::from(n));
                }
            }
        }
        Cond::PerRef(c) => {
            out.push(9);
            push_str(out, &c.ns);
            push_str(out, &c.kind);
            push_value(out, &c.result);
            encode_pairs(out, &c.eq);
            encode_opt_str(out, c.spec_eq.as_deref());
            out.push(u8::from(c.family_not_writer));
            encode_opt_str(out, c.not_in_batch_with.as_deref());
        }
        Cond::NotClaim { kind } => {
            out.push(10);
            push_str(out, kind);
        }
        Cond::NoOpen(c) => {
            out.push(11);
            push_str(out, &c.open);
            push_str(out, &c.close);
            push_u64(out, c.close_roles.len() as u64);
            for role in &c.close_roles {
                push_str(out, role);
            }
            push_u64(out, c.severity_in.len() as u64);
            for value in &c.severity_in {
                push_value(out, value);
            }
        }
        Cond::UpstreamStale => out.push(12),
    }
}

fn encode_list(out: &mut Vec<u8>, tag: u8, xs: &[Cond]) {
    out.push(tag);
    push_u64(out, xs.len() as u64);
    for child in xs {
        encode_cond(out, child);
    }
}

fn encode_path(out: &mut Vec<u8>, path: &Path) {
    push_u64(out, path.segs.len() as u64);
    for seg in &path.segs {
        push_str(out, &seg.name);
        out.push(u8::from(seg.each));
    }
}

fn encode_pairs(out: &mut Vec<u8>, pairs: &[(String, Value)]) {
    push_u64(out, pairs.len() as u64);
    for (name, value) in pairs {
        push_str(out, name);
        push_value(out, value);
    }
}

fn encode_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            push_str(out, s);
        }
    }
}

fn push_value(out: &mut Vec<u8>, v: &Value) {
    let bytes = ce::encode(v).expect("policy values were checked at build");
    push_bytes(out, &bytes);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn push_u64(out: &mut Vec<u8>, n: u64) {
    varint::encode_u64(n, out);
}

struct Cur<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cur<'_> {
    fn u8(&mut self) -> Result<u8, PolicyFault> {
        let b = *self.s.get(self.i).ok_or(PolicyFault::Encoding)?;
        self.i += 1;
        Ok(b)
    }

    fn u64(&mut self) -> Result<u64, PolicyFault> {
        let (n, used) = varint::decode_u64(&self.s[self.i..]).map_err(|_| PolicyFault::Encoding)?;
        self.i += used;
        Ok(n)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, PolicyFault> {
        let n = self.u64()?;
        let room = (self.s.len() - self.i) as u64;
        // Compare before the cast. `self.i + n` would wrap if `n` were `u64::MAX`.
        if n > room || n > (1u64 << 20) {
            return Err(PolicyFault::Encoding);
        }
        let n = n as usize;
        let out = self.s[self.i..self.i + n].to_vec();
        self.i += n;
        Ok(out)
    }

    fn str_raw(&mut self) -> Result<String, PolicyFault> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes).map_err(|_| PolicyFault::Encoding)
    }

    fn str_name(&mut self) -> Result<String, PolicyFault> {
        let s = self.str_raw()?;
        if !good_name(&s) {
            return Err(PolicyFault::Param);
        }
        Ok(s)
    }

    fn value(&mut self) -> Result<Value, PolicyFault> {
        let bytes = self.bytes()?;
        ce::decode(&bytes).map_err(|_| PolicyFault::Param)
    }
}

/// Caps an untrusted length before it is cast or used as a capacity.
fn bounded(n: u64, cap: usize, over: PolicyFault) -> Result<usize, PolicyFault> {
    if n > cap as u64 {
        return Err(over);
    }
    Ok(n as usize)
}

fn decode_cond(cur: &mut Cur<'_>, depth: usize, nodes: &mut usize) -> Result<Cond, PolicyFault> {
    if depth > POLICY_MAX_DEPTH {
        return Err(PolicyFault::Limit(PolicyLimit::Depth));
    }
    *nodes += 1;
    if *nodes > POLICY_MAX_NODES {
        return Err(PolicyFault::Limit(PolicyLimit::Nodes));
    }
    match cur.u8()? {
        1 => Ok(Cond::All(decode_list(cur, depth, nodes)?)),
        2 => Ok(Cond::Any(decode_list(cur, depth, nodes)?)),
        3 => Ok(Cond::Not(Box::new(decode_cond(cur, depth + 1, nodes)?))),
        4 => Ok(Cond::Implies(
            Box::new(decode_cond(cur, depth + 1, nodes)?),
            Box::new(decode_cond(cur, depth + 1, nodes)?),
        )),
        5 => {
            let path = decode_path(cur)?;
            let cmp = match cur.u8()? {
                1 => Cmp::Eq(cur.value()?),
                2 => Cmp::Ne(cur.value()?),
                _ => return Err(PolicyFault::Param),
            };
            Ok(Cond::Field { path, cmp })
        }
        6 => Ok(Cond::NoField { path: decode_path(cur)?, eq: cur.value()? }),
        7 => {
            let path = decode_path(cur)?;
            let ge = u32_of(cur.u64()?)?;
            let le = u32_of(cur.u64()?)?;
            Ok(Cond::Count { path, ge, le })
        }
        8 => {
            let kind = cur.str_name()?;
            let bound = match cur.u8()? {
                1 => Bound::Content,
                2 => Bound::Any,
                _ => return Err(PolicyFault::Param),
            };
            let eq = decode_pairs(cur)?;
            let spec_eq = decode_opt_name(cur)?;
            let family_not_writer = flag(cur.u8()?)?;
            let not_in_batch_with = decode_opt_name(cur)?;
            let count_ge = u32_of(cur.u64()?)?;
            let distinct_families = match cur.u8()? {
                0 => None,
                1 => Some(u32_of(cur.u64()?)?),
                _ => return Err(PolicyFault::Param),
            };
            Ok(Cond::Claim(ClaimCond {
                kind,
                bound,
                eq,
                spec_eq,
                family_not_writer,
                not_in_batch_with,
                count_ge,
                distinct_families,
            }))
        }
        9 => {
            let ns = cur.str_name()?;
            let kind = cur.str_name()?;
            let result = cur.value()?;
            let eq = decode_pairs(cur)?;
            let spec_eq = decode_opt_name(cur)?;
            let family_not_writer = flag(cur.u8()?)?;
            let not_in_batch_with = decode_opt_name(cur)?;
            Ok(Cond::PerRef(PerRefCond {
                ns,
                kind,
                result,
                eq,
                spec_eq,
                family_not_writer,
                not_in_batch_with,
            }))
        }
        10 => Ok(Cond::NotClaim { kind: cur.str_name()? }),
        11 => {
            let open = cur.str_name()?;
            let close = cur.str_name()?;
            let n_roles = bounded(cur.u64()?, 64, PolicyFault::Param)?;
            let mut close_roles = Vec::with_capacity(n_roles);
            for _ in 0..n_roles {
                close_roles.push(cur.str_name()?);
            }
            if close_roles.windows(2).any(|w| w[0] >= w[1]) && close_roles.len() > 1 {
                return Err(PolicyFault::Encoding);
            }
            let n_sev = bounded(cur.u64()?, 64, PolicyFault::Param)?;
            let mut severity_in = Vec::with_capacity(n_sev);
            let mut prev_sev: Option<Vec<u8>> = None;
            for _ in 0..n_sev {
                let value = cur.value()?;
                let bytes = ce::encode(&value).map_err(|_| PolicyFault::Param)?;
                if let Some(prev) = &prev_sev
                    && bytes <= *prev
                {
                    return Err(PolicyFault::Encoding);
                }
                prev_sev = Some(bytes);
                severity_in.push(value);
            }
            Ok(Cond::NoOpen(OpenCond { open, close, close_roles, severity_in }))
        }
        12 => Ok(Cond::UpstreamStale),
        _ => Err(PolicyFault::UnknownKind),
    }
}

fn decode_list(cur: &mut Cur<'_>, depth: usize, nodes: &mut usize) -> Result<Vec<Cond>, PolicyFault> {
    let n = bounded(cur.u64()?, POLICY_MAX_NODES, PolicyFault::Limit(PolicyLimit::Nodes))?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(decode_cond(cur, depth + 1, nodes)?);
    }
    Ok(out)
}

fn decode_path(cur: &mut Cur<'_>) -> Result<Path, PolicyFault> {
    let n = bounded(cur.u64()?, POLICY_MAX_PATH, PolicyFault::BadPath)?;
    if n == 0 {
        return Err(PolicyFault::BadPath);
    }
    let mut segs = Vec::with_capacity(n);
    for _ in 0..n {
        let name = cur.str_raw()?;
        if name.is_empty() || name.len() > 255 || name.contains('[') || name.contains(']') {
            return Err(PolicyFault::BadPath);
        }
        let each = flag(cur.u8()?)?;
        segs.push(Seg { name, each });
    }
    Ok(Path { segs })
}

fn decode_pairs(cur: &mut Cur<'_>) -> Result<Vec<(String, Value)>, PolicyFault> {
    let n = bounded(cur.u64()?, 64, PolicyFault::Param)?;
    let mut out: Vec<(String, Value)> = Vec::with_capacity(n);
    for i in 0..n {
        let name = cur.str_name()?;
        if i > 0 && name <= out[i - 1].0 {
            return Err(PolicyFault::Encoding);
        }
        out.push((name, cur.value()?));
    }
    Ok(out)
}

fn decode_opt_name(cur: &mut Cur<'_>) -> Result<Option<String>, PolicyFault> {
    match cur.u8()? {
        0 => Ok(None),
        1 => Ok(Some(cur.str_name()?)),
        _ => Err(PolicyFault::Param),
    }
}

fn flag(b: u8) -> Result<bool, PolicyFault> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PolicyFault::Param),
    }
}

fn u32_of(n: u64) -> Result<u32, PolicyFault> {
    u32::try_from(n).map_err(|_| PolicyFault::Param)
}
