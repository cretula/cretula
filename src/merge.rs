// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Three-way merge of records, dump files, table trees, and whole dump
//! trees.
//!
//! `merge(base, ours, theirs)` depends only on its three inputs and the
//! [`Options`], and swapping `ours` and `theirs` gives the same result,
//! byte for byte. Whether a side changed something is always decided
//! against `base` by value (CE); a new nonce alone is not a change.
//! Anything that does not line up is a [`Conflict`]; nothing is guessed.
//!
//! # Records, keyed by `(table, id)`
//!
//! A change on one side only is taken as is. The same hash on both sides is
//! taken too (a masked version wins over a full one of the same hash),
//! after the list checks below when both sides changed it; the checks read
//! the full form of either side, and when the values they need are only
//! there masked the record is [`Reason::Masked`]. Past that, a
//! record deleted on one side and changed on the other, a record added on
//! both sides with different hashes (a different `_origin` included), a
//! masked version among the three, and a table whose name starts with `_`
//! are conflicts. Otherwise the fields are merged.
//!
//! # Values, keyed by field name, map key, or list element
//!
//! A slot changed on one side takes that side's value. Both sides with the
//! same value take it. One side deleting what the other changed, both
//! sides adding different values, and two different changes are
//! conflicts, except that three maps and three lists are merged one level
//! down. Two different changes to a string are [`Reason::TextBothChanged`]:
//! line-level merge of strings is deferred. Both sides using one nonce for
//! two different values of a top-level field is [`Reason::NonceReused`].
//!
//! A top-level field keeps the nonce of the side its whole value came
//! from. When both sides hold the value, [`record::merged_nonce`] decides
//! on the final value (the smaller nonce for the same value, a derived one
//! for a combined value). When the value is unchanged on both sides and
//! only one side replaced the nonce, that side's nonce is kept. Whether
//! the result may be published is the replay's `NonceMismatch` check, not
//! the merge's.
//!
//! # Lists
//!
//! A map element is known by its element key `_k`; a scalar by its value
//! and how many equal scalars come before it. When both sides changed a
//! list, even to the same value: a list holding lists is
//! [`Reason::NestedList`], and a scalar that repeats in any version and
//! does not sit at the same indices on a side as in `base` is
//! [`Reason::DuplicateScalar`]. These checks also run where a whole file,
//! record, or tree is equal on both sides but differs from `base`.
//!
//! # Order of fields, map keys, and elements
//!
//! A side whose sequence equals `base` takes the other side's. Otherwise
//! each side is read as hunks against `base`: a run of deleted base
//! entries and the entries inserted in their place, or entries inserted
//! between two kept base entries. A side that moved a base entry has no
//! hunks; with the other side also changing the sequence that is
//! [`Reason::Order`]. Hunks of the two sides that overlap, inserts at the
//! same point, an insert strictly inside the other side's replaced run, and
//! inserts of the two sides with only deleted base entries between them
//! (their anchors are gone, so they land between the same kept entries)
//! are [`Reason::SamePosition`] (identical hunks count once; overlapping
//! pure deletions are joined). With a table [`Template`], fields and map
//! keys are ordered by the template instead, `_k` first in list elements,
//! undeclared keys in byte order.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ce::{self, Value};
use crate::commit::DbRoot;
use crate::diff;
use crate::digest::Hash;
use crate::dump;
use crate::error::{Error, Result};
use crate::prolly::{self, NodeSource};
use crate::record::{self, Field, Masked, Nonce, Record};
use crate::vtx;

/// One record version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    /// A version with values and nonces.
    Full(Record),
    /// A masked version: field names and value commitments.
    Masked(Masked),
}

impl Version {
    /// Record hash. A masked version has the hash of its full version.
    pub fn hash(&self) -> Result<Hash> {
        match self {
            Version::Full(r) => r.hash(),
            Version::Masked(m) => Ok(m.hash()),
        }
    }

    /// Table name.
    #[must_use]
    pub fn table(&self) -> &str {
        match self {
            Version::Full(r) => &r.table,
            Version::Masked(m) => &m.table,
        }
    }

    /// Record id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Version::Full(r) => &r.id,
            Version::Masked(m) => &m.id,
        }
    }
}

/// Why a merge stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// One side deleted what the other changed.
    DeleteModify,
    /// Both sides added the same record, field, key, or element with
    /// different contents.
    BothAdded,
    /// Both sides changed the same value differently.
    BothChanged,
    /// Both sides changed the same string differently.
    TextBothChanged,
    /// The merge needs values a masked version does not have.
    Masked,
    /// Both sides changed a record of a system table differently.
    SystemTable,
    /// A scalar that repeats in a list moved, or its count changed, on a
    /// side, and both sides changed the list.
    DuplicateScalar,
    /// A list that holds lists changed on both sides.
    NestedList,
    /// Both sides changed the same place of a sequence differently.
    SamePosition,
    /// A side moved entries and the other side changed the sequence.
    Order,
    /// The three files do not name the same table and scope.
    Header,
    /// Both sides use one nonce for different values of one field.
    NonceReused,
    /// The sides keep the record in different files.
    Placement,
}

impl Reason {
    /// Stable name of the reason.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Reason::DeleteModify => "DeleteModify",
            Reason::BothAdded => "BothAdded",
            Reason::BothChanged => "BothChanged",
            Reason::TextBothChanged => "TextBothChanged",
            Reason::Masked => "Masked",
            Reason::SystemTable => "SystemTable",
            Reason::DuplicateScalar => "DuplicateScalar",
            Reason::NestedList => "NestedList",
            Reason::SamePosition => "SamePosition",
            Reason::Order => "Order",
            Reason::Header => "Header",
            Reason::NonceReused => "NonceReused",
            Reason::Placement => "Placement",
        }
    }
}

/// One place the merge could not settle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Conflict {
    /// Table name.
    pub table: String,
    /// Record id; empty for a whole file.
    pub id: String,
    /// Field path in dump notation (`cc[+]`, `sources[k=…].url`); empty
    /// for the whole record.
    pub path: String,
    /// Why.
    pub reason: Reason,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = if self.path.is_empty() { "-" } else { &self.path };
        let id = if self.id.is_empty() { "-" } else { &self.id };
        write!(f, "{} {} {} {}", self.table, id, path, self.reason.code())
    }
}

/// A merge result: the merged value, or every conflict found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Merged<T> {
    /// Merged without conflicts.
    Clean(T),
    /// Conflicts, sorted and without repeats.
    Conflicts(Vec<Conflict>),
}

/// Declared key orders of one table. Keys are paths of map keys from the
/// record root: the empty path is the top-level fields; a map in a list
/// uses the path of its list. Declared keys come first in that order;
/// other keys follow in byte order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Template {
    /// Path to declared key order.
    pub orders: BTreeMap<Vec<String>, Vec<String>>,
}

impl Template {
    /// A template that declares the top-level field order.
    #[must_use]
    pub fn fields(names: &[&str]) -> Self {
        let mut t = Template::default();
        t.orders.insert(Vec::new(), names.iter().map(|s| (*s).to_owned()).collect());
        t
    }

    /// Adds the key order of the map at `path`.
    #[must_use]
    pub fn with_map(mut self, path: &[&str], keys: &[&str]) -> Self {
        self.orders.insert(
            path.iter().map(|s| (*s).to_owned()).collect(),
            keys.iter().map(|s| (*s).to_owned()).collect(),
        );
        self
    }

    fn rank<'a>(&'a self, path: &[String]) -> impl Fn(&str) -> (usize, String) + use<'a> {
        let declared = self.orders.get(path);
        move |key: &str| {
            let at = declared.and_then(|d| d.iter().position(|k| k == key)).unwrap_or(usize::MAX);
            (at, key.to_owned())
        }
    }

    fn order_value(&self, value: &mut Value, path: &mut Vec<String>, element: bool) {
        match value {
            Value::Map(pairs) => {
                for (k, child) in pairs.iter_mut() {
                    path.push(k.clone());
                    self.order_value(child, path, false);
                    path.pop();
                }
                let rank = self.rank(path);
                pairs.sort_by_key(|(k, _)| {
                    let first = element && k.as_str() == record::ELEMENT_KEY;
                    (!first, rank(k))
                });
            }
            Value::List(items) => {
                for item in items.iter_mut() {
                    self.order_value(item, path, true);
                }
            }
            _ => {}
        }
    }
}

/// Merge settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Templates by table name. A table without one uses the hunk rules
    /// for field and key order.
    pub templates: BTreeMap<String, Template>,
}

/// Merges three versions of one record; `None` is absent. A clean result
/// of `None` means the record is deleted.
pub fn merge_record(base: Option<&Version>, ours: Option<&Version>, theirs: Option<&Version>, opts: &Options) -> Result<Merged<Option<Version>>> {
    let Some(any) = base.or(ours).or(theirs) else {
        return Ok(Merged::Clean(None));
    };
    let (table, id) = (any.table().to_owned(), any.id().to_owned());
    if [base, ours, theirs].into_iter().flatten().any(|v| v.table() != table || v.id() != id) {
        return Err(Error::invalid("merge inputs are versions of different records"));
    }
    let hash = |v: Option<&Version>| v.map(Version::hash).transpose();
    let (hb, ho, ht) = (hash(base)?, hash(ours)?, hash(theirs)?);
    let mut cx = Cx {
        table: &table,
        id: &id,
        templated: opts.templates.contains_key(&table),
        out: Vec::new(),
    };
    if ho == ht {
        if ho != hb
            && let (Some(b), Some(side)) = (base, ours.or(theirs))
        {
            // Either side's full form will do: both have the same hash.
            let full = [ours, theirs].into_iter().flatten().find(|v| matches!(v, Version::Full(_)));
            match (b, full) {
                (Version::Full(b), Some(Version::Full(s))) => same_change_record(&mut cx, b, s),
                _ => {
                    if needs_values(b, full.unwrap_or(side))? {
                        cx.conflict("", Reason::Masked);
                    }
                }
            }
        }
        if !cx.out.is_empty() {
            return Ok(Merged::Conflicts(sorted(cx.out)));
        }
        let pick = match (ours, theirs) {
            (_, Some(t @ Version::Masked(_))) => Some(t),
            _ => ours,
        };
        return Ok(Merged::Clean(pick.cloned()));
    }
    if ho == hb {
        return Ok(Merged::Clean(theirs.cloned()));
    }
    if ht == hb {
        return Ok(Merged::Clean(ours.cloned()));
    }
    let whole = |reason| {
        Ok(Merged::Conflicts(vec![Conflict {
            table: table.clone(),
            id: id.clone(),
            path: String::new(),
            reason,
        }]))
    };
    let (Some(b), Some(o), Some(t)) = (base, ours, theirs) else {
        return whole(if base.is_none() { Reason::BothAdded } else { Reason::DeleteModify });
    };
    if table.starts_with('_') {
        return whole(Reason::SystemTable);
    }
    let (Version::Full(b), Version::Full(o), Version::Full(t)) = (b, o, t) else {
        return whole(Reason::Masked);
    };
    let fields = merge_fields(&mut cx, b, o, t, opts.templates.get(&table))?;
    if !cx.out.is_empty() {
        return Ok(Merged::Conflicts(sorted(cx.out)));
    }
    let merged = Record { table, id, fields };
    merged.hash()?;
    Ok(Merged::Clean(Some(Version::Full(merged))))
}

fn sorted(mut out: Vec<Conflict>) -> Vec<Conflict> {
    out.sort();
    out.dedup();
    out
}

/// Merges three `.vtx` files of one table and scope into the canonical
/// bytes of the merged file. Each input must parse strictly; a parse
/// failure is [`Error::Parse`] naming `base`, `ours`, or `theirs`.
pub fn merge_file(base: &[u8], ours: &[u8], theirs: &[u8], opts: &Options) -> Result<Merged<Vec<u8>>> {
    let parse = |side: &str, bytes: &[u8]| {
        vtx::parse_bytes(bytes).map_err(|e| Error::Parse {
            file: Some(side.to_owned()),
            line: e.line,
            msg: e.message,
        })
    };
    let (b, o, t) = (parse("base", base)?, parse("ours", ours)?, parse("theirs", theirs)?);
    if (&o.table, &o.scope) != (&b.table, &b.scope) || (&t.table, &t.scope) != (&b.table, &b.scope) {
        return Ok(Merged::Conflicts(vec![Conflict {
            table: b.table.clone(),
            id: String::new(),
            path: String::new(),
            reason: Reason::Header,
        }]));
    }
    if ours == base && theirs == base {
        return Ok(Merged::Clean(ours.to_vec()));
    }
    let (vb, vo, vt) = (versions(&b)?, versions(&o)?, versions(&t)?);
    let ids: BTreeSet<&String> = vb.keys().chain(vo.keys()).chain(vt.keys()).collect();
    let mut records = Vec::new();
    let mut conflicts = Vec::new();
    for id in ids {
        match merge_versions(vb.get(id), vo.get(id), vt.get(id), opts)? {
            Merged::Clean(Some(v)) => records.push(to_vtx(&v)),
            Merged::Clean(None) => {}
            Merged::Conflicts(c) => conflicts.extend(c),
        }
    }
    if !conflicts.is_empty() {
        return Ok(Merged::Conflicts(sorted(conflicts)));
    }
    let dump = vtx::Dump {
        table: b.table,
        scope: b.scope,
        records,
    };
    let text = vtx::write(&dump).map_err(|e| Error::invalid(&e.to_string()))?;
    Ok(Merged::Clean(text.into_bytes()))
}

/// [`merge_record`] with a structural shortcut for versions one side did
/// not touch. Equal structures have equal hashes; a masked version can
/// share a hash with a full one, so masked versions always take the full
/// path.
fn merge_versions(b: Option<&Version>, o: Option<&Version>, t: Option<&Version>, opts: &Options) -> Result<Merged<Option<Version>>> {
    let masked = [b, o, t].into_iter().flatten().any(|v| matches!(v, Version::Masked(_)));
    if !masked {
        if t == b {
            return Ok(Merged::Clean(o.cloned()));
        }
        if o == b {
            return Ok(Merged::Clean(t.cloned()));
        }
    }
    merge_record(b, o, t, opts)
}

/// The three database roots of a tree merge.
#[derive(Clone, Copy, Debug)]
pub struct Trees<'a> {
    /// Common ancestor.
    pub base: &'a DbRoot,
    /// One side.
    pub ours: &'a DbRoot,
    /// The other side.
    pub theirs: &'a DbRoot,
}

/// A record version some input holds masked: table, id, record hash.
pub type MaskedVersion = (String, String, Hash);

/// The result of [`merge_trees`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeMerge {
    /// The merged database root object.
    pub root: DbRoot,
    /// Tree nodes the merge created, one update per rebuilt table.
    pub updates: Vec<prolly::Update>,
    /// Record versions the merge created; versions taken whole from a side
    /// are already stored and are not listed.
    pub records: Vec<Version>,
    /// The masked versions given to [`merge_trees`] that the merged tree
    /// holds: the result must present them masked.
    pub masked: Vec<MaskedVersion>,
}

/// Merges three database roots. A table changed on one side only is taken
/// whole, and subtrees with the same hash are skipped; `load` is called
/// only for records both sides changed. `nodes` must hold the nodes of all
/// three trees. `masked` lists the versions any input holds masked (the
/// tree carries hashes only, and a masked version has the hash of its full
/// form); those the merged tree holds come back in [`TreeMerge::masked`].
pub fn merge_trees(
    nodes: &dyn NodeSource,
    load: &dyn Fn(&Hash) -> Result<Version>,
    trees: Trees<'_>,
    masked: &[MaskedVersion],
    opts: &Options,
) -> Result<Merged<TreeMerge>> {
    let empty = prolly::empty_root();
    let names: BTreeSet<&str> = [trees.base, trees.ours, trees.theirs]
        .iter()
        .flat_map(|d| d.tables.iter().map(|(n, _)| n.as_str()))
        .collect();
    let mut roots = Vec::new();
    let mut updates = Vec::new();
    let mut records = Vec::new();
    let mut conflicts = Vec::new();
    for name in names {
        let root = |d: &DbRoot| d.get(name).unwrap_or(empty);
        let (rb, ro, rt) = (root(trees.base), root(trees.ours), root(trees.theirs));
        if rt == rb {
            roots.push((name, ro));
            continue;
        }
        if ro == rb {
            roots.push((name, rt));
            continue;
        }
        let mut keys: BTreeMap<Vec<u8>, [Option<Hash>; 3]> = BTreeMap::new();
        for (side, tip) in [(1, ro), (2, rt)] {
            for d in diff::diff_tree(nodes, &rb, &tip)? {
                let before = d.change.before();
                keys.entry(d.key).or_insert([before; 3])[side] = d.change.after();
            }
        }
        let mut edits = BTreeMap::new();
        for (key, [hb, ho, ht]) in keys {
            let merged = if ht == hb {
                ho
            } else if ho == hb {
                ht
            } else {
                let fetch = |h: Option<Hash>| -> Result<Option<Version>> {
                    let Some(h) = h else { return Ok(None) };
                    let v = load(&h)?;
                    if v.table() != name || v.id().as_bytes() != key.as_slice() {
                        return Err(Error::Corrupt {
                            page: None,
                            what: "record does not match its tree key",
                        });
                    }
                    Ok(Some(v))
                };
                let (vb, vo, vt) = (fetch(hb)?, fetch(ho)?, fetch(ht)?);
                match merge_record(vb.as_ref(), vo.as_ref(), vt.as_ref(), opts)? {
                    Merged::Clean(v) => {
                        let h = v.as_ref().map(Version::hash).transpose()?;
                        if h != ho && h != ht {
                            records.extend(v);
                        }
                        h
                    }
                    Merged::Conflicts(c) => {
                        conflicts.extend(c);
                        continue;
                    }
                }
            };
            if merged != hb {
                edits.insert(key, merged);
            }
        }
        let update = prolly::apply(nodes, &rb, &edits)?;
        roots.push((name, update.root));
        updates.push(update);
    }
    if !conflicts.is_empty() {
        return Ok(Merged::Conflicts(sorted(conflicts)));
    }
    let root = DbRoot::new(&roots)?;
    let overlay = Overlay {
        extra: updates.iter().flat_map(|u| u.nodes.iter().map(|(h, b)| (*h, b.as_slice()))).collect(),
        base: nodes,
    };
    let mut held = Vec::new();
    for (table, id, hash) in masked {
        if let Some(r) = root.get(table)
            && prolly::get(&overlay, &r, id.as_bytes())? == Some(*hash)
        {
            held.push((table.clone(), id.clone(), *hash));
        }
    }
    held.sort();
    held.dedup();
    Ok(Merged::Clean(TreeMerge {
        root,
        updates,
        records,
        masked: held,
    }))
}

struct Overlay<'a> {
    extra: HashMap<Hash, &'a [u8]>,
    base: &'a dyn NodeSource,
}

impl NodeSource for Overlay<'_> {
    fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>> {
        match self.extra.get(h) {
            Some(b) => Ok(Cow::Borrowed(b)),
            None => self.base.node(h),
        }
    }
}

// ---------------------------------------------------------------- whole dump trees

/// Files of one dump tree: relative `/`-separated path to bytes.
pub type Files = BTreeMap<String, Vec<u8>>;

/// Which tree a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// The common ancestor.
    Base,
    /// One side.
    Ours,
    /// The other side.
    Theirs,
    /// The merge result being checked.
    Actual,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::Base => "base",
            Side::Ours => "ours",
            Side::Theirs => "theirs",
            Side::Actual => "actual",
        }
    }
}

/// One finding of [`merge_check`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    /// A file that is not usable (path, syntax, header, ...).
    Unusable {
        /// Tree.
        side: Side,
        /// Relative path.
        path: String,
        /// Reason code.
        reason: String,
    },
    /// One `(table, id)` in more than one file of one tree.
    Duplicate {
        /// Tree.
        side: Side,
        /// Table.
        table: String,
        /// Id.
        id: String,
        /// The files, ascending.
        paths: Vec<String>,
    },
    /// The engine merge stops.
    Conflict {
        /// Where and why.
        conflict: Conflict,
        /// The files the inputs keep the record in, ascending.
        paths: Vec<String>,
    },
    /// The engine merge has this file and the actual tree does not.
    Missing {
        /// Relative path.
        path: String,
    },
    /// The actual tree has a file the engine merge does not.
    Extra {
        /// Relative path.
        path: String,
    },
    /// The file differs from the engine merge.
    Differs {
        /// Relative path.
        path: String,
        /// First differing line, 1-based.
        line: u32,
    },
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::Unusable { side, path, reason } => write!(f, "UNUSABLE {} {path} {reason}", side.name()),
            Finding::Duplicate { side, table, id, paths } => {
                write!(f, "DUPLICATE {} {table} {id} {}", side.name(), paths.join(" "))
            }
            Finding::Conflict { conflict, paths } => write!(f, "CONFLICT {conflict} {}", paths.join(" ")),
            Finding::Missing { path } => write!(f, "MISSING {path}"),
            Finding::Extra { path } => write!(f, "EXTRA {path}"),
            Finding::Differs { path, line } => write!(f, "DIFFERS {path} line {line}"),
        }
    }
}

type Located = BTreeMap<(String, String), (String, Version)>;

fn load_tree(side: Side, files: &Files, findings: &mut Vec<Finding>) -> Result<Located> {
    let mut out: Located = BTreeMap::new();
    let mut seen: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (path, bytes) in files {
        let parsed = match dump::classify(path, bytes) {
            Ok(p) => p,
            Err(reason) => {
                findings.push(Finding::Unusable {
                    side,
                    path: path.clone(),
                    reason: reason.code().to_owned(),
                });
                continue;
            }
        };
        for (id, v) in versions(&parsed.dump)? {
            let key = (parsed.dump.table.clone(), id);
            seen.entry(key.clone()).or_default().push(path.clone());
            out.entry(key).or_insert((path.clone(), v));
        }
    }
    for ((table, id), paths) in seen {
        if paths.len() > 1 {
            findings.push(Finding::Duplicate { side, table, id, paths });
        }
    }
    Ok(out)
}

/// Checks a merge result read-only: merges the three dump trees with the
/// engine, dumps the result file by file, and compares it with `actual`.
/// No finding means the actual tree is exactly the engine merge. A record
/// kept in two files of one tree, a record the sides keep in different
/// files, and a record one side deletes and the other moves to another file
/// ([`Reason::DeleteModify`]) are findings with every path; problems in the
/// three inputs are reported and the merge is not attempted.
pub fn merge_check(base: &Files, ours: &Files, theirs: &Files, actual: &Files, opts: &Options) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let lb = load_tree(Side::Base, base, &mut findings)?;
    let lo = load_tree(Side::Ours, ours, &mut findings)?;
    let lt = load_tree(Side::Theirs, theirs, &mut findings)?;
    let mut actual_findings = Vec::new();
    load_tree(Side::Actual, actual, &mut actual_findings)?;
    let inputs_bad = !findings.is_empty();
    findings.extend(actual_findings);
    if inputs_bad {
        findings.sort();
        return Ok(findings);
    }
    let keys: BTreeSet<&(String, String)> = lb.keys().chain(lo.keys()).chain(lt.keys()).collect();
    let mut expected: BTreeMap<String, Vec<vtx::Record>> = BTreeMap::new();
    for key in keys {
        let (b, o, t) = (lb.get(key), lo.get(key), lt.get(key));
        let paths: Vec<String> = [b, o, t]
            .iter()
            .flatten()
            .map(|(p, _)| p.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let merged = match merge_versions(version_of(b), version_of(o), version_of(t), opts)? {
            Merged::Clean(v) => v,
            Merged::Conflicts(list) => {
                for conflict in list {
                    findings.push(Finding::Conflict {
                        conflict,
                        paths: paths.clone(),
                    });
                }
                continue;
            }
        };
        let (pb, po, pt) = (place_of(b), place_of(o), place_of(t));
        let Some(v) = merged else {
            // Deleted on one side, moved to another file on the other.
            if [po, pt].into_iter().flatten().any(|p| Some(p) != pb) {
                findings.push(Finding::Conflict {
                    conflict: Conflict {
                        table: key.0.clone(),
                        id: key.1.clone(),
                        path: String::new(),
                        reason: Reason::DeleteModify,
                    },
                    paths,
                });
            }
            continue;
        };
        let path = match (po, pt) {
            (Some(x), Some(y)) if x == y || Some(y) == pb => Some(x),
            (Some(x), Some(y)) if Some(x) == pb => Some(y),
            (Some(_), Some(_)) => None,
            (x, y) => x.or(y),
        };
        let Some(path) = path else {
            findings.push(Finding::Conflict {
                conflict: Conflict {
                    table: key.0.clone(),
                    id: key.1.clone(),
                    path: String::new(),
                    reason: Reason::Placement,
                },
                paths,
            });
            continue;
        };
        expected.entry(path.to_owned()).or_default().push(to_vtx(&v));
    }
    let mut written: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (path, records) in expected {
        let Some(mp) = dump::parse_path(&path) else {
            return Err(Error::invalid("merged record has no managed path"));
        };
        let scope = mp.scope().to_owned();
        let d = vtx::Dump {
            table: mp.table,
            scope,
            records,
        };
        let text = vtx::write(&d).map_err(|e| Error::invalid(&format!("{path}: {e}")))?;
        written.insert(path, text.into_bytes());
    }
    let unusable: BTreeSet<&String> = findings
        .iter()
        .filter_map(|f| match f {
            Finding::Unusable { side: Side::Actual, path, .. } => Some(path),
            _ => None,
        })
        .collect();
    let mut compare = Vec::new();
    for (path, want) in &written {
        match actual.get(path) {
            None => compare.push(Finding::Missing { path: path.clone() }),
            Some(_) if unusable.contains(path) => {}
            Some(have) if have != want => compare.push(Finding::Differs {
                path: path.clone(),
                line: first_diff_line(have, want),
            }),
            Some(_) => {}
        }
    }
    for path in actual.keys() {
        if !written.contains_key(path) && !unusable.contains(path) {
            compare.push(Finding::Extra { path: path.clone() });
        }
    }
    findings.extend(compare);
    findings.sort();
    Ok(findings)
}

fn version_of(x: Option<&(String, Version)>) -> Option<&Version> {
    x.map(|(_, v)| v)
}

fn place_of(x: Option<&(String, Version)>) -> Option<&str> {
    x.map(|(p, _)| p.as_str())
}

fn first_diff_line(a: &[u8], b: &[u8]) -> u32 {
    let mut line = 1u32;
    for (x, y) in a.iter().zip(b.iter()) {
        if x != y {
            return line;
        }
        if *x == b'\n' {
            line += 1;
        }
    }
    line
}

// ---------------------------------------------------------------- dumps

fn versions(dump: &vtx::Dump) -> Result<BTreeMap<String, Version>> {
    let mut out = BTreeMap::new();
    for r in &dump.records {
        let v = match r {
            vtx::Record::Live { id, fields } => Version::Full(Record {
                table: dump.table.clone(),
                id: id.clone(),
                fields: fields.clone(),
            }),
            vtx::Record::Masked { id, leaves, .. } => {
                let mut fields = Vec::with_capacity(leaves.len());
                for l in leaves {
                    fields.push((l.name.clone(), hex_hash(&l.hash)?));
                }
                Version::Masked(Masked {
                    table: dump.table.clone(),
                    id: id.clone(),
                    fields,
                })
            }
        };
        out.insert(r.id().to_owned(), v);
    }
    Ok(out)
}

fn to_vtx(v: &Version) -> vtx::Record {
    match v {
        Version::Full(r) => vtx::Record::Live {
            id: r.id.clone(),
            fields: r.fields.clone(),
        },
        Version::Masked(m) => vtx::Record::Masked {
            id: m.id.clone(),
            record_hash: m.hash().to_hex(),
            leaves: m
                .fields
                .iter()
                .map(|(name, c)| vtx::Leaf {
                    name: name.clone(),
                    hash: c.to_hex(),
                })
                .collect(),
        },
    }
}

fn hex_hash(text: &str) -> Result<Hash> {
    let b = text.as_bytes();
    if b.len() != 64 {
        return Err(Error::invalid("hash is not 64 hex digits"));
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::invalid("hash is not lower-case hex")),
    };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks_exact(2).enumerate() {
        out[i] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(Hash(out))
}

// ---------------------------------------------------------------- values

struct Cx<'a> {
    table: &'a str,
    id: &'a str,
    /// The table has a template: field and key order come from it.
    templated: bool,
    out: Vec<Conflict>,
}

impl Cx<'_> {
    fn conflict(&mut self, path: &str, reason: Reason) {
        self.out.push(Conflict {
            table: self.table.to_owned(),
            id: self.id.to_owned(),
            path: path.to_owned(),
            reason,
        });
    }
}

fn child_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

fn val(f: Option<&Field>) -> Option<&Value> {
    f.map(|f| &f.value)
}

fn merge_fields(cx: &mut Cx<'_>, b: &Record, o: &Record, t: &Record, template: Option<&Template>) -> Result<Vec<Field>> {
    let index = |r: &Record| -> BTreeMap<String, Field> { r.fields.iter().map(|f| (f.name.clone(), f.clone())).collect() };
    let (ib, io, it) = (index(b), index(o), index(t));
    let names: BTreeSet<&String> = ib.keys().chain(io.keys()).chain(it.keys()).collect();
    let mut values: BTreeMap<String, Value> = BTreeMap::new();
    for name in names {
        let (fb, fo, ft) = (ib.get(name), io.get(name), it.get(name));
        if let (Some(fo), Some(ft)) = (fo, ft)
            && fo.nonce == ft.nonce
            && fo.value != ft.value
        {
            cx.conflict(name, Reason::NonceReused);
            continue;
        }
        if let Some(mut value) = merge_slot(cx, name, val(fb), val(fo), val(ft))? {
            if let Some(tpl) = template {
                tpl.order_value(&mut value, &mut vec![name.clone()], false);
            }
            values.insert(name.clone(), value);
        }
    }
    let order = |r: &Record| -> Vec<String> { r.fields.iter().map(|f| f.name.clone()).collect() };
    let names: Vec<String> = match template {
        Some(tpl) => {
            let rank = tpl.rank(&[]);
            let mut kept: Vec<String> = values.keys().cloned().collect();
            kept.sort_by_key(|k| rank(k));
            kept
        }
        None => merge_seq(cx, "", &order(b), &order(o), &order(t), &|n| values.contains_key(n)),
    };
    let mut fields = Vec::with_capacity(names.len());
    for name in names {
        let Some(value) = values.remove(&name) else { continue };
        let nonce = pick_nonce(ib.get(&name), io.get(&name), it.get(&name), &value)?;
        fields.push(Field { name, nonce, value });
    }
    Ok(fields)
}

fn pick_nonce(fb: Option<&Field>, fo: Option<&Field>, ft: Option<&Field>, value: &Value) -> Result<Nonce> {
    match (fo, ft) {
        (Some(o), Some(t)) => {
            if let Some(b) = fb.filter(|b| b.value == *value && o.value == *value && t.value == *value) {
                return Ok(if o.nonce == t.nonce || t.nonce == b.nonce {
                    o.nonce
                } else if o.nonce == b.nonce {
                    t.nonce
                } else {
                    o.nonce.min(t.nonce)
                });
            }
            record::merged_nonce((&o.nonce, &o.value), (&t.nonce, &t.value), value)
        }
        (Some(o), None) if o.value == *value => Ok(o.nonce),
        (None, Some(t)) if t.value == *value => Ok(t.nonce),
        (Some(o), None) => Ok(record::merge_nonce(&o.nonce, &o.nonce)),
        (None, Some(t)) => Ok(record::merge_nonce(&t.nonce, &t.nonce)),
        (None, None) => Err(Error::invalid("merged field has no source")),
    }
}

/// Merges one slot. On a conflict the conflict is recorded and `ours` is
/// returned so the walk can go on and report the others.
fn merge_slot(cx: &mut Cx<'_>, path: &str, b: Option<&Value>, o: Option<&Value>, t: Option<&Value>) -> Result<Option<Value>> {
    if o == t {
        if let (Some(b), Some(o)) = (b, o)
            && b != o
        {
            same_change(cx, path, b, o);
        }
        return Ok(o.cloned());
    }
    if t == b {
        return Ok(o.cloned());
    }
    if o == b {
        return Ok(t.cloned());
    }
    let reason = match (b, o, t) {
        (_, None, _) | (_, _, None) => Reason::DeleteModify,
        (None, _, _) => Reason::BothAdded,
        (Some(Value::Map(b)), Some(Value::Map(o)), Some(Value::Map(t))) => {
            return Ok(Some(Value::Map(merge_map(cx, path, b, o, t)?)));
        }
        (Some(Value::List(b)), Some(Value::List(o)), Some(Value::List(t))) => {
            return Ok(Some(Value::List(merge_list(cx, path, b, o, t)?)));
        }
        (Some(Value::Str(_)), Some(Value::Str(_)), Some(Value::Str(_))) => Reason::TextBothChanged,
        _ => Reason::BothChanged,
    };
    cx.conflict(path, reason);
    Ok(o.cloned())
}

/// Both sides changed a record to the same version: the list checks still
/// apply to every field they changed.
fn same_change_record(cx: &mut Cx<'_>, b: &Record, s: &Record) {
    for f in &s.fields {
        if let Some(old) = b.field(&f.name)
            && *old != f.value
        {
            same_change(cx, &f.name, old, &f.value);
        }
    }
}

/// Both sides changed `b` to the same `s` and one of the two is masked:
/// whether the list checks of [`same_change_record`] would need values
/// that are not there. A changed field whose known value holds a list
/// needs them; so does one with no known value.
fn needs_values(b: &Version, s: &Version) -> Result<bool> {
    let commits = |v: &Version| -> Result<Vec<(String, Hash)>> {
        Ok(match v {
            Version::Full(r) => r.mask()?.fields,
            Version::Masked(m) => m.fields.clone(),
        })
    };
    let (cb, cs) = (commits(b)?, commits(s)?);
    for (name, c) in &cs {
        let Some((_, old)) = cb.iter().find(|(n, _)| n == name) else { continue };
        if old == c {
            continue;
        }
        let known = match (b, s) {
            (Version::Full(r), _) | (_, Version::Full(r)) => r.field(name),
            _ => None,
        };
        if known.is_none_or(holds_list) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn holds_list(v: &Value) -> bool {
    match v {
        Value::List(_) => true,
        Value::Map(pairs) => pairs.iter().any(|(_, v)| holds_list(v)),
        _ => false,
    }
}

/// Both sides changed `b` to the same `s`: reports the lists whose change
/// is ambiguous by the list rules.
fn same_change(cx: &mut Cx<'_>, path: &str, b: &Value, s: &Value) {
    match (b, s) {
        (Value::Map(bm), Value::Map(sm)) => {
            for (k, sv) in sm {
                if let Some((_, bv)) = bm.iter().find(|(n, _)| n == k)
                    && bv != sv
                {
                    same_change(cx, &child_path(path, k), bv, sv);
                }
            }
        }
        (Value::List(bl), Value::List(sl)) => {
            if let Some(reason) = list_hazard(&[bl.as_slice(), sl.as_slice()]) {
                let at = if reason == Reason::DuplicateScalar { format!("{path}[+]") } else { path.to_owned() };
                cx.conflict(&at, reason);
                return;
            }
            for sv in sl {
                if let Some(k) = element_key(sv)
                    && let Some(bv) = bl.iter().find(|v| element_key(v) == Some(k))
                    && bv != sv
                {
                    same_change(cx, &format!("{path}[k={k}]"), bv, sv);
                }
            }
        }
        _ => {}
    }
}

fn element_key(v: &Value) -> Option<&str> {
    match v {
        Value::Map(pairs) => pairs.iter().find(|(n, _)| n == record::ELEMENT_KEY).and_then(|(_, v)| match v {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }),
        _ => None,
    }
}

/// `NestedList` when a version holds a list, `DuplicateScalar` when a
/// scalar repeats in a version and does not sit at the same indices in
/// every version. `lists[0]` is the base.
fn list_hazard(lists: &[&[Value]]) -> Option<Reason> {
    if lists.iter().any(|l| l.iter().any(|v| matches!(v, Value::List(_)))) {
        return Some(Reason::NestedList);
    }
    let encoded: Vec<Vec<Option<Vec<u8>>>> = lists
        .iter()
        .map(|l| {
            l.iter()
                .map(|v| if element_key(v).is_some() { None } else { ce::encode(v).ok() })
                .collect()
        })
        .collect();
    let mut repeated: BTreeSet<&Vec<u8>> = BTreeSet::new();
    for l in &encoded {
        let mut seen = BTreeSet::new();
        for c in l.iter().flatten() {
            if !seen.insert(c) {
                repeated.insert(c);
            }
        }
    }
    for c in repeated {
        let at = |l: &Vec<Option<Vec<u8>>>| -> Vec<usize> {
            l.iter()
                .enumerate()
                .filter(|(_, x)| x.as_ref() == Some(c))
                .map(|(i, _)| i)
                .collect()
        };
        let first = at(&encoded[0]);
        if encoded.iter().skip(1).any(|l| at(l) != first) {
            return Some(Reason::DuplicateScalar);
        }
    }
    None
}

type Pairs = [(String, Value)];

fn merge_map(cx: &mut Cx<'_>, path: &str, b: &Pairs, o: &Pairs, t: &Pairs) -> Result<Vec<(String, Value)>> {
    let index = |m: &Pairs| -> BTreeMap<String, Value> { m.iter().cloned().collect() };
    let (ib, io, it) = (index(b), index(o), index(t));
    let keys: BTreeSet<&String> = ib.keys().chain(io.keys()).chain(it.keys()).collect();
    let mut merged = BTreeMap::new();
    for k in keys {
        if let Some(v) = merge_slot(cx, &child_path(path, k), ib.get(k), io.get(k), it.get(k))? {
            merged.insert(k.clone(), v);
        }
    }
    let keys: Vec<String> = if cx.templated {
        merged.keys().cloned().collect()
    } else {
        let order = |m: &Pairs| -> Vec<String> { m.iter().map(|(k, _)| k.clone()).collect() };
        merge_seq(cx, path, &order(b), &order(o), &order(t), &|k| merged.contains_key(k))
    };
    Ok(keys.into_iter().filter_map(|k| merged.remove(&k).map(|v| (k, v))).collect())
}

/// Identity of a list element: its element key, or a scalar's CE bytes and
/// how many equal scalars come before it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Key(String),
    Scalar(Vec<u8>, usize),
}

fn idents(list: &[Value]) -> Result<Vec<Ident>> {
    let mut seen: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(list.len());
    for v in list {
        if let Some(k) = element_key(v) {
            out.push(Ident::Key(k.to_owned()));
            continue;
        }
        let bytes = ce::encode(v).map_err(|e| Error::invalid(&e.to_string()))?;
        let n = seen.entry(bytes.clone()).or_insert(0);
        out.push(Ident::Scalar(bytes, *n));
        *n += 1;
    }
    Ok(out)
}

fn merge_list(cx: &mut Cx<'_>, path: &str, b: &[Value], o: &[Value], t: &[Value]) -> Result<Vec<Value>> {
    if let Some(reason) = list_hazard(&[b, o, t]) {
        let at = if reason == Reason::DuplicateScalar { format!("{path}[+]") } else { path.to_owned() };
        cx.conflict(&at, reason);
        return Ok(o.to_vec());
    }
    let (ib, io, it) = (idents(b)?, idents(o)?, idents(t)?);
    let index = |ids: &[Ident], vals: &[Value]| -> BTreeMap<Ident, Value> { ids.iter().cloned().zip(vals.iter().cloned()).collect() };
    let (vb, vo, vt) = (index(&ib, b), index(&io, o), index(&it, t));
    let all: BTreeSet<&Ident> = vb.keys().chain(vo.keys()).chain(vt.keys()).collect();
    let mut merged: BTreeMap<Ident, Value> = BTreeMap::new();
    for id in all {
        let (eb, eo, et) = (vb.get(id), vo.get(id), vt.get(id));
        let kept = match id {
            Ident::Scalar(..) => match eb {
                Some(v) => (eo.is_some() && et.is_some()).then(|| v.clone()),
                None => eo.or(et).cloned(),
            },
            Ident::Key(k) => merge_slot(cx, &format!("{path}[k={k}]"), eb, eo, et)?,
        };
        if let Some(v) = kept {
            merged.insert(id.clone(), v);
        }
    }
    let ids = merge_seq(cx, path, &ib, &io, &it, &|id| merged.contains_key(id));
    Ok(ids.into_iter().filter_map(|id| merged.remove(&id)).collect())
}

/// One change of a side against base: delete `base[start..end]` and put
/// `ins` in its place (`start == end` is a pure insert).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hunk<K> {
    start: usize,
    end: usize,
    ins: Vec<K>,
}

/// Hunks of `side` against `base`; `None` when the side moved a base
/// entry.
fn hunks<K: Ord + Clone>(pos: &BTreeMap<&K, usize>, n: usize, side: &[K]) -> Option<Vec<Hunk<K>>> {
    let mut out = Vec::new();
    let mut next = 0usize;
    let mut ins = Vec::new();
    for k in side {
        if let Some(&p) = pos.get(k) {
            if p < next {
                return None;
            }
            if p > next || !ins.is_empty() {
                out.push(Hunk {
                    start: next,
                    end: p,
                    ins: std::mem::take(&mut ins),
                });
            }
            next = p + 1;
        } else {
            ins.push(k.clone());
        }
    }
    if next < n || !ins.is_empty() {
        out.push(Hunk { start: next, end: n, ins });
    }
    Some(out)
}

/// Whether two hunks of different sides cannot both apply.
fn clash<K: PartialEq>(x: &Hunk<K>, y: &Hunk<K>) -> bool {
    if x == y {
        return false;
    }
    let inside = |p: &Hunk<K>, r: &Hunk<K>| r.start < p.start && p.start < r.end && !r.ins.is_empty();
    match (x.start == x.end, y.start == y.end) {
        (true, true) => x.start == y.start,
        (true, false) => inside(x, y),
        (false, true) => inside(y, x),
        (false, false) => x.start < y.end && y.start < x.end && !(x.ins.is_empty() && y.ins.is_empty()),
    }
}

/// Merged order of a sequence of unique entries. `keep` says whether an
/// entry is in the merged result.
fn merge_seq<K: Ord + Clone>(cx: &mut Cx<'_>, path: &str, b: &[K], o: &[K], t: &[K], keep: &dyn Fn(&K) -> bool) -> Vec<K> {
    let kept = |s: &[K]| -> Vec<K> { s.iter().filter(|k| keep(k)).cloned().collect() };
    if t == b || o == t {
        return kept(o);
    }
    if o == b {
        return kept(t);
    }
    let pos: BTreeMap<&K, usize> = b.iter().enumerate().map(|(i, k)| (k, i)).collect();
    let (Some(ho), Some(ht)) = (hunks(&pos, b.len(), o), hunks(&pos, b.len(), t)) else {
        cx.conflict(path, Reason::Order);
        return kept(o);
    };
    if ho.iter().any(|x| ht.iter().any(|y| clash(x, y))) {
        cx.conflict(path, Reason::SamePosition);
        return kept(o);
    }
    let mut all: Vec<&Hunk<K>> = ho.iter().collect();
    all.extend(ht.iter().filter(|y| !ho.contains(y)));
    let mut deleted = vec![false; b.len()];
    let mut at_point: BTreeMap<usize, &Vec<K>> = BTreeMap::new();
    let mut at_start: BTreeMap<usize, &Vec<K>> = BTreeMap::new();
    for h in &all {
        for d in deleted.iter_mut().take(h.end).skip(h.start) {
            *d = true;
        }
        if h.ins.is_empty() {
            continue;
        }
        let slot = if h.start == h.end { &mut at_point } else { &mut at_start };
        slot.insert(h.start, &h.ins);
    }
    // Inserts of the two sides with only deleted base entries between them
    // fall between the same kept entries, and nothing kept orders them.
    let adding = |xs: &[Hunk<K>], ys: &[Hunk<K>]| -> Vec<(usize, usize)> {
        xs.iter().filter(|x| !x.ins.is_empty() && !ys.contains(x)).map(|x| (x.start, x.end)).collect()
    };
    let (ao, at) = (adding(&ho, &ht), adding(&ht, &ho));
    let unanchored = |x: (usize, usize), y: (usize, usize)| {
        let (gap_start, gap_end) = if x.1 <= y.0 { (x.1, y.0) } else { (y.1, x.0) };
        gap_start < gap_end && deleted[gap_start..gap_end].iter().all(|d| *d)
    };
    if ao.iter().any(|&x| at.iter().any(|&y| unanchored(x, y))) {
        cx.conflict(path, Reason::SamePosition);
        return kept(o);
    }
    let mut out: Vec<K> = Vec::new();
    for i in 0..=b.len() {
        for slot in [&at_point, &at_start] {
            if let Some(ins) = slot.get(&i) {
                out.extend(ins.iter().cloned());
            }
        }
        if let (Some(k), Some(false)) = (b.get(i), deleted.get(i)) {
            out.push(k.clone());
        }
    }
    let unique: BTreeSet<&K> = out.iter().collect();
    if unique.len() != out.len() {
        cx.conflict(path, Reason::Order);
    }
    kept(&out)
}
