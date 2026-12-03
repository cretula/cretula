// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Closed grading rules.
//!
//! [`grade`] is a pure function of a record view, a claims view, an upstream
//! view, and one compiled [`Policy`]. It does not read a clock, a store, a
//! seal chain, or a [`host::HostCheck`]. Testimony that "counts" (signature,
//! role key, session not reverted) is an input from the claims view; this
//! module does not decide it.
//!
//! The writer-family set is also an input. Version 1 defines it as every
//! actor of a session that declared it touched the record and is not in
//! `_reverts`, plus the `to` actor of an `_adopts` row for that record. That
//! set is a superset of the real writers, so a "different family" rule only
//! gets stricter. The stand-in in the tests supplies the set.
//!
//! A policy's [`Policy::spec_hash`] is SHA-256 over [`POLICY_DOMAIN`] and the
//! canonical bytes of the policy. `spec_eq` compares a claim's spec bytes
//! with one const, byte for byte.

mod ast;
mod eval;
pub mod host;
pub mod pin;

use std::collections::BTreeSet;

use crate::ce::Value;
use crate::digest::Hash;

pub use ast::{
    parse_path, Bound, ClaimCond, Cmp, Cond, Level, OpenCond, Path, PerRefCond, Policy, PolicyFault, PolicyLimit,
};
pub use eval::grade;
pub use host::{host_prepare, HostCandidate, HostCheck, HostInput, HostOutput, HostPrep};
pub use pin::{find_pin_cycle, PinCycle, PinEdge, PinRef};

/// Domain mixed into [`Policy::spec_hash`].
pub const POLICY_DOMAIN: &[u8] = b"cretula/v1/policy\0";
/// Only policy version this module evaluates.
pub const POLICY_VERSION: u8 = 1;
/// Most level ids. Ids are `0..POLICY_MAX_LEVELS`.
pub const POLICY_MAX_LEVELS: usize = 16;
/// Most condition nodes in one policy, root included.
pub const POLICY_MAX_NODES: usize = 256;
/// Deepest condition. The root is depth 1.
pub const POLICY_MAX_DEPTH: usize = 16;
/// Most segments in one field path.
pub const POLICY_MAX_PATH: usize = 8;
/// Most claims one condition may inspect, and most values one path may yield.
/// Past this the node is [`Truth::Limit`], not [`Truth::Unknown`].
pub const POLICY_MAX_SCAN: usize = 4096;
/// Most edges on one pin walk. Past this [`find_pin_cycle`] returns [`PinCycle::Limit`].
pub const PIN_MAX_DEPTH: usize = 64;

/// Condition holds.
pub const CODE_PASS: &str = "pass";
/// Condition does not hold, and the inputs were complete.
pub const CODE_FAIL: &str = "fail";
/// Evidence is missing or masked. A negative condition must not become true.
pub const CODE_UNKNOWN: &str = "unknown";
/// A scan cap was hit ([`POLICY_MAX_SCAN`] or a pin walk past [`PIN_MAX_DEPTH`]).
pub const CODE_LIMIT: &str = "limit";
/// The record, a field, the claim list, or the pin list could not be read.
pub const CODE_UNREAD: &str = "unread";
/// [`Cond::UpstreamStale`] holds because a direct pin is missing, unreadable, or different.
pub const CODE_STALE: &str = "stale";
/// A required claim or pin target is absent.
pub const CODE_ABSENT: &str = "absent";
/// A present value or the latest claim result is not the one the rule names.
pub const CODE_MISMATCH: &str = "mismatch";

/// Three-valued result of one condition, plus the resource cap.
///
/// [`Truth::Limit`] is not unknown evidence. `Not` of it stays [`Truth::Limit`].
/// In [`Cond::All`], a [`Truth::Fail`] absorbs it. In [`Cond::Any`], a
/// [`Truth::Pass`] absorbs it. A level stops on anything other than [`Truth::Pass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Truth {
    /// The condition holds.
    Pass,
    /// The condition does not hold.
    Fail,
    /// The inputs do not decide it. Negative conditions stay here when data is missing.
    Unknown,
    /// This node looked at more than [`POLICY_MAX_SCAN`] claims or values.
    Limit,
}

impl Truth {
    /// Stable reason code for this truth, before a more specific code replaces it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pass => CODE_PASS,
            Self::Fail => CODE_FAIL,
            Self::Unknown => CODE_UNKNOWN,
            Self::Limit => CODE_LIMIT,
        }
    }
}

/// Why one policy node came out as it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeWhy {
    /// Closed-kind name: `all`, `any`, `not`, `implies`, `field`, `nofield`,
    /// `count`, `claim`, `perref`, `notclaim`, `noopen`, `upstream`.
    pub op: &'static str,
    /// Result.
    pub truth: Truth,
    /// `pass`, `fail`, `unknown`, `limit`, `unread`, `stale`, `absent`, or `mismatch`.
    pub code: &'static str,
    /// Claim ids this node used, sorted.
    pub claims: Vec<Hash>,
    /// Short machine notes, sorted (`missing`, `writer-family`, `batch`, …).
    pub notes: Vec<String>,
    /// Child reasons, in policy order.
    pub children: Vec<NodeWhy>,
}

impl NodeWhy {
    pub(crate) fn leaf(op: &'static str, truth: Truth, code: &'static str) -> Self {
        Self {
            op,
            truth,
            code,
            claims: Vec::new(),
            notes: Vec::new(),
            children: Vec::new(),
        }
    }
}

/// Why one level stopped or passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelWhy {
    /// Level id.
    pub id: u8,
    /// Level name from the policy.
    pub name: String,
    /// The level's requirement. Level 0 is not checked.
    pub node: NodeWhy,
}

/// Why one flag holds or not. Flags do not change the achieved level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagWhy {
    /// Flag name.
    pub name: String,
    /// The flag's condition.
    pub node: NodeWhy,
}

/// Achieved level and the reasons for every checked level and every flag.
///
/// Claim ids and notes are sorted. Child nodes follow the policy. Two runs
/// with the same inputs in different orders, or on different threads, produce
/// equal values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Why {
    /// Highest level whose requirement holds. `0` when level 1 does not.
    pub level: u8,
    /// Name of [`Self::level`].
    pub name: String,
    /// Levels that were checked, from 1 up through the first one that is not [`Truth::Pass`].
    pub levels: Vec<LevelWhy>,
    /// Every flag, by name.
    pub flags: Vec<FlagWhy>,
}

/// What [`grade`] returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// No policy on this snapshot. Nothing is graded and there are no level roots.
    Off,
    /// The record was graded.
    Graded(Why),
    /// The record itself is masked or held. It is in no level, including 0.
    Unreadable,
}

impl Outcome {
    /// Canonical bytes of the outcome. Equal inputs produce equal bytes.
    #[must_use]
    pub fn canon(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Off => out.push(0),
            Self::Unreadable => out.push(1),
            Self::Graded(why) => {
                out.push(2);
                out.push(why.level);
                push_str(&mut out, &why.name);
                push_u32(&mut out, why.levels.len() as u32);
                for level in &why.levels {
                    out.push(level.id);
                    push_str(&mut out, &level.name);
                    push_node(&mut out, &level.node);
                }
                push_u32(&mut out, why.flags.len() as u32);
                for flag in &why.flags {
                    push_str(&mut out, &flag.name);
                    push_node(&mut out, &flag.node);
                }
            }
        }
        out
    }
}

fn push_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_node(out: &mut Vec<u8>, node: &NodeWhy) {
    push_str(out, node.op);
    out.push(match node.truth {
        Truth::Pass => 1,
        Truth::Fail => 2,
        Truth::Unknown => 3,
        Truth::Limit => 4,
    });
    push_str(out, node.code);
    push_u32(out, node.claims.len() as u32);
    for id in &node.claims {
        out.extend_from_slice(&id.0);
    }
    push_u32(out, node.notes.len() as u32);
    for note in &node.notes {
        push_str(out, note);
    }
    push_u32(out, node.children.len() as u32);
    for child in &node.children {
        push_node(out, child);
    }
}

/// One top-level field of the record being graded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The field is not on the record. This is not a null value.
    Missing,
    /// The field's value. A [`Value::Null`] is present.
    Value(Value),
    /// The field is masked. A path through it is unknown, not missing.
    Unreadable,
}

/// A view that could not be read, or its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View<T> {
    /// The value is complete.
    Ready(T),
    /// Masked, held, or otherwise not available. Negative conditions must not pass.
    Unreadable,
}

/// Direct upstream pin stored on a record. Grading compares this hash
/// with the target's current content hash and does not follow further pins.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pin {
    /// Target table.
    pub table: String,
    /// Target id.
    pub id: String,
    /// Content hash the record pinned.
    pub content_hash: Hash,
}

/// What a claim is about. The stand-in fills this from the claim record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// Binds one record version.
    Version {
        /// Table.
        table: String,
        /// Record id.
        id: String,
        /// Content hash of the trusted fields.
        content_hash: Hash,
    },
    /// An external key, for [`Cond::PerRef`].
    Key {
        /// Namespace.
        ns: String,
        /// Key inside the namespace.
        key: String,
    },
    /// Another claim, for a finding close.
    Claim(Hash),
    /// A batch root named by a batch-invalidating claim.
    Batch(Hash),
    /// A change digest. Grading does not match record rules against it.
    Change(Hash),
}

/// One claim the evaluator may see. Order in the view does not matter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimFact {
    /// Claim id.
    pub id: Hash,
    /// Kind. `None` means the kind could not be read. A counting claim with an
    /// unread kind, or an unreadable counting claim of the target kind, blocks
    /// a negative condition. `counts == false` does not.
    pub kind: Option<String>,
    /// Signing actor.
    pub actor: String,
    /// When the signer says it happened. Not a signature time.
    pub valid_ms: i64,
    /// Subject. Ignored when [`Self::readable`] is false.
    pub subject: Subject,
    /// Body fields. Names are compared as stored.
    pub body: Vec<(String, Value)>,
    /// Spec bytes. `spec_eq` fails closed when this is `None`.
    pub spec: Option<Vec<u8>>,
    /// The trust view says this claim counts. This module does not re-check seals.
    pub counts: bool,
    /// Body and subject are readable. An unreadable claim is not positive evidence.
    pub readable: bool,
    /// Batch roots whose item list contains this claim.
    pub batches: Vec<Hash>,
}

/// Family of an actor in this snapshot's `_actors` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActorFamily {
    /// A family name.
    Named(String),
    /// The reserved `unattributed` actor.
    Unattributed,
    /// No row, or the row has no family.
    Missing,
}

/// Writer families for one record.
///
/// [`Writers::Families`] is the version-1 superset: touching sessions that
/// are not reverted, plus adopters. [`Writers::Unknown`] means one of those
/// actors is unattributed or has no family; a `family_not: writer` condition
/// is then [`Truth::Unknown`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Writers {
    /// Family names. Duplicates are meaningless; the evaluator puts them in a set.
    Families(BTreeSet<String>),
    /// The set cannot be used for a writer qualifier.
    Unknown,
}

/// Where a direct pin's target stands now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Current content hash.
    Hash(Hash),
    /// No such record.
    Absent,
    /// The target version is masked or held. [`Cond::UpstreamStale`] is then true.
    Unreadable,
}

/// The record being graded. Paths are resolved by [`grade`], not by the view.
pub trait RecordView: Sync {
    /// Table name.
    fn table(&self) -> &str;
    /// Record id.
    fn id(&self) -> &str;
    /// Content hash of the trusted fields.
    fn content_hash(&self) -> Hash;
    /// False when the record is masked or held. The whole grade is then [`Outcome::Unreadable`].
    fn readable(&self) -> bool;
    /// One top-level field.
    fn field(&self, name: &str) -> Slot;
    /// External keys of namespace `ns`, in any order.
    fn refs(&self, ns: &str) -> View<Vec<String>> {
        let _ = ns;
        View::Ready(Vec::new())
    }
    /// Direct pins, in any order.
    fn pins(&self) -> View<Vec<Pin>> {
        View::Ready(Vec::new())
    }
}

/// Claims, writer families, and actor lookup. The stand-in decides who counts.
pub trait ClaimsView: Sync {
    /// Every claim this grade may inspect. [`View::Unreadable`] blocks `NotClaim` and `NoOpenClaims`.
    fn load(&self) -> View<Vec<ClaimFact>>;
    /// Writer-family superset for `(table, id)`.
    fn writers(&self, table: &str, id: &str) -> View<Writers>;
    /// Family of a signing actor.
    fn family(&self, actor: &str) -> ActorFamily;
    /// Role of a signing actor. `None` is not in `close_roles`.
    fn role(&self, actor: &str) -> Option<String>;
}

/// Current content hash of a pin target. Only the direct target is queried.
pub trait UpstreamView: Sync {
    /// Hash of `(table, id)`, or absent / unreadable.
    fn content_hash(&self, table: &str, id: &str) -> Target;
}

/// Upstream view with no targets. Any pin is stale; a record with no pins does not call it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoUpstream;

impl UpstreamView for NoUpstream {
    fn content_hash(&self, _table: &str, _id: &str) -> Target {
        Target::Absent
    }
}
