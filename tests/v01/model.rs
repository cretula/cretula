// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Snapshot model graded by the independent level interpreter.
//!
//! Signature bytes are not checked here. [`Sig`] is the already-decided math
//! result (which key, whether the check passed). `canonical: false` stands in
//! for a row that is not canonical or is over the size cap. `readable: false`
//! is a masked or held claim: status still runs, and the rule walk withholds
//! the body the way a missing kind does.

use std::collections::BTreeMap;

/// 32-byte id. Tests mint these with [`hid`]; they are not content hashes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Hid(pub [u8; 32]);

impl std::fmt::Display for Hid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Build an id from one integer. The rest of the bytes stay zero.
#[must_use]
pub fn hid(n: u64) -> Hid {
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&n.to_be_bytes());
    Hid(raw)
}

/// Mix `seed` and `n` into an id. Same pair, same id.
#[must_use]
pub fn hid_mix(seed: u64, n: u64) -> Hid {
    let mut z = seed ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&z.to_be_bytes());
    raw[8..16].copy_from_slice(&n.to_be_bytes());
    raw[16..24].copy_from_slice(&seed.to_be_bytes());
    Hid(raw)
}

/// Lower-case hex, 64 characters.
#[must_use]
pub fn hex_id(id: Hid) -> String {
    id.to_string()
}

/// Math result of one signature. `None` means the row has no single signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sig {
    /// No signature bytes.
    None,
    /// Bytes are present and the math check failed.
    Bad { key: u32 },
    /// Math check passed for this key id.
    Ok { key: u32 },
}

/// What a claim is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A record version.
    Version {
        table: String,
        id: String,
        hash: Hid,
    },
    /// An external key.
    Key { ns: String, key: String },
    /// Another claim.
    Claim(Hid),
    /// A batch root.
    Batch(Hid),
    /// A change digest.
    Change(Hid),
}

/// One purge target. Carry and purge both use table / id / hash.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    /// Table name.
    pub table: String,
    /// Row id inside that table.
    pub id: String,
    /// Hash the signer named.
    pub hash: Hid,
}

/// A value the rule walk compares. Integers, numbers-as-text, and strings
/// stay different types: `Int(1)` is not `Str("1")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    /// JSON null.
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed integer.
    Int(i64),
    /// Text.
    Str(String),
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// List. A path step with `each` walks these.
    List(Vec<Val>),
    /// Map. The next path step picks a key.
    Map(Vec<(String, Val)>),
}

/// Claim body. Purge is closed; everything else is a sorted field list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// Named fields. Names must be strictly increasing.
    Fields(Vec<(String, Val)>),
    /// Closed purge body: a reason code and 1..=4096 sorted targets.
    Purge {
        reason: String,
        targets: Vec<Target>,
    },
}

/// One claim row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// Claim id.
    pub id: Hid,
    /// Kind (`confirm`, `audit`, `retract`, `purge`, `void`, …).
    pub kind: String,
    /// Subject.
    pub subject: Subject,
    /// Signing actor.
    pub actor: String,
    /// When the signer says the statement happened. At least 1 when canonical.
    pub valid_ms: i64,
    /// Engine event time when this claim first appeared. The automation
    /// 30-day cap uses this. Expiry still uses the snapshot clock.
    /// Generators keep it at or before [`Snapshot::as_of_ms`].
    pub first_seen_ms: i64,
    /// Body.
    pub body: Body,
    /// Session that wrote it.
    pub session: Hid,
    /// Correction or retraction target.
    pub supersedes: Option<Hid>,
    /// Single-signature math result.
    pub sig: Sig,
    /// `false` when the body is masked. Status still runs.
    pub readable: bool,
    /// Body hidden and the kind itself was not read. Poisons every kind.
    pub kind_hidden: bool,
    /// Hash of this claim row. Carry items name it.
    pub record_hash: Hid,
    /// Optional spec bytes for `spec_eq`.
    pub spec: Option<Vec<u8>>,
    /// `false` means the stored bytes are not a canonical claim.
    pub canonical: bool,
}

/// A batch list. `claims` is what a Batch seal covers. `items` is what a
/// Carry seal covers. A carry batch must leave `claims` and `sessions` empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Batch root, also the row id.
    pub root: Hid,
    /// Actor who owns the batch.
    pub actor: String,
    /// Claim ids a Batch seal of this root covers.
    pub claims: Vec<Hid>,
    /// Session ids named on the batch. A carry batch must leave this empty.
    pub sessions: Vec<Hid>,
    /// Carry items. Table must be `_claims` or `_grants` or the carry is dead.
    pub items: Vec<Item>,
}

/// One carry item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// `_claims` or `_grants`.
    pub table: String,
    /// Claim id when `table` is `_claims`.
    pub row: Hid,
    /// Hash that must equal the claim's `record_hash`.
    pub hash: Hid,
}

/// Seal scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Covers one actor's batch of claims.
    Batch,
    /// Snapshot of a state. Not used to make a claim count.
    Snapshot,
    /// Release chain.
    Release,
    /// Owner carry of individually named rows.
    Carry,
}

/// One seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    /// Seal id.
    pub id: Hid,
    /// Scope.
    pub scope: Scope,
    /// Batch root, or the object the seal signs.
    pub root: Hid,
    /// Signer actor.
    pub actor: String,
    /// Release sequence. Release starts at 1. Batch, snapshot, and carry stay at 0.
    pub seq: u64,
    /// Previous release seal. Empty for the other scopes.
    pub prev: Option<Hid>,
    /// `true` only on the release chain.
    pub chain_release: bool,
    /// Scope does not match the row it signs.
    pub bad_scope: bool,
    /// Signature math.
    pub sig: Sig,
    /// Included in the release chain walk. A past-cut seal stays `false`.
    pub on_chain: bool,
}

/// An actor row in `_actors`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    /// Actor id. Not `owner`, `maintainer`, `release`, `automation`, or `unattributed`.
    pub name: String,
    /// Family name.
    pub family: String,
    /// Role name (`reviewer`, `author`, …).
    pub role: String,
    /// Keys that are current.
    pub keys: Vec<u32>,
    /// Keys that were this actor's and are revoked.
    pub revoked_keys: Vec<u32>,
}

/// How a revoked release key left the chain. Ignored while the key is current.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RevokeKind {
    /// Seals at or before the cut still stand. No leaked-tail rule.
    #[default]
    Retired,
    /// Seals at or before the cut stand only when the path pins them.
    /// An unpinned tail is not a valid chain.
    Compromised,
}

/// A release key and, when revoked, the cut in the release chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseKey {
    /// Key id.
    pub id: u32,
    /// Revoked.
    pub revoked: bool,
    /// `Some((seq, seal_id))` means seals by this key with `seq < cut` count,
    /// and `seq == cut` counts only when the seal id matches. `None` means
    /// this key's release seals do not count. Ignored when `revoked` is false.
    /// Every cut's `seq`, not only this key's seals, must carry that seal id.
    pub cut: Option<(u64, Hid)>,
    /// `Retired` or `Compromised`. Read only when `revoked` is true.
    pub kind: RevokeKind,
}

/// Anchor roles. These names are not `_actors` rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Current owner keys.
    pub owners: Vec<u32>,
    /// Revoked owner keys.
    pub owner_revoked: Vec<u32>,
    /// Current maintainer keys.
    pub maintainers: Vec<u32>,
    /// Revoked maintainer keys.
    pub maintainer_revoked: Vec<u32>,
    /// Release keys, current and revoked.
    pub release: Vec<ReleaseKey>,
    /// Current automation keys (Ed25519, at most two). Not an `_actors` row.
    pub automation: Vec<u32>,
    /// Revoked automation keys. They sign nothing; there is no release cut.
    pub automation_revoked: Vec<u32>,
    /// A release head with `seq` below this is withdrawn. Default 1.
    pub release_floor: u64,
    /// Withdrawn release heads `(seq, seal_id)`. A middle seal may still link.
    pub withdrawn: Vec<(u64, Hid)>,
}

impl Default for Anchor {
    fn default() -> Self {
        Self {
            owners: Vec::new(),
            owner_revoked: Vec::new(),
            maintainers: Vec::new(),
            maintainer_revoked: Vec::new(),
            release: Vec::new(),
            automation: Vec::new(),
            automation_revoked: Vec::new(),
            release_floor: 1,
            withdrawn: Vec::new(),
        }
    }
}

/// A session that declared it touched some rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Session id.
    pub id: Hid,
    /// Actor who ran it.
    pub actor: String,
    /// Rows the session said it touched.
    pub touched: Vec<(String, String)>,
}

/// One `_reverts` row. The session's ordinary claims stop counting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revert {
    /// Session that was reverted.
    pub session: Hid,
}

/// An adopt: this actor also counts as having touched the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopt {
    /// Table.
    pub table: String,
    /// Row id.
    pub id: String,
    /// Actor who adopted it.
    pub to_actor: String,
}

/// Direct pin on a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    /// Upstream table.
    pub table: String,
    /// Upstream id.
    pub id: String,
    /// Hash the record pinned.
    pub hash: Hid,
}

/// What the upstream row is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpState {
    /// Present with this content hash.
    Hash(Hid),
    /// No such row.
    Absent,
    /// The row could not be read.
    Unreadable,
}

/// One upstream fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpRow {
    /// Table.
    pub table: String,
    /// Id.
    pub id: String,
    /// Current state.
    pub state: UpState,
}

/// A stored field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// The field exists and could not be read.
    Unreadable,
    /// A value.
    Value(Val),
}

/// One business record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Table. Names starting with `_` are not graded.
    pub table: String,
    /// Id.
    pub id: String,
    /// Content hash.
    pub hash: Hid,
    /// `false` for a masked or held version: the row is not in any level.
    pub readable: bool,
    /// Top-level fields.
    pub fields: Vec<(String, Field)>,
    /// External keys by namespace.
    pub refs: Vec<(String, Vec<String>)>,
    /// Namespaces whose key list could not be read.
    pub refs_unreadable: Vec<String>,
    /// Direct pins.
    pub pins: Vec<Pin>,
    /// The pin list itself could not be read.
    pub pins_unreadable: bool,
}

/// How a claim binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// Table, id, and content hash.
    Content,
    /// Table and id, any content hash.
    Any,
}

/// Field comparison. Equality is typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmp {
    /// Equal.
    Eq(Val),
    /// Not equal.
    Ne(Val),
}

/// One path step. `each` is the `[]` marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seg {
    /// Field or map key.
    pub name: String,
    /// Walk each list element.
    pub each: bool,
}

/// `Claim` after its qualifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimNeed {
    /// Kind.
    pub kind: String,
    /// Binding.
    pub bound: Bound,
    /// Body fields that must equal these values.
    pub eq: Vec<(String, Val)>,
    /// Const name. The claim's spec bytes must equal that const.
    pub spec_eq: Option<String>,
    /// Signer family must sit outside the writer-family set.
    pub family_not_writer: bool,
    /// Drop a claim that sits in a batch named by a counting claim of this kind.
    pub not_in_batch_with: Option<String>,
    /// Minimum distinct signers.
    pub count_ge: u32,
    /// Minimum distinct families, when set.
    pub distinct_families: Option<u32>,
}

/// Latest qualified claim per external key, then compare `result`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerNeed {
    /// Reference namespace.
    pub ns: String,
    /// Claim kind.
    pub kind: String,
    /// Required `result` body field.
    pub result: Val,
    /// Other body equalities.
    pub eq: Vec<(String, Val)>,
    /// Const name for spec bytes.
    pub spec_eq: Option<String>,
    /// Signer family must sit outside the writer-family set.
    pub family_not_writer: bool,
    /// Same batch filter as [`ClaimNeed::not_in_batch_with`].
    pub not_in_batch_with: Option<String>,
}

/// Every open finding needs a close signed by one of the roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenNeed {
    /// Open kind.
    pub open: String,
    /// Close kind.
    pub close: String,
    /// Roles allowed to close.
    pub close_roles: Vec<String>,
    /// Severity values that count as open.
    pub severity_in: Vec<Val>,
}

/// One condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    /// All of these. Empty is pass.
    All(Vec<Cond>),
    /// Any of these. Empty is fail.
    Any(Vec<Cond>),
    /// Strong Kleene negation. Limit stays limit.
    Not(Box<Cond>),
    /// `Any[Not a, b]`.
    Implies(Box<Cond>, Box<Cond>),
    /// Every value at the path satisfies the comparison, and there is one.
    Field { path: Vec<Seg>, cmp: Cmp },
    /// No value at the path equals this.
    NoField { path: Vec<Seg>, eq: Val },
    /// The number of values is in `ge..=le`.
    Count { path: Vec<Seg>, ge: u32, le: u32 },
    /// Enough qualified claims.
    Claim(Box<ClaimNeed>),
    /// Latest claim per external key.
    PerRef(Box<PerNeed>),
    /// No qualified claim of this kind.
    NotClaim { kind: String },
    /// No open finding without a close.
    NoOpen(Box<OpenNeed>),
    /// A direct pin is missing, unreadable, or has a different hash.
    Upstream,
}

/// One level. Id 0 has no requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Level {
    /// Id, contiguous from 0.
    pub id: u8,
    /// Display name.
    pub name: String,
    /// Requirement. Empty on level 0.
    pub require: Option<Cond>,
}

/// One policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Must be 1.
    pub version: u8,
    /// Levels, ids `0..len`.
    pub levels: Vec<Level>,
    /// Side conditions. They do not move the level.
    pub flags: Vec<(String, Cond)>,
    /// Named byte strings for `spec_eq`.
    pub consts: Vec<(String, Vec<u8>)>,
}

impl Policy {
    /// Const map. Duplicate names keep the first; validation rejects those.
    #[must_use]
    pub fn const_map(&self) -> BTreeMap<&str, &[u8]> {
        let mut out = BTreeMap::new();
        for (name, bytes) in &self.consts {
            out.entry(name.as_str()).or_insert(bytes.as_slice());
        }
        out
    }
}

/// Where the policy came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicySlot {
    /// No `_policy` row. Nothing is graded.
    Absent,
    /// One policy.
    Ready(Policy),
    /// The snapshot already knows the policy is unusable.
    Broken(&'static str),
}

/// Accepted snapshot the interpreter reads. No clock, no store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Engine event time of this snapshot. A confirm is expired when
    /// `as_of_ms >= expires_ms`. The automation 30-day cap uses each claim's
    /// `first_seen_ms`, not this clock and not `valid_ms`.
    pub as_of_ms: i64,
    /// `_actors` rows.
    pub actors: Vec<Actor>,
    /// Anchor roles and release cuts.
    pub anchor: Anchor,
    /// Business records.
    pub records: Vec<Record>,
    /// Claims.
    pub claims: Vec<Claim>,
    /// Batches.
    pub batches: Vec<Batch>,
    /// Seals.
    pub seals: Vec<Seal>,
    /// Sessions.
    pub sessions: Vec<Session>,
    /// Reverted sessions.
    pub reverts: Vec<Revert>,
    /// Adopts.
    pub adopts: Vec<Adopt>,
    /// Upstream content hashes.
    pub upstream: Vec<UpRow>,
    /// Policy.
    pub policy: PolicySlot,
    /// The claim table itself could not be read.
    pub claims_unreadable: bool,
}

impl Snapshot {
    /// Empty snapshot at `as_of_ms = 1000` with no policy.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            as_of_ms: 1_000,
            actors: Vec::new(),
            anchor: Anchor::default(),
            records: Vec::new(),
            claims: Vec::new(),
            batches: Vec::new(),
            seals: Vec::new(),
            sessions: Vec::new(),
            reverts: Vec::new(),
            adopts: Vec::new(),
            upstream: Vec::new(),
            policy: PolicySlot::Absent,
            claims_unreadable: false,
        }
    }
}

/// Why a claim does not count. `None` on a grade means it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Shape, canonical bytes, or a bad `supersedes`.
    Malformed,
    /// Actor is not in `_actors` or an anchor role.
    UnknownActor,
    /// Single signature failed, or the key was never that actor's.
    BadSignature,
    /// No single signature and no same-actor batch seal.
    Unsigned,
    /// Single-signature key is revoked and nothing re-covers the claim.
    KeyRevoked,
    /// The claim's session is in `_reverts`.
    SessionReverted,
    /// An effective retraction points at it.
    Retracted,
    /// An effective correction points at it.
    Superseded,
    /// `confirm` and `as_of_ms >= expires_ms`.
    ConfirmationExpired,
}

impl Reason {
    /// Stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownActor => "unknown-actor",
            Self::BadSignature => "bad-signature",
            Self::Unsigned => "unsigned",
            Self::KeyRevoked => "key-revoked",
            Self::SessionReverted => "session-reverted",
            Self::Retracted => "retracted",
            Self::Superseded => "superseded",
            Self::ConfirmationExpired => "confirmation-expired",
        }
    }
}

/// Three-valued result plus the scan cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Truth {
    /// Holds.
    Pass,
    /// Does not hold.
    Fail,
    /// Inputs do not decide it.
    Unknown,
    /// A scan passed 4096.
    Limit,
}

impl Truth {
    /// Coarse code. A node may replace this with a more specific one.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::Limit => "limit",
        }
    }
}

/// Where a level stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    /// Level id whose requirement was not pass.
    pub at: u8,
    /// Truth of that requirement.
    pub truth: Truth,
    /// `pass`, `fail`, `unknown`, `limit`, `unread`, `stale`, `absent`, or `mismatch`.
    pub code: &'static str,
}

/// One side flag on a readable row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagGrade {
    /// Flag name.
    pub name: String,
    /// Truth.
    pub truth: Truth,
    /// Code.
    pub code: &'static str,
}

/// What happened to one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// Masked or held. Not in any level.
    Unreadable,
    /// Graded. `stop` is set when a later level did not pass.
    Level {
        level: u8,
        name: String,
        stop: Option<Stop>,
    },
}

/// One graded record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowGrade {
    /// Table.
    pub table: String,
    /// Id.
    pub id: String,
    /// Outcome.
    pub kind: RowKind,
    /// Flags, empty when the row is unreadable.
    pub flags: Vec<FlagGrade>,
}

/// Whether one claim counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimGrade {
    /// Claim id.
    pub id: Hid,
    /// It passed every gate.
    pub counts: bool,
    /// First failing reason. Empty when `counts`.
    pub reason: Option<Reason>,
}

/// Whether one seal does its job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealGrade {
    /// Seal id.
    pub id: Hid,
    /// Batch, carry, or snapshot seal is effective. For release, same as `cut_allows`.
    pub effective: bool,
    /// Release cut rule admits this seal. False for other scopes.
    pub cut_allows: bool,
}

/// Full result. `fault` set means levels were not produced. Claim grades are
/// still filled when the snapshot structure is sound and only the policy failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GradeBook {
    /// Snapshot or policy fault. Levels are empty when this is set.
    pub fault: Option<&'static str>,
    /// A policy was applied.
    pub graded: bool,
    /// Records, sorted by table then id.
    pub rows: Vec<RowGrade>,
    /// Claims, sorted by id.
    pub claims: Vec<ClaimGrade>,
    /// Seals, sorted by id.
    pub seals: Vec<SealGrade>,
    /// The on-chain release prefix verifies.
    pub chain_ok: bool,
}

impl GradeBook {
    /// Structural failure.
    #[must_use]
    pub fn failed(fault: &'static str) -> Self {
        Self {
            fault: Some(fault),
            graded: false,
            rows: Vec::new(),
            claims: Vec::new(),
            seals: Vec::new(),
            chain_ok: false,
        }
    }
}

/// Most values one path or one record's claims may contribute.
pub const SCAN: usize = 4096;

/// Code for a condition whose inputs were not read.
pub const CODE_UNREAD: &str = "unread";
/// Code for a stale pin.
pub const CODE_STALE: &str = "stale";
/// Code for a missing claim or pin.
pub const CODE_ABSENT: &str = "absent";
/// Code for a value that is present and different.
pub const CODE_MISMATCH: &str = "mismatch";
