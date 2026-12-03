// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Maintenance authorization: one versioned, domain-separated preimage for both
//! operations, the carrier file that holds it with one SSHSIG, the check
//! of that file against the effective anchor, and the role the three loss
//! counts require.
//!
//! # Preimage, version 1
//!
//! ```text
//! preimage = "cretula/v1/maintenance-authorization\0" || CE(List[
//!     Int(1)                   version
//!     Int(tag)                 operation, closed: 1 compact, 2 rebuild
//!     Bytes(store_uuid)        16 bytes
//!     Bytes(plan_hash)         32 bytes, the operation's own plan hash
//!     Int(refs)                named references lost, 0..=i64::MAX
//!     Int(commits)             retained commits lost, 0..=i64::MAX
//!     Int(versions)            record versions lost, 0..=i64::MAX
//!     Str(role)                closed: "maintainer" or "owner"
//!     Bytes(key_fingerprint)   32 bytes, SHA256(OpenSSH public key blob)
//!     Int(expires_ms)          1..=i64::MAX, Unix milliseconds
//! ])
//! ```
//!
//! The signature is an SSHSIG in namespace `cretula` over the whole
//! preimage. The domain prefix keeps it apart from every other message
//! the engine signs (claims, seals, anchors, grants, suspensions,
//! freezes), so an ordinary confirmation, a purge testimony, or an
//! emergency-stop signature never verifies as an authorization; the tag
//! keeps a compact authorization from passing for a rebuild and back. The
//! key fingerprint is the digest `ssh-keygen -l -E sha256` prints in
//! Base64.
//!
//! # Carrier, version 1
//!
//! ```text
//! file = CE(Map[("preimage", Bytes(preimage)), ("sshsig", Bytes(SSHSIG blob))])
//! ```
//!
//! Exactly these two keys in this order and nothing after; at most
//! [`MAX_AUTHORIZATION_LEN`] bytes; a preimage of at most
//! [`MAX_PREIMAGE_LEN`] bytes that parses and re-encodes to the same
//! bytes; the binary SSHSIG blob (what `ssh-keygen -Y sign` armors), 1 to
//! [`MAX_SSHSIG_LEN`] bytes. The file never enters Git or `_claims`.
//!
//! # Check order and exits
//!
//! | step | refusal | exit |
//! |---|---|---|
//! | no file | [`Reject::Missing`] | 2 |
//! | carrier and preimage | [`Reject::TooLong`], [`Reject::Format`], [`Reject::UnknownVersion`], [`Reject::UnknownOperation`] | 5 |
//! | tag against the operation | [`Reject::WrongOperation`] | 4 |
//! | SSHSIG frame, key fingerprint, signature | [`Reject::Signature`] | 4 |
//! | signed role is a current anchor role of the key | [`Reject::RoleNotHeld`] | 4 |
//! | store, plan hash, three counts the engine recomputed | [`Reject::Stale`] | 2 |
//! | engine clock, read here and only here, once | [`Reject::Clock`] | 1 |
//! | `now_ms >= expires_ms` | [`Reject::Expired`] | 2 |
//! | `expires_ms - now_ms > 7 days` ([`MAX_LIFETIME_MS`]) | [`Reject::Lifetime`] | 5 |
//! | signed role against the counts | [`Reject::RoleTooLow`] | 4 |
//!
//! The first refusal stops the check. The anchor is the effective anchor
//! the caller read under its lock; the counts are the ones the engine
//! recomputed there. The caller runs the check again before publishing.
//!
//! The lifetime cap is measured from the check, not from signing: the
//! preimage carries no signing time. An authorization signed for at most
//! 7 days therefore always passes it; one signed for longer is refused
//! until it is within 7 days of its expiry, and the authorizing command
//! should refuse to sign it at all.
//!
//! # Role
//!
//! All three counts zero: maintainer or owner. Any count above zero, or a
//! rebuild that uses `allow_history_only`: owner only.
//!
//! # Wiring
//!
//! - `compact::apply_os` reads the authority anchor again under its
//!   locks for each of the two checks and reads the engine clock for each;
//!   a compact runs on a frozen store (it keeps the logical store).
//! - `allow_history_only` and `seal_spec_hash` are fields of
//!   `rebuild::FormalPlan`, whose `expected` is the [`Expected`] of a
//!   formal rebuild. A frozen store refuses a formal rebuild.
//!   The formal entries stay closed until the formal genesis anchor, the
//!   trust floor, and the loss counts are frozen
//!   (`rebuild::FormalRefusal::NotYetAvailable`).
//! - A Python reference of the preimage and its vectors is separate from
//!   this module.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::evidence::{AnchorView, PublicKey, Role, Sig};
use crate::hash::sha256::sha256;

/// Domain prefix of every preimage.
pub const DOMAIN: &[u8] = b"cretula/v1/maintenance-authorization\0";
/// The only preimage version.
pub const VERSION: i64 = 1;
/// Longest preimage, in bytes.
pub const MAX_PREIMAGE_LEN: usize = 256;
/// Longest SSHSIG blob, in bytes (an RSA-4096 blob is about 1.1 KiB).
pub const MAX_SSHSIG_LEN: usize = 2048;
/// Longest carrier file, in bytes.
pub const MAX_AUTHORIZATION_LEN: usize = 4096;
/// Longest an authorization may still run when it is checked: 7 days.
pub const MAX_LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;

const KEY_PREIMAGE: &str = "preimage";
const KEY_SSHSIG: &str = "sshsig";

/// The maintenance operation an authorization is for (closed table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Tag 1: whole-file compact.
    Compact,
    /// Tag 2: formal rebuild.
    Rebuild,
}

impl Operation {
    /// Its tag in the preimage.
    #[must_use]
    pub fn tag(self) -> i64 {
        match self {
            Operation::Compact => 1,
            Operation::Rebuild => 2,
        }
    }

    /// The operation of `tag`, or `None` outside the table.
    #[must_use]
    pub fn from_tag(tag: i64) -> Option<Operation> {
        match tag {
            1 => Some(Operation::Compact),
            2 => Some(Operation::Rebuild),
            _ => None,
        }
    }

    /// `compact` or `rebuild`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Operation::Compact => "compact",
            Operation::Rebuild => "rebuild",
        }
    }
}

/// A role that may sign a maintenance authorization (closed table),
/// ordered by what it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthRole {
    /// Covers a plan whose three counts are zero.
    Maintainer,
    /// Covers every plan.
    Owner,
}

impl AuthRole {
    /// Its name in the preimage.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AuthRole::Maintainer => "maintainer",
            AuthRole::Owner => "owner",
        }
    }

    /// The role named `s`, or `None` outside the table.
    #[must_use]
    pub fn parse(s: &str) -> Option<AuthRole> {
        match s {
            "maintainer" => Some(AuthRole::Maintainer),
            "owner" => Some(AuthRole::Owner),
            _ => None,
        }
    }

    /// The anchor role whose current keys sign for it.
    #[must_use]
    pub fn anchor_role(self) -> Role {
        match self {
            AuthRole::Maintainer => Role::Maintainer,
            AuthRole::Owner => Role::Owner,
        }
    }
}

/// The three loss counts of a maintenance plan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Named references the plan drops or moves away (rebuild: entries of
    /// `not_moved`, tags and checkpoints both).
    pub refs: u64,
    /// Retained commits with no counterpart afterwards.
    pub commits: u64,
    /// Record version hashes reachable before and not after; a masked and
    /// a full version of one hash count once.
    pub versions: u64,
}

impl Counts {
    /// No loss.
    pub const ZERO: Counts = Counts {
        refs: 0,
        commits: 0,
        versions: 0,
    };

    /// Whether all three are zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.refs == 0 && self.commits == 0 && self.versions == 0
    }
}

#[cfg(feature = "admin")]
pub(crate) mod rebuild_loss {
    use std::collections::BTreeSet;

    use super::Counts;
    use crate::digest::Hash;
    use crate::error::{Error, Result};
    use crate::rebuild::ChainStep;
    use crate::replay::WALKER;
    use crate::storage::{self, BackendRead, ObjKind};

    pub(crate) struct Retained {
        commits: BTreeSet<Hash>,
        versions: BTreeSet<Hash>,
    }

    impl Retained {
        pub(crate) fn read(store: &dyn BackendRead) -> Result<Self> {
            let mut retained = Self {
                commits: BTreeSet::new(),
                versions: BTreeSet::new(),
            };
            for h in storage::reachable(store, &WALKER)? {
                let object = store.object(&h)?.ok_or(Error::Corrupt {
                    page: None,
                    what: "a reachable rebuild object is missing",
                })?;
                match object.kind {
                    ObjKind::COMMIT => retained.commits.insert(h),
                    ObjKind::RECORD => retained.versions.insert(h),
                    _ => continue,
                };
            }
            Ok(retained)
        }

        pub(crate) fn losses_to(&self, new: &Self, old_main: &[ChainStep], new_main: &[ChainStep], not_moved: usize) -> Counts {
            let counterparts: BTreeSet<_> = old_main.iter().zip(new_main)
                .filter(|(old, new)| {
                    old.db_root == new.db_root && old.level_roots == new.level_roots
                        && old.session != Hash::ZERO && old.session == new.session
                        && old.attribution == new.attribution
                })
                .map(|(old, _)| old.commit)
                .collect();
            Counts {
                refs: not_moved as u64,
                commits: self.commits.difference(&new.commits).filter(|h| !counterparts.contains(h)).count() as u64,
                versions: self.versions.difference(&new.versions).count() as u64,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::commit::{self, Commit};
        use crate::hashing::{StoreNodes, write_nodes};
        use crate::prolly;
        use crate::record::{self, Field, Record};
        use crate::storage::{Backend, Durability, ReadStore, SpaceBudget, WriteClass, mem::MemBackend};

        fn retained_version(masked: bool) -> Retained {
            let mut store = MemBackend::new(commit::engine_config([7; 16], Hash::ZERO)).expect("store");
            let mut txn = store.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("transaction");
            let record = Record {
                table: "note".to_owned(), id: "x".to_owned(),
                fields: vec![Field { name: "text".to_owned(), nonce: [1; 16], value: crate::ce::Value::Str("body".to_owned()) }],
            };
            let bytes = record.encode().expect("record bytes");
            let version = record::hash_full(&bytes).expect("version hash");
            if masked {
                let bytes = record.mask().expect("mask").encode().expect("mask bytes");
                txn.put_masked(ObjKind::RECORD, &bytes, &version).expect("masked record");
            } else {
                assert_eq!(txn.put_object(ObjKind::RECORD, &bytes).expect("full record"), version);
            }
            let edits = [(b"x".to_vec(), Some(version))].into();
            let tree = prolly::apply(&StoreNodes(&*txn), &prolly::empty_root(), &edits).expect("table");
            write_nodes(&mut *txn, &tree.nodes).expect("table nodes");
            let db_root = commit::write_db(&mut *txn, &[("note", tree.root)]).expect("database root");
            let commit = Commit {
                parents: vec![], db_root, level_roots: vec![], time_ms: 1, session: Hash([9; 32]),
                attribution: None, proposal: None, impact: None, git: None,
            };
            let commit = txn.put_object(ObjKind::COMMIT, &commit.encode().expect("commit bytes")).expect("commit object");
            commit::set_ref(&mut *txn, "tag/kept", commit).expect("reachable root");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("publish root");
            Retained::read(&*store.snapshot().expect("snapshot")).expect("retained closure")
        }

        #[test]
        fn full_and_masked_are_one_retained_version() {
            let full = retained_version(false);
            let masked = retained_version(true);
            assert_eq!(full.versions.len(), 1);
            assert_eq!(full.losses_to(&masked, &[], &[], 0), Counts::ZERO);
            assert_eq!(masked.losses_to(&full, &[], &[], 0), Counts::ZERO);
        }
    }
}

/// The least role that may authorize a plan with `counts`: maintainer
/// when all three are zero and the plan does not use `allow_history_only`,
/// owner otherwise.
#[must_use]
pub fn required_role(counts: Counts, history_only: bool) -> AuthRole {
    if counts.is_zero() && !history_only {
        AuthRole::Maintainer
    } else {
        AuthRole::Owner
    }
}

/// `SHA256` of the OpenSSH public key blob of `key`.
#[must_use]
pub fn key_fingerprint(key: &PublicKey) -> Hash {
    Hash(sha256(&key.ssh_blob()))
}

/// The fields of a version 1 preimage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preimage {
    /// What it authorizes.
    pub operation: Operation,
    /// The store.
    pub store_uuid: [u8; 16],
    /// The operation's plan hash.
    pub plan_hash: Hash,
    /// The three counts of that plan.
    pub counts: Counts,
    /// The role the signer signs as.
    pub role: AuthRole,
    /// [`key_fingerprint`] of the signing key.
    pub key_fingerprint: Hash,
    /// First Unix millisecond at which it no longer counts.
    pub expires_ms: i64,
}

impl Preimage {
    /// The preimage bytes (module docs): what the signer signs.
    ///
    /// # Errors
    ///
    /// [`Reject::Format`] when a count does not fit in `i64` or
    /// `expires_ms` is below 1.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if self.expires_ms < 1 {
            return Err(Reject::Format("expires_ms must be at least 1"));
        }
        let count = |n: u64| i64::try_from(n).map_err(|_| Reject::Format("a count does not fit in i64"));
        let value = Value::List(vec![
            Value::Int(VERSION),
            Value::Int(self.operation.tag()),
            Value::Bytes(self.store_uuid.to_vec()),
            Value::Bytes(self.plan_hash.0.to_vec()),
            Value::Int(count(self.counts.refs)?),
            Value::Int(count(self.counts.commits)?),
            Value::Int(count(self.counts.versions)?),
            Value::Str(self.role.as_str().to_owned()),
            Value::Bytes(self.key_fingerprint.0.to_vec()),
            Value::Int(self.expires_ms),
        ]);
        let body = ce::encode(&value).map_err(|_| Reject::Format("preimage does not encode"))?;
        Ok([DOMAIN, &body].concat())
    }

    /// Reads preimage bytes. They must re-encode to themselves.
    ///
    /// # Errors
    ///
    /// [`Reject::TooLong`], [`Reject::UnknownVersion`],
    /// [`Reject::UnknownOperation`], or [`Reject::Format`].
    pub fn parse(bytes: &[u8]) -> Result<Preimage, Reject> {
        if bytes.len() > MAX_PREIMAGE_LEN {
            return Err(Reject::TooLong);
        }
        let Some(body) = bytes.strip_prefix(DOMAIN) else {
            return Err(Reject::Format("preimage domain"));
        };
        let Ok(Value::List(items)) = ce::decode(body) else {
            return Err(Reject::Format("preimage is not one canonical list"));
        };
        match items.first() {
            Some(Value::Int(VERSION)) => {}
            Some(Value::Int(v)) => return Err(Reject::UnknownVersion(*v)),
            _ => return Err(Reject::Format("preimage version is not an integer")),
        }
        let [
            _,
            Value::Int(tag),
            Value::Bytes(store_uuid),
            Value::Bytes(plan_hash),
            Value::Int(refs),
            Value::Int(commits),
            Value::Int(versions),
            Value::Str(role),
            Value::Bytes(fingerprint),
            Value::Int(expires_ms),
        ] = items.as_slice()
        else {
            return Err(Reject::Format("preimage fields"));
        };
        let operation = Operation::from_tag(*tag).ok_or(Reject::UnknownOperation(*tag))?;
        let count = |n: &i64| u64::try_from(*n).map_err(|_| Reject::Format("a count is negative"));
        let preimage = Preimage {
            operation,
            store_uuid: store_uuid
                .as_slice()
                .try_into()
                .map_err(|_| Reject::Format("store_uuid must be 16 bytes"))?,
            plan_hash: Hash(
                plan_hash
                    .as_slice()
                    .try_into()
                    .map_err(|_| Reject::Format("plan_hash must be 32 bytes"))?,
            ),
            counts: Counts {
                refs: count(refs)?,
                commits: count(commits)?,
                versions: count(versions)?,
            },
            role: AuthRole::parse(role).ok_or(Reject::Format("role must be maintainer or owner"))?,
            key_fingerprint: Hash(
                fingerprint
                    .as_slice()
                    .try_into()
                    .map_err(|_| Reject::Format("key fingerprint must be 32 bytes"))?,
            ),
            expires_ms: *expires_ms,
        };
        if preimage.encode()? != bytes {
            return Err(Reject::Format("preimage is not canonical"));
        }
        Ok(preimage)
    }
}

/// An authorization file: the preimage bytes and one SSHSIG blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    preimage: Vec<u8>,
    parsed: Preimage,
    sshsig: Vec<u8>,
}

impl Authorization {
    /// Puts preimage bytes and a binary SSHSIG blob together. The
    /// signature itself is not checked here.
    ///
    /// # Errors
    ///
    /// As [`Preimage::parse`]; [`Reject::Format`] for an empty blob and
    /// [`Reject::TooLong`] for one past [`MAX_SSHSIG_LEN`].
    pub fn new(preimage: &[u8], sshsig: &[u8]) -> Result<Authorization, Reject> {
        if sshsig.is_empty() {
            return Err(Reject::Format("sshsig is empty"));
        }
        if sshsig.len() > MAX_SSHSIG_LEN {
            return Err(Reject::TooLong);
        }
        let parsed = Preimage::parse(preimage)?;
        Ok(Authorization {
            preimage: preimage.to_vec(),
            parsed,
            sshsig: sshsig.to_vec(),
        })
    }

    /// The carrier bytes (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        // Two distinct keys and two byte strings: encoding cannot fail.
        ce::encode(&Value::Map(vec![
            (KEY_PREIMAGE.to_owned(), Value::Bytes(self.preimage.clone())),
            (KEY_SSHSIG.to_owned(), Value::Bytes(self.sshsig.clone())),
        ]))
        .unwrap_or_default()
    }

    /// Reads carrier bytes.
    ///
    /// # Errors
    ///
    /// [`Reject::TooLong`] past [`MAX_AUTHORIZATION_LEN`];
    /// [`Reject::Format`] for any other shape, trailing bytes, or bytes
    /// that do not re-encode to themselves; as [`Authorization::new`].
    pub fn parse(bytes: &[u8]) -> Result<Authorization, Reject> {
        if bytes.len() > MAX_AUTHORIZATION_LEN {
            return Err(Reject::TooLong);
        }
        let Ok(Value::Map(pairs)) = ce::decode(bytes) else {
            return Err(Reject::Format("authorization file is not one canonical map"));
        };
        let [(k1, Value::Bytes(preimage)), (k2, Value::Bytes(sshsig))] = pairs.as_slice() else {
            return Err(Reject::Format("authorization file must be {preimage, sshsig}"));
        };
        if k1 != KEY_PREIMAGE || k2 != KEY_SSHSIG {
            return Err(Reject::Format("authorization file must be {preimage, sshsig}"));
        }
        let auth = Authorization::new(preimage, sshsig)?;
        if auth.encode() != bytes {
            return Err(Reject::Format("authorization file is not canonical"));
        }
        Ok(auth)
    }

    /// The preimage bytes.
    #[must_use]
    pub fn preimage_bytes(&self) -> &[u8] {
        &self.preimage
    }

    /// The preimage fields.
    #[must_use]
    pub fn preimage(&self) -> &Preimage {
        &self.parsed
    }

    /// The SSHSIG blob.
    #[must_use]
    pub fn sshsig(&self) -> &[u8] {
        &self.sshsig
    }
}

/// What the engine recomputed under its lock for the operation it is
/// about to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    operation: Operation,
    store_uuid: [u8; 16],
    plan_hash: Hash,
    counts: Counts,
    history_only: bool,
}

impl Expected {
    /// A compact plan (tag 1).
    #[must_use]
    pub fn compact(store_uuid: [u8; 16], plan_hash: Hash, counts: Counts) -> Expected {
        Expected {
            operation: Operation::Compact,
            store_uuid,
            plan_hash,
            counts,
            history_only: false,
        }
    }

    /// A formal rebuild plan (tag 2); `allow_history_only` as the plan
    /// binds it.
    #[must_use]
    pub fn rebuild(store_uuid: [u8; 16], plan_hash: Hash, counts: Counts, allow_history_only: bool) -> Expected {
        Expected {
            operation: Operation::Rebuild,
            store_uuid,
            plan_hash,
            counts,
            history_only: allow_history_only,
        }
    }

    /// The operation.
    #[must_use]
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// The least role that may sign it ([`required_role`]).
    #[must_use]
    pub fn required_role(&self) -> AuthRole {
        required_role(self.counts, self.history_only)
    }
}

/// An authorization that passed every check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorized {
    /// The operation.
    pub operation: Operation,
    /// The role it was signed as.
    pub role: AuthRole,
    /// The signing key.
    pub key: PublicKey,
    /// Its expiry.
    pub expires_ms: i64,
}

/// Why an authorization does not count (module docs for the order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// No authorization was given.
    Missing,
    /// The file, the preimage, or the SSHSIG blob is over its limit.
    TooLong,
    /// The file or the preimage is malformed.
    Format(&'static str),
    /// A preimage version other than [`VERSION`].
    UnknownVersion(i64),
    /// An operation tag outside the table.
    UnknownOperation(i64),
    /// A valid tag for another operation.
    WrongOperation {
        /// The signed operation.
        signed: Operation,
        /// The operation being run.
        expected: Operation,
    },
    /// The SSHSIG frame, the key fingerprint, or the signature is wrong.
    Signature(&'static str),
    /// The key is not a current key of the signed role in the effective
    /// anchor.
    RoleNotHeld(AuthRole),
    /// A signed field differs from what the engine recomputed: `store_uuid`,
    /// `plan_hash`, `refs`, `commits`, or `versions`.
    Stale(&'static str),
    /// `now_ms >= expires_ms`.
    Expired {
        /// The signed expiry.
        expires_ms: i64,
        /// The engine time of the check.
        now_ms: i64,
    },
    /// `expires_ms - now_ms > MAX_LIFETIME_MS`.
    Lifetime {
        /// The signed expiry.
        expires_ms: i64,
        /// The engine time of the check.
        now_ms: i64,
    },
    /// The signed role does not cover the counts.
    RoleTooLow {
        /// The signed role.
        signed: AuthRole,
        /// The least role the counts require.
        required: AuthRole,
    },
    /// The engine clock could not be read.
    Clock,
}

impl Reject {
    /// The command exit: 1 I/O, 2 missing or stale, 4 refused,
    /// 5 format.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Reject::Clock => 1,
            Reject::Missing | Reject::Stale(_) | Reject::Expired { .. } => 2,
            Reject::WrongOperation { .. }
            | Reject::Signature(_)
            | Reject::RoleNotHeld(_)
            | Reject::RoleTooLow { .. } => 4,
            Reject::TooLong
            | Reject::Format(_)
            | Reject::UnknownVersion(_)
            | Reject::UnknownOperation(_)
            | Reject::Lifetime { .. } => 5,
        }
    }

    /// Short stable name, for `--json` output and logs.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Reject::Missing => "AuthorizationMissing",
            Reject::TooLong => "AuthorizationTooLong",
            Reject::Format(_) => "AuthorizationFormat",
            Reject::UnknownVersion(_) => "AuthorizationVersion",
            Reject::UnknownOperation(_) => "AuthorizationOperation",
            Reject::WrongOperation { .. } => "AuthorizationWrongOperation",
            Reject::Signature(_) => "AuthorizationSignature",
            Reject::RoleNotHeld(_) => "AuthorizationRoleNotHeld",
            Reject::Stale(_) => "Stale",
            Reject::Expired { .. } => "AuthorizationExpired",
            Reject::Lifetime { .. } => "AuthorizationLifetime",
            Reject::RoleTooLow { .. } => "AuthorizationRoleTooLow",
            Reject::Clock => "Clock",
        }
    }
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reject::Missing => f.write_str("maintenance authorization is missing"),
            Reject::TooLong => f.write_str("maintenance authorization is over its size limit"),
            Reject::Format(what) => write!(f, "maintenance authorization is malformed: {what}"),
            Reject::UnknownVersion(v) => write!(f, "maintenance authorization version {v} is not supported"),
            Reject::UnknownOperation(t) => write!(f, "maintenance authorization operation tag {t} is unknown"),
            Reject::WrongOperation { signed, expected } => write!(
                f,
                "maintenance authorization is for {}, not {}",
                signed.as_str(),
                expected.as_str()
            ),
            Reject::Signature(what) => write!(f, "maintenance authorization signature: {what}"),
            Reject::RoleNotHeld(role) => write!(f, "signing key is not a current {} key", role.as_str()),
            Reject::Stale(field) => write!(f, "maintenance authorization {field} differs from the plan; preview and sign again"),
            Reject::Expired { expires_ms, now_ms } => {
                write!(f, "maintenance authorization expired at {expires_ms} (now {now_ms})")
            }
            Reject::Lifetime { expires_ms, now_ms } => write!(
                f,
                "maintenance authorization runs until {expires_ms}, more than 7 days after now ({now_ms}); sign a shorter one"
            ),
            Reject::RoleTooLow { signed, required } => write!(
                f,
                "maintenance authorization signed as {} but the plan needs {}",
                signed.as_str(),
                required.as_str()
            ),
            Reject::Clock => f.write_str("engine clock is unreadable"),
        }
    }
}

impl std::error::Error for Reject {}

/// Checks `file` for `expected` against `anchor` at the engine's own
/// clock, read once.
///
/// # Errors
///
/// The first [`Reject`] in the module's order.
pub fn verify(file: Option<&[u8]>, expected: &Expected, anchor: &AnchorView) -> Result<Authorized, Reject> {
    let mut clock = engine_now_ms;
    check(file, expected, anchor, &mut clock)
}

raw_pub! {
/// [`verify`] at `now_ms` instead of the engine clock. Public with `raw`
/// only: a command never supplies the time an authorization is checked
/// at.
///
/// # Errors
///
/// The first [`Reject`] in the module's order.
pub fn verify_at(file: Option<&[u8]>, expected: &Expected, anchor: &AnchorView, now_ms: i64) -> Result<Authorized, Reject> {
    check(file, expected, anchor, &mut move || Ok::<i64, Reject>(now_ms))
}
}

raw_pub! {
/// [`verify`] with `clock` in place of the engine clock. `clock` is called
/// at most once, and only after every check before the expiry passed.
/// Public with `raw` only.
///
/// # Errors
///
/// The first [`Reject`] in the module's order; what `clock` returns.
pub fn verify_with_clock(
    file: Option<&[u8]>,
    expected: &Expected,
    anchor: &AnchorView,
    clock: &mut dyn FnMut() -> Result<i64, Reject>,
) -> Result<Authorized, Reject> {
    check(file, expected, anchor, clock)
}
}

fn check(
    file: Option<&[u8]>,
    expected: &Expected,
    anchor: &AnchorView,
    clock: &mut dyn FnMut() -> Result<i64, Reject>,
) -> Result<Authorized, Reject> {
    let file = file.ok_or(Reject::Missing)?;
    let auth = Authorization::parse(file)?;
    let pre = auth.preimage();
    if pre.operation != expected.operation {
        return Err(Reject::WrongOperation {
            signed: pre.operation,
            expected: expected.operation,
        });
    }
    let key = Sig::framed_key(auth.sshsig()).map_err(|_| Reject::Signature("sshsig frame"))?;
    if key_fingerprint(&key) != pre.key_fingerprint {
        return Err(Reject::Signature("key fingerprint is not the signing key"));
    }
    let sig = Sig::from_blob(auth.sshsig(), &key).map_err(|_| Reject::Signature("sshsig frame"))?;
    sig.verify_uncached(auth.preimage_bytes())
        .map_err(|_| Reject::Signature("signature does not verify"))?;
    if !anchor.may_sign(pre.role.anchor_role(), &key) {
        return Err(Reject::RoleNotHeld(pre.role));
    }
    if pre.store_uuid != expected.store_uuid {
        return Err(Reject::Stale("store_uuid"));
    }
    if pre.plan_hash != expected.plan_hash {
        return Err(Reject::Stale("plan_hash"));
    }
    if pre.counts.refs != expected.counts.refs {
        return Err(Reject::Stale("refs"));
    }
    if pre.counts.commits != expected.counts.commits {
        return Err(Reject::Stale("commits"));
    }
    if pre.counts.versions != expected.counts.versions {
        return Err(Reject::Stale("versions"));
    }
    let now_ms = clock()?;
    if now_ms >= pre.expires_ms {
        return Err(Reject::Expired {
            expires_ms: pre.expires_ms,
            now_ms,
        });
    }
    if pre.expires_ms.saturating_sub(now_ms) > MAX_LIFETIME_MS {
        return Err(Reject::Lifetime {
            expires_ms: pre.expires_ms,
            now_ms,
        });
    }
    let required = expected.required_role();
    if pre.role < required {
        return Err(Reject::RoleTooLow {
            signed: pre.role,
            required,
        });
    }
    Ok(Authorized {
        operation: pre.operation,
        role: pre.role,
        key,
        expires_ms: pre.expires_ms,
    })
}

/// The engine clock in Unix milliseconds.
pub(crate) fn engine_now_ms() -> Result<i64, Reject> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Reject::Clock)?;
    i64::try_from(since.as_millis()).map_err(|_| Reject::Clock)
}
