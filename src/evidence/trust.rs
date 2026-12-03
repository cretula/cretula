// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Trust views: a verified anchor chain at one
//! statement plus one root's `_actors` keys.
//!
//! ```text
//! view_id = SHA256("cretula/v1/trust-view\0" || anchor_id[32] || actors_root[32])
//! ```
//!
//! One key, one identity: an `_actors` key that the anchor chain ever
//! named, that two actors list, that is not Ed25519, or that is listed under
//! a reserved or malformed actor name counts for nobody, and the view
//! reports it in [`TrustView::conflicts`] (a gate refuses a proposal that
//! has any).
//!
//! The view answers which keys sign for whom now ([`TrustView::may_sign`])
//! and which ever were listed for whom ([`TrustView::was_key_of`]); judging
//! claims and seals with it is left to the claim status code.

use std::collections::BTreeMap;

use super::{AnchorView, PublicKey, RESERVED_ACTORS, Role, digest, is_code};
use crate::digest::Hash;
use crate::error::{Error, Result};

/// Domain of `view_id`.
pub const DOMAIN_TRUST_VIEW: &[u8] = b"cretula/v1/trust-view\0";
/// Longest an automation confirmation may run: `expires_ms` at most this
/// past the engine event time it first appears at.
pub const AUTOMATION_CONFIRM_MAX_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// One `_actors` key as the caller read it from a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorKey {
    /// The actor.
    pub actor: String,
    /// The key.
    pub key: PublicKey,
    /// Whether `_actors` marks it revoked (revocation only marks; the key
    /// stays listed).
    pub revoked: bool,
}

/// Who a key signs for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// An anchor role (its actor name is [`Role::as_str`]).
    Role(Role),
    /// An `_actors` actor.
    Actor(String),
}

/// An `_actors` key that counts for nobody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyConflict {
    /// The actor that lists it.
    pub actor: String,
    /// The key.
    pub key: PublicKey,
    /// `reserved-actor`, `bad-actor-name`, `not-ed25519`, `anchor-key`, or
    /// `two-actors`.
    pub code: &'static str,
}

/// Highest severity a role's confirmation covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ceiling {
    /// `low` only.
    Low,
    /// `low` and `high`.
    High,
}

/// The ceiling of `actor`'s confirmations: owner `high`; maintainer and
/// automation `low`; anyone else none.
#[must_use]
pub fn confirm_ceiling(actor: &str) -> Option<Ceiling> {
    match Role::of_actor(actor) {
        Some(Role::Owner) => Some(Ceiling::High),
        Some(Role::Maintainer | Role::Automation) => Some(Ceiling::Low),
        _ => None,
    }
}

/// Whether an automation confirmation's expiry stays within its window: present, and
/// `event_ms < expires_ms <= event_ms + 30 days`. `event_ms` is the engine
/// event time of the step where the confirmation first appears (the
/// time of the commit that merged it), given by the caller; the claim's own
/// `valid_ms` is the signer's statement and never counts here.
///
/// # Errors
///
/// [`Error::Limit`] when `expires_ms` is present and `event_ms + 30 days`
/// does not fit in `i64`. The sum is not saturated.
pub fn automation_expiry_ok(event_ms: i64, expires_ms: Option<i64>) -> Result<bool> {
    let Some(e) = expires_ms else {
        return Ok(false);
    };
    let end = event_ms.checked_add(AUTOMATION_CONFIRM_MAX_MS).ok_or(Error::Limit {
        what: "automation window",
        max: i64::MAX as u64,
    })?;
    Ok(e > event_ms && e <= end)
}

/// A trust view.
#[derive(Clone, Debug)]
pub struct TrustView {
    anchor: AnchorView,
    actors_root: Hash,
    /// Key bytes to (actor, revoked), conflicts excluded.
    actors: BTreeMap<Vec<u8>, (String, bool)>,
    conflicts: Vec<KeyConflict>,
}

impl TrustView {
    /// Builds a view from an anchor view and the `_actors` keys of one root
    /// whose table root is `actors_root`.
    #[must_use]
    pub fn new(anchor: AnchorView, actors: &[ActorKey], actors_root: Hash) -> TrustView {
        let mut conflicts = Vec::new();
        let mut seen: BTreeMap<Vec<u8>, (String, bool)> = BTreeMap::new();
        let mut poisoned: Vec<Vec<u8>> = Vec::new();
        for a in actors {
            let code = if RESERVED_ACTORS.contains(&a.actor.as_str()) {
                Some("reserved-actor")
            } else if !is_code(&a.actor) {
                Some("bad-actor-name")
            } else if a.key.is_rsa() {
                Some("not-ed25519")
            } else if anchor.knows(&a.key.bytes()) {
                Some("anchor-key")
            } else {
                None
            };
            if let Some(code) = code {
                conflicts.push(KeyConflict {
                    actor: a.actor.clone(),
                    key: a.key.clone(),
                    code,
                });
                poisoned.push(a.key.bytes());
                continue;
            }
            match seen.get_mut(&a.key.bytes()) {
                Some((name, revoked)) if *name == a.actor => *revoked |= a.revoked,
                Some(_) => {
                    conflicts.push(KeyConflict {
                        actor: a.actor.clone(),
                        key: a.key.clone(),
                        code: "two-actors",
                    });
                    poisoned.push(a.key.bytes());
                }
                None => {
                    seen.insert(a.key.bytes(), (a.actor.clone(), a.revoked));
                }
            }
        }
        for k in &poisoned {
            seen.remove(k);
        }
        TrustView {
            anchor,
            actors_root,
            actors: seen,
            conflicts,
        }
    }

    /// `SHA256("cretula/v1/trust-view\0" || anchor_id || actors_root)`.
    #[must_use]
    pub fn view_id(&self) -> Hash {
        view_id(&self.anchor.anchor_id(), &self.actors_root)
    }

    /// The anchor part.
    #[must_use]
    pub fn anchor(&self) -> &AnchorView {
        &self.anchor
    }

    /// `_actors` keys that count for nobody.
    #[must_use]
    pub fn conflicts(&self) -> &[KeyConflict] {
        &self.conflicts
    }

    /// Who `key` signs for now: a current anchor key, or an `_actors` key
    /// not marked revoked and not in conflict.
    #[must_use]
    pub fn signer_of(&self, key: &PublicKey) -> Option<Signer> {
        if let Some(r) = self.anchor.current_role(key) {
            return Some(Signer::Role(r));
        }
        match self.actors.get(&key.bytes()) {
            Some((name, false)) => Some(Signer::Actor(name.clone())),
            _ => None,
        }
    }

    /// Whether `key` signs for `actor` now. Reserved names other than the
    /// four roles (`unattributed`) have no keys.
    #[must_use]
    pub fn may_sign(&self, actor: &str, key: &PublicKey) -> bool {
        match Role::of_actor(actor) {
            Some(role) => self.anchor.may_sign(role, key),
            None => matches!(self.actors.get(&key.bytes()), Some((name, false)) if name == actor),
        }
    }

    /// Whether `key` was ever listed for `actor` (current, removed, or
    /// revoked): the test for "the key belongs to this actor" when a
    /// signature that no longer counts by itself is carried.
    #[must_use]
    pub fn was_key_of(&self, actor: &str, key: &PublicKey) -> bool {
        match Role::of_actor(actor) {
            Some(role) => self.anchor.ever_role(key) == Some(role),
            None => matches!(self.actors.get(&key.bytes()), Some((name, _)) if name == actor),
        }
    }

    /// Every key the view holds for `actor`, as [`PublicKey::bytes`]: the
    /// current keys of an anchor role, or every `_actors` key of the name
    /// that is not in conflict (revoked ones included).
    #[must_use]
    pub fn keys_of(&self, actor: &str) -> Vec<Vec<u8>> {
        match Role::of_actor(actor) {
            Some(role) => self.anchor.keys(role).iter().map(PublicKey::bytes).collect(),
            None => self.actors.iter().filter(|(_, (name, _))| name == actor).map(|(k, _)| k.clone()).collect(),
        }
    }

    /// Whether `actor` is in the view: an anchor role or an `_actors` name
    /// with at least one key that is not in conflict.
    #[must_use]
    pub fn knows_actor(&self, actor: &str) -> bool {
        Role::of_actor(actor).is_some() || self.actors.values().any(|(n, _)| n == actor)
    }
}

/// `view_id` of an anchor and an `_actors` table root.
#[must_use]
pub fn view_id(anchor_id: &Hash, actors_root: &Hash) -> Hash {
    digest(&[DOMAIN_TRUST_VIEW, &anchor_id.0, &actors_root.0])
}
