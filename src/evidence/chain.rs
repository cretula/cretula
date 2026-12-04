// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Anchor chain verification.
//!
//! A chain is accepted only whole: any broken statement, a missing one, or
//! a chain behind the highest anchor this store accepted fails, and nothing
//! falls back to a shorter prefix (that would revive a key the broken
//! statement revoked). [`ChainError::good`] still reports how far the
//! prefix verified, for diagnostics.
//!
//! Per statement `i`:
//!
//! 1. it keeps [`AnchorStatement::check`]; `seq = i`;
//! 2. statement 0 has the `anchor_id` the caller pins; statement `i > 0`
//!    has `prev` = the `anchor_id` of statement `i - 1`;
//! 3. the signer set is exactly the required set, no more, no fewer:
//!    statement 0 is signed by each of its owner keys; statement `i > 0` by
//!    exactly one owner key of statement `i - 1` plus each owner key it adds.
//!    Any other signature, valid or not, fails the statement (otherwise a
//!    third party could drop or add a signature and make a second id for the
//!    same content);
//! 4. every signature verifies over [`AnchorStatement::signing_message`];
//! 5. `revoked` keeps every earlier entry unchanged; `release_floor` does not
//!    fall; every earlier `withdrawn` entry at or above the new floor stays;
//! 6. one key, one identity: a key ever listed in a role (revoked entries
//!    included) is never listed in another role later.

use std::collections::BTreeMap;

use super::{AnchorStatement, PublicKey, Revoked, Role};
use crate::digest::Hash;
use crate::error::Error;

/// Why a chain was refused. [`ChainFault::code`] is the stable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainFault {
    /// No statements.
    Empty,
    /// A statement does not decode canonically or breaks
    /// [`AnchorStatement::check`].
    Malformed,
    /// Statement 0 is not the pinned genesis anchor.
    Genesis,
    /// `seq` is not the position.
    Seq,
    /// `prev` is not the previous `anchor_id`.
    Prev,
    /// The signer set is not exactly the required set.
    Signers,
    /// A signature does not verify.
    BadSignature,
    /// An earlier revocation is missing or changed.
    RevokedShrunk,
    /// `release_floor` fell.
    FloorLowered,
    /// An earlier withdrawal at or above the floor is missing.
    WithdrawnShrunk,
    /// A key holds a second identity.
    KeyReused,
    /// The chain is shorter than the highest accepted anchor.
    Behind,
    /// The chain has another statement at the highest accepted anchor's seq.
    Mismatch,
}

impl ChainFault {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ChainFault::Empty => "anchor-empty",
            ChainFault::Malformed => "anchor-malformed",
            ChainFault::Genesis => "anchor-genesis",
            ChainFault::Seq => "anchor-seq",
            ChainFault::Prev => "anchor-prev",
            ChainFault::Signers => "anchor-signers",
            ChainFault::BadSignature => "anchor-bad-signature",
            ChainFault::RevokedShrunk => "anchor-revoked-shrunk",
            ChainFault::FloorLowered => "anchor-floor-lowered",
            ChainFault::WithdrawnShrunk => "anchor-withdrawn-shrunk",
            ChainFault::KeyReused => "anchor-key-reused",
            ChainFault::Behind => "anchor-behind",
            ChainFault::Mismatch => "anchor-mismatch",
        }
    }
}

/// A refused chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainError {
    /// Position of the failing statement (for [`ChainFault::Behind`], the
    /// chain length; for [`ChainFault::Mismatch`], the accepted seq).
    pub index: usize,
    /// Why.
    pub fault: ChainFault,
    /// How many statements from 0 verified before the failure. Diagnostic
    /// only: nothing may use that prefix as the trust view.
    pub good: usize,
}

impl From<ChainError> for Error {
    fn from(e: ChainError) -> Error {
        Error::invalid(&format!("anchor chain statement {}: {}", e.index, e.fault.code()))
    }
}

/// A chain that verified whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorChain {
    statements: Vec<AnchorStatement>,
    ids: Vec<Hash>,
}

/// Every key named in `statements` (roles and revocations) and the one role
/// it holds. Assumes the chain verified (no key with two roles).
fn history_of(statements: &[AnchorStatement]) -> BTreeMap<Vec<u8>, Role> {
    let mut h = BTreeMap::new();
    for s in statements {
        for role in Role::ALL {
            for k in s.keys(role) {
                h.entry(k.bytes()).or_insert(role);
            }
        }
        for r in &s.revoked {
            h.entry(r.key.bytes()).or_insert(r.role);
        }
    }
    h
}

fn record_identity(history: &mut BTreeMap<Vec<u8>, Role>, key: &PublicKey, role: Role) -> bool {
    match history.get(&key.bytes()) {
        Some(r) => *r == role,
        None => {
            history.insert(key.bytes(), role);
            true
        }
    }
}

fn contains(keys: &[PublicKey], key: &PublicKey) -> bool {
    keys.iter().any(|k| k == key)
}

/// Verifies an anchor chain from its statements. `genesis` is the pinned
/// `anchor_id` of statement 0 (from the program or the caller's trusted
/// setting, never from the file). `accepted` is the highest anchor this
/// store or device accepted, `(seq, anchor_id)`; the chain must contain it.
///
/// # Errors
///
/// [`ChainError`] with the first fault.
pub fn verify_anchor_chain(
    statements: &[AnchorStatement],
    genesis: &Hash,
    accepted: Option<(u64, Hash)>,
) -> Result<AnchorChain, ChainError> {
    if statements.is_empty() {
        return Err(ChainError {
            index: 0,
            fault: ChainFault::Empty,
            good: 0,
        });
    }
    let mut ids: Vec<Hash> = Vec::with_capacity(statements.len());
    let mut history = BTreeMap::new();
    for (i, s) in statements.iter().enumerate() {
        let fail = |fault| ChainError { index: i, fault, good: i };
        if s.check().is_err() {
            return Err(fail(ChainFault::Malformed));
        }
        if usize::try_from(s.seq).ok() != Some(i) {
            return Err(fail(ChainFault::Seq));
        }
        let id = s.id().map_err(|_| fail(ChainFault::Malformed))?;
        let prev = match i.checked_sub(1) {
            None => {
                if id != *genesis {
                    return Err(fail(ChainFault::Genesis));
                }
                None
            }
            Some(p) => {
                if s.prev != Some(ids[p]) {
                    return Err(fail(ChainFault::Prev));
                }
                Some(&statements[p])
            }
        };
        if !signers_exact(s, prev) {
            return Err(fail(ChainFault::Signers));
        }
        let msg = s.signing_message().map_err(|_| fail(ChainFault::Malformed))?;
        if s.sigs.iter().any(|g| g.verify(&msg).is_err()) {
            return Err(fail(ChainFault::BadSignature));
        }
        if let Some(p) = prev {
            if !p.revoked.iter().all(|r| s.revoked.contains(r)) {
                return Err(fail(ChainFault::RevokedShrunk));
            }
            if s.release_floor < p.release_floor {
                return Err(fail(ChainFault::FloorLowered));
            }
            if p.withdrawn.iter().any(|w| w.0 >= s.release_floor && !s.withdrawn.contains(w)) {
                return Err(fail(ChainFault::WithdrawnShrunk));
            }
        }
        for role in Role::ALL {
            if !s.keys(role).iter().all(|k| record_identity(&mut history, k, role)) {
                return Err(fail(ChainFault::KeyReused));
            }
        }
        if !s.revoked.iter().all(|r| record_identity(&mut history, &r.key, r.role)) {
            return Err(fail(ChainFault::KeyReused));
        }
        ids.push(id);
    }
    if let Some((seq, aid)) = accepted {
        match usize::try_from(seq).ok().and_then(|n| ids.get(n).map(|id| (n, id))) {
            None => {
                return Err(ChainError {
                    index: ids.len(),
                    fault: ChainFault::Behind,
                    good: ids.len(),
                });
            }
            Some((n, id)) if *id != aid => {
                return Err(ChainError {
                    index: n,
                    fault: ChainFault::Mismatch,
                    good: ids.len(),
                });
            }
            Some(_) => {}
        }
    }
    Ok(AnchorChain {
        statements: statements.to_vec(),
        ids,
    })
}

/// [`verify_anchor_chain`] over the `CE` bytes of each statement, as stored.
///
/// # Errors
///
/// As [`verify_anchor_chain`]; a statement that does not decode
/// canonically is [`ChainFault::Malformed`].
pub fn decode_anchor_chain(
    encoded: &[&[u8]],
    genesis: &Hash,
    accepted: Option<(u64, Hash)>,
) -> Result<AnchorChain, ChainError> {
    let mut statements = Vec::with_capacity(encoded.len());
    for (i, b) in encoded.iter().enumerate() {
        statements.push(AnchorStatement::decode(b).map_err(|_| ChainError {
            index: i,
            fault: ChainFault::Malformed,
            good: i,
        })?);
    }
    verify_anchor_chain(&statements, genesis, accepted)
}

/// Rule 3: the signature keys are exactly the required set.
fn signers_exact(s: &AnchorStatement, prev: Option<&AnchorStatement>) -> bool {
    let signers: Vec<&PublicKey> = s.sigs.iter().map(super::Sig::key).collect();
    match prev {
        None => signers.len() == s.owner_keys.len() && s.owner_keys.iter().all(|k| signers.contains(&k)),
        Some(p) => {
            let added: Vec<&PublicKey> = s.owner_keys.iter().filter(|k| !contains(&p.owner_keys, k)).collect();
            let from_prev = signers.iter().filter(|k| contains(&p.owner_keys, k)).count();
            from_prev == 1
                && signers.len() == added.len() + 1
                && added.iter().all(|k| signers.contains(k))
        }
    }
}

/// Whether `next` only tightens `prev`: no
/// role gains a key. Removing keys of any role, revoking, withdrawing, and
/// raising the floor are the only changes a verified successor can then
/// make, and an owner signature alone makes it effective (no maintainer
/// half). Meaningful only for two consecutive statements of a verified
/// chain.
#[must_use]
pub fn is_tightening(prev: &AnchorStatement, next: &AnchorStatement) -> bool {
    Role::ALL
        .iter()
        .all(|r| next.keys(*r).iter().all(|k| contains(prev.keys(*r), k)))
}

impl AnchorChain {
    /// Number of statements.
    #[must_use]
    pub fn len(&self) -> usize {
        self.statements.len()
    }

    /// Always false: a verified chain has its genesis statement.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }

    /// `(seq, anchor_id)` of the last statement: what to store as the new
    /// highest accepted anchor.
    #[must_use]
    pub fn head(&self) -> (u64, Hash) {
        let n = self.ids.len() - 1;
        (self.statements[n].seq, self.ids[n])
    }

    /// The statements.
    #[must_use]
    pub fn statements(&self) -> &[AnchorStatement] {
        &self.statements
    }

    /// `anchor_id` of statement `seq`.
    #[must_use]
    pub fn id(&self, seq: u64) -> Option<Hash> {
        usize::try_from(seq).ok().and_then(|i| self.ids.get(i)).copied()
    }

    /// The keys in force at statement `seq`: what a gate whose base anchor
    /// file ends at `seq` uses.
    #[must_use]
    pub fn view(&self, seq: u64) -> Option<AnchorView> {
        let n = usize::try_from(seq).ok().filter(|n| *n < self.statements.len())?;
        Some(AnchorView {
            id: self.ids[n],
            statement: self.statements[n].clone(),
            history: history_of(&self.statements[..=n]),
        })
    }

    /// [`AnchorChain::view`] at the head.
    #[must_use]
    pub fn latest(&self) -> AnchorView {
        let n = self.statements.len() - 1;
        AnchorView {
            id: self.ids[n],
            statement: self.statements[n].clone(),
            history: history_of(&self.statements),
        }
    }
}

/// The anchor keys in force at one statement of a verified chain, with
/// every key the chain named up to there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorView {
    id: Hash,
    statement: AnchorStatement,
    history: BTreeMap<Vec<u8>, Role>,
}

impl AnchorView {
    /// `seq` of the statement.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.statement.seq
    }

    /// `anchor_id` of the statement.
    #[must_use]
    pub fn anchor_id(&self) -> Hash {
        self.id
    }

    /// The statement.
    #[must_use]
    pub fn statement(&self) -> &AnchorStatement {
        &self.statement
    }

    /// The keys `role` holds now.
    #[must_use]
    pub fn keys(&self, role: Role) -> &[PublicKey] {
        self.statement.keys(role)
    }

    /// The role `key` holds now (listed in the statement, so not revoked).
    #[must_use]
    pub fn current_role(&self, key: &PublicKey) -> Option<Role> {
        Role::ALL.into_iter().find(|r| contains(self.statement.keys(*r), key))
    }

    /// Whether `key` is a current key of `role`.
    #[must_use]
    pub fn may_sign(&self, role: Role, key: &PublicKey) -> bool {
        contains(self.statement.keys(role), key)
    }

    /// The role `key` held anywhere on the chain up to here (current,
    /// removed, or revoked).
    #[must_use]
    pub fn ever_role(&self, key: &PublicKey) -> Option<Role> {
        self.history.get(&key.bytes()).copied()
    }

    /// Whether the chain up to here ever named `key`.
    #[must_use]
    pub fn knows(&self, key: &[u8]) -> bool {
        self.history.contains_key(key)
    }

    /// The revocation of `key`, if any.
    #[must_use]
    pub fn revocation(&self, key: &PublicKey) -> Option<&Revoked> {
        self.statement.revoked.iter().find(|r| r.key == *key)
    }

    /// Every cut `(seq, seal_id)` on a revoked release key.
    pub fn cuts(&self) -> impl Iterator<Item = (u64, Hash)> + '_ {
        self.statement.revoked.iter().filter_map(|r| r.cut)
    }

    /// `release_floor`.
    #[must_use]
    pub fn release_floor(&self) -> u64 {
        self.statement.release_floor
    }

    /// The listed withdrawals `(seq, seal_id)`, strictly ascending.
    #[must_use]
    pub fn withdrawn(&self) -> &[(u64, Hash)] {
        &self.statement.withdrawn
    }

    /// Whether the release seal `(seq, seal_id)` is withdrawn: below the
    /// floor or listed.
    #[must_use]
    pub fn is_withdrawn(&self, seq: u64, seal_id: &Hash) -> bool {
        seq < self.statement.release_floor || self.statement.withdrawn.binary_search(&(seq, *seal_id)).is_ok()
    }
}
