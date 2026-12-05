// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Evidence records: claims (`_claims`), batches (`_batches`), seals
//! (`_seals`), and the trust anchor statement.
//!
//! # Identifiers and signed messages
//!
//! ```text
//! claim_id      = SHA256("cretula/v1/claim\0"      || CE(List of the seven claim fields in record order))
//! claim message = "cretula/v1/claim-sig\0" || claim_id[32]
//! batch_leaf    = SHA256("cretula/v1/batch-leaf\0" || kind u8 || content)
//!                 1 item:    LEB(len table) || table || LEB(len id) || id || record_hash[32]
//!                 2 claim:   claim_id[32]
//!                 3 session: session id[32]
//! batch_root    = SHA256("cretula/v1/batch\0" || LEB(len actor) || actor || LEB(n1) || LEB(n2) || LEB(n3)
//!                        || MerkleList(item leaves ‖ claim leaves ‖ session leaves))
//! seal message  = "cretula/v1/seal\0"    || CE(Map of the seal fields without `signature`)
//! seal_id       = SHA256("cretula/v1/seal-id\0"   || CE(Map of every seal field))
//! anchor message= "cretula/v1/anchor\0"  || CE(Map of the statement fields without `sigs`)
//! anchor_id     = SHA256("cretula/v1/anchor-id\0" || CE(Map of every statement field))
//! ```
//!
//! `MerkleList` is the list root ([`crate::hashing::merkle_root`]).
//! Domain strings and the SSHSIG namespace carry the product name
//! `cretula`.
//!
//! # Signatures
//!
//! A store keeps only `(public key, signature)` ([`Sig`]): Ed25519 32 + 64
//! bytes, or RSA-4096 535 + 512 bytes for the anchor roles on hardware
//! tokens ([`PublicKey`], [`RSA_ACTORS`]; RSA signatures are checked by
//! [`crate::rsa`]). The SSHSIG frame around them is fixed (version 1, namespace
//! [`NAMESPACE`], empty reserved string, `sha512`), so verification
//! rebuilds the signed data ([`crate::sshsig::verify_raw`]) and a tool can
//! give `ssh-keygen -Y verify` the exact armored text ([`Sig::armored`]).
//! [`Sig::from_blob`] is the entry for signatures made by
//! `ssh-keygen -Y sign`: it refuses any frame other than that fixed one.
//!
//! # Two levels of checking
//!
//! Decoding a record ([`crate::systables::SystemRecord::from_record`])
//! checks its layout and that its id is its content id; a dump file that
//! fails is unusable. A claim or seal that decodes may still break the
//! value rules: [`Claim::malformed`] and [`Seal::check`] report that, and
//! the claim status ([`claim_status`]) turns it into `malformed` or
//! `bad-scope`.
//! Writing ([`crate::systables::SystemRecord::to_record`]) refuses both.
//! Batches have no such status: a batch that breaks a rule does not decode.
//!
//! # Dump paths
//!
//! ```text
//! db/_claims/<session[..2]>/<session[..12]>.vtx    one file per writing session
//! db/_batches/<id[..2]>/<id[..12]>.vtx
//! db/_seals/<id[..2]>/<id[..12]>.vtx
//! ```

mod anchor;
mod batch;
mod chain;
mod claim;
mod seal;
mod sig;
mod status;
mod trust;
pub mod trust_bundle;

pub use anchor::{AnchorStatement, MAX_ANCHOR_LEN, MAX_WITHDRAWN, Revocation, Revoked, Role};
pub use batch::{Batch, BatchProof, Leaf, MAX_BATCH_LEAVES};
pub use chain::{AnchorChain, AnchorView, ChainError, ChainFault, decode_anchor_chain, is_tightening, verify_anchor_chain};
pub use claim::{CONFIRM_EXPIRES, VOID_NS, Claim, MAX_BODY_FIELDS, MAX_CLAIM_LEN, MAX_PURGE_LEN, MAX_PURGE_TARGETS, SignedClaim, Subject};
pub use seal::{
    MAX_SEAL_LEN, PathEntry, Position, ReleaseError, ReleaseFault, SEAL_ALG_ED25519, SEAL_ALG_RSA, Scope, Seal, SealFault,
    SealReject, VerifiedSeal, path_entries, position_status, position_status_of, release_root, verify_release_chain,
    verify_release_chain_from,
};
pub use status::{
    CarryObject, CarryStanding, GateStamp, HoldWhy, Judge, OBJECT_ADOPT, OBJECT_CLAIM, OBJECT_GRANT, OBJECT_REVERT, OBJECT_SEAL, OpenHold,
    PurgeAction, PurgeOutcome, PurgeStep, Reason, ReleaseEffect, RetractFact, Table, TargetEffect, TargetState,
    carry_targets, claim_status, gate_verdict, grant_sigs_verdict, grant_verdict, live_reason, object_kind, purge_step,
    retract_in_doubt, seal_gate_verdict, seal_stamp, void_object, within_ceiling,
};
pub use trust::{
    AUTOMATION_CONFIRM_MAX_MS, ActorKey, Ceiling, DOMAIN_TRUST_VIEW, KeyConflict, Signer, TrustView, automation_expiry_ok,
    confirm_ceiling, view_id,
};
pub use sig::{DOMAIN_SIG_OK, PublicKey, RSA_KEY_LEN, RSA_PREFIX, RSA_SIG_LEN, Sig, SigCache, SigCacheGuard, sig_cache_key};

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;

/// SSHSIG namespace of every signature here.
pub const NAMESPACE: &[u8] = b"cretula";
/// Domain of claim ids.
pub const DOMAIN_CLAIM: &[u8] = b"cretula/v1/claim\0";
/// Prefix of the message a claim signature signs.
pub const DOMAIN_CLAIM_SIG: &[u8] = b"cretula/v1/claim-sig\0";
/// Domain of batch leaves.
pub const DOMAIN_BATCH_LEAF: &[u8] = b"cretula/v1/batch-leaf\0";
/// Domain of batch roots.
pub const DOMAIN_BATCH: &[u8] = b"cretula/v1/batch\0";
/// Prefix of the message a seal signature signs.
pub const DOMAIN_SEAL: &[u8] = b"cretula/v1/seal\0";
/// Domain of seal ids.
pub const DOMAIN_SEAL_ID: &[u8] = b"cretula/v1/seal-id\0";
/// Prefix of the message an anchor statement signature signs.
pub const DOMAIN_ANCHOR: &[u8] = b"cretula/v1/anchor\0";
/// Domain of anchor statement ids.
pub const DOMAIN_ANCHOR_ID: &[u8] = b"cretula/v1/anchor-id\0";
/// Prefix of the message a grant signature signs.
pub const DOMAIN_GRANT_SIG: &[u8] = b"cretula/v1/grant-sig\0";
/// Prefix of the message a suspension signature signs.
pub const DOMAIN_SUSPEND_SIG: &[u8] = b"cretula/v1/suspend-sig\0";
/// Prefix of the message a freeze signature signs.
pub const DOMAIN_FREEZE_SIG: &[u8] = b"cretula/v1/freeze-sig\0";

/// `"cretula/v1/grant-sig\0" || grant_id[32]`: what each signer of a
/// `_grants` record signs ([`crate::systables::SignedGrant`]; the id does
/// not cover the signatures).
#[must_use]
pub fn grant_signing_message(grant_id: &Hash) -> Vec<u8> {
    [DOMAIN_GRANT_SIG, &grant_id.0].concat()
}

/// `"cretula/v1/suspend-sig\0" || suspend_id[32]`, `suspend_id` being the
/// content id of a `_suspends` suspension record.
#[must_use]
pub fn suspend_signing_message(suspend_id: &Hash) -> Vec<u8> {
    [DOMAIN_SUSPEND_SIG, &suspend_id.0].concat()
}

/// `"cretula/v1/freeze-sig\0" || CE(List[Str(reason), Bytes(epoch as 8
/// bytes big-endian)])`.
///
/// # Errors
///
/// [`Error::Invalid`] when `reason` is not a reason code
/// ([`crate::systables::reason_code`]).
pub fn freeze_signing_message(reason: &str, epoch: u64) -> Result<Vec<u8>> {
    crate::systables::reason_code(reason, "freeze reason")?;
    let ce = ce_of(&Value::List(vec![
        Value::Str(reason.to_owned()),
        Value::Bytes(epoch.to_be_bytes().to_vec()),
    ]))?;
    Ok([DOMAIN_FREEZE_SIG, &ce].concat())
}

/// The owner, from the anchor chain.
pub const OWNER: &str = "owner";
/// The maintainer, from the anchor chain.
pub const MAINTAINER: &str = "maintainer";
/// The release signer, from the anchor chain.
pub const RELEASE: &str = "release";
/// The automation key holder, from the anchor chain.
pub const AUTOMATION: &str = "automation";
/// Actor names that never appear in `_actors`.
pub const RESERVED_ACTORS: [&str; 5] = [OWNER, MAINTAINER, RELEASE, AUTOMATION, crate::session::UNATTRIBUTED_ACTOR];
/// Actors that may sign with an RSA-4096 key (the anchor roles that live
/// on hardware tokens).
pub const RSA_ACTORS: [&str; 3] = [OWNER, MAINTAINER, RELEASE];
/// Claim kinds the engine reads; upper layers do not reuse them.
pub const RESERVED_KINDS: [&str; 4] = ["confirm", "purge", "retract", "void"];
/// Longest code string, in bytes.
pub const MAX_CODE_LEN: usize = 64;
/// Longest bytes value in a claim body.
pub const MAX_BODY_BYTES: usize = 64;
/// Most items of a list value in a claim body.
pub const MAX_BODY_LIST: usize = 256;

pub(crate) fn digest(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

pub(crate) fn ce_of(v: &Value) -> Result<Vec<u8>> {
    ce::encode(v).map_err(|e| Error::invalid(&format!("evidence value: {e}")))
}

/// Whether `s` is a code string: 1 to [`MAX_CODE_LEN`] bytes of
/// `[a-z0-9._:-]`.
#[must_use]
pub fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CODE_LEN
        && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-'))
}

/// Whether `s` is a claim kind or body field name: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= 32
        && b.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}


pub(crate) fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N]> {
    b.try_into()
        .map_err(|_| Error::invalid(&format!("{what} must be {N} bytes")))
}

pub(crate) fn hash_value(h: &Hash) -> Value {
    Value::Bytes(h.0.to_vec())
}

pub(crate) fn opt_hash_value(h: Option<&Hash>) -> Value {
    h.map_or(Value::Null, hash_value)
}
