// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Seals (`_seals`) and the release chain
//! ([`verify_release_chain`], [`position_status`]).

use super::{
    AUTOMATION, AnchorView, Batch, Claim, DOMAIN_SEAL, DOMAIN_SEAL_ID, MAINTAINER, OWNER, PublicKey, RELEASE, RESERVED_ACTORS,
    RSA_ACTORS, Revocation, Sig, ce_of, digest, fixed,
    hash_value, is_code, opt_hash_value,
};
use crate::ce::Value;
use crate::commit::State;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::sha256;
use crate::systables::{SEALS_TABLE, Fields, SystemRecord};

/// `alg` of a seal with a 32-byte Ed25519 key.
pub const SEAL_ALG_ED25519: &str = "sshsig-ed25519";
/// `alg` of a seal with a 535-byte RSA-4096 key.
pub const SEAL_ALG_RSA: &str = "sshsig-rsa-sha2-512";
/// Largest `CE(seal)`, in bytes.
pub const MAX_SEAL_LEN: usize = 4 << 10;
/// Chain name of release seals; every other scope has an empty chain.
pub const RELEASE_CHAIN: &str = "release";

/// What a seal signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// A batch of the seal's own actor: `root` is its batch root.
    Batch,
    /// A state commitment: `root` is `state_hash`, `state` is required.
    Snapshot,
    /// A frozen pack: `root` is the SHA-256 of the pack without its seal
    /// tail. The only chained scope.
    Release,
    /// The owner carries named records over: `root` is the root of an
    /// owner batch that has only items.
    Carry,
}

impl Scope {
    /// Its name in the record.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Batch => "batch",
            Scope::Snapshot => "snapshot",
            Scope::Release => "release",
            Scope::Carry => "carry",
        }
    }

    fn parse(s: &str) -> Result<Scope> {
        Ok(match s {
            "batch" => Scope::Batch,
            "snapshot" => Scope::Snapshot,
            "release" => Scope::Release,
            "carry" => Scope::Carry,
            _ => return Err(Error::invalid("seal scope is unknown")),
        })
    }
}

/// Why a seal that decodes does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealFault {
    /// A value rule is broken (size, names, zero hashes).
    Malformed(&'static str),
    /// The scope table is broken.
    BadScope(&'static str),
}

impl SealFault {
    /// Stable reason code: `malformed` or `bad-scope`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            SealFault::Malformed(_) => "malformed",
            SealFault::BadScope(_) => "bad-scope",
        }
    }
}

/// A seal. Its record id is the hex of [`Seal::id`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    /// What it signs.
    pub scope: Scope,
    /// The signed root.
    pub root: Hash,
    /// The state, for [`Scope::Snapshot`] only.
    pub state: Option<State>,
    /// `"release"` for release seals, empty otherwise.
    pub chain: String,
    /// `seal_id` of the previous release seal; `None` for the first one and
    /// for every other scope.
    pub prev: Option<Hash>,
    /// Position on the release chain from 1; 0 for every other scope.
    pub seq: u64,
    /// Who signs.
    pub actor: String,
    /// Signing time the signer states. Never used to judge validity.
    pub time_ms: i64,
    /// Key and signature over [`Seal::signing_message`]. The record holds
    /// them as `alg` (from the key type), `public_key`, and `signature`.
    pub sig: Sig,
}

fn state_value(s: &State) -> Value {
    Value::Map(vec![
        ("db_root".to_owned(), hash_value(&s.db_root)),
        (
            "level_roots".to_owned(),
            Value::List(
                s.level_roots
                    .iter()
                    .map(|(l, h)| Value::List(vec![Value::Int(i64::from(*l)), hash_value(h)]))
                    .collect(),
            ),
        ),
    ])
}

fn state_from(v: &Value) -> Result<State> {
    let bad = || Error::invalid("seal state must be {db_root, level_roots: [[level, root]...]}");
    let Value::Map(m) = v else {
        return Err(bad());
    };
    let [(d, Value::Bytes(db)), (l, Value::List(levels))] = m.as_slice() else {
        return Err(bad());
    };
    if d != "db_root" || l != "level_roots" {
        return Err(bad());
    }
    let level_roots = levels
        .iter()
        .map(|e| match e {
            Value::List(p) => match p.as_slice() {
                [Value::Int(n), Value::Bytes(h)] => {
                    Ok((u8::try_from(*n).map_err(|_| bad())?, Hash(fixed::<32>(h, "level root")?)))
                }
                _ => Err(bad()),
            },
            _ => Err(bad()),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(State {
        db_root: Hash(fixed::<32>(db, "state db_root")?),
        level_roots,
    })
}

impl Seal {
    fn all_fields(&self) -> Result<Vec<(String, Value)>> {
        let seq = i64::try_from(self.seq).map_err(|_| Error::invalid("seal seq must fit in i64"))?;
        Ok(vec![
            ("scope".to_owned(), Value::Str(self.scope.as_str().to_owned())),
            ("root".to_owned(), hash_value(&self.root)),
            ("state".to_owned(), self.state.as_ref().map_or(Value::Null, state_value)),
            ("chain".to_owned(), Value::Str(self.chain.clone())),
            ("prev".to_owned(), opt_hash_value(self.prev.as_ref())),
            ("seq".to_owned(), Value::Int(seq)),
            ("actor".to_owned(), Value::Str(self.actor.clone())),
            ("time_ms".to_owned(), Value::Int(self.time_ms)),
            ("alg".to_owned(), Value::Str(alg_of(self.sig.key()).to_owned())),
            ("public_key".to_owned(), Value::Bytes(self.sig.key().bytes())),
            ("signature".to_owned(), Value::Bytes(self.sig.sig().to_vec())),
        ])
    }

    /// `"cretula/v1/seal\0" || CE(Map of every field but signature)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `seq` is past `i64::MAX`.
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        let mut fields = self.all_fields()?;
        fields.pop();
        let mut out = DOMAIN_SEAL.to_vec();
        out.extend_from_slice(&ce_of(&Value::Map(fields))?);
        Ok(out)
    }

    /// `seal_id = SHA256("cretula/v1/seal-id\0" || CE(Map of every field))`.
    ///
    /// # Errors
    ///
    /// As [`Seal::signing_message`].
    pub fn id(&self) -> Result<Hash> {
        Ok(digest(&[DOMAIN_SEAL_ID, &ce_of(&Value::Map(self.all_fields()?))?]))
    }

    /// Checks the signature over [`Seal::signing_message`] with the seal's
    /// own key. Whether that key may sign this seal is the trust view's
    /// question.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it does not verify (Ed25519, or RSA-4096
    /// through [`crate::rsa`]).
    pub fn verify_sig(&self) -> Result<()> {
        self.sig.verify(&self.signing_message()?)
    }

    /// The value rules (`time_ms` at least 1, among others) and the scope
    /// table:
    ///
    /// | scope | state | chain / prev / seq | actor |
    /// |---|---|---|---|
    /// | batch | none | empty / none / 0 | not a reserved actor except `maintainer`, `automation` |
    /// | snapshot | required, its hash is `root` | empty / none / 0 | `maintainer` or `owner` |
    /// | release | none | `release` / none iff seq is 1 / from 1 | `release` |
    /// | carry | none | empty / none / 0 | `owner` |
    ///
    /// An RSA-4096 key signs only for `owner`, `maintainer`, `release`.
    ///
    /// # Errors
    ///
    /// The first fault.
    pub fn check(&self) -> std::result::Result<(), SealFault> {
        let Ok(fields) = self.all_fields() else {
            return Err(SealFault::Malformed("seq is past i64::MAX"));
        };
        match ce_of(&Value::Map(fields)) {
            Ok(ce) if ce.len() <= MAX_SEAL_LEN => {}
            _ => return Err(SealFault::Malformed("seal is larger than 4 KiB")),
        }
        if self.sig.key().is_rsa() && !RSA_ACTORS.contains(&self.actor.as_str()) {
            return Err(SealFault::BadScope("an RSA key signs only for owner, maintainer, or release"));
        }
        if !is_code(&self.actor) {
            return Err(SealFault::Malformed("actor is not a code string"));
        }
        if self.root == Hash::ZERO || self.prev == Some(Hash::ZERO) {
            return Err(SealFault::Malformed("root or prev is zero"));
        }
        if self.time_ms < 1 {
            return Err(SealFault::Malformed("time_ms is below 1"));
        }
        let unchained = self.chain.is_empty() && self.prev.is_none() && self.seq == 0;
        let bad = SealFault::BadScope;
        match self.scope {
            Scope::Batch | Scope::Carry | Scope::Release if self.state.is_some() => {
                Err(bad("only snapshot seals carry a state"))
            }
            Scope::Batch | Scope::Snapshot | Scope::Carry if !unchained => {
                Err(bad("only release seals are chained: chain empty, no prev, seq 0"))
            }
            Scope::Batch
                if RESERVED_ACTORS.contains(&self.actor.as_str())
                    && self.actor != MAINTAINER
                    && self.actor != AUTOMATION =>
            {
                Err(bad("a batch seal is by a role actor, the maintainer, or automation"))
            }
            Scope::Snapshot if self.actor != MAINTAINER && self.actor != OWNER => {
                Err(bad("a snapshot seal is by the maintainer or the owner"))
            }
            Scope::Snapshot => match &self.state {
                None => Err(bad("a snapshot seal carries its state")),
                Some(s) if s.hash().ok() != Some(self.root) => Err(bad("snapshot root is not the hash of its state")),
                Some(_) => Ok(()),
            },
            Scope::Release if self.actor != RELEASE => Err(bad("a release seal is by the release key")),
            Scope::Release if self.chain != RELEASE_CHAIN || self.seq == 0 => {
                Err(bad("a release seal is on chain release from seq 1"))
            }
            Scope::Release if (self.seq == 1) != self.prev.is_none() => {
                Err(bad("a release seal has a prev exactly when its seq is above 1"))
            }
            Scope::Carry if self.actor != OWNER => Err(bad("a carry seal is by the owner")),
            _ => Ok(()),
        }
    }

    /// Whether `CE(seal)` is over [`MAX_SEAL_LEN`]. Writing such a seal is
    /// [`Error::Limit`]; reading one gives [`SealFault::Malformed`].
    #[must_use]
    pub fn over_limit(&self) -> bool {
        self.all_fields()
            .and_then(|f| ce_of(&Value::Map(f)))
            .is_ok_and(|ce| ce.len() > MAX_SEAL_LEN)
    }

    /// Checks that a batch or carry seal signs `batch`: same root, same actor; a carry seal signs an owner batch with
    /// only items; an automation batch seal signs a batch with no items and
    /// no sessions whose every claim `claim_of` finds, by `automation`, of
    /// kind `confirm` or `retract`. Only an automation batch seal calls
    /// `claim_of`; the lookup is required so that no caller can skip that
    /// rule.
    ///
    /// # Errors
    ///
    /// [`SealFault::BadScope`] when it does not.
    pub fn check_batch<'c>(
        &self,
        batch: &Batch,
        claim_of: impl Fn(&Hash) -> Option<&'c Claim>,
    ) -> std::result::Result<(), SealFault> {
        let bad = SealFault::BadScope;
        if !matches!(self.scope, Scope::Batch | Scope::Carry) {
            return Err(bad("only batch and carry seals sign a batch"));
        }
        if batch.root().ok() != Some(self.root) {
            return Err(bad("seal root is not the batch root"));
        }
        if batch.actor != self.actor {
            return Err(bad("batch actor is not the seal actor"));
        }
        if self.scope == Scope::Carry && (!batch.claims.is_empty() || !batch.sessions.is_empty()) {
            return Err(bad("a carry batch lists items only"));
        }
        if self.scope != Scope::Batch || self.actor != AUTOMATION {
            return Ok(());
        }
        if !batch.items.is_empty() || !batch.sessions.is_empty() {
            return Err(bad("an automation batch lists claims only"));
        }
        for id in &batch.claims {
            match claim_of(id) {
                Some(c) if c.actor == AUTOMATION && (c.kind == "confirm" || c.kind == "retract") => {}
                Some(_) => return Err(bad("an automation batch lists only its own confirm and retract claims")),
                None => return Err(bad("an automation batch lists a claim that is not here")),
            }
        }
        Ok(())
    }

    /// The seal after [`Seal::check`] and [`Seal::verify_sig`], in that
    /// order: the only way to a [`VerifiedSeal`], the type coverage, carry,
    /// and the gate verdicts take.
    ///
    /// # Errors
    ///
    /// The first fault, or [`SealReject::BadSignature`].
    pub fn verified(&self) -> std::result::Result<VerifiedSeal, SealReject> {
        self.check().map_err(SealReject::Fault)?;
        self.verify_sig().map_err(|_| SealReject::BadSignature)?;
        let id = self
            .id()
            .map_err(|_| SealReject::Fault(SealFault::Malformed("seq is past i64::MAX")))?;
        Ok(VerifiedSeal { seal: self.clone(), id })
    }

    /// Checks that a release seal signs `pack`, the frozen pack without its
    /// seal tail.
    ///
    /// # Errors
    ///
    /// [`SealFault::BadScope`] when it does not.
    pub fn check_release(&self, pack: &[u8]) -> std::result::Result<(), SealFault> {
        if self.scope != Scope::Release || self.root != release_root(pack) {
            return Err(SealFault::BadScope("seal is not a release seal of these bytes"));
        }
        Ok(())
    }
}

/// Why [`Seal::verified`] refused a seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealReject {
    /// [`Seal::check`] failed.
    Fault(SealFault),
    /// The signature does not verify with the seal's own key.
    BadSignature,
}

impl SealReject {
    /// Stable reason code: `malformed`, `bad-scope`, or `bad-signature`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            SealReject::Fault(f) => f.code(),
            SealReject::BadSignature => "bad-signature",
        }
    }
}

/// A seal that passed [`Seal::check`] and whose signature verifies. Whether
/// its key may sign it now is the trust view's question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSeal {
    seal: Seal,
    id: Hash,
}

impl VerifiedSeal {
    /// The seal.
    #[must_use]
    pub fn seal(&self) -> &Seal {
        &self.seal
    }

    /// Its `seal_id`.
    #[must_use]
    pub fn id(&self) -> Hash {
        self.id
    }
}

/// Root a release seal signs: SHA-256 of the pack without its seal tail.
#[must_use]
pub fn release_root(pack: &[u8]) -> Hash {
    Hash(sha256(pack))
}

impl SystemRecord for Seal {
    const TABLE: &'static str = SEALS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_SEAL_ID;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        self.all_fields()
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let scope = Scope::parse(&f.text("scope")?)?;
        let root = f.hash("root")?;
        let state = match f.next("state")? {
            Value::Null => None,
            v => Some(state_from(v)?),
        };
        let chain = f.text("chain")?;
        let prev = f.opt_hash("prev")?;
        let seq = u64::try_from(f.int("seq")?).map_err(|_| Error::invalid("seal seq must not be negative"))?;
        let actor = f.text("actor")?;
        let time_ms = f.int("time_ms")?;
        let alg = f.text("alg")?;
        let key = PublicKey::from_bytes(bytes_of(f.next("public_key")?, "seal public key")?)?;
        if alg != alg_of(&key) {
            return Err(Error::invalid("seal alg does not match its key"));
        }
        let sig = Sig::new(key, bytes_of(f.next("signature")?, "seal signature")?)?;
        f.end()?;
        Ok(Seal {
            scope,
            root,
            state,
            chain,
            prev,
            seq,
            actor,
            time_ms,
            sig,
        })
    }

    fn id(&self) -> Result<Hash> {
        Seal::id(self)
    }

    /// Refuses a seal over [`MAX_SEAL_LEN`] ([`Error::Limit`]) or one that
    /// breaks another value rule or the scope table ([`Error::Invalid`]).
    fn to_record(
        &self,
        fresh: &mut dyn FnMut() -> Result<crate::record::Nonce>,
    ) -> Result<crate::record::Record> {
        if self.over_limit() {
            return Err(Error::Limit {
                what: "seal size",
                max: MAX_SEAL_LEN as u64,
            });
        }
        if let Err(f) = self.check() {
            let why = match f {
                SealFault::Malformed(w) | SealFault::BadScope(w) => w,
            };
            return Err(Error::invalid(&format!("seal {}: {why}", f.code())));
        }
        crate::systables::record_of(self, fresh)
    }
}

// ---------------------------------------------------------------- release chain

/// Why a release chain or a device path was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseFault {
    /// No seals in the segment.
    Empty,
    /// A seal breaks [`Seal::check`] or is not a release seal.
    NotRelease,
    /// `seq` is not the previous one plus 1 (a gap, a repeat, or an older
    /// seal offered as an update).
    Seq,
    /// `prev` is not the previous `seal_id` (a fork, or a changed seal).
    Prev,
    /// The signature does not verify.
    BadSignature,
    /// The key was never a release key on the anchor chain.
    NotReleaseKey,
    /// The key is revoked and this seal is past its cut (or it has none).
    PastCut,
    /// The chain passes a cut's `seq` with another `seal_id`.
    CutMismatch,
    /// The last seal is not signed by a current release key.
    EndpointKey,
    /// The last seal is withdrawn (below `release_floor` or listed).
    Withdrawn,
    /// The device path the segment continues is voided by a cut.
    StartVoided,
    /// The device path itself is not one chain.
    PathBroken,
}

impl ReleaseFault {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ReleaseFault::Empty => "release-empty",
            ReleaseFault::NotRelease => "release-not-release",
            ReleaseFault::Seq => "release-seq",
            ReleaseFault::Prev => "release-prev",
            ReleaseFault::BadSignature => "release-bad-signature",
            ReleaseFault::NotReleaseKey => "release-not-release-key",
            ReleaseFault::PastCut => "release-past-cut",
            ReleaseFault::CutMismatch => "release-cut-mismatch",
            ReleaseFault::EndpointKey => "release-endpoint-key",
            ReleaseFault::Withdrawn => "release-withdrawn",
            ReleaseFault::StartVoided => "release-start-voided",
            ReleaseFault::PathBroken => "release-path-broken",
        }
    }
}

/// A refused release chain: the fault and the position in the slice that
/// was being checked (the segment, or the path for
/// [`ReleaseFault::PathBroken`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseError {
    /// Position.
    pub index: usize,
    /// Why.
    pub fault: ReleaseFault,
}

impl From<ReleaseError> for Error {
    fn from(e: ReleaseError) -> Error {
        Error::invalid(&format!("release chain seal {}: {}", e.index, e.fault.code()))
    }
}

/// Where a device's path stands under an anchor view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    /// No cut touches it.
    Valid,
    /// A cut voids it from some seal on. `last_good` is the last
    /// `(seq, seal_id)` before that seal; `None` when the first seal of the
    /// path is already void (a built-in pack past a cut: only a new program
    /// helps).
    Voided {
        /// Last position no cut touches.
        last_good: Option<(u64, Hash)>,
    },
}

/// One position of a device's accepted release path: what a device keeps
/// per seal (`pack-state`) so that [`position_status_of`] can re-judge
/// it. The key is required: positions alone cannot show who signed a seal
/// before or after a cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathEntry {
    /// The seal's `seq`.
    pub seq: u64,
    /// The seal's `seal_id`.
    pub seal_id: Hash,
    /// The key that signed it.
    pub key: PublicKey,
}

impl PathEntry {
    /// The entry of a seal.
    ///
    /// # Errors
    ///
    /// As [`Seal::id`].
    pub fn of(seal: &Seal) -> Result<PathEntry> {
        Ok(PathEntry {
            seq: seal.seq,
            seal_id: seal.id()?,
            key: seal.sig.key().clone(),
        })
    }
}

/// Cut rules for one seal: its key was a release key; if that key is
/// revoked, the seal is at or before its cut; at any cut's `seq` the seal is
/// the cut's seal.
fn standing(view: &AnchorView, seq: u64, id: &Hash, key: &PublicKey) -> std::result::Result<(), ReleaseFault> {
    if view.ever_role(key) != Some(super::Role::Release) {
        return Err(ReleaseFault::NotReleaseKey);
    }
    if let Some(r) = view.revocation(key) {
        match r.cut {
            Some((c, _)) if seq <= c => {}
            _ => return Err(ReleaseFault::PastCut),
        }
    }
    if view.cuts().any(|(c, cid)| seq == c && cid != *id) {
        return Err(ReleaseFault::CutMismatch);
    }
    Ok(())
}

fn compromised(view: &AnchorView, key: &PublicKey) -> bool {
    view.revocation(key).is_some_and(|r| r.kind == Revocation::Compromised)
}

fn release_shape(seal: &Seal) -> bool {
    seal.scope == Scope::Release && seal.check().is_ok()
}

/// The entries of a device path given as whole seals, after checking that
/// they are well-formed release seals forming one chain: each `seq` the
/// previous plus 1 and each `prev` the previous `seal_id`.
///
/// # Errors
///
/// [`ReleaseFault::PathBroken`] at the first seal that breaks it.
pub fn path_entries(path: &[Seal]) -> std::result::Result<Vec<PathEntry>, ReleaseError> {
    let mut out: Vec<PathEntry> = Vec::with_capacity(path.len());
    for (i, seal) in path.iter().enumerate() {
        let broken = ReleaseError {
            index: i,
            fault: ReleaseFault::PathBroken,
        };
        if !release_shape(seal) {
            return Err(broken);
        }
        let e = PathEntry::of(seal).map_err(|_| broken)?;
        if let Some(p) = out.last()
            && (seal.seq != p.seq + 1 || seal.prev != Some(p.seal_id))
        {
            return Err(broken);
        }
        out.push(e);
    }
    Ok(out)
}

/// [`position_status_of`] for a path kept as whole seals; also checks that
/// they form one chain ([`path_entries`]).
///
/// # Errors
///
/// [`ReleaseFault::PathBroken`] when the path is not one chain.
pub fn position_status(view: &AnchorView, path: &[Seal]) -> std::result::Result<Position, ReleaseError> {
    position_status_of(view, &path_entries(path)?)
}

/// Re-judges a device's accepted path (every release seal from its
/// built-in one to its current one, in order) after it accepts a newer
/// anchor. Signatures and `prev` links are not checked again (they
/// were when the path was accepted; [`position_status`] re-checks links for
/// a path kept as seals); `seq` must still run on by 1. The path is voided
/// from the first entry where:
///
/// 1. a cut rule breaks: the key was never a release key, it is revoked and
///    the entry is past its cut (or it has no cut), or the entry sits at a
///    cut's `seq` with another `seal_id`; or
/// 2. the key is revoked as `Compromised` and nothing pins the entry to the
///    real chain. Pins count only from the part of the path before the
///    first entry that breaks rule 1 (the "clean prefix"): the entry is the
///    first one (the built-in pack); or the clean prefix holds, at or above
///    the entry's `seq`, an entry whose `(seq, seal_id)` is a cut's; or a
///    later entry of the clean prefix is signed by a key that is not revoked
///    as `Compromised`. A leaked key can sign a fork below its cut; a pin
///    taken from that fork itself (an entry at the cut's `seq` with another
///    id) would hand back a forged `last_good`. An honest device that has
///    not reached the cut also falls back to `last_good` and reconnects
///    through the real chain. `Retired` keys did not leak and get no such
///    rule.
///
/// A returned `last_good`, re-judged as a path of its own, is
/// [`Position::Valid`].
///
/// # Errors
///
/// [`ReleaseFault::PathBroken`] when the `seq` values do not run on by 1.
pub fn position_status_of(view: &AnchorView, path: &[PathEntry]) -> std::result::Result<Position, ReleaseError> {
    if let Some(i) = path.windows(2).position(|w| w[1].seq != w[0].seq + 1) {
        return Err(ReleaseError {
            index: i + 1,
            fault: ReleaseFault::PathBroken,
        });
    }
    // The clean prefix: entries before the first that breaks a cut rule.
    let clean = path
        .iter()
        .position(|e| standing(view, e.seq, &e.seal_id, &e.key).is_err())
        .unwrap_or(path.len());
    let prefix = &path[..clean];
    // vouched[i]: a later clean entry is signed by a key that did not leak
    // (clean entries all passed rule 1, so it was a release key).
    let mut vouched = vec![false; prefix.len()];
    let mut later = false;
    for (i, e) in prefix.iter().enumerate().rev() {
        vouched[i] = later;
        later |= !compromised(view, &e.key);
    }
    let cut_reached = |seq: u64| {
        view.cuts()
            .any(|(c, cid)| c >= seq && prefix.iter().any(|e| e.seq == c && e.seal_id == cid))
    };
    let mut good: Option<(u64, Hash)> = None;
    for (i, e) in prefix.iter().enumerate() {
        if compromised(view, &e.key) && !(i == 0 || vouched[i] || cut_reached(e.seq)) {
            return Ok(Position::Voided { last_good: good });
        }
        good = Some((e.seq, e.seal_id));
    }
    if clean < path.len() {
        return Ok(Position::Voided { last_good: good });
    }
    Ok(Position::Valid)
}

/// [`verify_release_chain_from`] for a device path kept as whole seals
/// (checked to be one chain by [`path_entries`]).
///
/// # Errors
///
/// As [`verify_release_chain_from`].
pub fn verify_release_chain(
    view: &AnchorView,
    path: &[Seal],
    segment: &[Seal],
) -> std::result::Result<(u64, Hash), ReleaseError> {
    verify_release_chain_from(view, &path_entries(path)?, segment)
}

/// Verifies `segment`, the release seals after the device's `path` (empty
/// `path`: from seq 1), and returns the new head `(seq, seal_id)`:
///
/// 1. the path is [`Position::Valid`] ([`position_status_of`]);
/// 2. the segment continues it: `seq` + 1 and `prev` = previous `seal_id`
///    each step, so gaps, forks, and older seals fail;
/// 3. each seal is a well-formed release seal whose signature verifies with
///    a key that was a release key on the anchor chain (current or revoked);
/// 4. each revoked key's seals are at or before its cut, none if it has no
///    cut, and wherever the chain passes a cut's `seq` the seal is the
///    cut's;
/// 5. the last seal is signed by a current release key and is not
///    withdrawn (`release_floor`, `withdrawn`).
///
/// Middle seals may be withdrawn: they still link the chain.
///
/// # Errors
///
/// [`ReleaseError`] with the first fault.
pub fn verify_release_chain_from(
    view: &AnchorView,
    path: &[PathEntry],
    segment: &[Seal],
) -> std::result::Result<(u64, Hash), ReleaseError> {
    match position_status_of(view, path)? {
        Position::Valid => {}
        Position::Voided { .. } => {
            return Err(ReleaseError {
                index: 0,
                fault: ReleaseFault::StartVoided,
            });
        }
    }
    let mut expect = match path.last() {
        None => (1, None),
        Some(e) => (e.seq + 1, Some(e.seal_id)),
    };
    let mut head = None;
    for (i, seal) in segment.iter().enumerate() {
        let fail = |fault| ReleaseError { index: i, fault };
        if !release_shape(seal) {
            return Err(fail(ReleaseFault::NotRelease));
        }
        let id = seal.id().map_err(|_| fail(ReleaseFault::NotRelease))?;
        if seal.seq != expect.0 {
            return Err(fail(ReleaseFault::Seq));
        }
        if seal.prev != expect.1 {
            return Err(fail(ReleaseFault::Prev));
        }
        if seal.verify_sig().is_err() {
            return Err(fail(ReleaseFault::BadSignature));
        }
        standing(view, seal.seq, &id, seal.sig.key()).map_err(fail)?;
        expect = (seal.seq + 1, Some(id));
        head = Some((i, seal, id));
    }
    let Some((i, last, id)) = head else {
        return Err(ReleaseError {
            index: 0,
            fault: ReleaseFault::Empty,
        });
    };
    if !view.may_sign(super::Role::Release, last.sig.key()) {
        return Err(ReleaseError {
            index: i,
            fault: ReleaseFault::EndpointKey,
        });
    }
    if view.is_withdrawn(last.seq, &id) {
        return Err(ReleaseError {
            index: i,
            fault: ReleaseFault::Withdrawn,
        });
    }
    Ok((last.seq, id))
}

fn bytes_of<'a>(v: &'a Value, what: &str) -> Result<&'a [u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::invalid(&format!("{what} must be bytes"))),
    }
}

fn alg_of(key: &PublicKey) -> &'static str {
    if key.is_rsa() { SEAL_ALG_RSA } else { SEAL_ALG_ED25519 }
}
