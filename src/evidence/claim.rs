// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Claims (`_claims`).

use super::{
    AUTOMATION, DOMAIN_CLAIM, DOMAIN_CLAIM_SIG, MAX_BODY_BYTES, MAX_BODY_LIST, OWNER, RSA_ACTORS, Sig, ce_of, digest,
    fixed, hash_value, is_code, is_name, opt_hash_value,
};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::record::{Nonce, Record};
use crate::session::UNATTRIBUTED_ACTOR;
use crate::systables::{self, CLAIMS_TABLE, Fields, SystemRecord};

/// Largest `CE(claim)` of any kind but `purge`, in bytes.
pub const MAX_CLAIM_LEN: usize = 4 << 10;
/// Largest `CE(claim)` of a `purge` claim, in bytes: room for
/// [`MAX_PURGE_TARGETS`] targets with the longest table names and ids.
pub const MAX_PURGE_LEN: usize = 4 << 20;
/// Most fields of a claim body.
pub const MAX_BODY_FIELDS: usize = 32;
/// Most targets of one `purge` claim.
pub const MAX_PURGE_TARGETS: usize = 4096;
/// Optional body field of a `confirm` claim holding its expiry: UTC Unix
/// milliseconds, an int of at least 1. Absent means no expiry.
pub const CONFIRM_EXPIRES: &str = "expires_ms";
/// Subject namespace of a `void` claim.
pub const VOID_NS: &str = "void";

/// What a claim is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// One version's trusted content: `["version", table, id, content_hash]`.
    Version {
        /// Table.
        table: String,
        /// Record id.
        id: String,
        /// Content hash (trust = content fields only).
        content_hash: Hash,
    },
    /// An outside entity, for example a source address: `["key", ns, key]`.
    Key {
        /// Namespace.
        ns: String,
        /// Key in the namespace.
        key: String,
    },
    /// Another claim: `["claim", claim_id]`.
    Claim(Hash),
    /// A batch: `["batch", batch_root]`.
    Batch(Hash),
    /// A change digest, for confirmations and purges: `["change", digest]`.
    Change(Hash),
}

impl Subject {
    /// Its canonical value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let s = |t: &str| Value::Str(t.to_owned());
        Value::List(match self {
            Subject::Version { table, id, content_hash } => {
                vec![s("version"), s(table), s(id), hash_value(content_hash)]
            }
            Subject::Key { ns, key } => vec![s("key"), s(ns), s(key)],
            Subject::Claim(h) => vec![s("claim"), hash_value(h)],
            Subject::Batch(h) => vec![s("batch"), hash_value(h)],
            Subject::Change(h) => vec![s("change"), hash_value(h)],
        })
    }

    /// Reads the canonical value.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other shape.
    pub fn from_value(v: &Value) -> Result<Subject> {
        let bad = || Error::invalid("claim subject has an unknown shape");
        let Value::List(items) = v else {
            return Err(bad());
        };
        let h = |v: &Value| match v {
            Value::Bytes(b) => fixed::<32>(b, "subject hash").map(Hash),
            _ => Err(bad()),
        };
        let t = |v: &Value| match v {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(bad()),
        };
        match items.as_slice() {
            [Value::Str(tag), a, b, c] if tag == "version" => Ok(Subject::Version {
                table: t(a)?,
                id: t(b)?,
                content_hash: h(c)?,
            }),
            [Value::Str(tag), a, b] if tag == "key" => Ok(Subject::Key { ns: t(a)?, key: t(b)? }),
            [Value::Str(tag), a] if tag == "claim" => Ok(Subject::Claim(h(a)?)),
            [Value::Str(tag), a] if tag == "batch" => Ok(Subject::Batch(h(a)?)),
            [Value::Str(tag), a] if tag == "change" => Ok(Subject::Change(h(a)?)),
            _ => Err(bad()),
        }
    }

    fn malformed(&self) -> Option<&'static str> {
        match self {
            Subject::Version { table, id, content_hash } => {
                if systables::check_key(table, id).is_err() {
                    return Some("subject table or id breaks the record key rules");
                }
                zero(content_hash, "subject content hash is zero")
            }
            Subject::Key { ns, key } => systables::check_key(ns, key)
                .err()
                .map(|_| "subject namespace or key breaks the record key rules"),
            Subject::Claim(h) | Subject::Batch(h) | Subject::Change(h) => zero(h, "subject hash is zero"),
        }
    }
}

fn zero(h: &Hash, what: &'static str) -> Option<&'static str> {
    (*h == Hash::ZERO).then_some(what)
}

/// A claim. Its id ([`Claim::id`]) does not cover any signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    /// Kind, `[a-z][a-z0-9_]{0,31}`.
    pub kind: String,
    /// What it is about.
    pub subject: Subject,
    /// Who says it.
    pub actor: String,
    /// When the thing happened, milliseconds since the Unix epoch. A
    /// statement of the signer, never used to judge validity.
    pub valid_ms: i64,
    /// Named values, names strictly ascending.
    pub body: Vec<(String, Value)>,
    /// Session that wrote it.
    pub session: Hash,
    /// Claim it corrects or retracts.
    pub supersedes: Option<Hash>,
}

impl Claim {
    /// The seven fields in record order, as the record holds them.
    fn fields(&self) -> Vec<(String, Value)> {
        vec![
            ("kind".to_owned(), Value::Str(self.kind.clone())),
            ("subject".to_owned(), self.subject.to_value()),
            ("actor".to_owned(), Value::Str(self.actor.clone())),
            ("valid_ms".to_owned(), Value::Int(self.valid_ms)),
            ("body".to_owned(), Value::Map(self.body.clone())),
            ("session".to_owned(), hash_value(&self.session)),
            ("supersedes".to_owned(), opt_hash_value(self.supersedes.as_ref())),
        ]
    }

    /// `CE(List of the seven fields)`: the bytes the id covers.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the body repeats a name.
    pub fn canonical(&self) -> Result<Vec<u8>> {
        ce_of(&Value::List(self.fields().into_iter().map(|(_, v)| v).collect()))
    }

    /// `claim_id = SHA256("cretula/v1/claim\0" || CE(List of the seven fields))`.
    ///
    /// # Errors
    ///
    /// As [`Claim::canonical`].
    pub fn id(&self) -> Result<Hash> {
        Ok(digest(&[DOMAIN_CLAIM, &self.canonical()?]))
    }

    /// The message a claim signature signs: `"cretula/v1/claim-sig\0" ||
    /// claim_id`.
    ///
    /// # Errors
    ///
    /// As [`Claim::canonical`].
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        let mut out = DOMAIN_CLAIM_SIG.to_vec();
        out.extend_from_slice(&self.id()?.0);
        Ok(out)
    }

    /// The first value rule this claim breaks, or `None`. A claim that
    /// breaks one has status `malformed`: it can be read and listed, and it
    /// counts for nothing.
    ///
    /// Rules: kind and body names `[a-z][a-z0-9_]{0,31}`; actor a code
    /// string, not `unattributed`; `valid_ms` at least 1; at most
    /// [`MAX_BODY_FIELDS`] body fields, names strictly ascending; body
    /// values null, bool, int, bytes of at most [`MAX_BODY_BYTES`], code
    /// strings, or lists of at most [`MAX_BODY_LIST`] of those; no zero
    /// hash; subject keys follow the record key rules; `CE` at most
    /// [`MAX_CLAIM_LEN`]. Kinds `retract` and `purge` have closed shapes
    /// ([`Claim::retract_target`], [`Claim::purge_targets`]); kind
    /// `confirm` needs [`CONFIRM_EXPIRES`] ([`Claim::confirm_expiry`]);
    /// kind `void` names its target ([`Claim::void_target`]).
    #[must_use]
    pub fn malformed(&self) -> Option<&'static str> {
        if !is_name(&self.kind) {
            return Some("kind is not [a-z][a-z0-9_]{0,31}");
        }
        if !is_code(&self.actor) || self.actor == UNATTRIBUTED_ACTOR {
            return Some("actor is not a code string, or is unattributed");
        }
        if self.valid_ms < 1 {
            return Some("valid_ms is below 1");
        }
        if self.actor == AUTOMATION && self.kind != "confirm" && self.kind != "retract" {
            return Some("the automation key states only confirm and retract");
        }
        if let Some(m) = self.subject.malformed() {
            return Some(m);
        }
        if self.session == Hash::ZERO || self.supersedes == Some(Hash::ZERO) {
            return Some("session or supersedes is zero");
        }
        if self.body.len() > MAX_BODY_FIELDS {
            return Some("body has more than 32 fields");
        }
        for (i, (name, _)) in self.body.iter().enumerate() {
            if !is_name(name) {
                return Some("body field name is not [a-z][a-z0-9_]{0,31}");
            }
            if i > 0 && self.body.get(i - 1).is_some_and(|(p, _)| p.as_bytes() >= name.as_bytes()) {
                return Some("body field names are not strictly ascending");
            }
        }
        let Ok(ce) = self.canonical() else {
            return Some("claim does not encode");
        };
        match self.kind.as_str() {
            "purge" => {
                if ce.len() > MAX_PURGE_LEN {
                    return Some("purge claim is larger than 4 MiB");
                }
                self.purge_malformed()
            }
            "retract" => {
                if ce.len() > MAX_CLAIM_LEN {
                    return Some("claim is larger than 4 KiB");
                }
                self.retract_target().is_none().then_some("retract has the wrong shape")
            }
            kind => {
                if ce.len() > MAX_CLAIM_LEN {
                    return Some("claim is larger than 4 KiB");
                }
                if self.body.iter().any(|(_, v)| !body_value_ok(v, true)) {
                    return Some("body value is outside the claim value domain");
                }
                if kind == "void" && self.void_target().is_none() {
                    return Some("void is by the owner about Key(\"void\", \"<kind>:<64 hex id>\")");
                }
                (kind == "confirm" && self.confirm_expiry().is_none())
                    .then_some("confirm expires_ms, when present, is an int of at least 1")
            }
        }
    }

    /// Whether this claim is over a size limit: `CE` over
    /// [`MAX_CLAIM_LEN`] ([`MAX_PURGE_LEN`] for `purge`), or a purge with
    /// more than [`MAX_PURGE_TARGETS`] targets. Writing such a claim is
    /// [`Error::Limit`]; reading one gives status `malformed`.
    #[must_use]
    pub fn over_limit(&self) -> bool {
        let max = if self.kind == "purge" { MAX_PURGE_LEN } else { MAX_CLAIM_LEN };
        self.canonical().is_ok_and(|ce| ce.len() > max)
            || self.purge_targets().is_some_and(|t| t.len() > MAX_PURGE_TARGETS)
    }

    /// What a well-formed void claim declares void: kind
    /// `void`, actor `owner`, subject `Key("void", "<kind>:<id>")` where
    /// `<kind>` is `[a-z][a-z0-9_]{0,31}` (which object family the id
    /// names) and `<id>` is 64 lower-case hex digits. Returns `(kind, id)`.
    /// Whether it counts (owner single signature, first seen in the gate
    /// view) is the claim status's question.
    #[must_use]
    pub fn void_target(&self) -> Option<(String, Hash)> {
        if self.kind != "void" || self.actor != OWNER {
            return None;
        }
        let Subject::Key { ns, key } = &self.subject else {
            return None;
        };
        let (kind, id) = key.split_once(':')?;
        if ns != VOID_NS || !is_name(kind) {
            return None;
        }
        Some((kind.to_owned(), systables::parse_hex(id)?))
    }

    /// Expiry of a confirmation: kind `confirm` and an optional body field `expires_ms`, UTC Unix
    /// milliseconds in `[1, i64::MAX]`. `Some(None)` when the field is
    /// absent (no expiry), `Some(Some(ms))` when it is a valid int, `None`
    /// for any other kind or when the field is present with another value
    /// (null, zero, negative, another type: the claim is malformed). The
    /// field is in the claim id, so in the signed message.
    #[must_use]
    pub fn confirm_expiry(&self) -> Option<Option<i64>> {
        if self.kind != "confirm" {
            return None;
        }
        match self.body.iter().find(|(n, _)| n == CONFIRM_EXPIRES) {
            None => Some(None),
            Some((_, Value::Int(ms))) if *ms >= 1 => Some(Some(*ms)),
            Some(_) => None,
        }
    }

    /// Whether a well-formed confirmation can be used at `event_ms`, the
    /// engine time of the commit the confirmation takes effect in (on
    /// replay the merging commit's time, never the wall clock): it has no
    /// expiry, or `event_ms < expires_ms` (expired from that millisecond
    /// on, reason `confirmation-expired`). `false` for anything that is not
    /// a confirmation with a valid `expires_ms` state.
    #[must_use]
    pub fn confirm_usable_at(&self, event_ms: i64) -> bool {
        match self.confirm_expiry() {
            Some(None) => true,
            Some(Some(ms)) => event_ms < ms,
            None => false,
        }
    }

    /// The claim a well-formed retraction ends: kind `retract`, subject
    /// `Claim(t)`, `supersedes = t`, body exactly `{reason: <reason code>}`.
    #[must_use]
    pub fn retract_target(&self) -> Option<Hash> {
        if self.kind != "retract" {
            return None;
        }
        let Subject::Claim(t) = self.subject else {
            return None;
        };
        let reason_ok = matches!(
            self.body.as_slice(),
            [(n, Value::Str(r))] if n == "reason" && systables::reason_code(r, "retract reason").is_ok()
        );
        (self.supersedes == Some(t) && reason_ok).then_some(t)
    }

    /// The targets of a purge claim, when `kind` is `purge` and the body's
    /// `targets` decodes: a list of `[table, id, record_hash]`. Recognizing
    /// a purge needs only this; the rest of its shape is
    /// [`Claim::malformed`].
    #[must_use]
    pub fn purge_targets(&self) -> Option<Vec<(String, String, Hash)>> {
        if self.kind != "purge" {
            return None;
        }
        let (_, Value::List(items)) = self.body.iter().find(|(n, _)| n == "targets")? else {
            return None;
        };
        items
            .iter()
            .map(|t| match t {
                Value::List(parts) => match parts.as_slice() {
                    [Value::Str(table), Value::Str(id), Value::Bytes(h)] => {
                        Some((table.clone(), id.clone(), Hash(fixed::<32>(h, "target").ok()?)))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    /// Closed shape of `purge`: actor `owner`, subject `Change(plan_hash)`,
    /// body exactly `{reason: <reason code>, targets: [...]}`, 1 to
    /// [`MAX_PURGE_TARGETS`] targets strictly ascending by
    /// `(table, id, record_hash)` bytes, keys following the record key
    /// rules, no zero hash.
    fn purge_malformed(&self) -> Option<&'static str> {
        if self.actor != OWNER {
            return Some("purge actor is not owner");
        }
        if !matches!(self.subject, Subject::Change(_)) {
            return Some("purge subject is not a change digest");
        }
        let shape_ok = matches!(
            self.body.as_slice(),
            [(r, Value::Str(code)), (t, Value::List(_))]
                if r == "reason" && t == "targets" && systables::reason_code(code, "purge reason").is_ok()
        );
        if !shape_ok {
            return Some("purge body is not {reason, targets}");
        }
        let Some(targets) = self.purge_targets() else {
            return Some("purge targets do not decode");
        };
        if targets.is_empty() || targets.len() > MAX_PURGE_TARGETS {
            return Some("purge has 0 or more than 4096 targets");
        }
        for (i, (table, id, h)) in targets.iter().enumerate() {
            if systables::check_key(table, id).is_err() || *h == Hash::ZERO {
                return Some("purge target breaks the record key rules or is zero");
            }
            if let Some((pt, pi, ph)) = i.checked_sub(1).and_then(|p| targets.get(p))
                && (pt.as_bytes(), pi.as_bytes(), &ph.0) >= (table.as_bytes(), id.as_bytes(), &h.0)
            {
                return Some("purge targets are not strictly ascending");
            }
        }
        None
    }
}

fn body_value_ok(v: &Value, top: bool) -> bool {
    match v {
        Value::Null | Value::Bool(_) | Value::Int(_) => true,
        Value::Bytes(b) => b.len() <= MAX_BODY_BYTES,
        Value::Str(s) => is_code(s),
        Value::List(items) => top && items.len() <= MAX_BODY_LIST && items.iter().all(|i| body_value_ok(i, false)),
        Value::Num(_) | Value::Map(_) | Value::Ref(_) => false,
    }
}

/// A claim and its own signature, as `_claims` holds it. The signature is
/// there from the first write or never: a claim without one counts only
/// through a batch seal of the same actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedClaim {
    /// The claim.
    pub claim: Claim,
    /// The actor's signature over [`Claim::signing_message`].
    pub sig: Option<Sig>,
}

impl SignedClaim {
    /// Checks the claim's own signature, if it has one. `Ok(false)` when it
    /// has none.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signature does not verify.
    pub fn verify_sig(&self) -> Result<bool> {
        let Some(sig) = &self.sig else {
            return Ok(false);
        };
        sig.verify(&self.claim.signing_message()?)?;
        Ok(true)
    }

    /// [`Claim::malformed`], plus: an RSA-4096 signature only for the
    /// actors in [`RSA_ACTORS`] (the anchor roles on hardware tokens).
    #[must_use]
    pub fn malformed(&self) -> Option<&'static str> {
        self.claim.malformed().or_else(|| {
            (self.sig.as_ref().is_some_and(|s| s.key().is_rsa()) && !RSA_ACTORS.contains(&self.claim.actor.as_str()))
                .then_some("an RSA key signs only for owner, maintainer, or release")
        })
    }
}

impl SystemRecord for SignedClaim {
    const TABLE: &'static str = CLAIMS_TABLE;
    const DOMAIN: &'static [u8] = DOMAIN_CLAIM;

    fn id_fields(&self) -> Result<Vec<(String, Value)>> {
        Ok(self.claim.fields())
    }

    fn extra_fields(&self) -> Result<Vec<(String, Value)>> {
        Ok(vec![("sig".to_owned(), self.sig.as_ref().map_or(Value::Null, Sig::to_value))])
    }

    fn parse(fields: &[(String, Value)]) -> Result<Self> {
        let mut f = Fields::new(fields);
        let kind = f.text("kind")?;
        let subject = Subject::from_value(f.next("subject")?)?;
        let actor = f.text("actor")?;
        let valid_ms = f.int("valid_ms")?;
        let body = match f.next("body")? {
            Value::Map(m) => m.clone(),
            _ => return Err(Error::invalid("claim body must be a map")),
        };
        let session = f.hash("session")?;
        let supersedes = f.opt_hash("supersedes")?;
        let sig = match f.next("sig")? {
            Value::Null => None,
            v => Some(Sig::from_value(v)?),
        };
        f.end()?;
        Ok(SignedClaim {
            claim: Claim {
                kind,
                subject,
                actor,
                valid_ms,
                body,
                session,
                supersedes,
            },
            sig,
        })
    }

    fn id(&self) -> Result<Hash> {
        self.claim.id()
    }

    /// Refuses a claim over a size limit ([`Error::Limit`]) or one that
    /// breaks another value rule ([`Claim::malformed`]).
    fn to_record(&self, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Record> {
        if self.claim.over_limit() {
            let max = if self.claim.kind == "purge" { MAX_PURGE_LEN } else { MAX_CLAIM_LEN };
            return Err(Error::Limit {
                what: "claim size or purge targets",
                max: max as u64,
            });
        }
        if let Some(why) = self.malformed() {
            return Err(Error::invalid(&format!("claim: {why}")));
        }
        systables::record_of(self, fresh)
    }
}
